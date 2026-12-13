/*
*
*    This program is free software; you can redistribute it and/or modify it
*    under the terms of the GNU General Public License as published by the
*    Free Software Foundation; either version 2 of the License, or (at
*    your option) any later version.
*
*    This program is distributed in the hope that it will be useful, but
*    WITHOUT ANY WARRANTY; without even the implied warranty of
*    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
*    General Public License for more details.
*
*    You should have received a copy of the GNU General Public License
*    along with this program; if not, write to the Free Software Foundation,
*    Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
*
*/

#include "precompiled.h"
#include "mt_mapload.h"

#ifndef _WIN32

#include <pthread.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <errno.h>

extern cvar_t sv_mt_mapload;
extern cvar_t sv_mt_mapload_threads;

#define MT_MAX_WORKERS 4
#define MT_MAX_JOBS 1024
#define MT_MAX_MODELS 512
#define MT_MAX_FILE_SIZE (256 * 1024 * 1024)
#define MT_CACHE_LIMIT (64 * 1024 * 1024)

enum mt_job_state_e
{
	MT_JOB_QUEUED = 0,
	MT_JOB_READING,
	MT_JOB_READY,
	MT_JOB_FAILED
};

struct mt_job_t
{
	char name[MAX_PATH];	// name the engine will ask for
	char path[MAX_PATH];	// resolved local file path
	unsigned char *data;
	int length;
	int state;
	mt_job_t *next;
};

static pthread_mutex_t mt_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t mt_work_cv = PTHREAD_COND_INITIALIZER;
static pthread_cond_t mt_file_cv = PTHREAD_COND_INITIALIZER;

static mt_job_t *mt_jobs;
static mt_job_t *mt_jobs_tail;
static int mt_job_count;
static int mt_queued_count;

static pthread_t mt_threads[MT_MAX_WORKERS];
static int mt_worker_count;
static bool mt_active;
static bool mt_stop;
static size_t mt_cached_bytes;

static int mt_files_done;
static size_t mt_bytes_done;
static int mt_hits;
static int mt_misses;
static int mt_dropped;
static int mt_failed;

static char mt_prior_models[MT_MAX_MODELS][MAX_PATH];
static int mt_prior_count;
static char mt_recorded_models[MT_MAX_MODELS][MAX_PATH];
static int mt_recorded_count;
static bool mt_prior_queued;

static double mt_start_time;

// last completed map-load run, for sv_mt_status
static bool mt_have_last_run;
static int mt_last_workers;
static int mt_last_files;
static size_t mt_last_bytes;
static int mt_last_hits;
static int mt_last_misses;
static int mt_last_dropped;
static int mt_last_failed;
static double mt_last_seconds;

static char mt_lower(char c)
{
	return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
}

static char mt_slash(char c)
{
	return c == '\\' ? '/' : c;
}

static bool mt_name_equal(const char *a, const char *b)
{
	while (*a && *b)
	{
		if (mt_lower(mt_slash(*a)) != mt_lower(mt_slash(*b)))
			return false;

		a++;
		b++;
	}

	return *a == 0 && *b == 0;
}

static bool mt_is_model_path(const char *path)
{
	static const char *prefixes[] = { "models/", "sprites/", "maps/" };
	static const char *extensions[] = { ".mdl", ".spr", ".bsp" };

	int length = Q_strlen(path);
	if (length <= 0 || length >= MAX_PATH)
		return false;

	char norm[MAX_PATH];
	for (int i = 0; i < length; i++)
		norm[i] = mt_lower(mt_slash(path[i]));
	norm[length] = 0;

	bool knownPrefix = false;
	for (size_t i = 0; i < ARRAYSIZE(prefixes); i++)
	{
		int prefixLength = Q_strlen(prefixes[i]);
		if (length > prefixLength && !Q_strncmp(norm, prefixes[i], prefixLength))
		{
			knownPrefix = true;
			break;
		}
	}

	if (!knownPrefix)
		return false;

	for (size_t i = 0; i < ARRAYSIZE(extensions); i++)
	{
		int extensionLength = Q_strlen(extensions[i]);
		if (length > extensionLength && !Q_strcmp(norm + length - extensionLength, extensions[i]))
			return true;
	}

	return false;
}

static mt_job_t *mt_find_job_locked(const char *name)
{
	for (mt_job_t *job = mt_jobs; job; job = job->next)
	{
		if (mt_name_equal(job->name, name))
			return job;
	}

	return NULL;
}

static void mt_unlink_job_locked(mt_job_t *remove)
{
	mt_job_t *prev = NULL;

	for (mt_job_t *job = mt_jobs; job; prev = job, job = job->next)
	{
		if (job != remove)
			continue;

		if (prev)
			prev->next = job->next;
		else
			mt_jobs = job->next;

		if (mt_jobs_tail == job)
			mt_jobs_tail = prev;

		mt_job_count--;
		return;
	}
}

static bool mt_enqueue_locked(const char *name, const char *path)
{
	if (mt_job_count >= MT_MAX_JOBS)
		return false;

	if (mt_find_job_locked(name))
		return false;

	mt_job_t *job = (mt_job_t *)Mem_ZeroMalloc(sizeof(mt_job_t));
	if (!job)
		return false;

	Q_strncpy(job->name, name, sizeof(job->name) - 1);
	job->name[sizeof(job->name) - 1] = 0;
	Q_strncpy(job->path, path, sizeof(job->path) - 1);
	job->path[sizeof(job->path) - 1] = 0;
	job->state = MT_JOB_QUEUED;

	if (mt_jobs_tail)
		mt_jobs_tail->next = job;
	else
		mt_jobs = job;

	mt_jobs_tail = job;
	mt_job_count++;
	mt_queued_count++;

	return true;
}

// Resolves the engine name to a real local file on the main thread (the stdio
// filesystem cannot safely resolve paths from several threads) and hands the
// plain OS path to the workers.
static bool mt_enqueue(const char *name)
{
	if (!name || !name[0] || Q_strlen(name) >= MAX_PATH)
		return false;

	if (!mt_is_model_path(name))
		return false;

	char path[MAX_PATH];
	const char *local = FS_GetLocalPath(name, path, sizeof(path));
	if (!local || !local[0] || Q_strlen(local) >= MAX_PATH - 1)
		return false;

	pthread_mutex_lock(&mt_mutex);
	bool queued = mt_enqueue_locked(name, path);
	pthread_mutex_unlock(&mt_mutex);

	if (queued)
		pthread_cond_broadcast(&mt_work_cv);

	return queued;
}

static void mt_add_entity_models(const char *entities)
{
	if (!entities)
		return;

	const char *p = entities;
	while (*p)
	{
		while (*p && *p != '"')
			p++;

		if (!*p)
			break;

		p++;
		const char *start = p;

		while (*p && *p != '"')
			p++;

		if (!*p)
			break;

		int length = (int)(p - start);
		p++;

		if (length <= 0 || length >= MAX_PATH)
			continue;

		char path[MAX_PATH];
		Q_memcpy(path, start, length);
		path[length] = 0;

		mt_enqueue(path);
	}
}

static unsigned char *mt_read_file(const char *path, int *pLength)
{
	int fd = open(path, O_RDONLY);
	if (fd < 0)
		return NULL;

	struct stat st;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 4
		|| st.st_size > MT_MAX_FILE_SIZE)
	{
		close(fd);
		return NULL;
	}

	int length = (int)st.st_size;
	unsigned char *buffer = (unsigned char *)Mem_Malloc((size_t)length + 1);
	if (!buffer)
	{
		close(fd);
		return NULL;
	}

	int total = 0;
	while (total < length)
	{
		ssize_t got = read(fd, buffer + total, (size_t)(length - total));
		if (got < 0)
		{
			if (errno == EINTR)
				continue;

			total = -1;
			break;
		}

		if (got == 0)
			break;

		total += (int)got;
	}

	close(fd);

	if (total != length)
	{
		Mem_Free(buffer);
		return NULL;
	}

	buffer[length] = 0;
	*pLength = length;
	return buffer;
}

static mt_job_t *mt_pick_job_locked(void)
{
	for (mt_job_t *job = mt_jobs; job; job = job->next)
	{
		if (job->state != MT_JOB_QUEUED)
			continue;

		job->state = MT_JOB_READING;
		mt_queued_count--;
		return job;
	}

	return NULL;
}

static void *mt_worker_main(void *)
{
	for (;;)
	{
		pthread_mutex_lock(&mt_mutex);

		mt_job_t *job = NULL;
		for (;;)
		{
			if (mt_stop)
			{
				pthread_mutex_unlock(&mt_mutex);
				return NULL;
			}

			if (mt_cached_bytes < MT_CACHE_LIMIT)
			{
				job = mt_pick_job_locked();
				if (job)
					break;
			}

			pthread_cond_wait(&mt_work_cv, &mt_mutex);
		}

		pthread_mutex_unlock(&mt_mutex);

		int length = 0;
		unsigned char *buffer = mt_read_file(job->path, &length);

		pthread_mutex_lock(&mt_mutex);
		if (buffer)
		{
			job->data = buffer;
			job->length = length;
			job->state = MT_JOB_READY;
			mt_cached_bytes += length;
			mt_files_done++;
			mt_bytes_done += length;
		}
		else
		{
			job->state = MT_JOB_FAILED;
		}

		pthread_cond_broadcast(&mt_file_cv);
		pthread_cond_broadcast(&mt_work_cv);
		pthread_mutex_unlock(&mt_mutex);
	}
}

static void mt_free_jobs(void)
{
	while (mt_jobs)
	{
		mt_job_t *next = mt_jobs->next;

		if (mt_jobs->data)
			Mem_Free(mt_jobs->data);

		Mem_Free(mt_jobs);
		mt_jobs = next;
	}

	mt_jobs_tail = NULL;
	mt_job_count = 0;
	mt_queued_count = 0;
	mt_cached_bytes = 0;
}

void MT_MapLoad_Begin(const char *mapName)
{
	MT_MapLoad_End();

	pthread_mutex_lock(&mt_mutex);

	// The previous map's precache list is the best prediction we have for
	// common player/weapon models. Entity-derived names are queued first once
	// the BSP entity lump is available.
	mt_prior_count = mt_recorded_count;
	for (int i = 0; i < mt_prior_count; i++)
	{
		Q_strncpy(mt_prior_models[i], mt_recorded_models[i], sizeof(mt_prior_models[i]) - 1);
		mt_prior_models[i][sizeof(mt_prior_models[i]) - 1] = 0;
	}

	mt_recorded_count = 0;
	mt_prior_queued = false;
	mt_files_done = 0;
	mt_bytes_done = 0;
	mt_hits = 0;
	mt_misses = 0;
	mt_dropped = 0;
	mt_failed = 0;

	pthread_mutex_unlock(&mt_mutex);

	if (sv_mt_mapload.value == 0.0f || !mapName || !mapName[0])
		return;

	int workers = (int)(sv_mt_mapload_threads.value + 0.5f);
	if (workers < 1)
		workers = 1;
	if (workers > MT_MAX_WORKERS)
		workers = MT_MAX_WORKERS;

	pthread_mutex_lock(&mt_mutex);
	mt_active = true;
	mt_stop = false;
	mt_worker_count = 0;
	mt_start_time = Sys_FloatTime();

	for (int i = 0; i < workers; i++)
	{
		if (pthread_create(&mt_threads[i], NULL, mt_worker_main, NULL) != 0)
			break;

		mt_worker_count++;
	}

	if (mt_worker_count == 0)
	{
		mt_active = false;
		pthread_mutex_unlock(&mt_mutex);
		return;
	}
	pthread_mutex_unlock(&mt_mutex);

	char path[MAX_PATH];
	Q_snprintf(path, sizeof(path), "maps/%s.bsp", mapName);
	mt_enqueue(path);

	Con_DPrintf("MT: map-load prefetch started with %d worker%s\n",
		mt_worker_count, mt_worker_count == 1 ? "" : "s");
}

void MT_MapLoad_AddEntities(const char *entities)
{
	pthread_mutex_lock(&mt_mutex);
	bool active = mt_active;
	pthread_mutex_unlock(&mt_mutex);

	if (!active || !entities)
		return;

	// Map-specific models first; previously precached models are common
	// player/weapon assets and are queued afterwards.
	mt_add_entity_models(entities);

	pthread_mutex_lock(&mt_mutex);
	bool queuePrior = !mt_prior_queued;
	mt_prior_queued = true;
	int priorCount = mt_prior_count;
	pthread_mutex_unlock(&mt_mutex);

	if (!queuePrior)
		return;

	for (int i = 0; i < priorCount; i++)
	{
		char name[MAX_PATH];

		pthread_mutex_lock(&mt_mutex);
		if (i < mt_prior_count)
		{
			Q_strncpy(name, mt_prior_models[i], sizeof(name) - 1);
			name[sizeof(name) - 1] = 0;
		}
		else
		{
			name[0] = 0;
		}
		pthread_mutex_unlock(&mt_mutex);

		if (name[0])
			mt_enqueue(name);
	}
}

void MT_MapLoad_RecordModel(const char *name)
{
	if (!name || !name[0] || Q_strlen(name) >= MAX_PATH)
		return;

	if (!mt_is_model_path(name))
		return;

	pthread_mutex_lock(&mt_mutex);
	if (mt_recorded_count < MT_MAX_MODELS)
	{
		bool duplicate = false;
		for (int i = 0; i < mt_recorded_count; i++)
		{
			if (mt_name_equal(mt_recorded_models[i], name))
			{
				duplicate = true;
				break;
			}
		}

		if (!duplicate)
		{
			Q_strncpy(mt_recorded_models[mt_recorded_count], name,
				sizeof(mt_recorded_models[mt_recorded_count]) - 1);
			mt_recorded_models[mt_recorded_count][sizeof(mt_recorded_models[mt_recorded_count]) - 1] = 0;
			mt_recorded_count++;
		}
	}
	pthread_mutex_unlock(&mt_mutex);
}

unsigned char *MT_MapLoad_TakeFile(const char *name, int *pLength)
{
	if (pLength)
		*pLength = 0;

	if (!name)
		return NULL;

	pthread_mutex_lock(&mt_mutex);

	if (!mt_active)
	{
		pthread_mutex_unlock(&mt_mutex);
		return NULL;
	}

	mt_job_t *job = mt_find_job_locked(name);
	if (!job)
	{
		mt_misses++;
		pthread_mutex_unlock(&mt_mutex);
		return NULL;
	}

	if (job->state == MT_JOB_QUEUED)
	{
		// The main thread needs this file right now. Drop the queued job and
		// let the caller read it synchronously instead of waiting for every
		// earlier job in the queue.
		mt_unlink_job_locked(job);
		Mem_Free(job);
		mt_queued_count--;
		mt_misses++;
		mt_dropped++;
		pthread_cond_broadcast(&mt_work_cv);
		pthread_mutex_unlock(&mt_mutex);
		return NULL;
	}

	while (job->state == MT_JOB_READING)
		pthread_cond_wait(&mt_file_cv, &mt_mutex);

	if (job->state == MT_JOB_READY)
	{
		unsigned char *buffer = job->data;
		int length = job->length;

		job->data = NULL;
		if (mt_cached_bytes >= (size_t)length)
			mt_cached_bytes -= length;

		mt_unlink_job_locked(job);
		Mem_Free(job);

		mt_hits++;
		if (pLength)
			*pLength = length;

		pthread_cond_broadcast(&mt_work_cv);
		pthread_mutex_unlock(&mt_mutex);
		return buffer;
	}

	// failed to read
	mt_unlink_job_locked(job);
	Mem_Free(job);
	mt_misses++;
	mt_failed++;
	pthread_mutex_unlock(&mt_mutex);
	return NULL;
}

void MT_MapLoad_End(void)
{
	pthread_mutex_lock(&mt_mutex);
	if (!mt_active)
	{
		mt_prior_count = 0;
		pthread_mutex_unlock(&mt_mutex);
		return;
	}

	mt_stop = true;
	pthread_cond_broadcast(&mt_work_cv);
	pthread_cond_broadcast(&mt_file_cv);
	int workers = mt_worker_count;
	pthread_mutex_unlock(&mt_mutex);

	for (int i = 0; i < workers; i++)
		pthread_join(mt_threads[i], NULL);

	pthread_mutex_lock(&mt_mutex);
	double elapsed = Sys_FloatTime() - mt_start_time;
	int files = mt_files_done;
	size_t bytes = mt_bytes_done;
	int hits = mt_hits;
	int misses = mt_misses;
	int dropped = mt_dropped;
	int failed = mt_failed;

	mt_free_jobs();
	mt_active = false;
	mt_stop = false;
	mt_worker_count = 0;
	mt_prior_count = 0;

	mt_have_last_run = true;
	mt_last_workers = workers;
	mt_last_files = files;
	mt_last_bytes = bytes;
	mt_last_hits = hits;
	mt_last_misses = misses;
	mt_last_dropped = dropped;
	mt_last_failed = failed;
	mt_last_seconds = elapsed;
	pthread_mutex_unlock(&mt_mutex);

	if (workers > 0)
	{
		Con_Printf("MT: map-load prefetch: %d files, %.1f MB read, %d hits, %d misses, %d dropped, %d failed, %.2fs\n",
			files, (double)bytes / (1024.0 * 1024.0), hits, misses, dropped, failed, elapsed);
	}
}

void MT_MapLoad_PrintStatus(void)
{
	pthread_mutex_lock(&mt_mutex);

	if (sv_mt_mapload.value == 0.0f)
	{
		Con_Printf("MT: map-load prefetch off (cvar off)\n");
	}
	else
	{
		int wanted = (int)(sv_mt_mapload_threads.value + 0.5f);
		if (wanted < 1)
			wanted = 1;
		if (wanted > MT_MAX_WORKERS)
			wanted = MT_MAX_WORKERS;

		if (mt_active)
		{
			Con_Printf("MT: map-load prefetch running, %d workers, %d queued, %.1f MB ready, %d files read, %d hits, %d misses, %d dropped, %d failed\n",
				mt_worker_count, mt_queued_count,
				(double)mt_cached_bytes / (1024.0 * 1024.0),
				mt_files_done, mt_hits, mt_misses, mt_dropped, mt_failed);
		}
		else if (mt_have_last_run)
		{
			Con_Printf("MT: map-load prefetch idle (%d workers configured, last run %d), last map: %d files, %.1f MB, %d hits, %d misses, %d dropped, %d failed, %.2fs\n",
				wanted, mt_last_workers, mt_last_files, (double)mt_last_bytes / (1024.0 * 1024.0),
				mt_last_hits, mt_last_misses, mt_last_dropped, mt_last_failed, mt_last_seconds);
		}
		else
		{
			Con_Printf("MT: map-load prefetch idle (%d workers configured, no map loaded yet)\n", wanted);
		}
	}

	pthread_mutex_unlock(&mt_mutex);
}

#else // _WIN32

void MT_MapLoad_Begin(const char *mapName) {}
void MT_MapLoad_AddEntities(const char *entities) {}
void MT_MapLoad_RecordModel(const char *name) {}
unsigned char *MT_MapLoad_TakeFile(const char *name, int *pLength)
{
	if (pLength)
		*pLength = 0;
	return NULL;
}
void MT_MapLoad_End(void) {}
void MT_MapLoad_PrintStatus(void)
{
	Con_Printf("MT: map-load prefetch is not available on this platform\n");
}

#endif // _WIN32
