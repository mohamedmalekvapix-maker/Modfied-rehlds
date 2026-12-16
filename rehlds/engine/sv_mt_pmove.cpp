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
*    In addition, as a special exception, the author gives permission to
*    link the code of this program with the Half-Life Game Engine ("HL
*    Engine") and Modified Game Libraries ("MODs") developed by Valve,
*    L.L.C ("Valve").  You must obey the GNU General Public License in all
*    respects for all of the code used other than the HL Engine and MODs
*    from Valve.  If you modify this file, you may extend this exception
*    to your version of the file, but you are not obligated to do so.  If
*    you do not wish to do so, delete this exception statement from your
*    version.
*
*/

#include "precompiled.h"
#include "sv_mt_pmove.h"
#ifdef CSLIC_ENABLED
#include "cs_license.h"
#endif

// Thread pool used to evaluate pfnPM_Move for several clients at once.
//
// Prepare (lag compensation, pre-think, think, physent snapshot) and finish
// (write-back, impacts, post-think) stay on the main thread. Only the
// self-contained pfnPM_Move call runs here, with a thread-local pmove so the
// engine trace helpers and pm_shared do not share state.

#ifndef _WIN32

#include <pthread.h>

#define SV_MT_PM_MAX_WORKERS 4

static pthread_mutex_t s_pool_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t s_pool_work = PTHREAD_COND_INITIALIZER;
static pthread_cond_t s_pool_done = PTHREAD_COND_INITIALIZER;

static pthread_t s_pool_threads[SV_MT_PM_MAX_WORKERS];
static int s_pool_thread_count;
static bool s_pool_stop;

static unsigned s_pool_generation;
static sv_mt_pm_job_s **s_pool_jobs;
static int s_pool_job_count;
static int s_pool_next_job;
static int s_pool_done_jobs;

static RH_TLS sv_mt_pm_job_s *s_current_job;

static void SV_MT_PM_RunJob(sv_mt_pm_job_s *job)
{
	s_current_job = job;
	pmove = job->pm;
	gEntityInterface.pfnPM_Move(job->pm, TRUE);
	s_current_job = NULL;
}

static void *SV_MT_PM_Worker(void *)
{
	pthread_mutex_lock(&s_pool_mutex);

	unsigned seen = s_pool_generation;
	for (;;)
	{
		while (!s_pool_stop && s_pool_generation == seen)
			pthread_cond_wait(&s_pool_work, &s_pool_mutex);

		if (s_pool_stop)
			break;

		seen = s_pool_generation;

		for (;;)
		{
			int index = s_pool_next_job++;
			if (index >= s_pool_job_count)
				break;

			sv_mt_pm_job_s *job = s_pool_jobs[index];
			pthread_mutex_unlock(&s_pool_mutex);
			SV_MT_PM_RunJob(job);
			pthread_mutex_lock(&s_pool_mutex);

			s_pool_done_jobs++;
			pthread_cond_signal(&s_pool_done);
		}
	}

	pthread_mutex_unlock(&s_pool_mutex);
	return NULL;
}

// Must be called with s_pool_mutex held. Returns with it held again.
static void SV_MT_PM_StopWorkersLocked(void)
{
	if (s_pool_thread_count <= 0)
		return;

	s_pool_stop = true;
	pthread_cond_broadcast(&s_pool_work);
	pthread_mutex_unlock(&s_pool_mutex);

	for (int i = 0; i < s_pool_thread_count; i++)
		pthread_join(s_pool_threads[i], NULL);

	pthread_mutex_lock(&s_pool_mutex);
	s_pool_stop = false;
	s_pool_thread_count = 0;
}

static int SV_MT_PM_WantedWorkers(void)
{
	int workers = (int)(sv_mt_pmove_threads.value + 0.5f);

	if (workers < 0)
		workers = 0;
	if (workers > SV_MT_PM_MAX_WORKERS)
		workers = SV_MT_PM_MAX_WORKERS;

	return workers;
}

void SV_MT_PM_RunJobs(sv_mt_pm_job_s **jobs, int count)
{
	if (!jobs || count <= 0)
		return;

	const int wanted = SV_MT_PM_WantedWorkers();
	if (count == 1 || wanted <= 0)
	{
		for (int i = 0; i < count; i++)
			SV_MT_PM_RunJob(jobs[i]);
		return;
	}

	pthread_mutex_lock(&s_pool_mutex);

	if (s_pool_thread_count != wanted)
	{
		SV_MT_PM_StopWorkersLocked();

		for (int i = 0; i < wanted; i++)
		{
			if (pthread_create(&s_pool_threads[i], NULL, SV_MT_PM_Worker, NULL) != 0)
				break;

			s_pool_thread_count++;
		}

		if (s_pool_thread_count == 0)
		{
			pthread_mutex_unlock(&s_pool_mutex);
			for (int i = 0; i < count; i++)
				SV_MT_PM_RunJob(jobs[i]);
			return;
		}
	}

	s_pool_jobs = jobs;
	s_pool_job_count = count;
	s_pool_next_job = 0;
	s_pool_done_jobs = 0;
	s_pool_generation++;
	pthread_cond_broadcast(&s_pool_work);

	// The main thread participates: N configured workers + the main thread
	// use N+1 cores, and a small batch does not wait for a wake-up.
	for (;;)
	{
		int index = s_pool_next_job++;
		if (index >= count)
			break;

		sv_mt_pm_job_s *job = jobs[index];
		pthread_mutex_unlock(&s_pool_mutex);
		SV_MT_PM_RunJob(job);
		pthread_mutex_lock(&s_pool_mutex);

		s_pool_done_jobs++;
		pthread_cond_signal(&s_pool_done);
	}

	while (s_pool_done_jobs < count)
		pthread_cond_wait(&s_pool_done, &s_pool_mutex);

	pthread_mutex_unlock(&s_pool_mutex);
}

void SV_MT_PM_Shutdown(void)
{
	pthread_mutex_lock(&s_pool_mutex);
	SV_MT_PM_StopWorkersLocked();
	s_pool_jobs = NULL;
	s_pool_job_count = 0;
	pthread_mutex_unlock(&s_pool_mutex);
}

sv_mt_pm_job_s *SV_MT_PM_CurrentJob(void)
{
	return s_current_job;
}

#else // _WIN32

void SV_MT_PM_RunJobs(sv_mt_pm_job_s **jobs, int count)
{
	if (!jobs || count <= 0)
		return;

	for (int i = 0; i < count; i++)
	{
		pmove = jobs[i]->pm;
		gEntityInterface.pfnPM_Move(jobs[i]->pm, TRUE);
	}
}

void SV_MT_PM_Shutdown(void) {}
sv_mt_pm_job_s *SV_MT_PM_CurrentJob(void) { return NULL; }

#endif // _WIN32

bool SV_MT_PM_Enabled(void)
{
#ifdef CSLIC_ENABLED
	return sv_mt_pmove.value != 0.0f && CS_License_MTAllowed() != 0;
#else
	return sv_mt_pmove.value != 0.0f;
#endif
}

void SV_MT_PM_QueueSound(sv_mt_pm_job_s *job, int channel, const char *sample,
	float volume, float attenuation, int flags, int pitch)
{
	if (!job || !sample || job->num_effects >= SV_MT_PM_MAX_EFFECTS)
		return;

	sv_mt_pm_effect_s *effect = &job->effects[job->num_effects++];
	effect->type = SV_MT_PM_EFFECT_SOUND;

	sv_mt_pm_sound_s *sound = &effect->u.sound;
	sound->channel = channel;
	sound->volume = (int)(volume * 255.0f);
	sound->attenuation = attenuation;
	sound->flags = flags;
	sound->pitch = pitch;

	Q_strncpy(sound->sample, sample, sizeof(sound->sample) - 1);
	sound->sample[sizeof(sound->sample) - 1] = 0;
}

void SV_MT_PM_QueueEvent(sv_mt_pm_job_s *job, int flags, int clientindex,
	unsigned short eventindex, float delay, const float *origin, const float *angles,
	float fparam1, float fparam2, int iparam1, int iparam2, int bparam1, int bparam2)
{
	if (!job || job->num_effects >= SV_MT_PM_MAX_EFFECTS)
		return;

	sv_mt_pm_effect_s *effect = &job->effects[job->num_effects++];
	effect->type = SV_MT_PM_EFFECT_EVENT;

	sv_mt_pm_event_s *event = &effect->u.event;
	event->flags = flags;
	event->clientindex = clientindex;
	event->eventindex = eventindex;
	event->delay = delay;
	event->origin[0] = origin ? origin[0] : 0.0f;
	event->origin[1] = origin ? origin[1] : 0.0f;
	event->origin[2] = origin ? origin[2] : 0.0f;
	event->angles[0] = angles ? angles[0] : 0.0f;
	event->angles[1] = angles ? angles[1] : 0.0f;
	event->angles[2] = angles ? angles[2] : 0.0f;
	event->fparam1 = fparam1;
	event->fparam2 = fparam2;
	event->iparam1 = iparam1;
	event->iparam2 = iparam2;
	event->bparam1 = bparam1;
	event->bparam2 = bparam2;
}

void SV_MT_PM_ReplayEffects(sv_mt_pm_job_s *job)
{
	if (!job)
		return;

	for (int i = 0; i < job->num_effects; i++)
	{
		sv_mt_pm_effect_s *effect = &job->effects[i];
		if (effect->type == SV_MT_PM_EFFECT_SOUND)
		{
			const sv_mt_pm_sound_s *sound = &effect->u.sound;
			SV_StartSound(1, host_client->edict, sound->channel, sound->sample,
				sound->volume, sound->attenuation, sound->flags, sound->pitch);
		}
		else if (effect->type == SV_MT_PM_EFFECT_EVENT)
		{
			const sv_mt_pm_event_s *event = &effect->u.event;
			EV_SV_Playback(event->flags | FEV_NOTHOST, event->clientindex, event->eventindex,
				event->delay, (float *)event->origin, (float *)event->angles,
				event->fparam1, event->fparam2, event->iparam1, event->iparam2,
				event->bparam1, event->bparam2);
		}
	}

	job->num_effects = 0;
}
