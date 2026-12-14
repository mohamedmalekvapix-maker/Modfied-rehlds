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

#pragma once

#include "maintypes.h"
#include "cvar.h"
#include "pm_defs.h"
#include "pm_movevars.h"

// Effects emitted by PM_Move (footsteps, ladder/water sounds, playback
// events) are collected per client and replayed on the main thread right
// before the movement results are written back.
#define SV_MT_PM_MAX_EFFECTS	96
#define SV_MT_PM_MAX_SAMPLE	260

enum sv_mt_pm_effect_type_e
{
	SV_MT_PM_EFFECT_NONE = 0,
	SV_MT_PM_EFFECT_SOUND,
	SV_MT_PM_EFFECT_EVENT
};

struct sv_mt_pm_sound_s
{
	int channel;
	int volume;			// already scaled to 0..255
	float attenuation;
	int flags;
	int pitch;
	char sample[SV_MT_PM_MAX_SAMPLE];
};

struct sv_mt_pm_event_s
{
	int flags;
	int clientindex;
	unsigned short eventindex;
	float delay;
	float origin[3];
	float angles[3];
	float fparam1;
	float fparam2;
	int iparam1;
	int iparam2;
	int bparam1;
	int bparam2;
};

struct sv_mt_pm_effect_s
{
	int type;
	union
	{
		sv_mt_pm_sound_s sound;
		sv_mt_pm_event_s event;
	} u;
};

// One playermove_t is executed by one job. Jobs are stored per client by the
// scheduler in sv_user.cpp; the worker pool only needs the pointer and the
// effect queue.
struct sv_mt_pm_job_s
{
	int client_index;
	playermove_t *pm;
	usercmd_t cmd;
	int random_seed;
	movevars_t saved_movevars;	// movevars before the global table was applied
	int num_effects;
	sv_mt_pm_effect_s effects[SV_MT_PM_MAX_EFFECTS];
};

extern cvar_t sv_mt_profile;
extern cvar_t sv_mt_pmove;
extern cvar_t sv_mt_pmove_threads;

// Sub-profiling of the movement pipeline, reported by sv_mt_profile.
extern double sv_mt_pm_profile_prepare;
extern double sv_mt_pm_profile_pmove;
extern double sv_mt_pm_profile_finish;
extern double sv_mt_pm_profile_impacts;
extern double sv_mt_pm_profile_post;
extern int sv_mt_pm_profile_cmds;

bool SV_MT_PM_Enabled(void);
void SV_MT_PM_Flush(void);
void SV_MT_PM_Reset(void);
void SV_MT_PM_Shutdown(void);

// Executes the given jobs. With one job or with zero worker threads the call
// runs inline on the calling (main) thread.
void SV_MT_PM_RunJobs(sv_mt_pm_job_s **jobs, int count);

// Worker-side effect queue. When the current thread is not executing a
// movement job, CurrentJob returns NULL and callers must use the serial path.
sv_mt_pm_job_s *SV_MT_PM_CurrentJob(void);
void SV_MT_PM_QueueSound(sv_mt_pm_job_s *job, int channel, const char *sample,
	float volume, float attenuation, int flags, int pitch);
void SV_MT_PM_QueueEvent(sv_mt_pm_job_s *job, int flags, int clientindex,
	unsigned short eventindex, float delay, const float *origin, const float *angles,
	float fparam1, float fparam2, int iparam1, int iparam2, int bparam1, int bparam2);

// Replays the sounds/events collected while the job ran on a worker thread.
// Must be called on the main thread with host_client set to the job client.
void SV_MT_PM_ReplayEffects(sv_mt_pm_job_s *job);
