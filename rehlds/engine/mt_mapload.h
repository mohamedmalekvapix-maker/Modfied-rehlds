#pragma once

// Parallel map-load prefetch.
//
// The workers only read model files into memory. Parsing and every game DLL /
// AMXX call still happen on the main thread. This keeps precache order and
// plugin behaviour identical while overlapping the disk I/O with map spawn.

void MT_MapLoad_Begin(const char *mapName);
void MT_MapLoad_AddEntities(const char *entities);
void MT_MapLoad_RecordModel(const char *name);
unsigned char *MT_MapLoad_TakeFile(const char *name, int *pLength);
void MT_MapLoad_End(void);
void MT_MapLoad_PrintStatus(void);
