#pragma once

// Server port selection.
//
// This engine build pins the server bind port and Steam game port at compile
// time with SV_FORCED_PORT. The default is 27015; -DSV_FORCED_PORT=27016 builds
// a separate test engine. Port cvars and the -port launcher argument are
// ignored so the server port cannot be changed at runtime.
#ifndef SV_FORCED_PORT
#define SV_FORCED_PORT 27015
#endif

// Returns the port resolved for this process. Socket binding (NET_OpenIP) and
// Steam registration (CSteam3Server::Activate) both use this same value.
int SV_GetConfiguredPort(void);
