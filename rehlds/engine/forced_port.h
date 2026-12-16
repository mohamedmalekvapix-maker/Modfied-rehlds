#pragma once

// Server port selection.
//
// Customer builds (SV_RUNTIME_PORT not defined) pin the server bind port and
// Steam game port at compile time with SV_FORCED_PORT. The default build pins
// 27015; -DSV_FORCED_PORT=27016 builds a separate customer/test engine.
//
// Main server builds (-DSV_RUNTIME_PORT=1) use SV_FORCED_PORT only as the
// fallback default (27017 unless overridden). At startup NET_Init() reads
// cs_port.cfg from the HLDS base directory (next to engine_i486.so). A missing
// file uses the fallback default; an invalid or unreadable file stops startup
// with an error. The file may also list optional extra_ports that share the
// same server instance.
#ifndef SV_FORCED_PORT
#ifdef SV_RUNTIME_PORT
#define SV_FORCED_PORT 27017
#else
#define SV_FORCED_PORT 27015
#endif
#endif

// Returns the port resolved for this process. Socket binding (NET_OpenIP) and
// Steam registration (CSteam3Server::Activate) both use this same value.
int SV_GetConfiguredPort(void);
