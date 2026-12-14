#pragma once

// Option B: the engine pins its server bind port and Steam game port at
// compile time instead of trusting the launcher or port cvars.
//
// The production build pins 27015. A second build with
// -DSV_FORCED_PORT=27016 produces an otherwise identical engine that can run
// a test server on the same IP without taking the live server's port.
#ifndef SV_FORCED_PORT
#define SV_FORCED_PORT 27015
#endif
