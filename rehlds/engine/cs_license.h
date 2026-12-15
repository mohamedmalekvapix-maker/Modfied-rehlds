#pragma once

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Starts the license worker. Call once from Host_Init, after Cmd_Init and
 * Con_Init. The worker owns all network and license-file I/O; the game
 * thread only reads the cached gate and prints queued messages.
 */
void CS_License_Init(void);

/* Main thread: prints messages queued by the license worker. */
void CS_License_Frame(void);

/* Main thread: stops and joins the license worker. */
void CS_License_Shutdown(void);

/* Returns 1 only while a signed, unexpired license token allows mt_pmove. */
int CS_License_MTAllowed(void);

/* Returns 1 while new player connections should be accepted. */
int CS_License_ServerAllowed(void);

#ifdef __cplusplus
}
#endif
