# ReHLDS MT experiment

Fork of [ReHLDS](https://github.com/rehlds/ReHLDS) for a controlled multithreading experiment.

Base commit: `f609c87ff93ac5e4c43c0503bf7ba7722ddffd59` — matches the test server's
`ReHLDS 3.15.0.904-dev` build.

## Goal

Measure whether parts of the ReHLDS game tick can run on worker threads without breaking
CS 1.6 / Metamod-r / AMXX compatibility.

This is **not** a promise that one server will use all cores for the whole game tick.
The AMXX VM and plugin callbacks remain single-threaded. The experiment is successful if
we get a measurable tick-time improvement at 32 players with no gameplay or plugin breakage.

## Rules

- Test server only. Never deploy experimental engine builds to the live server.
- Keep the engine ABI / protocol 48 compatible.
- Keep Metamod-r, AMXX, ReAPI, ReChecker, ReSemiclip and HitBox Fix working.
- All plugin/engine callbacks stay on the main thread.
- Every experimental feature is behind a cvar and off by default.
- If a prototype is slower or unstable, it gets removed.

## Phases

### Phase 0 - build pipeline

- Build unmodified ReHLDS as 32-bit `engine_i486.so`.
- Deploy to the test server.
- Confirm the server boots, AMXX loads and players can join.

### Phase 1 - baseline profiling

- Use the existing `host_speeds` / `host_profile` output first.
- Add fine-grained timing around `SV_Frame_Internal` phases if needed.
- Record baseline at 0, 16 and 32 players with the normal plugin set.

### Phase 2 - worker pool, safe subsystems

- Add a thread pool that is idle unless enabled.
- Parallelize one independent subsystem first (for example per-client network encoding).
- Compare tick time and CPU usage against the baseline.

#### Phase 2a - UDP send worker (first prototype)

- `sv_mt_sendthread 1` enables a worker thread that owns outgoing UDP sends.
- Main thread builds packets and queues them; the worker performs the socket sends.
- Queue is bounded (4096 packets) and preserves FIFO order.
- If the queue is full, the producer waits instead of dropping reliable packets.
- Direct fallback is used while the worker is stopped.
- Default is `0`, so stock behavior is unchanged.

Test procedure:

1. Start with `sv_mt_sendthread 0` and `sv_mt_profile 1`.
2. Record the `[MT]` send value at the current player count.
3. Set `sv_mt_sendthread 1` and record the same value again.
4. Compare CPU usage of the server process with `top -H` (one thread should
   carry the packet sends).
5. Check for packet loss, choke, connection drops and gameplay desync.

#### Phase 2b - UDP receive thread (ported from the Windows path)

- `sv_mt_netthread 1` enables the receive thread on Linux.
- The thread owns socket reads and split-packet reassembly, then pushes complete
  messages into the queue ReHLDS already uses for its Windows network thread.
- The main thread only consumes finished packets, so it never blocks on recvfrom.
- Lock is a recursive pthread mutex, matching Windows critical-section semantics
  (the lag functions re-enter the same lock).
- Takes effect at runtime when the cvar is set; turning it off needs a restart.
- Default is `0`.

`sv_mt_status` prints worker state and queue counters from the server console.

#### Phase 2c - parallel map-load prefetch

- `sv_mt_mapload 1` enables model prefetch during map load; `sv_mt_mapload_threads`
  sets the worker count (1-4, default 2).
- The map BSP is queued first, then every model referenced by the BSP entity lump,
  then the models precached by the previous map (player/weapon assets).
- Workers only read raw files into private buffers. Path resolution happens on the
  main thread with `FS_GetLocalPath`, because the stdio filesystem uses process-wide
  state for case-insensitive lookups and pack handles. Workers use plain POSIX reads,
  so they never touch the filesystem object.
- `Mod_LoadModel` consumes a prefetched buffer if one is ready; otherwise it falls
  back to the normal synchronous `COM_LoadFileForMe` path. Parsing, hunk allocation,
  the game DLL `pfnModelLoad` call and every AMXX callback stay on the main thread.
- A file that is still queued when the main thread needs it is dropped from the
  prefetch queue and loaded synchronously, so prefetching never adds latency to a
  model the engine is waiting for.
- The prefetch window ends in `SV_ActivateServer`, after entity spawn and
  `PrecacheModelSpecifiedFiles`.
- Worker memory is capped at 64 MB of ready buffers; anything still buffered is
  released when the map load finishes.
- Default is `0`, so stock behavior is unchanged.

Important build constraint: the engine must not use `std::thread`, `std::mutex`,
`std::condition_variable` or `std::deque`. Those pull in `GLIBCXX_3.4.22`, which
the libstdc++ shipped with old game hosts does not provide. Use pthreads instead.

### Phase 3 - game-logic prototype

- Bots-only, plugins disabled.
- Try parallel per-player movement / physics with explicit barriers.
- Stop if the result is slower, unstable or changes gameplay.

### Phase 4 - compatibility and cleanup

- Re-enable AMXX, Metamod-r and the normal modules.
- Fix or remove anything that depends on single-threaded engine internals.
- Keep the final patch set small and documented.

## Build

GitHub Actions workflow: `.github/workflows/build-linux32-dev.yml`

The artifact contains the 32-bit Linux engine and server binaries.

## Success criteria

- 32 players, normal plugin load.
- Tick-time improvement that is measurable and repeatable.
- No crashes, desync, plugin errors or gameplay changes.
- No regression in connection stability or demo compatibility.
