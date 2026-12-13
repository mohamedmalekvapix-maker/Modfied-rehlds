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
