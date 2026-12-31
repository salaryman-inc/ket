# Ket CLI Startup, Workspace Open & Process Lifetime Baseline (#397)

Pre-change baseline only — no new latency or memory limits are proposed in this report. Uses #377 sampling conventions (median / nearest-rank p95 with N >= 100 sample floor; observed max for simultaneous process-tree peak memory).

## Environment

- **Baseline commit:** `c57dd8f`
- **Host:** Linux-7.0.0-56-generic-x86_64-with-glibc2.43 · AMD Ryzen 7 8845HS w/ Radeon 780M Graphics · 58.7 GiB RAM
- **Compiler:** `rustc 1.101.0 (4fe83d837 2026-12-22)`
- **Reference latency hardware:** `false (observational only)`
- **Notes:** Pre-change baseline from starting commit c57dd8f with pinned release workers (ket-lang-python, ket-lang-ts, ket-lang-svelte, ket-lang-rust) on Linux x86_64. tsc was not installed on this host (ts0 verification fails fast). All latency rows are observational/insufficient (N < 100 and off M4 Max 64 GiB reference hardware).

## Unmodified vs Traced Binary Overhead Check

Compares unmodified starting-commit binary (`KET_PROFILE_STARTUP_FILE` unset) against the traced binary with tracing disabled and enabled on the small fixture.

| Command | State | Unmodified med (ms) | Traced-off med (ms) | Traced-on med (ms) | N |
|---|---|---:|---:|---:|---:|
| `status` | absent | 72.75 | 69.45 | 68.17 | 5 |
| `sync` | absent | 109.1 | 107.4 | 107.1 | 5 |
| `land` | warm | 188.9 | 181.4 | 184.3 | 5 |

## Fixture: `small` (8 files)

### Wall Time, Initialization vs Command Work, Memory & Surviving Processes

| Command | State | N | Wall med (ms) | Wall p95 (ms) | Init med (ms) | Work med (ms) | Peak tree (MiB) | CLI / Daemon / Workers (MiB) | Surviving (D/W) | Status |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `status` | absent | 5 | 66.5 | — | 3.9 | 58.98 | 31.56 | 31.56 / 0 / 0 | 0 / 0 | insufficient |
| `status` | cold | 5 | 66.56 | — | 3.63 | 60.11 | 57.91 | 31.7 / 26.35 / 0 | 1 / 0 | insufficient |
| `status` | warm | 5 | 68.94 | — | 3.78 | 61.75 | 62.12 | 31.59 / 30.68 / 0 | 1 / 0 | insufficient |
| `status` | dormant | 5 | 67.64 | — | 3.98 | 60.24 | 58.97 | 31.53 / 27.57 / 0 | 1 / 0 | insufficient |
| `check` | absent | 5 | 105.2 | — | 3.96 | 96.91 | 46.63 | 34.8 / 0 / 12.77 | 0 / 0 | insufficient |
| `check` | cold | 5 | 104.5 | — | 4.14 | 96.66 | 73.32 | 34.57 / 26.79 / 12.79 | 1 / 0 | insufficient |
| `check` | warm | 5 | 103.7 | — | 3.98 | 95.87 | 78.37 | 34.83 / 30.76 / 12.87 | 1 / 0 | insufficient |
| `check` | dormant | 5 | 105.4 | — | 3.92 | 96.65 | 74.72 | 34.56 / 27.53 / 12.86 | 1 / 0 | insufficient |
| `land` | absent | 5 | 221.1 | — | 45.08 | 172.1 | 90.46 | 33.4 / 39.77 / 18.06 | 1 / 1 | insufficient |
| `land` | cold | 5 | 181.7 | — | 4.55 | 173.2 | 91.13 | 33.71 / 39.76 / 18.09 | 1 / 1 | insufficient |
| `land` | warm | 5 | 180.5 | — | 4.37 | 172.4 | 91.26 | 34.01 / 39.19 / 18.06 | 1 / 1 | insufficient |
| `land` | dormant | 5 | 182.8 | — | 5.77 | 173.4 | 88.5 | 33.18 / 37.59 / 18.12 | 1 / 1 | insufficient |
| `sync` | absent | 5 | 114.7 | — | 46.31 | 64.14 | 58.03 | 31.38 / 26.78 / 0 | 1 / 0 | insufficient |
| `sync` | cold | 5 | 72.98 | — | 5.45 | 63.44 | 58.78 | 32.07 / 26.92 / 0 | 1 / 0 | insufficient |
| `sync` | warm | 5 | 73.6 | — | 5.49 | 63.77 | 62.77 | 31.89 / 30.88 / 0 | 1 / 0 | insufficient |
| `sync` | dormant | 5 | 77.51 | — | 7.06 | 65.98 | 60.4 | 31.77 / 28.64 / 0 | 1 / 0 | insufficient |
| `lens_spawn` | absent | 5 | 111.5 | — | 45.09 | 62.91 | 59.71 | 33.25 / 26.46 / 0 | 1 / 0 | insufficient |
| `lens_spawn` | cold | 5 | 69.01 | — | 4.38 | 60.67 | 60.18 | 33.84 / 26.45 / 0 | 1 / 0 | insufficient |
| `lens_spawn` | warm | 5 | 69.49 | — | 4.44 | 61.19 | 64.82 | 34.04 / 30.78 / 0 | 1 / 0 | insufficient |
| `lens_spawn` | dormant | 5 | 69.84 | — | 4.2 | 61.59 | 61.3 | 33.92 / 27.47 / 0 | 1 / 0 | insufficient |
| `watch_once` | absent | 5 | 48.98 | — | 44.81 | 1.53 | 50.53 | 24.43 / 26.76 / 0 | 1 / 0 | insufficient |
| `watch_once` | cold | 5 | 7.723 | — | 4.19 | 1.11 | 50.77 | 24.32 / 26.67 / 0 | 1 / 0 | insufficient |
| `watch_once` | warm | 5 | 7.55 | — | 4.08 | 1.11 | 54.75 | 24.29 / 30.79 / 0 | 1 / 0 | insufficient |
| `watch_once` | dormant | 5 | 8.197 | — | 4.39 | 1.24 | 51.59 | 24.29 / 27.64 / 0 | 1 / 0 | insufficient |

### Phase Breakdown (Median ms)

| Command | State | Startup | Discovery | WS Load | Lock Wait | Hydrate | Sign | Verify | Persist |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `status` | absent | 2.34 | 0.09 | 1.45 | 0.01 | 0.94 | 0 | 0 | 0 |
| `status` | cold | 2.25 | 0.09 | 1.35 | 0 | 0.89 | 0 | 0 | 0 |
| `status` | warm | 2.32 | 0.09 | 1.42 | 0.01 | 0.94 | 0 | 0 | 0 |
| `status` | dormant | 2.54 | 0.09 | 1.39 | 0.01 | 0.9 | 0 | 0 | 0 |
| `check` | absent | 2.34 | 0.09 | 1.48 | 0.01 | 1.01 | 0 | 32.96 | 0 |
| `check` | cold | 2.56 | 0.09 | 1.41 | 0 | 0.93 | 0 | 32.89 | 0 |
| `check` | warm | 2.5 | 0.09 | 1.4 | 0.01 | 0.92 | 0 | 33.03 | 0 |
| `check` | dormant | 2.49 | 0.09 | 1.51 | 0.01 | 1.02 | 0 | 32.88 | 0 |
| `land` | absent | 2.54 | 41.13 | 3.04 | 0.04 | 3.23 | 0.62 | 33.25 | 1.05 |
| `land` | cold | 2.6 | 0.56 | 1.39 | 0.01 | 2.15 | 0.46 | 33.31 | 1.05 |
| `land` | warm | 2.49 | 0.54 | 1.31 | 0.01 | 2.23 | 0.47 | 33.15 | 1.08 |
| `land` | dormant | 2.34 | 0.66 | 2.57 | 0.03 | 3.06 | 0.81 | 33.21 | 1.08 |
| `sync` | absent | 2.45 | 41.18 | 4.17 | 0.04 | 2.7 | 0 | 0 | 0 |
| `sync` | cold | 2.45 | 0.57 | 2.41 | 0.01 | 1.6 | 0 | 0 | 0 |
| `sync` | warm | 2.44 | 0.56 | 2.49 | 0.01 | 1.7 | 0 | 0 | 0 |
| `sync` | dormant | 2.46 | 0.6 | 3.78 | 0.01 | 2.51 | 0 | 0 | 0 |
| `lens_spawn` | absent | 2.44 | 41.13 | 3.11 | 0.03 | 2 | 0.4 | 0 | 0.39 |
| `lens_spawn` | cold | 2.35 | 0.53 | 1.49 | 0.01 | 0.99 | 0.48 | 0 | 0.38 |
| `lens_spawn` | warm | 2.42 | 0.52 | 1.47 | 0.01 | 0.95 | 0.39 | 0 | 0.39 |
| `lens_spawn` | dormant | 2.24 | 0.49 | 1.49 | 0.01 | 1 | 0.3 | 0 | 0.35 |
| `watch_once` | absent | 2.28 | 41.34 | 2.71 | 0.03 | 1.72 | 0 | 0 | 0 |
| `watch_once` | cold | 2.41 | 0.6 | 1.17 | 0.01 | 0.74 | 0 | 0 | 0 |
| `watch_once` | warm | 2.39 | 0.57 | 1.18 | 0.01 | 0.71 | 0 | 0 | 0 |
| `watch_once` | dormant | 2.59 | 0.71 | 1.08 | 0 | 0.66 | 0 | 0 | 0 |

### Deterministic Process & Workspace Open Counters

| Command | State | CLI Opens | Daemon Opens | Total Opens | Hydrations | Daemon Spawns | Wakes | Worker Spawns | Locks (Contended) | Sign | Verify | Persist | Surviving (D/W) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `status` | absent | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 2 (0) | 0 | 0 | 0 | 0/0 |
| `status` | cold | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 2 (0) | 0 | 0 | 0 | 1/0 |
| `status` | warm | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 2 (0) | 0 | 0 | 0 | 1/0 |
| `status` | dormant | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 2 (0) | 0 | 0 | 0 | 1/0 |
| `check` | absent | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 2 (0) | 0 | 1 | 0 | 0/0 |
| `check` | cold | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 2 (0) | 0 | 1 | 0 | 1/0 |
| `check` | warm | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 2 (0) | 0 | 1 | 0 | 1/0 |
| `check` | dormant | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 2 (0) | 0 | 1 | 0 | 1/0 |
| `land` | absent | 1 | 1 | 2 | 4 | 1 | 0 | 2 | 11 (0) | 1 | 1 | 2 | 1/1 |
| `land` | cold | 1 | 0 | 1 | 3 | 0 | 0 | 2 | 9 (0) | 1 | 1 | 2 | 1/1 |
| `land` | warm | 1 | 0 | 1 | 3 | 0 | 0 | 2 | 9 (0) | 1 | 1 | 2 | 1/1 |
| `land` | dormant | 1 | 1 | 2 | 4 | 0 | 1 | 2 | 11 (0) | 1 | 1 | 2 | 1/1 |
| `sync` | absent | 2 | 1 | 3 | 3 | 1 | 0 | 1 | 8 (0) | 0 | 0 | 0 | 1/0 |
| `sync` | cold | 2 | 0 | 2 | 2 | 0 | 0 | 1 | 6 (0) | 0 | 0 | 0 | 1/0 |
| `sync` | warm | 2 | 0 | 2 | 2 | 0 | 0 | 1 | 6 (0) | 0 | 0 | 0 | 1/0 |
| `sync` | dormant | 2 | 1 | 3 | 3 | 0 | 1 | 1 | 8 (0) | 0 | 0 | 0 | 1/0 |
| `lens_spawn` | absent | 1 | 1 | 2 | 2 | 1 | 0 | 1 | 6 (0) | 1 | 0 | 1 | 1/0 |
| `lens_spawn` | cold | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 4 (0) | 1 | 0 | 1 | 1/0 |
| `lens_spawn` | warm | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 4 (0) | 1 | 0 | 1 | 1/0 |
| `lens_spawn` | dormant | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 4 (0) | 1 | 0 | 1 | 1/0 |
| `watch_once` | absent | 1 | 1 | 2 | 2 | 1 | 0 | 0 | 4 (0) | 0 | 0 | 0 | 1/0 |
| `watch_once` | cold | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 2 (0) | 0 | 0 | 0 | 1/0 |
| `watch_once` | warm | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 2 (0) | 0 | 0 | 0 | 1/0 |
| `watch_once` | dormant | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 2 (0) | 0 | 0 | 0 | 1/0 |

## Fixture: `rs0` (rev `4b4d4d6630cb`, 400 files)

### Wall Time, Initialization vs Command Work, Memory & Surviving Processes

| Command | State | N | Wall med (ms) | Wall p95 (ms) | Init med (ms) | Work med (ms) | Peak tree (MiB) | CLI / Daemon / Workers (MiB) | Surviving (D/W) | Status |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `status` | absent | 1 | 12605.7 | — | 10.62 | 12573.9 | 169.3 | 66.07 / 0 / 103.2 | 0 / 0 | insufficient |
| `status` | cold | 1 | 12869.7 | — | 10.18 | 12829.2 | 195.9 | 65.54 / 27.25 / 103.1 | 1 / 0 | insufficient |
| `status` | warm | 1 | 7295.1 | — | 9.79 | 7268.0 | 217.1 | 65.75 / 48.27 / 103.1 | 1 / 0 | insufficient |
| `status` | dormant | 1 | 7826.0 | — | 9.44 | 7797.2 | 197.0 | 66.18 / 27.64 / 103.2 | 1 / 0 | insufficient |
| `check` | absent | 1 | 41526.0 | — | 9.88 | 41451.4 | 552.3 | 270.5 / 0 / 295.2 | 0 / 0 | insufficient, exit 1 |
| `check` | cold | 1 | 49870.7 | — | 10.45 | 49798.1 | 576.0 | 270.4 / 27.12 / 292.4 | 1 / 0 | insufficient, exit 1 |
| `check` | warm | 1 | 46891.0 | — | 10.46 | 46820.1 | 601.4 | 270.4 / 48.07 / 296.6 | 1 / 0 | insufficient, exit 1 |
| `check` | dormant | 1 | 41681.3 | — | 9.84 | 41608.2 | 577.0 | 270.2 / 28.04 / 292.0 | 1 / 0 | insufficient, exit 1 |
| `land` | absent | 1 | 123890.3 | — | 56.37 | 123825.0 | 320.3 | 81.46 / 161.9 / 124.8 | 1 / 1 | insufficient, exit 1 |
| `land` | cold | 1 | 128087.4 | — | 11.05 | 128068.0 | 319.4 | 81.31 / 161.4 / 124.6 | 1 / 1 | insufficient, exit 1 |
| `land` | warm | 1 | 116487.6 | — | 11.24 | 116468.0 | 331.9 | 83.81 / 171.4 / 127.0 | 1 / 1 | insufficient, exit 1 |
| `land` | dormant | 1 | 122285.5 | — | 14.44 | 122261.9 | 368.7 | 81.68 / 161.7 / 125.3 | 1 / 1 | insufficient, exit 1 |
| `sync` | absent | 1 | 1999.6 | — | 58.78 | 1918.7 | 152.8 | 69.84 / 27.03 / 56.04 | 1 / 0 | insufficient |
| `sync` | cold | 1 | 1902.6 | — | 17.84 | 1866.2 | 154.1 | 70.65 / 27.36 / 56.05 | 1 / 0 | insufficient |
| `sync` | warm | 1 | 1839.8 | — | 20.8 | 1795.5 | 174.2 | 70.5 / 47.85 / 56.03 | 1 / 0 | insufficient |
| `sync` | dormant | 1 | 1598.1 | — | 21.39 | 1556.4 | 154.7 | 69.93 / 28.68 / 56.07 | 1 / 0 | insufficient |
| `lens_spawn` | absent | 1 | 2007.9 | — | 59.12 | 1928.7 | 166.1 | 83 / 28.27 / 56.04 | 1 / 0 | insufficient |
| `lens_spawn` | cold | 1 | 1903.0 | — | 18.43 | 1862.5 | 166.4 | 83.48 / 28.29 / 56.04 | 1 / 0 | insufficient |
| `lens_spawn` | warm | 1 | 1980.1 | — | 20.77 | 1938.1 | 187.8 | 83.93 / 48.59 / 56.04 | 1 / 0 | insufficient |
| `lens_spawn` | dormant | 1 | 2001.2 | — | 21.18 | 1961.2 | 166.9 | 82.81 / 28.09 / 55.97 | 1 / 0 | insufficient |
| `watch_once` | absent | 1 | 140.7 | — | 56.61 | 75.25 | 53.28 | 26.41 / 26.88 / 0 | 1 / 0 | insufficient |
| `watch_once` | cold | 1 | 84.95 | — | 11.96 | 68.52 | 52.89 | 26.09 / 26.8 / 0 | 1 / 0 | insufficient |
| `watch_once` | warm | 1 | 78.91 | — | 12.91 | 61.88 | 72.97 | 26.91 / 46.06 / 0 | 1 / 0 | insufficient |
| `watch_once` | dormant | 1 | 89.23 | — | 11.82 | 73.83 | 54.27 | 26.23 / 28.04 / 0 | 1 / 0 | insufficient |

### Phase Breakdown (Median ms)

| Command | State | Startup | Discovery | WS Load | Lock Wait | Hydrate | Sign | Verify | Persist |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `status` | absent | 2.57 | 4.3 | 3.75 | 0.01 | 3.19 | 0 | 0 | 0 |
| `status` | cold | 2.38 | 4.2 | 3.6 | 0.26 | 3.08 | 0 | 0 | 0 |
| `status` | warm | 2.32 | 3.92 | 3.55 | 0.11 | 3.07 | 0 | 0 | 0 |
| `status` | dormant | 2.02 | 3.67 | 3.75 | 0.01 | 3.31 | 0 | 0 | 0 |
| `check` | absent | 2.31 | 4.02 | 3.55 | 0.01 | 3.02 | 0 | 34632.4 | 0 |
| `check` | cold | 2.46 | 4.21 | 3.78 | 19338.7 | 3.19 | 0 | 44043.1 | 0 |
| `check` | warm | 2.46 | 4.27 | 3.73 | 16408.5 | 3.18 | 0 | 41641.6 | 0 |
| `check` | dormant | 2.29 | 3.99 | 3.56 | 0.01 | 3.07 | 0 | 35859.5 | 0 |
| `land` | absent | 3.64 | 47.6 | 8.97 | 4362.8 | 12.02 | 12.76 | 0 | 0.67 |
| `land` | cold | 2.5 | 4.92 | 3.63 | 5396.4 | 6.06 | 13.46 | 0 | 0.54 |
| `land` | warm | 3.08 | 4.61 | 3.55 | 3264.5 | 7.74 | 12.19 | 0 | 0.57 |
| `land` | dormant | 2.41 | 4.8 | 6.85 | 0.08 | 10.28 | 12.19 | 0 | 0.75 |
| `sync` | absent | 2.57 | 49.31 | 10.67 | 1450.6 | 9.29 | 0 | 0 | 0 |
| `sync` | cold | 2.48 | 8.41 | 6.95 | 1420.0 | 6.16 | 0 | 0 | 0 |
| `sync` | warm | 2.78 | 9.86 | 8.16 | 1410.4 | 7.28 | 0 | 0 | 0 |
| `sync` | dormant | 2.51 | 8.34 | 10.34 | 1117.5 | 9.24 | 0 | 0 | 0 |
| `lens_spawn` | absent | 3.49 | 52.01 | 7.3 | 1461.9 | 9.69 | 0.52 | 0 | 0.38 |
| `lens_spawn` | cold | 2.28 | 11.9 | 4.25 | 1412.5 | 6.91 | 0.41 | 0 | 0.37 |
| `lens_spawn` | warm | 3.37 | 13.63 | 3.77 | 1543.8 | 7.96 | 0.5 | 0 | 0.38 |
| `lens_spawn` | dormant | 3.68 | 13.82 | 3.68 | 0.01 | 3.16 | 0.43 | 0 | 0.38 |
| `watch_once` | absent | 3.82 | 48.42 | 10.12 | 0.06 | 8.75 | 0 | 0 | 0 |
| `watch_once` | cold | 2.57 | 5.66 | 3.73 | 0.02 | 3.21 | 0 | 0 | 0 |
| `watch_once` | warm | 3.1 | 5.94 | 3.87 | 0.02 | 3.06 | 0 | 0 | 0 |
| `watch_once` | dormant | 2.48 | 5.63 | 3.71 | 0.02 | 3.2 | 0 | 0 | 0 |

### Deterministic Process & Workspace Open Counters

| Command | State | CLI Opens | Daemon Opens | Total Opens | Hydrations | Daemon Spawns | Wakes | Worker Spawns | Locks (Contended) | Sign | Verify | Persist | Surviving (D/W) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `status` | absent | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 2 (0) | 0 | 0 | 0 | 0/0 |
| `status` | cold | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 52 (0) | 0 | 0 | 0 | 1/0 |
| `status` | warm | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 30 (0) | 0 | 0 | 0 | 1/0 |
| `status` | dormant | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 2 (0) | 0 | 0 | 0 | 1/0 |
| `check` | absent | 1 | 0 | 1 | 1 | 0 | 0 | 2 | 2 (0) | 0 | 1 | 0 | 0/0 |
| `check` | cold | 1 | 0 | 1 | 1 | 0 | 0 | 2 | 3 (1) | 0 | 1 | 0 | 1/0 |
| `check` | warm | 1 | 0 | 1 | 1 | 0 | 0 | 2 | 3 (1) | 0 | 1 | 0 | 1/0 |
| `check` | dormant | 1 | 0 | 1 | 1 | 0 | 0 | 2 | 2 (0) | 0 | 1 | 0 | 1/0 |
| `land` | absent | 1 | 1 | 2 | 4 | 1 | 0 | 2 | 17 (1) | 1 | 0 | 2 | 1/1 |
| `land` | cold | 1 | 0 | 1 | 3 | 0 | 0 | 2 | 15 (1) | 1 | 0 | 2 | 1/1 |
| `land` | warm | 1 | 0 | 1 | 3 | 0 | 0 | 2 | 15 (1) | 1 | 0 | 2 | 1/1 |
| `land` | dormant | 1 | 1 | 2 | 4 | 0 | 1 | 2 | 15 (0) | 1 | 0 | 2 | 1/1 |
| `sync` | absent | 2 | 1 | 3 | 3 | 1 | 0 | 1 | 10 (1) | 0 | 0 | 0 | 1/0 |
| `sync` | cold | 2 | 0 | 2 | 2 | 0 | 0 | 1 | 8 (1) | 0 | 0 | 0 | 1/0 |
| `sync` | warm | 2 | 0 | 2 | 2 | 0 | 0 | 1 | 8 (1) | 0 | 0 | 0 | 1/0 |
| `sync` | dormant | 2 | 1 | 3 | 3 | 0 | 1 | 1 | 10 (1) | 0 | 0 | 0 | 1/0 |
| `lens_spawn` | absent | 1 | 1 | 2 | 3 | 1 | 0 | 1 | 8 (1) | 1 | 0 | 1 | 1/0 |
| `lens_spawn` | cold | 1 | 0 | 1 | 2 | 0 | 0 | 1 | 6 (1) | 1 | 0 | 1 | 1/0 |
| `lens_spawn` | warm | 1 | 0 | 1 | 2 | 0 | 0 | 1 | 6 (1) | 1 | 0 | 1 | 1/0 |
| `lens_spawn` | dormant | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 4 (0) | 1 | 0 | 1 | 1/0 |
| `watch_once` | absent | 1 | 1 | 2 | 2 | 1 | 0 | 0 | 4 (0) | 0 | 0 | 0 | 1/0 |
| `watch_once` | cold | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 2 (0) | 0 | 0 | 0 | 1/0 |
| `watch_once` | warm | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 2 (0) | 0 | 0 | 0 | 1/0 |
| `watch_once` | dormant | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 2 (0) | 0 | 0 | 0 | 1/0 |

## Fixture: `ts0` (rev `ad7284e42fe7`, 400 files)

### Wall Time, Initialization vs Command Work, Memory & Surviving Processes

| Command | State | N | Wall med (ms) | Wall p95 (ms) | Init med (ms) | Work med (ms) | Peak tree (MiB) | CLI / Daemon / Workers (MiB) | Surviving (D/W) | Status |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `status` | absent | 1 | 10558.5 | — | 10.32 | 10529.7 | 92 | 74.91 / 0 / 17.09 | 0 / 0 | insufficient |
| `status` | cold | 1 | 13166.2 | — | 10.75 | 13134.6 | 117.7 | 74.35 / 26.29 / 17.1 | 1 / 0 | insufficient |
| `status` | warm | 1 | 13278.6 | — | 11.06 | 13248.9 | 144.2 | 73.88 / 54.19 / 17.09 | 1 / 0 | insufficient |
| `status` | dormant | 1 | 10890.2 | — | 10.55 | 10859.1 | 120.6 | 74.82 / 28.67 / 17.11 | 1 / 0 | insufficient |
| `check` | absent | 1 | 3693.3 | — | 11.01 | 3613.4 | 460.3 | 322.3 / 0 / 140.1 | 0 / 0 | insufficient, exit 1 |
| `check` | cold | 1 | 3173.0 | — | 10.65 | 3094.1 | 488.1 | 321.7 / 28.02 / 141.0 | 1 / 0 | insufficient, exit 1 |
| `check` | warm | 1 | 5171.9 | — | 10.11 | 5056.6 | 507.8 | 322.4 / 53.78 / 134.2 | 1 / 0 | insufficient, exit 1 |
| `check` | dormant | 1 | 3746.3 | — | 16.98 | 3653.1 | 491.3 | 321.7 / 28.51 / 143.3 | 1 / 0 | insufficient, exit 1 |
| `land` | absent | 1 | 117055.1 | — | 59.5 | 116986.2 | 227.9 | 83.53 / 135.3 / 30.05 | 1 / 1 | insufficient, exit 1 |
| `land` | cold | 1 | 122111.2 | — | 11.93 | 122088.8 | 246.7 | 81.99 / 134.8 / 29.9 | 1 / 1 | insufficient, exit 1 |
| `land` | warm | 1 | 137679.0 | — | 11.2 | 137657.6 | 253.6 | 82.15 / 141.4 / 30.04 | 1 / 1 | insufficient, exit 1 |
| `land` | dormant | 1 | 154439.5 | — | 21.42 | 154406.2 | 248.9 | 82.32 / 137.7 / 28.85 | 1 / 1 | insufficient, exit 1 |
| `sync` | absent | 1 | 5349.4 | — | 66.96 | 5253.0 | 151.2 | 84.76 / 27.48 / 39.53 | 1 / 0 | insufficient |
| `sync` | cold | 1 | 20190.0 | — | 18.7 | 20146.6 | 150.0 | 83.79 / 27.8 / 39.52 | 1 / 0 | insufficient |
| `sync` | warm | 1 | 14826.1 | — | 24.47 | 14779.2 | 177.2 | 84.52 / 54.07 / 39.57 | 1 / 0 | insufficient |
| `sync` | dormant | 1 | 14728.5 | — | 24.47 | 14680.6 | 150.4 | 83.04 / 28.87 / 39.12 | 1 / 0 | insufficient |
| `lens_spawn` | absent | 1 | 1170.3 | — | 68.54 | 1080.1 | 165.8 | 99 / 29.16 / 39.18 | 1 / 0 | insufficient |
| `lens_spawn` | cold | 1 | 1076.2 | — | 21.94 | 1032.1 | 165.8 | 99.28 / 29.11 / 39.07 | 1 / 0 | insufficient |
| `lens_spawn` | warm | 1 | 1115.7 | — | 19.6 | 1071.2 | 191.1 | 98.05 / 54.71 / 39.05 | 1 / 0 | insufficient |
| `lens_spawn` | dormant | 1 | 2316.8 | — | 19.76 | 2273.4 | 166.5 | 98.88 / 28.59 / 39.47 | 1 / 0 | insufficient |
| `watch_once` | absent | 1 | 310.4 | — | 141.1 | 166.0 | 55.14 | 27.64 / 27.5 / 0 | 1 / 0 | insufficient |
| `watch_once` | cold | 1 | 258.2 | — | 12.21 | 242.4 | 55.1 | 27.91 / 27.2 / 0 | 1 / 0 | insufficient |
| `watch_once` | warm | 1 | 255.1 | — | 51.1 | 200.2 | 81.89 | 27.92 / 53.97 / 0 | 1 / 0 | insufficient |
| `watch_once` | dormant | 1 | 163.3 | — | 11.37 | 148.4 | 55.95 | 27.45 / 28.5 / 0 | 1 / 0 | insufficient |

### Phase Breakdown (Median ms)

| Command | State | Startup | Discovery | WS Load | Lock Wait | Hydrate | Sign | Verify | Persist |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `status` | absent | 2.44 | 4.49 | 3.39 | 0.01 | 2.88 | 0 | 0 | 0 |
| `status` | cold | 2.49 | 4.83 | 3.43 | 0.25 | 2.93 | 0 | 0 | 0 |
| `status` | warm | 2.4 | 4.95 | 3.71 | 0.27 | 3.18 | 0 | 0 | 0 |
| `status` | dormant | 2.12 | 4.7 | 3.73 | 0.01 | 3.21 | 0 | 0 | 0 |
| `check` | absent | 2.26 | 4.93 | 3.82 | 0.01 | 3.25 | 0 | 837.7 | 0 |
| `check` | cold | 2.59 | 4.61 | 3.45 | 2637.4 | 2.93 | 0 | 721.8 | 0 |
| `check` | warm | 2.11 | 4.55 | 3.45 | 4666.3 | 2.94 | 0 | 1371.1 | 0 |
| `check` | dormant | 3.06 | 7.03 | 6.89 | 0.01 | 6.19 | 0 | 914.5 | 0 |
| `land` | absent | 2.54 | 53.3 | 7.08 | 1249.7 | 9.17 | 7.2 | 0 | 12.71 |
| `land` | cold | 2.61 | 5.4 | 3.92 | 1068.5 | 8.02 | 6.72 | 0 | 10.17 |
| `land` | warm | 2.53 | 5.28 | 3.39 | 1419.9 | 7.66 | 6.58 | 0 | 9.68 |
| `land` | dormant | 3.31 | 7.36 | 10.44 | 0.14 | 12.69 | 6.76 | 0 | 854.3 |
| `sync` | absent | 2.39 | 57.48 | 10.72 | 4790.1 | 9.15 | 0 | 0 | 0 |
| `sync` | cold | 2.36 | 9.5 | 6.84 | 19676.5 | 6.06 | 0 | 0 | 0 |
| `sync` | warm | 2.72 | 13.62 | 8.13 | 14419.6 | 7.12 | 0 | 0 | 0 |
| `sync` | dormant | 2.59 | 9.7 | 11.97 | 14244.5 | 10.61 | 0 | 0 | 0 |
| `lens_spawn` | absent | 2.41 | 62.4 | 7.36 | 605.9 | 10.13 | 0.49 | 0 | 5.73 |
| `lens_spawn` | cold | 2.52 | 15.72 | 3.7 | 584.4 | 6.21 | 0.42 | 0 | 5.49 |
| `lens_spawn` | warm | 2.45 | 13.51 | 3.64 | 686.2 | 7.07 | 0.59 | 0 | 5.53 |
| `lens_spawn` | dormant | 2.55 | 13.29 | 3.92 | 0.04 | 3.36 | 0.46 | 0 | 653.6 |
| `watch_once` | absent | 2.21 | 135.3 | 7.37 | 0.04 | 6.19 | 0 | 0 | 0 |
| `watch_once` | cold | 1.99 | 5.28 | 4.94 | 0.01 | 2.88 | 0 | 0 | 0 |
| `watch_once` | warm | 2.51 | 11.23 | 37.36 | 0.02 | 4.52 | 0 | 0 | 0 |
| `watch_once` | dormant | 2.29 | 5.71 | 3.37 | 0.02 | 2.92 | 0 | 0 | 0 |

### Deterministic Process & Workspace Open Counters

| Command | State | CLI Opens | Daemon Opens | Total Opens | Hydrations | Daemon Spawns | Wakes | Worker Spawns | Locks (Contended) | Sign | Verify | Persist | Surviving (D/W) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `status` | absent | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 2 (0) | 0 | 0 | 0 | 0/0 |
| `status` | cold | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 54 (0) | 0 | 0 | 0 | 1/0 |
| `status` | warm | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 54 (0) | 0 | 0 | 0 | 1/0 |
| `status` | dormant | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 2 (0) | 0 | 0 | 0 | 1/0 |
| `check` | absent | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 2 (0) | 0 | 1 | 0 | 0/0 |
| `check` | cold | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 4 (1) | 0 | 1 | 0 | 1/0 |
| `check` | warm | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 4 (1) | 0 | 1 | 0 | 1/0 |
| `check` | dormant | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 2 (0) | 0 | 1 | 0 | 1/0 |
| `land` | absent | 1 | 1 | 2 | 4 | 1 | 0 | 2 | 17 (1) | 1 | 0 | 2 | 1/1 |
| `land` | cold | 1 | 0 | 1 | 3 | 0 | 0 | 2 | 15 (1) | 1 | 0 | 2 | 1/1 |
| `land` | warm | 1 | 0 | 1 | 3 | 0 | 0 | 2 | 15 (1) | 1 | 0 | 2 | 1/1 |
| `land` | dormant | 1 | 1 | 2 | 4 | 0 | 1 | 2 | 15 (0) | 1 | 0 | 2 | 1/1 |
| `sync` | absent | 2 | 1 | 3 | 3 | 1 | 0 | 1 | 10 (1) | 0 | 0 | 0 | 1/0 |
| `sync` | cold | 2 | 0 | 2 | 2 | 0 | 0 | 1 | 8 (1) | 0 | 0 | 0 | 1/0 |
| `sync` | warm | 2 | 0 | 2 | 2 | 0 | 0 | 1 | 8 (1) | 0 | 0 | 0 | 1/0 |
| `sync` | dormant | 2 | 1 | 3 | 3 | 0 | 1 | 1 | 10 (1) | 0 | 0 | 0 | 1/0 |
| `lens_spawn` | absent | 1 | 1 | 2 | 3 | 1 | 0 | 1 | 8 (1) | 1 | 0 | 1 | 1/0 |
| `lens_spawn` | cold | 1 | 0 | 1 | 2 | 0 | 0 | 1 | 6 (1) | 1 | 0 | 1 | 1/0 |
| `lens_spawn` | warm | 1 | 0 | 1 | 2 | 0 | 0 | 1 | 6 (1) | 1 | 0 | 1 | 1/0 |
| `lens_spawn` | dormant | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 4 (0) | 1 | 0 | 1 | 1/0 |
| `watch_once` | absent | 1 | 1 | 2 | 2 | 1 | 0 | 0 | 4 (0) | 0 | 0 | 0 | 1/0 |
| `watch_once` | cold | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 2 (0) | 0 | 0 | 0 | 1/0 |
| `watch_once` | warm | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 2 (0) | 0 | 0 | 0 | 1/0 |
| `watch_once` | dormant | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 2 (0) | 0 | 0 | 0 | 1/0 |

## Fixture: `kibana` (rev `ad7284e42fe7`, 442,527 nodes)

### Wall Time, Initialization vs Command Work, Memory & Surviving Processes

| Command | State | N | Wall med (ms) | Wall p95 (ms) | Init med (ms) | Work med (ms) | Peak tree (MiB) | CLI / Daemon / Workers (MiB) | Surviving (D/W) | Status |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `watch_once` | absent | 1 | 88516.5 | — | 3220.0 | 85144.3 | 1467.8 | 872.3 / 595.7 / 861.0 | 1 / 0 | insufficient |
| `watch_once` | cold | 1 | 92183.4 | — | 1574.4 | 90467.0 | 1468.2 | 872.6 / 595.7 / 0 | 1 / 0 | insufficient |
| `watch_once` | warm | 1 | 100034.9 | — | 1551.0 | 98372.2 | 1473.1 | 872.3 / 601.0 / 0 | 1 / 0 | insufficient |
| `watch_once` | dormant | 1 | 149923.4 | — | 1983.5 | 147813.9 | 1437.6 | 872.8 / 564.8 / 0 | 1 / 0 | insufficient |

### Phase Breakdown (Median ms)

| Command | State | Startup | Discovery | WS Load | Lock Wait | Hydrate | Sign | Verify | Persist |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `watch_once` | absent | 2.92 | 2843.9 | 765.8 | 1.25 | 763.2 | 0 | 0 | 0 |
| `watch_once` | cold | 2.49 | 1174.5 | 397.4 | 82.31 | 395.2 | 0 | 0 | 0 |
| `watch_once` | warm | 2.82 | 1187.3 | 360.9 | 21.95 | 358.8 | 0 | 0 | 0 |
| `watch_once` | dormant | 3.53 | 1481.3 | 498.7 | 0.02 | 495.9 | 0 | 0 | 0 |

### Deterministic Process & Workspace Open Counters

| Command | State | CLI Opens | Daemon Opens | Total Opens | Hydrations | Daemon Spawns | Wakes | Worker Spawns | Locks (Contended) | Sign | Verify | Persist | Surviving (D/W) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `watch_once` | absent | 1 | 1 | 2 | 2 | 1 | 0 | 0 | 244 (0) | 0 | 0 | 0 | 1/0 |
| `watch_once` | cold | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 368 (1) | 0 | 0 | 0 | 1/0 |
| `watch_once` | warm | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 396 (1) | 0 | 0 | 0 | 1/0 |
| `watch_once` | dormant | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 2 (0) | 0 | 0 | 0 | 1/0 |

## Coverage & Gaps

- **Missing command/state pairs:** kibana/status/absent, kibana/status/cold, kibana/status/warm, kibana/status/dormant, kibana/check/absent, kibana/check/cold, kibana/check/warm, kibana/check/dormant, kibana/land/absent, kibana/land/cold, kibana/land/warm, kibana/land/dormant, kibana/sync/absent, kibana/sync/cold, kibana/sync/warm, kibana/sync/dormant, kibana/lens_spawn/absent, kibana/lens_spawn/cold, kibana/lens_spawn/warm, kibana/lens_spawn/dormant
- All latency series are observational/insufficient (N=5 on small, N=1 on rs0/ts0/kibana; #377 requires N >= 100 on controlled M4 Max 64 GiB hardware for certified p95).
- Full pinned rust-lang/rust (260,548 nodes) is blocked on Linux x86_64 by #439 (ket-lang-rust RLIMIT_AS OOM on 16-core hosts without taskset) and #452 (ket init / open_raw_lens Oversized plugin response: 2,559,454 bytes > 2,097,152 byte limit); pinned 400-file Rust slice rs0 was measured across all 24 command/state pairs.
- Full pinned elastic/kibana (442,527 nodes) completed all 4 service states for watch_once; ket status timed out after 300s on clean 89,720-file Kibana (tracked in #454); pinned 400-file Kibana TypeScript slice ts0 was measured across all 24 command/state pairs.
- Multi-second WorkspaceLock contention (1.4s-19.7s) between CLI with_snapshot and active daemon freshness polling is tracked in #453.
