# Ket CLI Startup, Workspace Open & Process Lifetime Baseline (#397)

Standalone-default baseline only — no new latency or memory limits are proposed in this report. Uses #377 sampling conventions (median / nearest-rank p95 with N >= 100 sample floor; observed max for simultaneous process-tree peak memory).

## Environment

- **Baseline commit:** `4683ade+397`
- **Host:** Linux-7.0.0-56-generic-x86_64-with-glibc2.43 · AMD Ryzen 7 8845HS w/ Radeon 780M Graphics · 58.7 GiB RAM
- **Compiler:** `rustc 1.101.0 (4fe83d837 2026-12-22)`
- **Reference latency hardware:** `false (observational only)`
- **Notes:** Snapshot taken on main 4683ade plus this PR's #397 tracing and lens-manifest loader fix, before #400/#449 (single-owner daemon execution) landed; release build with pinned workers (ket-lang-python, ket-lang-ts, ket-lang-svelte, ket-lang-rust) on Linux x86_64. tsc is not installed on this host. Same host, harness and fixtures as PRE-CHANGE-c57dd8f.md. All latency rows are observational/insufficient (N < 100 and not on the M4 Max 64 GiB reference hardware).

## Fixture: `small` (8 files)

### Wall Time, Initialization vs Command Work, Memory & Surviving Processes

| Command | State | N | Wall med (ms) | Wall p95 (ms) | Init med (ms) | Work med (ms) | Peak tree (MiB) | CLI / Daemon / Workers (MiB) | Surviving (D/W) | Status |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `status` | absent | 5 | 80.03 | — | 4.82 | 71.43 | 32.34 | 32.34 / 0 / 0 | 0 / 0 | insufficient |
| `status` | cold | 5 | 84.39 | — | 5.84 | 74.45 | 62.54 | 34.13 / 28.41 / 0 | 1 / 0 | insufficient |
| `status` | warm | 5 | 108.5 | — | 6.01 | 96.83 | 64.81 | 34.55 / 30.41 / 0 | 1 / 0 | insufficient |
| `status` | dormant | 5 | 78.6 | — | 4.65 | 69.96 | 62.95 | 33.6 / 29.34 / 0 | 1 / 0 | insufficient |
| `check` | absent | 5 | 128.8 | — | 4.46 | 120.1 | 41.44 | 32.16 / 0 / 9.277 | 0 / 0 | insufficient |
| `check` | cold | 5 | 131.2 | — | 4.72 | 122.5 | 69.91 | 32.26 / 28.45 / 9.324 | 1 / 0 | insufficient |
| `check` | warm | 5 | 128.0 | — | 4.36 | 119.2 | 71.81 | 32.34 / 30.64 / 9.316 | 1 / 0 | insufficient |
| `check` | dormant | 5 | 126.1 | — | 4.16 | 117.7 | 70.88 | 32.51 / 29.32 / 9.27 | 1 / 0 | insufficient |
| `land` | absent | 5 | 170.4 | — | 4.36 | 161.4 | 43.57 | 34.26 / 0 / 9.32 | 0 / 0 | insufficient |
| `land` | cold | 5 | 227.4 | — | 4.48 | 218.4 | 96.27 | 35.85 / 42.03 / 20.66 | 1 / 1 | insufficient |
| `land` | warm | 5 | 242.4 | — | 4.67 | 234.7 | 93.98 | 35.83 / 39.91 / 18.5 | 1 / 1 | insufficient |
| `land` | dormant | 5 | 250.5 | — | 6.37 | 240.0 | 93.78 | 35.75 / 39.66 / 18.39 | 1 / 1 | insufficient |
| `sync` | absent | 5 | 82.2 | — | 5.2 | 73.5 | 32.03 | 32.03 / 0 / 0 | 0 / 0 | insufficient |
| `sync` | cold | 5 | 84.94 | — | 5.51 | 75.14 | 71.29 | 34.04 / 28.52 / 8.941 | 1 / 0 | insufficient |
| `sync` | warm | 5 | 80.9 | — | 5.58 | 71.63 | 64.72 | 34.41 / 30.61 / 0 | 1 / 0 | insufficient |
| `sync` | dormant | 5 | 84.73 | — | 7.08 | 73.01 | 70.74 | 34.28 / 29.88 / 8.996 | 1 / 0 | insufficient |
| `lens_spawn` | absent | 5 | 82.1 | — | 4.74 | 73.7 | 33.34 | 33.34 / 0 / 0 | 0 / 0 | insufficient |
| `lens_spawn` | cold | 5 | 81.58 | — | 4.77 | 73.49 | 65.84 | 35.68 / 30.28 / 0 | 1 / 0 | insufficient |
| `lens_spawn` | warm | 5 | 84.85 | — | 5.05 | 75.86 | 67.01 | 35.35 / 31.84 / 0 | 1 / 0 | insufficient |
| `lens_spawn` | dormant | 5 | 84.55 | — | 6.84 | 73.91 | 66.3 | 34.91 / 30.57 / 3.82 | 1 / 0 | insufficient |
| `watch_once` | absent | 5 | 7.52 | — | 3.91 | 1.34 | 23.61 | 23.61 / 0 / 0 | 0 / 0 | insufficient |
| `watch_once` | cold | 5 | 8.087 | — | 4.3 | 1.53 | 53.22 | 25.35 / 27.87 / 0 | 1 / 0 | insufficient |
| `watch_once` | warm | 5 | 7.864 | — | 4.32 | 1.51 | 55.45 | 25.22 / 30.22 / 0 | 1 / 0 | insufficient |
| `watch_once` | dormant | 5 | 9.941 | — | 4.94 | 1.82 | 54.14 | 25.58 / 29.05 / 0 | 1 / 0 | insufficient |

### Phase Breakdown (Median ms)

| Command | State | Startup | Discovery | WS Load | Lock Wait | Hydrate | Sign | Verify | Persist |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `status` | absent | 3.11 | 0.03 | 1.72 | 0.01 | 1.08 | 0 | 0 | 0 |
| `status` | cold | 4.04 | 0.07 | 1.73 | 0.01 | 1.04 | 0 | 0 | 0 |
| `status` | warm | 4.13 | 0.07 | 1.91 | 0.01 | 1.22 | 0 | 0 | 0 |
| `status` | dormant | 2.96 | 0.06 | 1.64 | 0.01 | 1.12 | 0 | 0 | 0 |
| `check` | absent | 2.86 | 0.11 | 1.48 | 0.01 | 0.93 | 0 | 55.78 | 0 |
| `check` | cold | 3.19 | 0.11 | 1.37 | 0.01 | 0.89 | 0 | 55.23 | 0 |
| `check` | warm | 2.85 | 0.12 | 1.39 | 0.01 | 0.91 | 0 | 55.13 | 0 |
| `check` | dormant | 2.64 | 0.1 | 1.39 | 0.01 | 0.95 | 0 | 54.59 | 0 |
| `land` | absent | 2.84 | 0.12 | 1.46 | 0.01 | 0.96 | 0.49 | 44.36 | 24.09 |
| `land` | cold | 2.77 | 0.51 | 1.23 | 0 | 2.08 | 0.36 | 44.38 | 23.09 |
| `land` | warm | 2.72 | 0.54 | 1.4 | 0.01 | 2.21 | 0.44 | 54.38 | 24.94 |
| `land` | dormant | 2.84 | 0.61 | 2.71 | 0 | 3.02 | 0.54 | 56.26 | 25.79 |
| `sync` | absent | 2.88 | 0.08 | 2.24 | 0.01 | 1.43 | 0 | 0 | 0 |
| `sync` | cold | 2.76 | 0.5 | 2.29 | 0.01 | 1.51 | 0 | 0 | 0 |
| `sync` | warm | 2.71 | 0.49 | 2.32 | 0.01 | 1.51 | 0 | 0 | 0 |
| `sync` | dormant | 2.93 | 0.48 | 3.47 | 0.01 | 2.28 | 0 | 0 | 0 |
| `lens_spawn` | absent | 3.15 | 0.08 | 1.52 | 0.01 | 0.96 | 0.39 | 0 | 5.19 |
| `lens_spawn` | cold | 2.93 | 0.48 | 1.41 | 0.01 | 1.67 | 0.3 | 0 | 5.22 |
| `lens_spawn` | warm | 3.07 | 0.45 | 1.49 | 0.01 | 1.77 | 0.4 | 0 | 5.47 |
| `lens_spawn` | dormant | 2.89 | 0.5 | 3.21 | 0.02 | 1.89 | 0.41 | 0 | 5.62 |
| `watch_once` | absent | 2.74 | 0.05 | 1.19 | 0.01 | 0.71 | 0 | 0 | 0 |
| `watch_once` | cold | 2.8 | 0.43 | 1.05 | 0 | 0.6 | 0 | 0 | 0 |
| `watch_once` | warm | 2.75 | 0.51 | 1.06 | 0 | 0.64 | 0 | 0 | 0 |
| `watch_once` | dormant | 3.25 | 0.65 | 1.09 | 0 | 0.65 | 0 | 0 | 0 |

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
| `land` | absent | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 4 (0) | 1 | 1 | 2 | 0/0 |
| `land` | cold | 1 | 0 | 1 | 3 | 0 | 0 | 2 | 8 (0) | 1 | 1 | 2 | 1/1 |
| `land` | warm | 1 | 0 | 1 | 3 | 0 | 0 | 2 | 8 (0) | 1 | 1 | 2 | 1/1 |
| `land` | dormant | 1 | 1 | 2 | 4 | 0 | 1 | 2 | 10 (0) | 1 | 1 | 2 | 1/1 |
| `sync` | absent | 2 | 0 | 2 | 2 | 0 | 0 | 1 | 4 (0) | 0 | 0 | 0 | 0/0 |
| `sync` | cold | 2 | 0 | 2 | 2 | 0 | 0 | 1 | 6 (0) | 0 | 0 | 0 | 1/0 |
| `sync` | warm | 2 | 0 | 2 | 2 | 0 | 0 | 1 | 6 (0) | 0 | 0 | 0 | 1/0 |
| `sync` | dormant | 2 | 1 | 3 | 3 | 0 | 1 | 1 | 8 (0) | 0 | 0 | 0 | 1/0 |
| `lens_spawn` | absent | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 5 (0) | 1 | 0 | 1 | 0/0 |
| `lens_spawn` | cold | 1 | 0 | 1 | 2 | 0 | 0 | 1 | 7 (0) | 1 | 0 | 1 | 1/0 |
| `lens_spawn` | warm | 1 | 0 | 1 | 2 | 0 | 0 | 1 | 7 (0) | 1 | 0 | 1 | 1/0 |
| `lens_spawn` | dormant | 1 | 1 | 2 | 2 | 0 | 1 | 1 | 9 (0) | 1 | 0 | 1 | 1/0 |
| `watch_once` | absent | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 1 (0) | 0 | 0 | 0 | 0/0 |
| `watch_once` | cold | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 1 (0) | 0 | 0 | 0 | 1/0 |
| `watch_once` | warm | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 1 (0) | 0 | 0 | 0 | 1/0 |
| `watch_once` | dormant | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 1 (0) | 0 | 0 | 0 | 1/0 |

## Fixture: `rs0` (rev `4b4d4d6630cb`, 400 files)

### Wall Time, Initialization vs Command Work, Memory & Surviving Processes

| Command | State | N | Wall med (ms) | Wall p95 (ms) | Init med (ms) | Work med (ms) | Peak tree (MiB) | CLI / Daemon / Workers (MiB) | Surviving (D/W) | Status |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `status` | absent | 1 | 16019.7 | — | 18.3 | 15974.6 | 168.4 | 66.51 / 0 / 103.4 | 0 / 0 | insufficient |
| `status` | cold | 1 | 15900.0 | — | 20.33 | 15858.7 | 201.1 | 68.34 / 29.36 / 103.4 | 1 / 0 | insufficient |
| `status` | warm | 1 | 11995.2 | — | 24.25 | 11947.4 | 204.0 | 67.55 / 33.16 / 103.3 | 1 / 0 | insufficient |
| `status` | dormant | 1 | 10759.1 | — | 18.95 | 10722.2 | 201.5 | 68 / 30.16 / 103.3 | 1 / 0 | insufficient |
| `check` | absent | 1 | 74264.2 | — | 23.63 | 74211.9 | 261.4 | 124.8 / 0 / 136.6 | 0 / 0 | insufficient, exit 4 |
| `check` | cold | 1 | 59701.8 | — | 24.25 | 59653.5 | 290.2 | 124.1 / 29.64 / 136.7 | 1 / 0 | insufficient, exit 4 |
| `check` | warm | 1 | 55094.0 | — | 22.78 | 55046.1 | 293.8 | 124.3 / 32.94 / 136.6 | 1 / 0 | insufficient, exit 4 |
| `check` | dormant | 1 | 48910.8 | — | 22.43 | 48865.5 | 291.0 | 124.2 / 30.14 / 136.7 | 1 / 0 | insufficient, exit 4 |
| `land` | absent | 1 | 108898.1 | — | 21.44 | 108843.6 | 298.9 | 128.9 / 0 / 170.0 | 0 / 0 | insufficient, exit 4 |
| `land` | cold | 1 | 114826.8 | — | 24.86 | 114787.3 | 360.3 | 123.4 / 161.6 / 126.9 | 1 / 1 | insufficient, exit 4 |
| `land` | warm | 1 | 130186.6 | — | 24.65 | 130136.5 | 415.5 | 123.6 / 163.4 / 128.6 | 1 / 1 | insufficient, exit 4 |
| `land` | dormant | 1 | 162538.0 | — | 42.3 | 162480.9 | 407.3 | 122.9 / 159.4 / 125.1 | 1 / 1 | insufficient, exit 4 |
| `sync` | absent | 1 | 9943.0 | — | 26.61 | 9882.5 | 126.1 | 69.9 / 0 / 56.19 | 0 / 0 | insufficient |
| `sync` | cold | 1 | 9029.4 | — | 33.57 | 8968.8 | 157.4 | 71.55 / 29.74 / 56.14 | 1 / 0 | insufficient |
| `sync` | warm | 1 | 20476.2 | — | 24.73 | 20432.5 | 160.5 | 71.76 / 32.62 / 56.11 | 1 / 0 | insufficient |
| `sync` | dormant | 1 | 11164.8 | — | 29.03 | 11116.7 | 157.5 | 70.28 / 31.01 / 56.17 | 1 / 0 | insufficient |
| `lens_spawn` | absent | 1 | 1428.4 | — | 24.03 | 1387.2 | 138.4 | 82.32 / 0 / 56.12 | 0 / 0 | insufficient |
| `lens_spawn` | cold | 1 | 1515.0 | — | 24.48 | 1474.5 | 171.4 | 84.23 / 31.05 / 56.14 | 1 / 0 | insufficient |
| `lens_spawn` | warm | 1 | 1450.6 | — | 24.31 | 1409.0 | 174.2 | 84 / 34.18 / 56.09 | 1 / 0 | insufficient |
| `lens_spawn` | dormant | 1 | 1579.9 | — | 30.16 | 1531.0 | 170.8 | 84.2 / 30.64 / 56.16 | 1 / 0 | insufficient |
| `watch_once` | absent | 1 | 88.99 | — | 18.92 | 66.27 | 25.46 | 25.46 / 0 / 0 | 0 / 0 | insufficient |
| `watch_once` | cold | 1 | 87.97 | — | 19.1 | 65.28 | 55.41 | 27.28 / 28.14 / 0 | 1 / 0 | insufficient |
| `watch_once` | warm | 1 | 86.41 | — | 18.83 | 63.99 | 59.55 | 27.25 / 32.3 / 0 | 1 / 0 | insufficient |
| `watch_once` | dormant | 1 | 85.88 | — | 18.87 | 63.62 | 57.74 | 27.71 / 30.03 / 0 | 1 / 0 | insufficient |

### Phase Breakdown (Median ms)

| Command | State | Startup | Discovery | WS Load | Lock Wait | Hydrate | Sign | Verify | Persist |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `status` | absent | 11.92 | 2.93 | 3.45 | 0.01 | 2.83 | 0 | 0 | 0 |
| `status` | cold | 13.4 | 3.28 | 3.65 | 0.31 | 3.05 | 0 | 0 | 0 |
| `status` | warm | 14.76 | 4.11 | 5.38 | 0.24 | 4.5 | 0 | 0 | 0 |
| `status` | dormant | 12.07 | 3.24 | 3.64 | 0.01 | 3.01 | 0 | 0 | 0 |
| `check` | absent | 11.87 | 8.18 | 3.58 | 0.01 | 2.99 | 0 | 0 | 0 |
| `check` | cold | 12.4 | 8.15 | 3.7 | 29184.6 | 3.15 | 0 | 0 | 0 |
| `check` | warm | 11.89 | 7.43 | 3.46 | 24589.2 | 2.9 | 0 | 0 | 0 |
| `check` | dormant | 11.84 | 7.3 | 3.29 | 0.01 | 2.79 | 0 | 0 | 0 |
| `land` | absent | 11.06 | 7.14 | 3.24 | 0.01 | 2.75 | 12.46 | 0 | 0 |
| `land` | cold | 12.36 | 8.58 | 3.92 | 4231.7 | 6.23 | 12.56 | 0 | 11.22 |
| `land` | warm | 12.46 | 8.56 | 3.63 | 3817.6 | 7.69 | 12.6 | 0 | 16.27 |
| `land` | dormant | 19.11 | 13.43 | 9.23 | 0.08 | 12.53 | 12.88 | 0 | 124.8 |
| `sync` | absent | 12.77 | 6.7 | 7.14 | 0.01 | 6.04 | 0 | 0 | 0 |
| `sync` | cold | 15.59 | 8.99 | 8.99 | 0.16 | 7.65 | 0 | 0 | 0 |
| `sync` | warm | 11.66 | 6.33 | 6.74 | 0.33 | 5.78 | 0 | 0 | 0 |
| `sync` | dormant | 12.35 | 6.27 | 10.23 | 0.2 | 8.9 | 0 | 0 | 0 |
| `lens_spawn` | absent | 12.15 | 8.47 | 3.41 | 0.02 | 2.81 | 0.48 | 0 | 5.34 |
| `lens_spawn` | cold | 11.94 | 9.21 | 3.33 | 0.04 | 5.89 | 0.29 | 0 | 5.23 |
| `lens_spawn` | warm | 11.99 | 8.51 | 3.81 | 0.05 | 6.28 | 0.3 | 0 | 5.45 |
| `lens_spawn` | dormant | 12.3 | 8.92 | 8.66 | 0.02 | 7.38 | 0.64 | 0 | 6.15 |
| `watch_once` | absent | 11.82 | 3.68 | 3.42 | 0.01 | 2.82 | 0 | 0 | 0 |
| `watch_once` | cold | 11.76 | 4.02 | 3.32 | 0.01 | 2.78 | 0 | 0 | 0 |
| `watch_once` | warm | 11.61 | 3.97 | 3.25 | 0.01 | 2.75 | 0 | 0 | 0 |
| `watch_once` | dormant | 11.65 | 3.95 | 3.27 | 0.01 | 2.78 | 0 | 0 | 0 |

### Deterministic Process & Workspace Open Counters

| Command | State | CLI Opens | Daemon Opens | Total Opens | Hydrations | Daemon Spawns | Wakes | Worker Spawns | Locks (Contended) | Sign | Verify | Persist | Surviving (D/W) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `status` | absent | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 2 (0) | 0 | 0 | 0 | 0/0 |
| `status` | cold | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 64 (0) | 0 | 0 | 0 | 1/0 |
| `status` | warm | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 50 (0) | 0 | 0 | 0 | 1/0 |
| `status` | dormant | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 2 (0) | 0 | 0 | 0 | 1/0 |
| `check` | absent | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 2 (0) | 0 | 0 | 0 | 0/0 |
| `check` | cold | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 3 (1) | 0 | 0 | 0 | 1/0 |
| `check` | warm | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 3 (1) | 0 | 0 | 0 | 1/0 |
| `check` | dormant | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 2 (0) | 0 | 0 | 0 | 1/0 |
| `land` | absent | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 4 (0) | 1 | 0 | 0 | 0/0 |
| `land` | cold | 1 | 0 | 1 | 3 | 0 | 0 | 2 | 14 (1) | 1 | 0 | 2 | 1/1 |
| `land` | warm | 1 | 0 | 1 | 3 | 0 | 0 | 2 | 14 (1) | 1 | 0 | 2 | 1/1 |
| `land` | dormant | 1 | 1 | 2 | 4 | 0 | 1 | 2 | 14 (0) | 1 | 0 | 2 | 1/1 |
| `sync` | absent | 2 | 0 | 2 | 2 | 0 | 0 | 1 | 4 (0) | 0 | 0 | 0 | 0/0 |
| `sync` | cold | 2 | 0 | 2 | 2 | 0 | 0 | 1 | 42 (0) | 0 | 0 | 0 | 1/0 |
| `sync` | warm | 2 | 0 | 2 | 2 | 0 | 0 | 1 | 88 (0) | 0 | 0 | 0 | 1/0 |
| `sync` | dormant | 2 | 1 | 3 | 3 | 0 | 1 | 1 | 50 (0) | 0 | 0 | 0 | 1/0 |
| `lens_spawn` | absent | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 5 (0) | 1 | 0 | 1 | 0/0 |
| `lens_spawn` | cold | 1 | 0 | 1 | 2 | 0 | 0 | 1 | 13 (0) | 1 | 0 | 1 | 1/0 |
| `lens_spawn` | warm | 1 | 0 | 1 | 2 | 0 | 0 | 1 | 13 (0) | 1 | 0 | 1 | 1/0 |
| `lens_spawn` | dormant | 1 | 1 | 2 | 2 | 0 | 1 | 1 | 9 (0) | 1 | 0 | 1 | 1/0 |
| `watch_once` | absent | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 1 (0) | 0 | 0 | 0 | 0/0 |
| `watch_once` | cold | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 1 (0) | 0 | 0 | 0 | 1/0 |
| `watch_once` | warm | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 1 (0) | 0 | 0 | 0 | 1/0 |
| `watch_once` | dormant | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 1 (0) | 0 | 0 | 0 | 1/0 |

## Fixture: `ts0` (rev `ad7284e42fe7`, 400 files)

### Wall Time, Initialization vs Command Work, Memory & Surviving Processes

| Command | State | N | Wall med (ms) | Wall p95 (ms) | Init med (ms) | Work med (ms) | Peak tree (MiB) | CLI / Daemon / Workers (MiB) | Surviving (D/W) | Status |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `status` | absent | 1 | 7897.9 | — | 20.14 | 7860.0 | 92.02 | 74.75 / 0 / 17.59 | 0 / 0 | insufficient |
| `status` | cold | 1 | 9826.5 | — | 20 | 9779.2 | 121.9 | 75 / 29.62 / 17.3 | 1 / 0 | insufficient |
| `status` | warm | 1 | 8461.7 | — | 20.92 | 8422.1 | 126.8 | 75.91 / 33.66 / 17.45 | 1 / 0 | insufficient |
| `status` | dormant | 1 | 13389.6 | — | 20.79 | 13344.4 | 123.1 | 76.42 / 31.37 / 17.24 | 1 / 0 | insufficient |
| `check` | absent | 1 | 69196.5 | — | 28.81 | 69139.4 | 132.1 | 114.8 / 0 / 17.27 | 0 / 0 | insufficient, exit 4 |
| `check` | cold | 1 | 64636.0 | — | 27.5 | 64582.0 | 162.3 | 114.2 / 30.7 / 17.32 | 1 / 0 | insufficient, exit 4 |
| `check` | warm | 1 | 63061.4 | — | 26.7 | 63008.0 | 166.2 | 115.0 / 33.9 / 17.35 | 1 / 0 | insufficient, exit 4 |
| `check` | dormant | 1 | 68594.7 | — | 27 | 68541.5 | 163.6 | 115.1 / 31.24 / 17.3 | 1 / 0 | insufficient, exit 4 |
| `land` | absent | 1 | 132850.7 | — | 27.87 | 132797.3 | 135.9 | 118.6 / 0 / 17.3 | 0 / 0 | insufficient, exit 4 |
| `land` | cold | 1 | 133959.0 | — | 32.41 | 133915.2 | 250.1 | 98.11 / 138.9 / 30.23 | 1 / 1 | insufficient, exit 4 |
| `land` | warm | 1 | 133492.4 | — | 26.62 | 133453.0 | 251.7 | 98.48 / 140.2 / 30.3 | 1 / 1 | insufficient, exit 4 |
| `land` | dormant | 1 | 143488.4 | — | 52.66 | 143421.4 | 251.9 | 98.5 / 140.2 / 29.2 | 1 / 1 | insufficient, exit 4 |
| `sync` | absent | 1 | 4427.6 | — | 32.18 | 4376.3 | 98.58 | 82.65 / 0 / 15.93 | 0 / 0 | insufficient |
| `sync` | cold | 1 | 4115.2 | — | 26.11 | 4069.2 | 130.4 | 84.87 / 29.87 / 15.62 | 1 / 0 | insufficient |
| `sync` | warm | 1 | 14864.7 | — | 26.47 | 14817.3 | 134.5 | 85.05 / 34.32 / 15.65 | 1 / 0 | insufficient |
| `sync` | dormant | 1 | 11539.4 | — | 31.53 | 11487.2 | 132.0 | 84.43 / 31.99 / 15.62 | 1 / 0 | insufficient |
| `lens_spawn` | absent | 1 | 778.7 | — | 26.96 | 730.1 | 114.1 | 98.4 / 0 / 15.69 | 0 / 0 | insufficient |
| `lens_spawn` | cold | 1 | 771.8 | — | 27.15 | 724.7 | 147.1 | 99.62 / 31.73 / 15.79 | 1 / 0 | insufficient |
| `lens_spawn` | warm | 1 | 776.2 | — | 28.11 | 728.2 | 150.8 | 99.84 / 35.3 / 15.68 | 1 / 0 | insufficient |
| `lens_spawn` | dormant | 1 | 942.8 | — | 32.48 | 888.4 | 147.6 | 100.1 / 31.8 / 15.66 | 1 / 0 | insufficient |
| `watch_once` | absent | 1 | 148.5 | — | 22.73 | 122.0 | 27.71 | 27.71 / 0 / 0 | 0 / 0 | insufficient |
| `watch_once` | cold | 1 | 162.5 | — | 23.86 | 134.6 | 60.57 | 30.06 / 30.5 / 0 | 1 / 0 | insufficient |
| `watch_once` | warm | 1 | 175.8 | — | 23.01 | 149.1 | 62.12 | 28.46 / 33.66 / 0 | 1 / 0 | insufficient |
| `watch_once` | dormant | 1 | 153.6 | — | 23.63 | 126.1 | 60.33 | 29.17 / 31.16 / 0 | 1 / 0 | insufficient |

### Phase Breakdown (Median ms)

| Command | State | Startup | Discovery | WS Load | Lock Wait | Hydrate | Sign | Verify | Persist |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `status` | absent | 13.49 | 3.38 | 3.27 | 0.01 | 2.77 | 0 | 0 | 0 |
| `status` | cold | 13.15 | 3.64 | 3.21 | 0.11 | 2.75 | 0 | 0 | 0 |
| `status` | warm | 14.26 | 3.28 | 3.38 | 0.11 | 2.91 | 0 | 0 | 0 |
| `status` | dormant | 13.97 | 3.37 | 3.45 | 0.01 | 2.93 | 0 | 0 | 0 |
| `check` | absent | 14.88 | 9.96 | 3.97 | 0.02 | 3.32 | 0 | 0 | 0 |
| `check` | cold | 14.35 | 9.49 | 3.66 | 3617.1 | 3.13 | 0 | 0 | 0 |
| `check` | warm | 13.9 | 9.28 | 3.52 | 2054.6 | 3 | 0 | 0 | 0 |
| `check` | dormant | 14.18 | 9.22 | 3.6 | 0.01 | 3.1 | 0 | 0 | 0 |
| `land` | absent | 14.59 | 9.49 | 3.79 | 0.01 | 3.22 | 6.34 | 0 | 0 |
| `land` | cold | 16.41 | 12.23 | 3.77 | 1560.7 | 6.15 | 6.34 | 0 | 10.57 |
| `land` | warm | 13.54 | 9.55 | 3.53 | 1288.8 | 8.39 | 6.22 | 0 | 10.1 |
| `land` | dormant | 25.82 | 16.25 | 10.27 | 0.07 | 12.1 | 11.11 | 0 | 10.49 |
| `sync` | absent | 17.16 | 7.46 | 7.56 | 0.01 | 6.48 | 0 | 0 | 0 |
| `sync` | cold | 12.89 | 6.93 | 6.29 | 0.02 | 5.56 | 0 | 0 | 0 |
| `sync` | warm | 13.48 | 6.57 | 6.42 | 0.15 | 5.7 | 0 | 0 | 0 |
| `sync` | dormant | 13.8 | 6.97 | 10.54 | 0.21 | 9.26 | 0 | 0 | 0 |
| `lens_spawn` | absent | 14 | 9.41 | 3.55 | 0.02 | 2.96 | 0.57 | 0 | 5.05 |
| `lens_spawn` | cold | 13.81 | 9.83 | 3.51 | 0.03 | 6.19 | 0.39 | 0 | 5.19 |
| `lens_spawn` | warm | 14.61 | 9.96 | 3.54 | 0.02 | 6.05 | 0.75 | 0 | 5.25 |
| `lens_spawn` | dormant | 14.69 | 10.33 | 7.21 | 0.05 | 6.06 | 0.49 | 0 | 6.02 |
| `watch_once` | absent | 14.67 | 4.31 | 3.75 | 0.01 | 3.08 | 0 | 0 | 0 |
| `watch_once` | cold | 14.93 | 5.16 | 3.77 | 0.01 | 3.13 | 0 | 0 | 0 |
| `watch_once` | warm | 14.49 | 4.87 | 3.65 | 0.01 | 3.06 | 0 | 0 | 0 |
| `watch_once` | dormant | 14.97 | 4.97 | 3.69 | 0.01 | 3.08 | 0 | 0 | 0 |

### Deterministic Process & Workspace Open Counters

| Command | State | CLI Opens | Daemon Opens | Total Opens | Hydrations | Daemon Spawns | Wakes | Worker Spawns | Locks (Contended) | Sign | Verify | Persist | Surviving (D/W) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `status` | absent | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 2 (0) | 0 | 0 | 0 | 0/0 |
| `status` | cold | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 40 (0) | 0 | 0 | 0 | 1/0 |
| `status` | warm | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 36 (0) | 0 | 0 | 0 | 1/0 |
| `status` | dormant | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 2 (0) | 0 | 0 | 0 | 1/0 |
| `check` | absent | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 2 (0) | 0 | 0 | 0 | 0/0 |
| `check` | cold | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 4 (1) | 0 | 0 | 0 | 1/0 |
| `check` | warm | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 4 (1) | 0 | 0 | 0 | 1/0 |
| `check` | dormant | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 2 (0) | 0 | 0 | 0 | 1/0 |
| `land` | absent | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 4 (0) | 1 | 0 | 0 | 0/0 |
| `land` | cold | 1 | 0 | 1 | 3 | 0 | 0 | 2 | 14 (1) | 1 | 0 | 2 | 1/1 |
| `land` | warm | 1 | 0 | 1 | 3 | 0 | 0 | 2 | 14 (1) | 1 | 0 | 2 | 1/1 |
| `land` | dormant | 1 | 1 | 2 | 4 | 0 | 1 | 2 | 14 (0) | 1 | 0 | 2 | 1/1 |
| `sync` | absent | 2 | 0 | 2 | 2 | 0 | 0 | 1 | 4 (0) | 0 | 0 | 0 | 0/0 |
| `sync` | cold | 2 | 0 | 2 | 2 | 0 | 0 | 1 | 22 (0) | 0 | 0 | 0 | 1/0 |
| `sync` | warm | 2 | 0 | 2 | 2 | 0 | 0 | 1 | 64 (0) | 0 | 0 | 0 | 1/0 |
| `sync` | dormant | 2 | 1 | 3 | 3 | 0 | 1 | 1 | 50 (0) | 0 | 0 | 0 | 1/0 |
| `lens_spawn` | absent | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 5 (0) | 1 | 0 | 1 | 0/0 |
| `lens_spawn` | cold | 1 | 0 | 1 | 2 | 0 | 0 | 1 | 9 (0) | 1 | 0 | 1 | 1/0 |
| `lens_spawn` | warm | 1 | 0 | 1 | 2 | 0 | 0 | 1 | 9 (0) | 1 | 0 | 1 | 1/0 |
| `lens_spawn` | dormant | 1 | 1 | 2 | 2 | 0 | 1 | 1 | 11 (0) | 1 | 0 | 1 | 1/0 |
| `watch_once` | absent | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 1 (0) | 0 | 0 | 0 | 0/0 |
| `watch_once` | cold | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 1 (0) | 0 | 0 | 0 | 1/0 |
| `watch_once` | warm | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 1 (0) | 0 | 0 | 0 | 1/0 |
| `watch_once` | dormant | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 1 (0) | 0 | 0 | 0 | 1/0 |

## Fixture: `kibana` (rev `ad7284e42fe7`, 442,527 nodes)

### Wall Time, Initialization vs Command Work, Memory & Surviving Processes

| Command | State | N | Wall med (ms) | Wall p95 (ms) | Init med (ms) | Work med (ms) | Peak tree (MiB) | CLI / Daemon / Workers (MiB) | Surviving (D/W) | Status |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `watch_once` | absent | 1 | 72946.6 | — | 3187.2 | 69589.0 | 1054.7 | 1054.7 / 0 / 0 | 0 / 0 | insufficient |
| `watch_once` | cold | 1 | 67058.7 | — | 2976.5 | 63911.4 | 1652.8 | 1056.9 / 595.8 / 0 | 1 / 0 | insufficient |
| `watch_once` | warm | 1 | 65498.1 | — | 2681.4 | 62613.3 | 1658.2 | 1056.3 / 601.8 / 0 | 1 / 0 | insufficient |
| `watch_once` | dormant | 1 | 58992.1 | — | 2705.1 | 56175.9 | 1655.3 | 1058.2 / 597.1 / 0 | 1 / 0 | insufficient |

### Phase Breakdown (Median ms)

| Command | State | Startup | Discovery | WS Load | Lock Wait | Hydrate | Sign | Verify | Persist |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `watch_once` | absent | 2141.1 | 639.4 | 406.7 | 0.01 | 404.3 | 0 | 0 | 0 |
| `watch_once` | cold | 1893.3 | 608.0 | 475.1 | 177.2 | 472.7 | 0 | 0 | 0 |
| `watch_once` | warm | 1759.9 | 580.0 | 341.6 | 151.7 | 339.6 | 0 | 0 | 0 |
| `watch_once` | dormant | 1782.6 | 572.2 | 350.3 | 0.01 | 348.3 | 0 | 0 | 0 |

### Deterministic Process & Workspace Open Counters

| Command | State | CLI Opens | Daemon Opens | Total Opens | Hydrations | Daemon Spawns | Wakes | Worker Spawns | Locks (Contended) | Sign | Verify | Persist | Surviving (D/W) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `watch_once` | absent | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 1 (0) | 0 | 0 | 0 | 0/0 |
| `watch_once` | cold | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 267 (1) | 0 | 0 | 0 | 1/0 |
| `watch_once` | warm | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 257 (1) | 0 | 0 | 0 | 1/0 |
| `watch_once` | dormant | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 1 (0) | 0 | 0 | 0 | 1/0 |

## Coverage & Gaps

- **Missing command/state pairs:** kibana/status/absent, kibana/status/cold, kibana/status/warm, kibana/status/dormant, kibana/check/absent, kibana/check/cold, kibana/check/warm, kibana/check/dormant, kibana/land/absent, kibana/land/cold, kibana/land/warm, kibana/land/dormant, kibana/sync/absent, kibana/sync/cold, kibana/sync/warm, kibana/sync/dormant, kibana/lens_spawn/absent, kibana/lens_spawn/cold, kibana/lens_spawn/warm, kibana/lens_spawn/dormant
- All latency series are observational/insufficient (N=5 on small, N=1 on rs0/ts0/kibana; #377 requires N >= 100 on controlled M4 Max 64 GiB hardware for certified p95). Small-fixture medians vary by tens of ms between runs: a separate N=10 re-run of status gave 72 ms for absent and 74 ms for warm.
- rs0/ts0 check and land exit 4 (E_CONFLICT) before verify.run: rs0 hits a DuplicateName conflict and ts0 a DanglingReference conflict on symbols the probe edit does not touch. Pre-change c57dd8f reached verify.run and exited 1, so verification time is not comparable on these slices. Tracked in #487.
- Before this PR's config-loader fix, check and land on rs0/ts0 failed in ~13 ms: since #442 the 1 MiB config limit applied to .ket-lens/manifest.json (1.76 MB on rs0). Fixed in this PR.
- rs0 sync regressed from 1.6-2.0 s (c57dd8f) to 9-20 s of untraced command work (lens projection), while lock wait fell from ~1.4 s to ~0. Tracked in #486.
- WorkspaceLock contention between the CLI and the daemon's freshness polling persists: rs0 check waits 29.2 s (cold) and 24.6 s (warm) for the lock, and land 4.2 s and 3.8 s. Tracked in #453.
- Full pinned elastic/kibana (442,527 nodes): only watch_once was measured, in all 4 service states (ket init took 571 s). status/check/land/sync/lens_spawn were not run because ket status timed out after 300 s on clean Kibana pre-change (#454).
- Full pinned rust-lang/rust (260,548 nodes) was not measured. Its blockers #439 and #452 are now closed, but a full init was not attempted because the shared host had under 50 GB free disk.
- The uninstrumented-vs-traced overhead check was run only for the pre-change bundle (c57dd8f); it was not repeated on main. The instrumentation is identical and does nothing when tracing is off.
