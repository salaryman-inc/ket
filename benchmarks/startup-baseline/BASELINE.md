# Ket CLI Startup, Workspace Open & Process Lifetime Baseline (#397)

Standalone-default baseline only — no new latency or memory limits are proposed in this report. Uses #377 sampling conventions (median / nearest-rank p95 with N >= 100 sample floor; observed max for simultaneous process-tree peak memory).

## Environment

- **Baseline commit:** `c278d44`
- **Host:** Linux-7.0.0-56-generic-x86_64-with-glibc2.43 · AMD Ryzen 7 8845HS w/ Radeon 780M Graphics · 58.7 GiB RAM
- **Compiler:** `rustc 1.101.0 (4fe83d837 2026-12-22)`
- **Reference latency hardware:** `false (observational only)`
- **Notes:** Mixed-vintage standalone-default baseline (do not compare timings across sections): [Historical c278d44, release build, load ~10/16] small (all 24 pairs) and rs0 status/lens_spawn/watch_once (N=1); [Historical #486, release build, ext4 /var/tmp, load ~4.0-4.7/16] rs0 sync (N=3; before-fix rs0 sync on 3bb436f was 4.55-29.18 s); [Targeted #487 validation, debug build on main + #584/#493, rustc 1.101.0, tsc 5.9.3, ext4 /var/tmp] pinned self-consistent rust_verify and ts_verify check/land (N=1 across all 4 service states, exit 0, verify.run=1). All latency rows are observational/insufficient (N < 100 and not on the M4 Max 64 GiB reference hardware).

## Fixture: `small` (8 files)

### Wall Time, Initialization vs Command Work, Memory & Surviving Processes

| Command | State | N | Wall med (ms) | Wall p95 (ms) | Init med (ms) | Work med (ms) | Peak tree (MiB) | CLI / Daemon / Workers (MiB) | Surviving (D/W) | Status |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `status` | absent | 5 | 94.37 | — | 5.98 | 75.55 | 40.82 | 32.65 / 0 / 9.207 | 0 / 0 | insufficient |
| `status` | cold | 5 | 139.4 | — | 6.24 | 122.1 | 70.76 | 33.94 / 28.75 / 9.289 | 1 / 0 | insufficient |
| `status` | warm | 5 | 130.4 | — | 4.31 | 105.1 | 68.91 | 34.31 / 30.71 / 6.109 | 1 / 0 | insufficient |
| `status` | dormant | 5 | 178.1 | — | 5.03 | 153.0 | 71.91 | 33.34 / 29.9 / 9.215 | 1 / 0 | insufficient |
| `check` | absent | 5 | 396.1 | — | 20.79 | 336.2 | 103.2 | 32.52 / 0 / 71.04 | 0 / 0 | insufficient |
| `check` | cold | 5 | 372.8 | — | 12.41 | 340.5 | 137.3 | 32.64 / 28.87 / 76.63 | 1 / 0 | insufficient |
| `check` | warm | 5 | 210.9 | — | 5.15 | 197.2 | 76.48 | 32.68 / 30.96 / 13.11 | 1 / 0 | insufficient |
| `check` | dormant | 5 | 205.8 | — | 9.81 | 182.6 | 142.8 | 32.64 / 29.84 / 81.39 | 1 / 0 | insufficient |
| `land` | absent | 5 | 1385.4 | — | 4.53 | 1376.3 | 78.73 | 34.89 / 0 / 45.66 | 0 / 0 | insufficient |
| `land` | cold | 5 | 711.2 | — | 4.05 | 704.2 | 76.45 | 20.82 / 43.31 / 13.12 | 1 / 1 | insufficient |
| `land` | warm | 5 | 707.5 | — | 3.7 | 699.6 | 73.28 | 20.85 / 41.09 / 13.09 | 1 / 1 | insufficient |
| `land` | dormant | 5 | 281.7 | — | 5.72 | 258.6 | 74.95 | 20.98 / 44.68 / 13.08 | 1 / 1 | insufficient |
| `sync` | absent | 5 | 282.9 | — | 4.67 | 274.4 | 40.55 | 31.65 / 0 / 9.004 | 0 / 0 | insufficient |
| `sync` | cold | 5 | 263.2 | — | 3.49 | 256.7 | 67.06 | 18.53 / 39.68 / 9.031 | 1 / 1 | insufficient |
| `sync` | warm | 5 | 248.6 | — | 3.62 | 241.2 | 66.62 | 18.44 / 39.22 / 9.027 | 1 / 1 | insufficient |
| `sync` | dormant | 5 | 232.1 | — | 5.29 | 223.5 | 68.51 | 18.58 / 41.01 / 9.039 | 1 / 1 | insufficient |
| `lens_spawn` | absent | 5 | 203.9 | — | 4.71 | 195.1 | 42.25 | 33.28 / 0 / 9.004 | 0 / 0 | insufficient |
| `lens_spawn` | cold | 5 | 215.2 | — | 3.65 | 208.6 | 67.9 | 21.28 / 37.9 / 8.992 | 1 / 1 | insufficient |
| `lens_spawn` | warm | 5 | 195.3 | — | 3.5 | 188.7 | 69.02 | 21.07 / 39.1 / 9.008 | 1 / 1 | insufficient |
| `lens_spawn` | dormant | 5 | 101.6 | — | 5.08 | 94.63 | 68.14 | 20.94 / 38.36 / 8.988 | 1 / 1 | insufficient |
| `watch_once` | absent | 5 | 8.311 | — | 4.44 | 1.4 | 24.54 | 24.54 / 0 / 0 | 0 / 0 | insufficient |
| `watch_once` | cold | 5 | 7.785 | — | 3.63 | 1.82 | 48.95 | 20.16 / 28.98 / 0 | 1 / 0 | insufficient |
| `watch_once` | warm | 5 | 7.576 | — | 3.34 | 1.69 | 50.99 | 20.18 / 30.94 / 0 | 1 / 0 | insufficient |
| `watch_once` | dormant | 5 | 9.136 | — | 4.99 | 3.04 | 51.01 | 20.29 / 31.04 / 0 | 1 / 0 | insufficient |

### Phase Breakdown (Median ms)

| Command | State | Startup | Discovery | WS Load | Lock Wait | Hydrate | Sign | Verify | Persist |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `status` | absent | 3.63 | 0.05 | 1.8 | 0 | 1.06 | 0 | 0 | 0 |
| `status` | cold | 4.54 | 0.07 | 1.53 | 0 | 0.92 | 0 | 0 | 0 |
| `status` | warm | 2.84 | 0.06 | 1.32 | 0 | 0.88 | 0 | 0 | 0 |
| `status` | dormant | 3.25 | 0.08 | 1.7 | 0 | 1.11 | 0 | 0 | 0 |
| `check` | absent | 7.53 | 0.19 | 7.99 | 0.01 | 7.11 | 0 | 160.8 | 0 |
| `check` | cold | 6.92 | 0.16 | 6.44 | 0.01 | 3.77 | 0 | 152.8 | 0 |
| `check` | warm | 3.36 | 0.12 | 1.67 | 0 | 1.1 | 0 | 85.37 | 0 |
| `check` | dormant | 3.02 | 0.1 | 6.7 | 0 | 1.05 | 0 | 74.6 | 0 |
| `land` | absent | 2.92 | 0.13 | 1.5 | 0 | 1.01 | 0.8 | 66.96 | 657.6 |
| `land` | cold | 3.47 | 0.72 | 0 | 0 | 0 | 1.11 | 56.59 | 316.1 |
| `land` | warm | 3.06 | 0.74 | 0 | 0 | 0 | 0.63 | 57.42 | 277.8 |
| `land` | dormant | 3.21 | 0.79 | 1.41 | 0.01 | 0.99 | 0.53 | 54.99 | 29.37 |
| `sync` | absent | 3.09 | 0.1 | 1.46 | 0 | 0.94 | 0 | 0 | 0 |
| `sync` | cold | 2.9 | 0.58 | 0 | 0 | 0 | 0 | 0 | 0 |
| `sync` | warm | 3 | 0.59 | 0 | 0.01 | 0 | 0 | 0 | 0 |
| `sync` | dormant | 3.09 | 0.74 | 1.25 | 0.01 | 0.85 | 0 | 0 | 0 |
| `lens_spawn` | absent | 3.02 | 0.09 | 1.54 | 0.03 | 1 | 0.47 | 0 | 59.85 |
| `lens_spawn` | cold | 3.01 | 0.65 | 0 | 0.03 | 0 | 0.92 | 0 | 59.47 |
| `lens_spawn` | warm | 2.93 | 0.58 | 0 | 0.02 | 0 | 0.97 | 0 | 58.46 |
| `lens_spawn` | dormant | 3.12 | 0.59 | 1.15 | 0.01 | 0.8 | 0.74 | 0 | 5.98 |
| `watch_once` | absent | 3.14 | 0.05 | 1.23 | 0.01 | 0.75 | 0 | 0 | 0 |
| `watch_once` | cold | 3.06 | 0.58 | 0 | 0 | 0 | 0 | 0 | 0 |
| `watch_once` | warm | 2.79 | 0.53 | 0 | 0 | 0 | 0 | 0 | 0 |
| `watch_once` | dormant | 2.9 | 0.63 | 1.07 | 0 | 0.67 | 0 | 0 | 0 |

### Deterministic Process & Workspace Open Counters

| Command | State | CLI Opens | Daemon Opens | Total Opens | Hydrations | Daemon Spawns | Wakes | Worker Spawns | Locks (Contended) | Sign | Verify | Persist | Surviving (D/W) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `status` | absent | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 2 (0) | 0 | 0 | 0 | 0/0 |
| `status` | cold | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 2..4 (0) | 0 | 0 | 0 | 1/0 |
| `status` | warm | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 2 (0) | 0 | 0 | 0 | 1/0 |
| `status` | dormant | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 2 (0) | 0 | 0 | 0 | 1/0 |
| `check` | absent | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 2 (0) | 0 | 1 | 0 | 0/0 |
| `check` | cold | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 2..4 (0..1) | 0 | 1 | 0 | 1/0 |
| `check` | warm | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 2 (0) | 0 | 1 | 0 | 1/0 |
| `check` | dormant | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 2 (0) | 0 | 1 | 0 | 1/0 |
| `land` | absent | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 4 (0) | 1 | 1 | 2 | 0/0 |
| `land` | cold | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 10 (0) | 1 | 1 | 2 | 1/1 |
| `land` | warm | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 10 (0) | 1 | 1 | 2 | 1/1 |
| `land` | dormant | 0 | 1 | 1 | 1 | 0 | 1 | 1 | 10..14 (0) | 1 | 1 | 2 | 1/1 |
| `sync` | absent | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 3 (0) | 0 | 0 | 0 | 0/0 |
| `sync` | cold | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 4 (0) | 0 | 0 | 0 | 1/1 |
| `sync` | warm | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 4 (0) | 0 | 0 | 0 | 1/1 |
| `sync` | dormant | 0 | 1 | 1 | 1 | 0 | 1 | 1 | 6 (0) | 0 | 0 | 0 | 1/1 |
| `lens_spawn` | absent | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 5 (0) | 1 | 0 | 1 | 0/0 |
| `lens_spawn` | cold | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 6 (0) | 1 | 0 | 1 | 1/1 |
| `lens_spawn` | warm | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 6 (0) | 1 | 0 | 1 | 1/1 |
| `lens_spawn` | dormant | 0 | 1 | 1 | 1 | 0 | 1 | 1 | 8 (0) | 1 | 0 | 1 | 1/1 |
| `watch_once` | absent | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 1 (0) | 0 | 0 | 0 | 0/0 |
| `watch_once` | cold | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 (0) | 0 | 0 | 0 | 1/0 |
| `watch_once` | warm | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 (0) | 0 | 0 | 0 | 1/0 |
| `watch_once` | dormant | 0 | 1 | 1 | 1 | 0 | 1 | 0 | 3 (0) | 0 | 0 | 0 | 1/0 |

## Fixture: `rs0` (rev `4b4d4d6630cb`, 400 files)

### Wall Time, Initialization vs Command Work, Memory & Surviving Processes

| Command | State | N | Wall med (ms) | Wall p95 (ms) | Init med (ms) | Work med (ms) | Peak tree (MiB) | CLI / Daemon / Workers (MiB) | Surviving (D/W) | Status |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `status` | absent | 1 | 15615.9 | — | 19.41 | 15565.2 | 170.1 | 67.6 / 0 / 103.4 | 0 / 0 | insufficient |
| `status` | cold | 1 | 14161.9 | — | 18.01 | 14121.9 | 202.1 | 68.79 / 30.12 / 103.2 | 1 / 0 | insufficient |
| `status` | warm | 1 | 13623.0 | — | 31.58 | 13570.6 | 205.6 | 68.11 / 34.09 / 103.4 | 1 / 0 | insufficient |
| `status` | dormant | 1 | 12766.9 | — | 18.78 | 12729.4 | 201.9 | 68.61 / 29.93 / 103.3 | 1 / 0 | insufficient |
| `sync` | absent | 3 | 514.9 | — | 21.78 | 480.1 | 91.74 | 77.56 / 0 / 14.18 | 0 / 0 | insufficient |
| `sync` | cold | 3 | 468.6 | — | 18.83 | 441.2 | 124.1 | 24.03 / 86.47 / 14.15 | 1 / 1 | insufficient |
| `sync` | warm | 3 | 438.7 | — | 18.33 | 411.4 | 130.1 | 24.03 / 91.93 / 14.14 | 1 / 1 | insufficient |
| `sync` | dormant | 3 | 458.2 | — | 22.59 | 426.9 | 125.1 | 24.42 / 86.65 / 14.12 | 1 / 1 | insufficient |
| `lens_spawn` | absent | 1 | 1923.3 | — | 25.24 | 1885.0 | 139.4 | 83.28 / 0 / 56.11 | 0 / 0 | insufficient |
| `lens_spawn` | cold | 1 | 2112.5 | — | 33.68 | 2073.7 | 172.4 | 26.77 / 89.63 / 56.1 | 1 / 1 | insufficient |
| `lens_spawn` | warm | 1 | 2126.4 | — | 23.05 | 2098.5 | 174.6 | 26.78 / 91.65 / 56.17 | 1 / 1 | insufficient |
| `lens_spawn` | dormant | 1 | 1936.5 | — | 25.53 | 1910.2 | 170.8 | 25.19 / 89.52 / 56.12 | 1 / 1 | insufficient |
| `watch_once` | absent | 1 | 93.65 | — | 20.02 | 69.5 | 27.46 | 27.46 / 0 / 0 | 0 / 0 | insufficient |
| `watch_once` | cold | 1 | 101.2 | — | 26.72 | 70.16 | 54.11 | 23.62 / 30.48 / 0 | 1 / 0 | insufficient |
| `watch_once` | warm | 1 | 105.5 | — | 22.48 | 78.51 | 57.71 | 23.55 / 34.16 / 0 | 1 / 0 | insufficient |
| `watch_once` | dormant | 1 | 98.81 | — | 25.61 | 72.87 | 54.67 | 22.94 / 31.73 / 0 | 1 / 0 | insufficient |

### Phase Breakdown (Median ms)

| Command | State | Startup | Discovery | WS Load | Lock Wait | Hydrate | Sign | Verify | Persist | Lens Proj | Lens Mat |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `status` | absent | 12.71 | 3.12 | 3.58 | 0.01 | 3.03 | 0 | 0 | 0 | — | — |
| `status` | cold | 11.83 | 2.91 | 3.27 | 0.26 | 2.78 | 0 | 0 | 0 | — | — |
| `status` | warm | 20.8 | 4.86 | 5.92 | 0.25 | 5.17 | 0 | 0 | 0 | — | — |
| `status` | dormant | 12.12 | 3.18 | 3.48 | 0 | 2.98 | 0 | 0 | 0 | — | — |
| `sync` | absent | 12.48 | 6.16 | 3.35 | 0.01 | 2.85 | 0 | 0 | 0 | 312.8 | 76.68 |
| `sync` | cold | 12.45 | 6.45 | 0 | 0 | 0 | 0 | 0 | 0 | 279.1 | 75.28 |
| `sync` | warm | 11.77 | 6.56 | 0 | 0 | 0 | 0 | 0 | 0 | 260.1 | 70.3 |
| `sync` | dormant | 12.09 | 6.85 | 3.29 | 0 | 2.89 | 0 | 0 | 0 | 270.2 | 72.83 |
| `lens_spawn` | absent | 12.71 | 8.95 | 3.58 | 0.02 | 2.99 | 0.41 | 0 | 5.69 | — | — |
| `lens_spawn` | cold | 19.84 | 13.84 | 0 | 0.04 | 0 | 0.84 | 0 | 5.99 | — | — |
| `lens_spawn` | warm | 13.41 | 9.64 | 0 | 0.04 | 0 | 0.63 | 0 | 6.27 | — | — |
| `lens_spawn` | dormant | 12.63 | 9.2 | 3.42 | 0.02 | 3.12 | 0.5 | 0 | 6.2 | — | — |
| `watch_once` | absent | 12.77 | 3.7 | 3.55 | 0.01 | 3.01 | 0 | 0 | 0 | — | — |
| `watch_once` | cold | 20.43 | 6.29 | 0 | 0 | 0 | 0 | 0 | 0 | — | — |
| `watch_once` | warm | 16.03 | 6.45 | 0 | 0 | 0 | 0 | 0 | 0 | — | — |
| `watch_once` | dormant | 17.09 | 4.9 | 3.32 | 0 | 3 | 0 | 0 | 0 | — | — |

### Deterministic Process & Workspace Open Counters

| Command | State | CLI Opens | Daemon Opens | Total Opens | Hydrations | Daemon Spawns | Wakes | Worker Spawns | Locks (Contended) | Sign | Verify | Persist | Surviving (D/W) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `status` | absent | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 2 (0) | 0 | 0 | 0 | 0/0 |
| `status` | cold | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 58 (0) | 0 | 0 | 0 | 1/0 |
| `status` | warm | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 56 (0) | 0 | 0 | 0 | 1/0 |
| `status` | dormant | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 2 (0) | 0 | 0 | 0 | 1/0 |
| `sync` | absent | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 4 (0) | 0 | 0 | 0 | 0/0 |
| `sync` | cold | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 3 (0) | 0 | 0 | 0 | 1/1 |
| `sync` | warm | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 3 (0) | 0 | 0 | 0 | 1/1 |
| `sync` | dormant | 0 | 1 | 1 | 1 | 0 | 1 | 1 | 6 (0) | 0 | 0 | 0 | 1/1 |
| `lens_spawn` | absent | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 5 (0) | 1 | 0 | 1 | 0/0 |
| `lens_spawn` | cold | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 8 (0) | 1 | 0 | 1 | 1/1 |
| `lens_spawn` | warm | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 8 (0) | 1 | 0 | 1 | 1/1 |
| `lens_spawn` | dormant | 0 | 1 | 1 | 1 | 0 | 1 | 1 | 10 (0) | 1 | 0 | 1 | 1/1 |
| `watch_once` | absent | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 1 (0) | 0 | 0 | 0 | 0/0 |
| `watch_once` | cold | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 (0) | 0 | 0 | 0 | 1/0 |
| `watch_once` | warm | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 (0) | 0 | 0 | 0 | 1/0 |
| `watch_once` | dormant | 0 | 1 | 1 | 1 | 0 | 1 | 0 | 3 (0) | 0 | 0 | 0 | 1/0 |

## Fixture: `rust_verify` (pinned `fb50b4b8e9cb`, 32 files)

### Wall Time, Initialization vs Command Work, Memory & Surviving Processes

| Command | State | N | Wall med (ms) | Wall p95 (ms) | Init med (ms) | Work med (ms) | Peak tree (MiB) | CLI / Daemon / Workers (MiB) | Surviving (D/W) | Status |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `check` | absent | 1 | 327.9 | — | 10.64 | 308.1 | 177.6 | 82.52 / 0 / 104.3 | 0 / 0 | insufficient |
| `check` | cold | 1 | 315.8 | — | 11.22 | 295.6 | 255.6 | 84.68 / 63.23 / 116.7 | 1 / 0 | insufficient |
| `check` | warm | 1 | 318.4 | — | 11 | 299.1 | 275.3 | 84.17 / 67.41 / 133.0 | 1 / 0 | insufficient |
| `check` | dormant | 1 | 319.1 | — | 11.31 | 299.6 | 254.2 | 85.23 / 64.6 / 114.3 | 1 / 0 | insufficient |
| `land` | absent | 1 | 359.5 | — | 11.33 | 341.0 | 206.9 | 82.94 / 0 / 132.5 | 0 / 0 | insufficient |
| `land` | cold | 1 | 345.9 | — | 7.13 | 333.2 | 256.1 | 56.72 / 92.11 / 116.4 | 1 / 1 | insufficient |
| `land` | warm | 1 | 363.6 | — | 7.34 | 351.0 | 285.1 | 56.31 / 94.54 / 134.2 | 1 / 1 | insufficient |
| `land` | dormant | 1 | 324.5 | — | 10.94 | 307.9 | 247.6 | 56.15 / 94.24 / 106.8 | 1 / 1 | insufficient |

### Phase Breakdown (Median ms)

| Command | State | Startup | Discovery | WS Load | Lock Wait | Hydrate | Sign | Verify | Persist | Lens Proj | Lens Mat |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `check` | absent | 6.24 | 0.46 | 3.94 | 0.01 | 2.15 | 0 | 158.6 | 0 | 0 | 0 |
| `check` | cold | 6.29 | 1.18 | 3.75 | 0 | 2.11 | 0 | 155.9 | 0 | 0 | 0 |
| `check` | warm | 5.89 | 1.16 | 3.95 | 0 | 2.31 | 0 | 146.5 | 0 | 0 | 0 |
| `check` | dormant | 6.3 | 1.19 | 3.82 | 0.01 | 2.16 | 0 | 158.5 | 0 | 0 | 0 |
| `land` | absent | 6.73 | 0.43 | 4.17 | 0.01 | 2.5 | 6.17 | 156.4 | 12.92 | 7.06 | 7.2 |
| `land` | cold | 5.97 | 1.16 | 0 | 0 | 0 | 3.26 | 146.4 | 11.52 | 7.74 | 6.69 |
| `land` | warm | 6.18 | 1.16 | 0 | 0.02 | 0 | 2.19 | 159.1 | 11.88 | 6.62 | 6.45 |
| `land` | dormant | 5.38 | 1.11 | 3.52 | 0.01 | 2.24 | 1.52 | 133.5 | 10.79 | 6.3 | 6.33 |

### Deterministic Process & Workspace Open Counters

| Command | State | CLI Opens | Daemon Opens | Total Opens | Hydrations | Daemon Spawns | Wakes | Worker Spawns | Locks (Contended) | Sign | Verify | Persist | Surviving (D/W) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `check` | absent | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 2 (0) | 0 | 1 | 0 | 0/0 |
| `check` | cold | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 2 (0) | 0 | 1 | 0 | 1/0 |
| `check` | warm | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 2 (0) | 0 | 1 | 0 | 1/0 |
| `check` | dormant | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 2 (0) | 0 | 1 | 0 | 1/0 |
| `land` | absent | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 5 (0) | 1 | 1 | 2 | 0/0 |
| `land` | cold | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 8 (0) | 1 | 1 | 2 | 1/1 |
| `land` | warm | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 8 (0) | 1 | 1 | 2 | 1/1 |
| `land` | dormant | 0 | 1 | 1 | 1 | 0 | 1 | 1 | 11 (0) | 1 | 1 | 2 | 1/1 |

## Fixture: `ts_verify` (pinned `5cb9fef61e40`, 32 files)

### Wall Time, Initialization vs Command Work, Memory & Surviving Processes

| Command | State | N | Wall med (ms) | Wall p95 (ms) | Init med (ms) | Work med (ms) | Peak tree (MiB) | CLI / Daemon / Workers (MiB) | Surviving (D/W) | Status |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `check` | absent | 1 | 707.9 | — | 9.74 | 689.3 | 247.1 | 79.86 / 0 / 168.5 | 0 / 0 | insufficient |
| `check` | cold | 1 | 707.2 | — | 10.37 | 689.1 | 314.0 | 82.37 / 63.88 / 169.3 | 1 / 0 | insufficient |
| `check` | warm | 1 | 704.7 | — | 10.36 | 685.5 | 317.6 | 82.04 / 67.15 / 170.1 | 1 / 0 | insufficient |
| `check` | dormant | 1 | 724.2 | — | 10.25 | 703.9 | 326.2 | 82.22 / 64.79 / 181.0 | 1 / 0 | insufficient |
| `land` | absent | 1 | 727.4 | — | 9.85 | 709.4 | 255.2 | 81.19 / 0 / 174.0 | 0 / 0 | insufficient |
| `land` | cold | 1 | 774.3 | — | 6.55 | 762.5 | 314.2 | 57.07 / 93.69 / 168.7 | 1 / 1 | insufficient |
| `land` | warm | 1 | 738.2 | — | 6.32 | 726.4 | 316.8 | 55.87 / 96.67 / 169.6 | 1 / 1 | insufficient |
| `land` | dormant | 1 | 788.2 | — | 11.76 | 771.2 | 320.3 | 56.25 / 95.31 / 173.5 | 1 / 1 | insufficient |

### Phase Breakdown (Median ms)

| Command | State | Startup | Discovery | WS Load | Lock Wait | Hydrate | Sign | Verify | Persist | Lens Proj | Lens Mat |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `check` | absent | 5.47 | 0.43 | 3.84 | 0 | 2.31 | 0 | 567.9 | 0 | 0 | 0 |
| `check` | cold | 5.5 | 1.18 | 3.69 | 0 | 2.22 | 0 | 567.9 | 0 | 0 | 0 |
| `check` | warm | 5.35 | 1.11 | 3.9 | 0.01 | 2.07 | 0 | 564.1 | 0 | 0 | 0 |
| `check` | dormant | 5.56 | 1.21 | 3.48 | 0 | 1.98 | 0 | 582.9 | 0 | 0 | 0 |
| `land` | absent | 5.53 | 0.43 | 3.89 | 0 | 2.39 | 1.94 | 556.2 | 10.83 | 6.18 | 5.89 |
| `land` | cold | 5.5 | 1.05 | 0 | 0 | 0 | 2.72 | 590.5 | 10.97 | 7.31 | 5.93 |
| `land` | warm | 5.3 | 1.02 | 0 | 0 | 0 | 2.06 | 558.8 | 17.18 | 6.75 | 5.82 |
| `land` | dormant | 5.97 | 1.48 | 3.2 | 0.01 | 1.76 | 1.27 | 598.5 | 11.87 | 6.27 | 6.17 |

### Deterministic Process & Workspace Open Counters

| Command | State | CLI Opens | Daemon Opens | Total Opens | Hydrations | Daemon Spawns | Wakes | Worker Spawns | Locks (Contended) | Sign | Verify | Persist | Surviving (D/W) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `check` | absent | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 2 (0) | 0 | 1 | 0 | 0/0 |
| `check` | cold | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 2 (0) | 0 | 1 | 0 | 1/0 |
| `check` | warm | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 2 (0) | 0 | 1 | 0 | 1/0 |
| `check` | dormant | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 2 (0) | 0 | 1 | 0 | 1/0 |
| `land` | absent | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 5 (0) | 1 | 1 | 2 | 0/0 |
| `land` | cold | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 8 (0) | 1 | 1 | 2 | 1/1 |
| `land` | warm | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 8 (0) | 1 | 1 | 2 | 1/1 |
| `land` | dormant | 0 | 1 | 1 | 1 | 0 | 1 | 1 | 11 (0) | 1 | 1 | 2 | 1/1 |

## Coverage & Gaps

- **Missing command/state pairs:** rs0/check/absent, rs0/check/cold, rs0/check/warm, rs0/check/dormant, rs0/land/absent, rs0/land/cold, rs0/land/warm, rs0/land/dormant, rust_verify/status/absent, rust_verify/status/cold, rust_verify/status/warm, rust_verify/status/dormant, rust_verify/sync/absent, rust_verify/sync/cold, rust_verify/sync/warm, rust_verify/sync/dormant, rust_verify/lens_spawn/absent, rust_verify/lens_spawn/cold, rust_verify/lens_spawn/warm, rust_verify/lens_spawn/dormant, rust_verify/watch_once/absent, rust_verify/watch_once/cold, rust_verify/watch_once/warm, rust_verify/watch_once/dormant, ts_verify/status/absent, ts_verify/status/cold, ts_verify/status/warm, ts_verify/status/dormant, ts_verify/sync/absent, ts_verify/sync/cold, ts_verify/sync/warm, ts_verify/sync/dormant, ts_verify/lens_spawn/absent, ts_verify/lens_spawn/cold, ts_verify/lens_spawn/warm, ts_verify/lens_spawn/dormant, ts_verify/watch_once/absent, ts_verify/watch_once/cold, ts_verify/watch_once/warm, ts_verify/watch_once/dormant
- Timing is not comparable run to run on this shared host (load average ~10/16 during this run). Wall times here are 2-8x higher than in STANDALONE-4683ade.md for several small-fixture pairs (for example land/absent 1385 ms vs 182 ms). That difference cannot be attributed to code without an A/B run on a quiet host. Deterministic counters are unaffected by load.
- Historical data vs targeted #487 validation: small (all 24 pairs) and rs0 status/lens_spawn/watch_once are historical release rows from c278d44 (N=5/N=1); rs0 sync is historical from #486 (N=3, release); rust_verify and ts_verify check/land are targeted #487 validation rows (N=1, debug binary with rustc 1.101.0 and tsc 5.9.3) demonstrating exit 0 and verify.run=1 in both check and land. Debug and release timings are not comparable; deterministic counters are unaffected.
- Partial 400-file external slices (rs0/ts0) after #493 and the #487 ext4 clone_workspace_isolated fix: standalone check and land produce zero structural conflicts, reach verify.run (verify_ops=1), and fail closed with exit 3 (E_VERIFICATION_FAILED) because the partial slices lack external crate/npm dependencies and declare no .env contracts for existing env::var/process.env reads (ket:env-contracts). Correctness gates remain fail-closed; rust_verify and ts_verify cover passing verify.run measurement without weakening gates. status/sync/lens_spawn/watch_once were intentionally not run on rust_verify/ts_verify (targeted validation only; no broad benchmark pass).
- rs0 sync was re-measured for #486 (N=3, ext4 /var/tmp, load ~4.0-4.7/16) with lens.project and lens.materialize spans: median wall time dropped from 23.5-29.6 s (c278d44) / 4.55-29.18 s (3bb436f before-fix) to 438.7-514.9 ms (Lens Proj 260.1-312.8 ms, Lens Mat 70.3-76.7 ms), and worker peak RSS dropped from ~56.2 MiB to ~14.2 MiB. Non-sync rs0 rows (status, lens_spawn, watch_once) were not re-measured here and show — for Lens Proj / Lens Mat.
- Full pinned rust-lang/rust (260,548 nodes) not measured: the shared host had under 50 GB free disk (14 GB at one point during this run).
- Daemon-backed land, sync, lens_spawn and watch_once now open no workspace in the CLI (#400/#449). The dormant states wake the daemon exactly once and reopen the workspace there.
