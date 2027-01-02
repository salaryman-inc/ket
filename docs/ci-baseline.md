# CI baseline for [#596](https://github.com/salaryman-inc/ket/issues/596)

CI runs 689–787 covered 28 PRs and 27 main pushes on January 1–2, 2027.
Of 99 completed runs, 43 were cancelled and 18 failed. The comparison below
uses the 30 successful first attempts. It excludes eight successful reruns
because retries can run only one job. The docs reference comes from
[run 469](https://github.com/salaryman-inc/ket/actions/runs/52922130544).

## How much a green run costs

Medians in minutes. Wall time runs from the earliest job start to the last
job completion. Runner minutes sum job durations without billing multipliers.
Setup, compilation and tests are independent medians and omit artifact and
cleanup time. Categories describe the sample before rollout. They do not
authorize skips.

| Change | Runs | Wall | Runner | Setup | Compile | Tests |
|---|---:|---:|---:|---:|---:|---:|
| Docs reference | 1 | 0.55 | 0.38 | 0.18 | 0 | 0 |
| Single application crate | 2 | 34.77 | 57.17 | 5.12 | 30.45 | 20.69 |
| Multiple application crates | 7 | 32.77 | 53.17 | 3.92 | 28.07 | 20.53 |
| Core, language, crypto, spec, packaging or CI inputs | 14 | 34.70 | 56.17 | 3.82 | 30.47 | 21.17 |
| Push to main | 7 | 29.75 | 49.07 | 3.73 | 27.56 | 16.62 |

Across 23 PRs the median was 34.32 minutes wall time and 55.97 runner
minutes. With just two localized observations, repeat the comparison on
equivalent workloads and cache states before claiming the 50% wall time
and 60% runner minute targets.

## Where the time goes

Median seconds per job across the same 30 runs. Use the Actions workflow
runs API for CI, each run's first-attempt jobs and their step timestamps.
For mixed build/test steps split out Cargo's finished durations and nextest's
summary times from the logs. Attribute remaining step time to the surrounding
setup, tests or artifact handling. Phase attribution is approximate.

| Job | Total | Setup | Compile | Tests | Exact / partial Cargo cache hits |
|---|---:|---:|---:|---:|---:|
| Security audit | 7.5 | 3 | 0 | 1 | No cache |
| Linux | 1614 | 61.5 | 692.9 | 838.6 | 25 / 5 |
| macOS | 545 | 35.5 | 379.9 | 104.8 | 28 / 2 |
| Windows | 762.5 | 100 | 445.4 | 202.8 | 28 / 2 |
| Offline bundle on Linux | 362.5 | 28 | 253 | 73 | No cache |

The bundle job follows all three native jobs. Reusing the Linux test
executable from the same run removes the 253-second median cold build.
The actual net saving depends on executable transfer time. Signing and
offline checks run again on the combined artifacts.

## Tuning decisions

* All 90 native jobs restored dependencies. A new compiler cache would add
  transfer time and compete with roughly 10 GB of existing caches. Keep
  dependency restores and restrict saves to main pending a controlled trial.
* Six of 18 failed runs stopped in Clippy after building native workers.
  Move Clippy before those builds. This helps early failures and retains the
  full test inventory for shadow comparisons.
* Eight recent successful runs showed Linux test time concentrated in the
  CLI and daemon. Compiling independently on extra shards would duplicate
  several minutes of work. Defer splitting until a build-once archive and
  duration-balanced schedule demonstrate a net improvement on hosted runners.
  Use timing history only for measurement and scheduling.

See [CI reliability](ci-reliability.md) for the rollout gates and replay results.
