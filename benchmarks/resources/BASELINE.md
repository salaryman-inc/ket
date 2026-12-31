# Ket v1 · locked

c65e874 · M4 Max 64 GiB macOS arm64 · warm filesystem. Historical point estimates only. Latency entries are single observations or previously reported medians, never p95 evidence. Peak RSS sampled during standalone CLI ingest. Idle RSS is fresh server main only, a lower bound. Derived bytes count graph, search and witness.

| Workload | Metric | Unit | N | Median or max | p95 or max | Target / ceiling | Result |
|---|---|---|---:|---:|---:|---:|---|
| rust | fresh_rust | ms | 1 | 6473.9 | — | 5000 / 8000 | insufficient |
| rust | reopen | ms | 1 | 65.2 | — | 100 / 250 | insufficient |
| rust | search | ms | 1 | 0.2783 | — | 0.5 / 1 | insufficient |
| rust | filtered | ms | 1 | 0.1888 | — | 0.5 / 2 | insufficient |
| rust | source | ms | 1 | 0.2002 | — | 0.5 / 1 | insufficient |
| rust | first_context | ms | 1 | 4.5667 | — | 25 / 100 | insufficient |
| rust | asset_context | ms | 1 | 196 | — | 2 / 5 | insufficient |
| rust | wake | ms | 1 | 61 | — | 150 / 300 | insufficient |
| rust | peak_rust | MiB | 1 | 2177.9 | 2177.9 | — / 6144 | within budget |
| rust | idle15 | MiB | 1 | 1803.2 | 1803.2 | 64 / 128 | ceiling exceeded |
| rust | disk_rust | MB | 1 | 275.85 | 275.85 | 200 / 225 | ceiling exceeded |
| rust | derived | B/node | 1 | 583.77 | 583.77 | 400 / 600 | target missed |
| kibana | fresh_kibana | ms | 1 | 9333.9 | — | 8000 / 12000 | insufficient |
| kibana | reopen | ms | 1 | 178.9 | — | 100 / 250 | insufficient |
| kibana | search | ms | 1 | 0.2563 | — | 0.5 / 1 | insufficient |
| kibana | filtered | ms | 1 | 8.1139 | — | 0.5 / 2 | insufficient |
| kibana | source | ms | 1 | 0.2112 | — | 0.5 / 1 | insufficient |
| kibana | first_context | ms | 1 | 64.243 | — | 25 / 100 | insufficient |
| kibana | asset_context | ms | 1 | 771 | — | 2 / 5 | insufficient |
| kibana | wake | ms | 1 | 159 | — | 150 / 300 | insufficient |
| kibana | peak_kibana | MiB | 1 | 2729.5 | 2729.5 | — / 6144 | within budget |
| kibana | idle15 | MiB | 1 | 5233.1 | 5233.1 | 64 / 128 | ceiling exceeded |
| kibana | disk_kibana | MB | 1 | 1061.7 | 1061.7 | 850 / 950 | ceiling exceeded |
| kibana | derived | B/node | 1 | 891.29 | 891.29 | 400 / 600 | ceiling exceeded |
| rust samples | ingest400 | ms | 1 | 415 | — | 300 / 500 | insufficient |
| rust samples | export400 | ms | 1 | 573 | — | 400 / 750 | insufficient |
| ts samples | ingest400 | ms | 1 | 371 | — | 300 / 500 | insufficient |
| ts samples | export400 | ms | 1 | 605 | — | 400 / 750 | insufficient |
| rs-single | signed | B/patch | 1 | 5081.5 | 5081.5 | 5120 / 6144 | within budget |
| rs-single | unsigned_payload | B/patch | 1 | 454.48 | 454.48 | 512 / 1024 | within budget |
| ts-single | signed | B/patch | 1 | 5081.2 | 5081.2 | 5120 / 6144 | within budget |
| ts-single | unsigned_payload | B/patch | 1 | 454.18 | 454.18 | 512 / 1024 | within budget |

Unmeasured across all workloads — active_large, active_million, active_small, additional_agent, authoritative_git, inactive, listener, peak_million, projection, temporary_final, verification

## Capacity planning · 1000 dormant repositories

Large active workspaces and dedicated dormant listeners at target, one Kibana-sized store per repository.
RAM rate 0 and disk rate 0 per GiB per period. Zero rates omit costs.

| Active | Active GiB | Listener GiB saved by full exit | Disk GiB | Cost with listeners | Cost after exit |
|---:|---:|---:|---:|---:|---:|
| 5 | 0.625 | 15.625 | 795.58 | 0.00 | 0.00 |
| 10 | 1.250 | 15.625 | 799.54 | 0.00 | 0.00 |
| 25 | 3.125 | 15.625 | 811.41 | 0.00 | 0.00 |
| 100 | 12.500 | 15.625 | 870.79 | 0.00 | 0.00 |
