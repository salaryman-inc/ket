# Trace images and routes offline

Install either or both of `ket-lang-container` and `ket-lang-kubernetes` beside `ket` or `ket-server` from the same [verified release](signed-releases.md). Windows binaries use the `.exe` suffix. Release builds verify each SHA-512 digest against the embedded distribution pins before running the sandboxed `ket.plugin/v2` worker. Repository assignments cannot select these binaries. Development builds trust adjacent executables, so keep them outside the scan input.

From a trusted Ket source tree with the locked crates cached, build a minimal release on Unix. Omit either package and its loop entry to install one worker.

```sh
cargo build --offline --locked --release -p ket-lang-container -p ket-lang-kubernetes
export KET_BUNDLED_LANGUAGE_DIGESTS=$(
  for id in container kubernetes; do
    printf '%s=%s\n' "$id" "$(shasum -a 512 "target/release/ket-lang-$id" | cut -d ' ' -f1)"
  done
)
cargo build --offline --locked --release -p ket-cli
target/release/ket scan plugins/languages/container/fixtures/trace
```

## Follow the fixture

The [fixture](../plugins/languages/container/fixtures/trace) deliberately yields a partial report. Collect every page's puts by ID. Each relationship points from `source` to `target`. The declarations explain why the artifact may reach a route.

| Source | Relationship | Target and evidence |
| --- | --- | --- |
| Stage build | copy_from | Stage runtime copies from build. The build base is an unresolved ARG. |
| alpine:3 | base_image | The runtime FROM names this mutable image. A previous stage instead gives base_stage. |
| Stage runtime | build_target | Compose service api chooses that Dockerfile target. |
| Compose service api | compose_image | Its image field names registry.invalid/api:edge. |
| registry.invalid/api:edge | workload_image | The blue Deployment's container uses that exact reference. |
| Deployment api | selected_by | Both its pod template and Pod canary match every label in the blue Service selector. Both edges remain with ambiguous_selector. |
| Service api | ingress_backend | The blue Ingress public names api on port 80. The green Service of the same name is outside this namespace. |

Compose `depends_on`, `uses_network` and `uses_volume` point to file-local services, networks and named volumes. Workload `references` point to namespaced configuration, Secret, claim and service account nodes. A missing declaration keeps its name with an empty file and an unknown reason. Ports include named targets. Inspect the source before inferring connectivity.

Image nodes have no file. Both workers use the same ID for identical reference text. A tag or implicit latest without a digest gets `mutable: true`. No registry resolves aliases or tags. Change just the 64 hex digits on canary in rendered.yaml and rescan. The old image and edge disappear and replacements point to the same Pod. For enrolled history use `ket inventory --at F0` followed by `ket inventory --from F0 --base-pin "$PIN" --at F1` with the first page's pin. Inventory withholds worker evidence in restricted views.

## Coverage and limits

* Inputs remain lossless assets. Derived `deployment` rows identify file, zero-based YAML document, kind, namespace and name. Moving a declaration between files or documents changes its ID. Dockerfile instruction positions count logical lines after joining backslash continuations. Scan reports separate worker digests by format. Missing workers give `worker_unavailable` in scan or a handler-specific `_unavailable` gap in inventory. Unsupported or ambiguous declarations yield `_unresolved`. Each worker receives up to 8 MiB of snapshot text. Kubernetes analysis limits resource collection to 2,048 and stops starting new resources at 20,000 rows.
* Dockerfile, Dockerfile.* and *.dockerfile support FROM, AS and COPY --from with literal names or stage indices. Compose reads one YAML document per compose.* or docker-compose.* file ending in .yaml or .yml. Local build context and dockerfile paths resolve inside the snapshot. The last stage is the default. No build, shell, interpolation, heredoc evaluation, override merging, remote context or registry access occurs. Image digests support SHA-256.
* Kubernetes reads .yaml and .yml with top-level apiVersion or kind lines. Use standalone `---` separators. Supported resources include core v1 Pods, Services, ConfigMaps, Secrets, ServiceAccounts and PersistentVolumeClaims, apps/v1 Deployments, StatefulSets, DaemonSets and ReplicaSets, batch/v1 Jobs and CronJobs, and networking.k8s.io/v1 Ingress. Omitted namespaces use default. Pod and init containers, direct volume sources, env references and image pull Secret names are supported. No cluster, endpoints, live deployment state, custom resource expansion or network reachability is inferred.
* Chart.yaml and values.yaml (also .yml) connect to YAML files under templates/ via `chart_template` and `values_source`. These identify candidate inputs only. Template expressions stay unknown, including `helm_value` for .Values. Supply already rendered manifests outside templates/ with a leading `# Source: chart/templates/api.yaml` comment. Matching path suffixes give template-to-resource `rendered_from` edges. This is supplied provenance, without verification of value overrides. No Helm code or hooks run.
* The report excludes raw bodies, Secret and ConfigMap data, environment literals, build argument values, registry userinfo and parser diagnostics. No secret lookup occurs. Identifiers, image paths, ports and source file paths are visible. Review them before sharing. Recovered assets retain their original sensitive contents.
