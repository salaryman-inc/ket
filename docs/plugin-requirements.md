# Repository plugin protocol v1

## Read and propose

Use the same authorized graph, patch and event interfaces as for other tracked files. A client first verifies the selected Frontier or materializes a Track's patch IDs. Read the single inline Asset with file path `ket.plugins` in module `__assets__`. The file must be smaller than 1 MiB. Missing means legacy behavior. Server replay verifies the graph without installing plugins. Keep repository access controls on the graph, audit entries and event stream. Never infer permission to fetch executable bytes from visibility of a path.

The JSON below illustrates a declaration. Replace the example fingerprint, digest and signature with values from a trusted source. The signed package format and publisher payload are defined in [Publishing](plugins.md#publishing).

```json
{
  "schemaVersion": 1,
  "manifest": {
    "toy": {
      "publisher": "<SHA-512 of the source public key string>",
      "source": "team",
      "version": "1.2.3",
      "protocol": "ket.plugin/v2",
      "semanticSchema": 1,
      "storageVersion": 1,
      "operations": {
        "edit": ["language"],
        "project": ["language"],
        "verify": ["language"],
        "view": ["language"]
      },
      "dependencies": {"verify": []},
      "optional": ["view"]
    }
  },
  "opaque": ["fixtures/literal.toy"],
  "lock": {
    "packages": {
      "toy": {
        "source": "team",
        "release": {
          "package": {
            "id": "toy", "version": "1.2.3", "protocol": "ket.plugin/v2",
            "semanticSchema": 1, "storageVersion": 1,
            "capabilities": ["language"], "extensions": [".toy"],
            "mediaTypes": [], "signatures": [],
            "platforms": {"any": {"file": "toy.py", "sha512": "<SHA-512>"}}
          },
          "signature": "<base64>"
        }
      }
    }
  }
}
```

Rust clients use `ket_daemon::plugins::Contract::{read, changed, propose, plan, resolve}`, `track_graph` and `registry_for`. To propose, write the complete candidate file to a lens and submit its normal AddNode or MutateBody patch against the observed base for review. Do not activate a draft. To observe changes, subscribe to the authenticated repository event stream, refresh the authorized graph after advances or reconnect, and call `changed` with the previous digest. CLI clients use `ket plugin show --since DIGEST`. An unchanged response is empty. Otherwise the response has `digest` and `contract` (null on deletion). Treat the digest as an opaque cursor. It hashes the compact Serde encoding with sorted map keys and sets. Scope cursors to repository and selected Track.

## Resolve

The manifest and lock have identical package keys. Source, implementation version, protocol, semantic schema and storage format must match. Associations are the signed extensions, media types and magic prefixes. Language declarations require edit, project and verify. A rule maps an operation to a subset of signed capabilities. Dependencies map an operation to package IDs, including helpers for cross-file verification. Follow the transitive closure once per ID. Only view may be optional. See [resource plugins](resource-plugins.md) for optional views, signed resource handlers and host-decodable storage. Selection never converts stored nodes.

Use assigned node language for tracked code. Preserve tracked Assets and structured resources. For new paths apply opaque overrides first, then registered extensions and unambiguous signed content hints. Unclaimed eligible UTF-8 uses the bounded text strategy. A readable text diff cannot satisfy semantic checks. Prefix filters narrow the initial set, never its dependencies. Runners resolve verify on the candidate graph just as standalone clients do. For each required release select OS-ARCH, falling back to any. Verify the publisher and artifact before use. Caches are keyed by ID and digest. A warm operation never needs to refresh the registry index.

## Local policy and mirror

Only an independently registered source supplies the verifying key and endpoint. Source registration records the capabilities in that signed catalog. Re-register after independently reviewing additional grants. The repository cannot supply local endpoints, tokens or trust roots. Current local and organization policies both apply, even to old Tracks and cached packages. Set `KET_ORG_PLUGIN_POLICY` to an absolute administrator-controlled file. Local policy lives in `$KET_HOME/plugins/policy.json`. Both use the following optional fields.

```json
{"publishers":["<public key fingerprint>"],"capabilities":["language"],"revoked":["toy@1.0.0","<artifact SHA-512>"]}
```

Omitted allowlists impose no further restriction. Empty allowlists deny all. Either policy may veto. Never distribute policy files with a repository. An unavailable configured organization policy fails closed.

A repository policy manager with a writable policy-management token and unrestricted reads may retain redistributable artifacts using HTTP PUT to `/v1/repos/ORG/REPO/plugins/SHA512`, with raw bytes and header `Ket-Redistribution: permitted`. The server verifies the digest, charges quota and keeps these objects live across GC. GET requires authenticated unrestricted repository reads. There is no anonymous index or artifact event feed. Keep the signed metadata in the reviewed graph. On clients configure `$KET_HOME/plugins/mirrors.json` as a map from source name to the HTTPS URL ending in `/plugins` or a local digest directory. Use `KET_PLUGIN_TOKEN_mirror_team` for the mirror of source team. The primary token stays separate. Retrieval tries the original registry first. On transport failure it requests the digest from the mirror. A bad digest fails closed. No mirror can override publisher verification or revocation.
