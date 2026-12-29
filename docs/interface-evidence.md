# Offline interface evidence

[Inventory](dependency-inventory.md) and [scan](offline-scan.md) emit derived
`interface` rows from visible code bodies. A consumer can join `source` to an
entity for the file and symbol. The half-open `span` counts UTF-8 bytes from the
start of that entity's stored body through the call opener or GraphQL tag.
An `i-` ID hashes the source ID and start offset. Moving a call can change its
ID. Repeated calls and equal paths on different origins remain separate.

For example, `fetch("https://a.test/orders?token=...")` has service
`https://a.test`, method `GET` and resource `/orders`. A second fetch on
`https://b.test/orders` has a different service even when a local OpenAPI
contract also describes `GET /orders`.

## Recognized forms

| Protocol | Examples | Fields |
| --- | --- | --- |
| HTTP | `fetch("/items", {method:"POST"})`, `requests.get(url)`, `app.get("/items/:id", handler)` | `call` or `provide`, uppercase verb, normalized route with `{param}` placeholders and optional HTTP(S) origin |
| GraphQL | `gql` tagged template or `graphql("query List { items { id } }")` | `call`, named query, mutation or subscription as resource, operation kind as method and first simple root field as `rootField` |
| SQL | `db.query("SELECT id FROM items")`, `conn.execute("UPDATE items SET ...")` | `read` for SELECT, `write` for INSERT INTO, UPDATE and DELETE FROM, verb and first table |
| gRPC | `grpc.unary("/shop.Cart/Add", request)`, `channel.unary_unary("/shop.Cart/Add")` | `call`, full RPC path, service and method |
| Message | `bus.publish("orders", data)`, `bus.subscribe("orders", handler)` | `publish` or `subscribe` and topic |
| Storage | `getObject("bucket", key)`, `putObject({Bucket:"bucket", Key:key})`, `get_object(Bucket="bucket", Key=key)` | `read` or `write` and bucket. Camel case and snake case support both directions |

HTTP client receivers include axios, client, Client, api, http, requests and
httpx. Provider receivers include app, router, Router and server. Supported
verbs are GET, POST, PUT, PATCH, DELETE, HEAD and OPTIONS. Fetch defaults to GET
and recognizes a literal method as the first option. A direct
`process.env.SERVICE_URL` or a template starting with that interpolation can
retain the identifier as `config`. Discovery never reads its value.

## Resolution and limits

Relative HTTP calls can match handler entities and existing HTTP contract
edges. SQL and GraphQL observations use matching local contract edges. The
sorted `candidates` list retains all such entity IDs. One match gives `local`,
multiple matches give `ambiguous`, and handlers without a match are
`provided`. Other observations remain `unresolved`, including absolute HTTP
destinations. An indexer can compare rows across trees. The `unresolved`
array identifies missing resources, unknown HTTP methods and uncertain
targets. No observation changes replay, verification, assumptions or merge
decisions. Discovery makes no runtime connections.

The recognizer is lexical and inspects up to 4096 bytes after each opener.
Names can coincide with unrelated APIs. Escaped strings, nested expressions,
later options, aliases, generated stubs, complex queries, standalone assets
and other SDK conventions can be missed or misclassified. Only simple
identifiers and route labels should carry public metadata. URL userinfo,
query strings, fragments, object keys, request bodies, SQL values and message
payloads are excluded. Arbitrary secrets placed in public names or path
segments may be indistinguishable from labels. The inventory withholds all
interface rows whenever the restricted gap applies.
