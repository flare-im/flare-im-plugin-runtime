# Echo plugin: shared runtime reference

The example serves `PluginRuntime` and `ExtensionPlugin` on one listener. It accepts app configuration through authenticated platform-worker assertions and accepts business calls only with dedicated Core plugin tickets. It does not load Cell or platform private keys and needs no endpoint self-registration.

```sh
cargo run --manifest-path flare-im-plugin-host/Cargo.toml --example echo_plugin
```

Provision a publisher-signed Manifest with `example.echo.say` and `example.echo.upper`, gRPC runtime and artifact digest. Configuration is an empty object. Register the same signed release and shared deployment through the existing platform API; apply, approve, configure and enable per app. See the [plugin platform design](../../../flare-im-engineering/designs/plugin-platform.md).

The example reads its configuration tree, product `echo` with prefix `FLARE_PLUGIN_ECHO`. Use files under `FLARE_PLUGIN_ECHO_CONFIG` or `FLARE_PLUGIN_ECHO__<PATH>` override variables. `--check-config` lists what is missing, and `--print-config` shows where each value came from. Secrets stay in their own variables and are read by reference; the documented names below are the default references.

| Key (override variable) | Meaning |
|---|---|
| `services.echo.listen` (`FLARE_PLUGIN_ECHO__SERVICES__ECHO__LISTEN`) | Optional bind address; defaults to `127.0.0.1:7901` |
| `product.manifest_path` (`FLARE_PLUGIN_ECHO__PRODUCT__MANIFEST_PATH`) | Original publisher-signed release Manifest file |
| `product.manifest_signature` (secret, default `env:FLARE_PLUGIN_MANIFEST_SIGNATURE`) | Detached Ed25519 signature, Base64 |
| `product.publisher.key_id` (`FLARE_PLUGIN_ECHO__PRODUCT__PUBLISHER__KEY_ID`) | Pinned publisher key ID |
| `product.publisher.id` (`FLARE_PLUGIN_ECHO__PRODUCT__PUBLISHER__ID`) | Pinned publisher identity |
| `product.publisher.public_key` (secret, default `env:FLARE_PLUGIN_PUBLISHER_PUBLIC_KEY`) | Base64 raw 32-byte public key |
| `product.deployment_id` (`FLARE_PLUGIN_ECHO__PRODUCT__DEPLOYMENT_ID`) | Operator-registered immutable deployment identity |
| `product.grpc_authority` (`FLARE_PLUGIN_ECHO__PRODUCT__GRPC_AUTHORITY`) | Operator-registered shared service URL |
| `product.tls` | For HTTPS deployments, set `certificate_file` and `ca_certificate_file` to absolute PEM paths and `private_key` to an absolute `file:` reference. The CA is the pool trust root for peer workload calls. |
| `product.allow_insecure_local` | For local development, set to `true` and use an HTTP authority and listener on a loopback IP. |
| `product.call_public_keys` (secret, default `env:FLARE_PLUGIN_CALL_PUBLIC_KEYS`) | JSON array of `{key_id, public_key_base64}`; Core's invocation keys, which also verify the system ticket of `PluginRuntimeService.ApplyApp` |
| `product.state_database_url` (secret, default `env:FLARE_PLUGIN_RUNTIME_DATABASE_URL`) | PostgreSQL state store shared by replicas of this deployment; distinct least-privilege role |
| `product.runtime_credential.key_id` (`FLARE_PLUGIN_ECHO__PRODUCT__RUNTIME_CREDENTIAL__KEY_ID`) | Optional, with the next one: key id of this deployment's runtime credential key |
| `product.runtime_credential.signing_key` (secret reference, e.g. `file:/etc/flare/runtime_signing_key`) | Base64 raw 32-byte Ed25519 seed for host writes with no call in flight; the plugin runner makes a fresh one per start and reports its public key to Core, which accepts it for this deployment only |

Provision `initial/runtime.sql` explicitly with a schema owner, then apply `initial/grants.sql` with psql `-v runtime_role=<unique-plugin-role>`. The runtime process never performs DDL. Do not share a state-store role/schema with an unrelated plugin. Replicas must use the same authoritative database; asynchronous read replicas are unsuitable for authorization.

`verify_user_call(...).await` returns verified app/user/request identity, grant revision, and a configuration snapshot for the admitted call. Business code still validates payloads, object ownership/membership and request idempotency. Running work keeps that admitted version/configuration. Every new admission strongly reads the shared state; database failure denies admission. Revision tombstones survive expiry and process restart. Restarted hosts may resume only unexpired, matching durable grants.

SIGINT/SIGTERM closes admission and drains retained guards for up to 30 seconds. This example also bounds RPC processing to 30 seconds. `admit_work` covers independently authenticated provider/background work; it supplies no authorization. Deployments must also bound their business tasks and set a supervisor termination grace period above the drain/RPC budgets. A drain deadline is not proof that every external side effect was cancelled; reconcile unknown outcomes with the same business command ID.

Endpoint registration remains diagnostics for older first-party integrations. It does not confer business execution authority.
