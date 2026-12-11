# flare-plugin-runner

Runs the plugin deployments Core places on one pool. Each round it lists what Core assigned to this
runner, fetches and verifies each signed package, gives the plugin its own PostgreSQL database and
logins, runs the plugin's migrations in a one-off container, starts the plugin in a hardened rootless
Podman container and reports every phase to Core. Stopped deployments drain; unassigned ones are
removed.

The crate has no `interface/` layer: it serves nothing. Its loop in `bootstrap` dials Core.

Configuration is `services.plugin_runner` (environment prefix `FLARE_PLUGIN_RUNNER`):

| Key | Meaning |
| --- | --- |
| `pool`, `name` | The runner's identity in Core, `runner:<pool>:<name>` |
| `core_url`, `issuer`, `signing_key` | Core's capability address and the control issuer this runner signs as |
| `publishers` | Trusted publisher keys, `[{key_id, publisher_id, public_key_base64}]` |
| `call_public_keys` | The call-ticket public keys (JSON) handed to every plugin |
| `database_url`, `plugin_database_host` | A login with `CREATEDB CREATEROLE`, and PostgreSQL as plugins reach it |
| `bridge_url` | Core's resource bridge as plugins reach it |
| `data_dir` | Placements, plugin files and database passwords, all owner-only |
| `image`, `podman` | The base image pinned by image ID (`sha256:<64 hex>`), and the podman command |
| `bind_host`, `advertise_host`, `port_range` | Where plugin ports are published and the host Core dials. For a DNS advertise name, the runner maps it to `bind_host` inside serving and one-off containers. Use a bind address reachable from the containers. |
| `tls_ca_certificate_file`, `tls_ca_private_key` | Pool CA PEM path and a `file:` reference to its PKCS#8 signing key. The runner mounts the public CA PEM at `/etc/flare/pool_ca.pem` and sets `product.tls.ca_certificate_file` for each plugin. |
| `poll_seconds`, `retry_seconds` | Round interval and the wait after a failed deployment |
| `object_storage` | rustfs: `endpoint` (runner), `plugin_endpoint`, `public_endpoint` (the IM origin), `region`, and an `access_key`/`secret_key` that may make `flare-*-staging` buckets, users and policies |
| `profiles_dir` | The operator's plugin profiles, below |

Core must grant the runner's subject `flare.extension.v1.plugin_runner.list_assignments` and
`flare.extension.v1.plugin_runner.report_deployment` for all apps, scoped to its deployments.

## Plugin profiles

A plugin needs more than its database on some pools. `<profiles_dir>/<key>/profile.toml` says what
this pool gives plugin `plugin.<key>`; `<key>/secrets/`, owned by the runner user, is mounted
read-only at `/etc/flare-profile`. Every version of the plugin gets the same.

```toml
object_storage = true            # bucket flare-<key>-staging, a login limited to it -> services.<key>.staging
volume = "/var/lib/flare-realname"   # <data_dir>/volumes/<key>, writable, kept across versions
port = 17928                     # pinned gRPC port, for plugins other services dial
publish = ["172.29.226.1:17829:7929/tcp", "0.0.0.0:40000-40100:40000-40100/udp"]
memory_mib = 1024
[config]                         # merged into services.<key>
pii_keys_file = "/etc/flare-profile/pii-keys.json"
```

A profile cannot set `listen`, `database_url` or `staging`, mount over `/plugin`, `/etc/flare` or
`/tmp`, or publish a TCP port in `port_range`; such a deployment fails with the reason.

## Images and the program

`deploy/` at the repository root holds the two platform images and the runner build. Build them
on an x86-64 Linux host from a workspace source snapshot:

```sh
podman build -t flare-plugin-builder -f flare-im-plugin-runtime/deploy/Dockerfile.builder flare-im-plugin-runtime/deploy
podman build -t flare-plugin-base -f flare-im-plugin-runtime/deploy/Dockerfile.base flare-im-plugin-runtime/deploy
podman build --target program --output type=local,dest=out \
  --file flare-im-plugin-runtime/deploy/Dockerfile.runner "$SNAPSHOT"
```

`flare-plugin-builder` compiles the runner and every plugin program; `flare-plugin-base` is the only
image plugins run in (uid 10001, read-only root, the program mounted at `/plugin`). Pin the base
image by its image ID, `sha256:` and `podman image inspect --format '{{.Id}}' flare-plugin-base`: the ID is the
config digest and survives `podman save` and `podman load`, a manifest digest does not.
