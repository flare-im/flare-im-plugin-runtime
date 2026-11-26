# Flare IM Plugin Runtime

English · [Simplified Chinese](README.zh-CN.md)

The runtime side of Flare IM plugins: the Apache-2.0 host integration library that plugin processes and Core link, and the bounded server WASM runtime. Plugins themselves are written with the [Flare Plugin DevKit](https://github.com/flare-im/flare-im-plugin-sdk), which holds the `flare-plugin` command, the shared plugin kit, the plugin protocol, the manifest schema and the Web SDK.

Start with [Build your own plugin](flare-im-plugin-host/docs/build-your-own-plugin.md). The [echo plugin](flare-im-plugin-host/examples/echo_plugin.rs) demonstrates the host contract.

## Layout

| Directory | Contents |
|---|---|
| `flare-im-plugin-host/` | The `flare-im-plugin-host` crate: serves the tenant state Core delivers, verifies the tickets Core signs and reaches host capabilities. `docs/` holds the plugin guide and contracts, `examples/` the echo plugin, `initial/` the runtime schema and grants. |
| `flare-im-plugin-wasm/` | The `flare-im-plugin-wasm` crate: a bounded, capability-only server WASM runtime on top of the host library. |

## Sibling repositories

Each crate is self-contained; there is no root `Cargo.toml`. Path dependencies point at sibling checkouts, so clone these next to this repository:

- [flare-im-plugin-sdk](https://github.com/flare-im/flare-im-plugin-sdk), for `flare-im-plugin-protocol`
- [flare-im-protocol-grpc](https://github.com/flare-im/flare-im-protocol-grpc)
- [flare-im-server-runtime](https://github.com/flare-im/flare-im-server-runtime)

The protobuf compiler must be on PATH.

## Testing

From the repository root:

```sh
cargo test --manifest-path flare-im-plugin-host/Cargo.toml
cargo test --manifest-path flare-im-plugin-wasm/Cargo.toml
```

The PostgreSQL tests are ignored by default. Run them with `-- --include-ignored --test-threads=1` and `FLARE_PLUGIN_TEST_DATABASE_URL` pointing at a database you own, named `flare_plugin_test_*` and commented `flare-plugin-owned/v1`, as the CI workflow does. The manual registry packaging check (`verify_registry`) requires the matching `flare-im-plugin-protocol` crate to be available on crates.io.

## License

Apache-2.0; see [LICENSE](LICENSE).
