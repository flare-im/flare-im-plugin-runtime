# Flare IM 插件运行时

[English](README.md) · 简体中文

Flare IM 插件的运行时部分：插件进程与 Core 共同链接的 Apache-2.0 宿主接入库，以及受限的服务端 WASM 运行时。开发插件本身使用 [Flare 插件 DevKit](https://github.com/flare-im/flare-im-plugin-sdk)，其中有 `flare-plugin` 命令、插件公共骨架、插件协议、Manifest schema 和 Web SDK。

- [插件开发指南](flare-im-plugin-host/docs/build-your-own-plugin.md)介绍 gRPC 或 WASM 的开发入口。
- [Echo 示例](flare-im-plugin-host/examples/echo_plugin.rs)演示宿主契约。

## 目录

| 目录 | 内容 |
|---|---|
| `flare-im-plugin-host/` | `flare-im-plugin-runtime` crate：服务 Core 下发的应用状态，校验 Core 签发的票据，访问宿主能力。`docs/` 是插件指南与契约，`examples/` 是 Echo 示例，`initial/` 是运行 schema 与授权。 |
| `flare-im-plugin-wasm/` | `flare-im-plugin-runtime-wasm` crate：建在宿主库之上、只开放声明能力的受限服务端 WASM 运行时。 |
| `flare-plugin-runner/` | `flare-plugin-runner` 服务：在加固的 rootless Podman 容器里运行 Core 放到本池的插件部署，每个插件一个独立数据库，各阶段回报 Core。 |

## 同级仓库

path 依赖指向同级检出，请在本仓旁边检出：

- [flare-im-plugin-sdk](https://github.com/flare-im/flare-im-plugin-sdk)，提供 `flare-im-plugin-sdk-protocol`
- [flare-im-core-protocol-grpc](https://github.com/flare-im/flare-im-core-protocol-grpc)
- [flare-im-server-runtime](https://github.com/flare-im/flare-im-server-runtime)

并安装 `protoc`。

## 测试

在仓根运行：

```sh
cargo test --workspace
```

PostgreSQL 测试默认忽略。和 CI 一样，用 `-- --include-ignored` 运行，并让 `FLARE_PLUGIN_TEST_ADMIN_URL` 指向一个能建库建角色的账号（一次性的库服务器，如 CI）：每个用例用 `test_support::ScratchDatabase`（feature `test-support`）自建一个库、用完删除。手动验证 registry 打包（`verify_registry`）时，需要 crates.io 上存在对应版本的 `flare-im-plugin-sdk-protocol`。

## 许可

Apache-2.0，见 [LICENSE](LICENSE)。
