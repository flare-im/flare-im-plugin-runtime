use flare_im_core_protocol_grpc::capability::{
    extension_plugin_service_server::ExtensionPluginServiceServer,
    plugin_runtime_service_server::PluginRuntimeServiceServer,
};
use flare_im_plugin_runtime::{
    HostSettings, PluginRuntimeHost, resource::HostResourceClient, runtime::ConfigurationValidator,
    serve_bounded,
};
use flare_im_plugin_runtime_wasm::{WasmSandbox, service::WasmPluginService};
use flare_im_server_runtime::config::{
    ConfigArgs, ConfigTree, Flow, Product, ServiceEntry, ServiceSection, Validate,
    handle_config_flags,
};
use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};

/// The generic WASM runner (`flare-im-engineering/designs/server-configuration.md`): `product` is the
/// deployment identity, `services.wasm` where the artifacts are and where to listen.
const PRODUCT: Product = Product {
    name: "wasm",
    env_prefix: "FLARE_PLUGIN_WASM",
    services: &[ServiceEntry {
        key: "wasm",
        discovery_name: "flare-plugin-wasm",
        default_port: 7903,
    }],
};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct WasmSection {
    /// The package's `server/plugin` entry, as the runner wrote it.
    module: PathBuf,
    listen: Option<SocketAddr>,
}
impl ServiceSection for WasmSection {
    const KEY: &'static str = "wasm";
}
impl Validate for WasmSection {}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (args, _) = ConfigArgs::extract(std::env::args())?;
    let tree = ConfigTree::load(&PRODUCT, &args)?;
    let settings: HostSettings = tree.product()?;
    let section: WasmSection = tree.service()?;
    if handle_config_flags(&tree) == Flow::Exit {
        return Ok(());
    }
    let address = section
        .listen
        .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 7903)));
    let (grpc_server, address) = settings.grpc_listener(address).await?.into_parts();
    let (host, sandbox) = PluginRuntimeHost::from_settings_with(&settings, |manifest| {
        let sandbox = Arc::new(WasmSandbox::from_file(manifest, &section.module)?);
        let validator = sandbox.clone();
        let validate: Arc<ConfigurationValidator> = Arc::new(move |configuration| {
            validator
                .validate_configuration(configuration)
                .map_err(|_| tonic::Status::invalid_argument("WASM configuration rejected"))
        });
        Ok((validate, sandbox))
    })
    .await?;
    let resources = match &settings.bridge_url {
        Some(url) => Some(HostResourceClient::connect(url).await?),
        None => None,
    };
    let service = WasmPluginService::new(host.clone(), sandbox, resources)?;
    let control = host.clone();
    serve_bounded(host, Duration::from_secs(30), move |stop| async move {
        grpc_server
            .timeout(Duration::from_secs(30))
            .add_service(PluginRuntimeServiceServer::new(control))
            .add_service(
                ExtensionPluginServiceServer::new(service)
                    .max_decoding_message_size(32768)
                    .max_encoding_message_size(66560),
            )
            .serve_with_shutdown(address, async {
                let _ = stop.await;
            })
            .await
    })
    .await?;
    Ok(())
}
