//! `run()`: load the configuration, wire the runner, then converge every few seconds until the
//! service manager stops it. Plugin containers outlive the runner; a restarted runner finds them
//! by their placements and reports them again.
pub mod config;
pub mod wire;

use flare_im_server_runtime::config::{
    ConfigArgs, ConfigTree, Flow, LogFormat, Product, ServiceEntry, handle_config_flags,
};
use flare_im_server_runtime::{LoggingSubscriberOptions, init_fmt_subscriber};
use tokio::signal::unix::{SignalKind, signal};
use tokio::time::{MissedTickBehavior, interval};

use self::config::PluginRunnerConfig;

/// The runner listens on nothing; its only peer is Core, which it dials.
pub const PRODUCT: Product = Product {
    name: "plugin_runner",
    env_prefix: "FLARE_PLUGIN_RUNNER",
    services: &[ServiceEntry {
        key: "plugin_runner",
        discovery_name: "flare-plugin-runner",
        default_port: 0,
    }],
};

pub async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let (args, _) = ConfigArgs::extract(std::env::args())?;
    let tree = ConfigTree::load(&PRODUCT, &args)?;
    let config = PluginRunnerConfig::load(&tree)?;
    if handle_config_flags(&tree) == Flow::Exit {
        return Ok(());
    }
    let logging = &tree.runtime().observability.logging;
    init_fmt_subscriber(Some(&LoggingSubscriberOptions {
        level: logging.level.clone(),
        format: match logging.format {
            LogFormat::Text => flare_im_server_runtime::LogFormat::Text,
            LogFormat::Json => flare_im_server_runtime::LogFormat::Json,
        },
        with_target: true,
        with_thread_ids: false,
        with_file: false,
        with_line_number: false,
        with_ansi: None,
    }));
    let mut runner = wire::runner(&config).await?;
    tracing::info!(runner = %config.subject(), "plugin runner started");

    let mut terminate = signal(SignalKind::terminate())?;
    let mut tick = interval(config.poll());
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = terminate.recv() => break,
            _ = tokio::signal::ctrl_c() => break,
            // A round in progress finishes before the runner stops.
            _ = tick.tick() => {
                if let Err(error) = runner.converge().await {
                    tracing::warn!(%error, "convergence round failed");
                }
            }
        }
    }
    tracing::info!("plugin runner stopped; plugins keep running");
    Ok(())
}
