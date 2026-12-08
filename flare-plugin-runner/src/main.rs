#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    flare_plugin_runner::bootstrap::run().await
}
