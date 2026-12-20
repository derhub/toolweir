#[tokio::main]
async fn main() -> anyhow::Result<()> {
    toolweir::cli::run().await
}
