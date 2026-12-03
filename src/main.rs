#[tokio::main]
async fn main() -> anyhow::Result<()> {
    azuifer::run().await
}
