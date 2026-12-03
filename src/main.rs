rallocator::rallocator!(backend = dynamic, default = system);

fn main() -> anyhow::Result<()> {
    azuifer::run()
}
