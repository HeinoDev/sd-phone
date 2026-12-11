mod auth;
mod relay;
mod stream;
mod transport;

#[tokio::main]
async fn main() {
    if let Err(error) = transport::run().await {
        eprintln!("sd-phone-relay: {error}");
        std::process::exit(1);
    }
}
