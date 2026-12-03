#[tokio::main]
async fn main() {
    if let Err(err) = cportscan::web::run().await {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}
