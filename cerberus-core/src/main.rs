#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Initialize tracing
    tracing_subscriber::fmt()
        .with_env_filter("cerberus_core=info,tonic=warn")
        .init();

    // Load production configuration
    let config = cerberus_core::config::Config::from_env()?;
    
    // Initialize Hardware Security Module
    let hsm = cerberus_core::hsm::YubiHSM::connect(&config.hsm_socket).await?;
    
    // Initialize Apple Certificate Store
    let cert_store = cerberus_core::config::AppleCertificateStore::load()?;
    
    // Start metrics server
    cerberus_core::metrics::start_metrics_server(9090).await?;
    
    // Start gRPC server
    let server = cerberus_core::crate::grpc::server::CerberusServer::new(hsm, cert_store, config).await?;
    server.run().await?;
    
    Ok(())
}
