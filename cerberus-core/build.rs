fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Generate gRPC code from protobuf
    tonic_build::configure()
        .build_server(true)
        .build_client(true)
        .compile(
            &["protobuf/cerberus.proto"],
            &["protobuf/"],
        )?;
    
    // Generate Apple certificate bundle if not exists
    let cert_path = "certificates/apple_root_ca.pem";
    if !std::path::Path::new(cert_path).exists() {
        println!("cargo:warning=Apple certificates not found. Run generate_certs.sh");
    }
    
    Ok(())
}
