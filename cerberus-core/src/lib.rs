//! Cerberus Core - Apple Hardware Emulation Engine
//! 
//! This library provides production-ready Apple hardware emulation,
//! including T2/Apple Silicon Secure Enclave, hardware ID generation,
//! APNS integration, and device attestation.

pub mod hsm;
pub mod secure_enclave;
pub mod hardware_id;
pub mod apns;
pub mod device_attestation;
pub mod config;
pub mod grpc;
pub mod utils;

pub extern crate yubihsm;

// 1. Declare the generated Protobuf code so the rest of the app can find it
pub mod protobuf {
    pub mod cerberus {
        tonic::include_proto!("cerberus");
    }
}

// 2. This allows the HSM module to see the external yubihsm crate

// Re-exports for convenience
pub use secure_enclave::{SecureEnclave, EnclaveMode, DeviceInfo};
pub use hardware_id::{AppleHardwareIDs, HardwareConfig, HardwareIDGenerator};
pub use apns::{APNSConfig, APNSMessage, APNSResponse, APNSConnectionPool};
pub use device_attestation::{AttestationRequest, AttestationResponse, AttestationResult};
pub use config::Config;
pub use hsm::HardwareSecurityModule;

// gRPC client for external integration
pub use grpc::client::CerberusClient;

// Error types
pub mod error {
    use thiserror::Error;

    #[derive(Error, Debug)]
    pub enum CerberusError {
        #[error("HSM error: {0}")]
        HsmError(String),
        
        #[error("Cryptographic error: {0}")]
        CryptoError(String),
        
        #[error("Hardware ID generation error: {0}")]
        HardwareIdError(String),
        
        #[error("APNS error: {0}")]
        ApnsError(String),
        
        #[error("Attestation error: {0}")]
        AttestationError(String),
        
        #[error("Configuration error: {0}")]
        ConfigError(String),
        
        #[error("Network error: {0}")]
        NetworkError(String),
        
        #[error("Validation error: {0}")]
        ValidationError(String),
        
        #[error("IO error: {0}")]
        IoError(#[from] std::io::Error),
        
        #[error("Serialization error: {0}")]
        SerializationError(String),
    }

    pub type Result<T> = std::result::Result<T, CerberusError>;
}

// Metrics collection
pub mod metrics {
    use lazy_static::lazy_static;
    use prometheus::{
        register_counter, register_gauge, register_histogram_vec,
        Counter, Gauge, HistogramVec, TextEncoder, Encoder,
    };

    lazy_static! {
        // Hardware ID generation metrics
        pub static ref HARDWARE_IDS_GENERATED: Counter = register_counter!(
            "cerberus_hardware_ids_generated_total",
            "Total number of hardware IDs generated"
        ).unwrap();
        
        pub static ref HARDWARE_ID_VALIDATION_SUCCESS: Counter = register_counter!(
            "cerberus_hardware_id_validation_success_total",
            "Total successful hardware ID validations"
        ).unwrap();
        
        pub static ref HARDWARE_ID_VALIDATION_FAILURE: Counter = register_counter!(
            "cerberus_hardware_id_validation_failure_total",
            "Total failed hardware ID validations"
        ).unwrap();
        
        // Secure Enclave metrics
        pub static ref SECURE_ENCLAVE_CREATIONS: Counter = register_counter!(
            "cerberus_secure_enclave_creations_total",
            "Total number of secure enclaves created"
        ).unwrap();
        
        pub static ref ATTESTATIONS_GENERATED: Counter = register_counter!(
            "cerberus_attestations_generated_total",
            "Total number of attestations generated"
        ).unwrap();
        
        pub static ref ATTESTATION_SUCCESS_RATE: Gauge = register_gauge!(
            "cerberus_attestation_success_rate",
            "Success rate of attestation generation"
        ).unwrap();
        
        // APNS metrics
        pub static ref APNS_CONNECTIONS: Gauge = register_gauge!(
            "cerberus_apns_connections_active",
            "Number of active APNS connections"
        ).unwrap();
        
        pub static ref APNS_NOTIFICATIONS_RECEIVED: Counter = register_counter!(
            "cerberus_apns_notifications_received_total",
            "Total number of APNS notifications received"
        ).unwrap();
        
        pub static ref APNS_2FA_CODES_RECEIVED: Counter = register_counter!(
            "cerberus_apns_2fa_codes_received_total",
            "Total number of 2FA codes received via APNS"
        ).unwrap();
        
        pub static ref APNS_SEND_LATENCY: HistogramVec = register_histogram_vec!(
            "cerberus_apns_send_latency_seconds",
            "Latency of APNS notification sends",
            &["status"]
        ).unwrap();
        
        // Device Attestation metrics
        pub static ref DEVICE_ATTESTATIONS: Counter = register_counter!(
            "cerberus_device_attestations_total",
            "Total number of device attestations performed"
        ).unwrap();
        
        pub static ref DEVICE_ATTESTATION_SUCCESS: Counter = register_counter!(
            "cerberus_device_attestation_success_total",
            "Total successful device attestations"
        ).unwrap();
        
        // System metrics
        pub static ref ACTIVE_REQUESTS: Gauge = register_gauge!(
            "cerberus_active_requests",
            "Number of active requests being processed"
        ).unwrap();
        
        pub static ref REQUEST_DURATION: HistogramVec = register_histogram_vec!(
            "cerberus_request_duration_seconds",
            "Duration of requests",
            &["endpoint", "status"]
        ).unwrap();
        
        pub static ref MEMORY_USAGE: Gauge = register_gauge!(
            "cerberus_memory_usage_bytes",
            "Current memory usage in bytes"
        ).unwrap();
    }

    /// Export metrics in Prometheus format
    pub fn export_metrics() -> Result<String, prometheus::Error> {
        let encoder = TextEncoder::new();
        let metric_families = prometheus::gather();
        let mut buffer = Vec::new();
        encoder.encode(&metric_families, &mut buffer)?;
        String::from_utf8(buffer).map_err(|e| {
            prometheus::Error::Msg(format!("UTF-8 error: {}", e))
        })
    }

    /// Update memory usage metric
    pub fn update_memory_usage() {
        if let Ok(info) = sys_info::mem_info() {
            let used_memory = (info.total - info.avail) as f64 * 1024.0;
            MEMORY_USAGE.set(used_memory);
        }
    }
}

// Main initialization function
pub async fn initialize(config: config::Config) -> error::Result<tonic::transport::Server> {
    tracing::info!("Initializing Cerberus Core v{}", env!("CARGO_PKG_VERSION"));
    
    // Initialize HSM
    let hsm = hsm::YubiHSM::connect(&config.hsm_socket)
        .await
        .map_err(|e| error::CerberusError::HsmError(e.to_string()))?;
    
    // Initialize certificate store
    let cert_store = config::AppleCertificateStore::load()
        .map_err(|e| error::CerberusError::ConfigError(e.to_string()))?;
    
    // Initialize gRPC server
    let server = tonic::transport::Server::new(hsm, cert_store, config)
        .await
        .map_err(|e| error::CerberusError::ConfigError(e.to_string()))?;
    
    tracing::info!("Cerberus Core initialized successfully");
    Ok(server)
}

// Utility function for hardware ID generation
pub async fn generate_hardware_profile(
    model: &str,
    chip_type: &str,
    year: u16,
    week: u8,
    region: &str,
) -> error::Result<AppleHardwareIDs> {
    let config = HardwareConfig {
        model: model.to_string(),
        year,
        week,
        region: match region {
            "US" => hardware_id::AppleRegion::US,
            "EU" => hardware_id::AppleRegion::EU,
            "CN" => hardware_id::AppleRegion::CN,
            "JP" => hardware_id::AppleRegion::JP,
            "KR" => hardware_id::AppleRegion::KR,
            _ => hardware_id::AppleRegion::US,
        },
        board_type: match model {
            s if s.contains("MacBookPro") => hardware_id::BoardType::MacBookPro,
            s if s.contains("MacBookAir") => hardware_id::BoardType::MacBookAir,
            s if s.contains("MacMini") => hardware_id::BoardType::MacMini,
            s if s.contains("iMac") => hardware_id::BoardType::iMac,
            s if s.contains("MacPro") => hardware_id::BoardType::MacPro,
            s if s.contains("MacStudio") => hardware_id::BoardType::MacStudio,
            _ => hardware_id::BoardType::MacBookPro,
        },
        chip_type: match chip_type {
            "T2" => hardware_id::ChipType::T2,
            "M1" => hardware_id::ChipType::M1,
            "M1Pro" => hardware_id::ChipType::M1Pro,
            "M1Max" => hardware_id::ChipType::M1Max,
            "M1Ultra" => hardware_id::ChipType::M1Ultra,
            "M2" => hardware_id::ChipType::M2,
            "M2Pro" => hardware_id::ChipType::M2Pro,
            "M2Max" => hardware_id::ChipType::M2Max,
            "M3" => hardware_id::ChipType::M3,
            "M3Pro" => hardware_id::ChipType::M3Pro,
            "M3Max" => hardware_id::ChipType::M3Max,
            _ => hardware_id::ChipType::M2,
        },
        memory_size: 16, // Default 16GB
        storage_size: 512, // Default 512GB
    };
    
    let generator = hardware_id::board_serial::BoardSerialGenerator;
    generator.generate_all(&config)
        .map_err(|e| error::CerberusError::HardwareIdError(e.to_string()))
}

// Utility function for attestation generation
pub async fn generate_device_attestation(
    hardware_ids: &AppleHardwareIDs,
    enclave_mode: EnclaveMode,
    nonce: &[u8],
) -> error::Result<Vec<u8>> {
    let config = config::Config::default();
    let hsm = hsm::YubiHSM::connect(&config.hsm_socket)
        .await
        .map_err(|e| error::CerberusError::HsmError(e.to_string()))?;
    
    let cert_store = config::AppleCertificateStore::load()
        .map_err(|e| error::CerberusError::ConfigError(e.to_string()))?;
    
    let enclave = SecureEnclave::new(
        std::sync::Arc::new(hsm),
        std::sync::Arc::new(cert_store),
        enclave_mode,
    ).await
    .map_err(|e| error::CerberusError::CryptoError(e.to_string()))?;
    
    let device_info = DeviceInfo {
        mlb: hardware_ids.mlb.clone(),
        rom: hardware_ids.rom.clone(),
        ecid: hardware_ids.ecid,
        board_id: hardware_ids.board_id.clone(),
        model: hardware_ids.model.clone(),
        ap_nonce: None,
        sep_nonce: None,
    };
    
    enclave.generate_attestation(nonce, &device_info)
        .await
        .map_err(|e| error::CerberusError::AttestationError(e.to_string()))
}
