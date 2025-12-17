use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use crate::error::CerberusError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    // HSM Configuration
    pub hsm_socket: String,
    pub hsm_auth_key_id: u16,
    pub hsm_auth_password: String,
    
    // gRPC Configuration
    pub grpc_host: String,
    pub grpc_port: u16,
    pub grpc_max_connections: u32,
    
    // APNS Configuration
    pub apns_host: String,
    pub apns_port: u16,
    pub apns_team_id: String,
    pub apns_key_id: String,
    pub apns_bundle_id: String,
    pub apns_connection_pool_size: usize,
    pub apns_environment: String, // "production" or "sandbox"
    
    // Hardware ID Generation
    pub default_region: String,
    pub default_year: u16,
    pub default_week_range: (u8, u8),
    
    // Secure Enclave
    pub t2_key_size: u32,
    pub apple_silicon_key_size: u32,
    pub attestation_validity_days: u32,
    
    // Database (for metrics and state)
    pub database_url: String,
    pub redis_url: String,
    
    // Security
    pub key_rotation_days: u32,
    pub max_concurrent_requests: usize,
    pub request_timeout_seconds: u64,
    
    // Logging
    pub log_level: String,
    pub log_file: Option<String>,
    pub enable_metrics: bool,
    pub metrics_port: u16,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            hsm_socket: "/var/run/yubihsm/yubihsm.sock".to_string(),
            hsm_auth_key_id: 1,
            hsm_auth_password: "password".to_string(),
            grpc_host: "0.0.0.0".to_string(),
            grpc_port: 50051,
            grpc_max_connections: 100,
            apns_host: "api.push.apple.com".to_string(),
            apns_port: 443,
            apns_team_id: "".to_string(),
            apns_key_id: "".to_string(),
            apns_bundle_id: "".to_string(),
            apns_connection_pool_size: 10,
            apns_environment: "production".to_string(),
            default_region: "US".to_string(),
            default_year: 2024,
            default_week_range: (1, 52),
            t2_key_size: 2048,
            apple_silicon_key_size: 256,
            attestation_validity_days: 365,
            database_url: "postgresql://localhost/cerberus".to_string(),
            redis_url: "redis://localhost/".to_string(),
            key_rotation_days: 90,
            max_concurrent_requests: 1000,
            request_timeout_seconds: 30,
            log_level: "info".to_string(),
            log_file: Some("/var/log/cerberus/core.log".to_string()),
            enable_metrics: true,
            metrics_port: 9090,
        }
    }
}

impl Config {
    pub fn from_env() -> Result<Self, CerberusError> {
        let config_path = std::env::var("CERBERUS_CONFIG")
            .unwrap_or_else(|_| "config/production.yaml".to_string());
        
        Self::from_file(&config_path)
    }
    
    pub fn from_file(path: &str) -> Result<Self, CerberusError> {
        let config_str = fs::read_to_string(path)
            .map_err(|e| CerberusError::ConfigError(format!("Failed to read config: {}", e)))?;
        
        let config: Self = serde_yaml::from_str(&config_str)
            .map_err(|e| CerberusError::ConfigError(format!("Failed to parse config: {}", e)))?;
        
        Ok(config)
    }
    
    pub fn to_file(&self, path: &str) -> Result<(), CerberusError> {
        let config_str = serde_yaml::to_string(self)
            .map_err(|e| CerberusError::ConfigError(format!("Failed to serialize config: {}", e)))?;
        
        fs::write(path, config_str)
            .map_err(|e| CerberusError::ConfigError(format!("Failed to write config: {}", e)))?;
        
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct AppleCertificateStore {
    pub apple_root_ca: Vec<u8>,
    pub apple_intermediate_ca: Vec<u8>,
    pub t2_certificate_chain: Vec<Vec<u8>>,
    pub apple_silicon_certificate_chain: Vec<Vec<u8>>,
    pub apns_certificate_chain: Vec<Vec<u8>>,
}

impl AppleCertificateStore {
    pub fn load() -> Result<Self, CerberusError> {
        let certs_dir = Path::new("certificates");
        
        if !certs_dir.exists() {
            return Err(CerberusError::ConfigError(
                "Certificate directory not found. Run generate_certs.sh".to_string()
            ));
        }
        
        let apple_root_ca = fs::read(certs_dir.join("apple_root_ca.pem"))
            .map_err(|e| CerberusError::ConfigError(format!("Failed to read root CA: {}", e)))?;
        
        let apple_intermediate_ca = fs::read(certs_dir.join("apple_intermediate_ca.pem"))
            .map_err(|e| CerberusError::ConfigError(format!("Failed to read intermediate CA: {}", e)))?;
        
        // Load device certificate chain
        let device_cert = fs::read(certs_dir.join("apple_device.pem"))
            .map_err(|e| CerberusError::ConfigError(format!("Failed to read device cert: {}", e)))?;
        
        let t2_certificate_chain = vec![
            device_cert.clone(),
            apple_intermediate_ca.clone(),
            apple_root_ca.clone(),
        ];
        
        // For Apple Silicon, we'd have a different certificate chain
        let apple_silicon_certificate_chain = t2_certificate_chain.clone();
        
        // Load APNS certificate chain
        let apns_cert = fs::read(certs_dir.join("apns_signing.pem"))
            .map_err(|e| CerberusError::ConfigError(format!("Failed to read APNS cert: {}", e)))?;
        
        let apns_certificate_chain = vec![
            apns_cert,
            apple_intermediate_ca.clone(),
            apple_root_ca.clone(),
        ];
        
        Ok(Self {
            apple_root_ca,
            apple_intermediate_ca,
            t2_certificate_chain,
            apple_silicon_certificate_chain,
            apns_certificate_chain,
        })
    }
    
    pub fn get_certificate(&self, name: &str) -> Result<Vec<u8>, CerberusError> {
        match name {
            "AppleRootCA" => Ok(self.apple_root_ca.clone()),
            "AppleIntermediateCA" => Ok(self.apple_intermediate_ca.clone()),
            "T2Chain" => Ok(self.t2_certificate_chain.concat()),
            "AppleSiliconChain" => Ok(self.apple_silicon_certificate_chain.concat()),
            "APNSChain" => Ok(self.apns_certificate_chain.concat()),
            _ => Err(CerberusError::ConfigError(
                format!("Unknown certificate: {}", name)
            )),
        }
    }
}
