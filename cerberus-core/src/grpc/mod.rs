pub mod server;
pub mod client;

use tonic::{Request, Response, Status};
use crate::protobuf::cerberus::{
    cerberus_service_server::{CerberusService, CerberusServiceServer},
    *,
};
use crate::secure_enclave::{SecureEnclave, EnclaveMode};
use crate::hardware_id::{AppleHardwareIDs, HardwareConfig, HardwareIDGenerator};
use crate::apns::{APNSConnectionPool, APNSConfig, APNSMessage};
use crate::device_attestation::apple_dap::{AppleDAPClient, AttestationRequest as InternalAttestationRequest};
use crate::config::{Config, AppleCertificateStore};
use crate::hsm::HardwareSecurityModule;
use crate::error::CerberusError;
use std::sync::Arc;
use tokio::sync::{Mutex, RwLock};
use std::collections::HashMap;
use uuid::Uuid;

pub struct CerberusServer {
    enclaves: RwLock<HashMap<String, Arc<SecureEnclave>>>,
    hsm: Arc<dyn HardwareSecurityModule>,
    cert_store: Arc<AppleCertificateStore>,
    apns_pool: Mutex<Option<APNSConnectionPool>>,
    config: Config,
    hardware_generator: Box<dyn HardwareIDGenerator + Send + Sync>,
}

impl CerberusServer {
    pub async fn new(
        hsm: Arc<dyn HardwareSecurityModule>,
        cert_store: Arc<AppleCertificateStore>,
        config: Config,
    ) -> Result<Self, CerberusError> {
        // Initialize APNS connection pool if configured
        let apns_pool = if !config.apns_team_id.is_empty() {
            let apns_config = APNSConfig {
                host: config.apns_host.clone(),
                port: config.apns_port,
                topic: config.apns_bundle_id.clone(),
                team_id: config.apns_team_id.clone(),
                key_id: config.apns_key_id.clone(),
                bundle_id: config.apns_bundle_id.clone(),
                connection_timeout: std::time::Duration::from_secs(30),
                keepalive_interval: std::time::Duration::from_secs(300),
                max_reconnect_attempts: 3,
            };
            
            let pool = APNSConnectionPool::new(apns_config, config.apns_connection_pool_size)
                .await
                .map_err(|e| CerberusError::ApnsError(e.to_string()))?;
            
            Mutex::new(Some(pool))
        } else {
            Mutex::new(None)
        };
        
        Ok(Self {
            enclaves: RwLock::new(HashMap::new()),
            hsm,
            cert_store,
            apns_pool,
            config,
            hardware_generator: Box::new(crate::hardware_id::board_serial::BoardSerialGenerator),
        })
    }
}
