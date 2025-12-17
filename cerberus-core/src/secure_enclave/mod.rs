pub mod t2_emulator;
pub mod apple_silicon;
pub mod crypto_engine;

use crate::hsm::HardwareSecurityModule;
use crate::config::AppleCertificateStore;
use thiserror::Error;
use openssl::pkey::{PKey, Private};
use std::sync::Arc;

#[derive(Error, Debug)]
pub enum SecureEnclaveError {
    #[error("HSM operation failed: {0}")]
    HsmError(String),
    #[error("Cryptographic operation failed: {0}")]
    CryptoError(String),
    #[error("Certificate validation failed: {0}")]
    CertificateError(String),
    #[error("Attestation failed: {0}")]
    AttestationError(String),
}

pub struct SecureEnclave {
    hsm: Arc<dyn HardwareSecurityModule>,
    cert_store: Arc<AppleCertificateStore>,
    t2_emulator: Option<t2_emulator::T2Emulator>,
    apple_silicon: Option<apple_silicon::AppleSiliconEmulator>,
}

impl SecureEnclave {
    pub async fn new(
        hsm: Arc<dyn HardwareSecurityModule>,
        cert_store: Arc<AppleCertificateStore>,
        mode: EnclaveMode,
    ) -> Result<Self, SecureEnclaveError> {
        match mode {
            EnclaveMode::T2 => {
                let t2 = t2_emulator::T2Emulator::new(hsm.clone(), cert_store.clone()).await?;
                Ok(Self {
                    hsm,
                    cert_store,
                    t2_emulator: Some(t2),
                    apple_silicon: None,
                })
            }
            EnclaveMode::AppleSilicon => {
                let silicon = apple_silicon::AppleSiliconEmulator::new(hsm.clone(), cert_store.clone()).await?;
                Ok(Self {
                    hsm,
                    cert_store,
                    t2_emulator: None,
                    apple_silicon: Some(silicon),
                })
            }
        }
    }

    pub async fn generate_attestation(
        &self,
        nonce: &[u8],
        device_info: &DeviceInfo,
    ) -> Result<Vec<u8>, SecureEnclaveError> {
        if let Some(t2) = &self.t2_emulator {
            t2.generate_attestation(nonce, device_info).await
        } else if let Some(silicon) = &self.apple_silicon {
            silicon.generate_attestation(nonce, device_info).await
        } else {
            Err(SecureEnclaveError::AttestationError("No enclave initialized".into()))
        }
    }

    pub async fn sign_with_secure_enclave(
        &self,
        data: &[u8],
        key_id: &str,
    ) -> Result<Vec<u8>, SecureEnclaveError> {
        let key_handle = self.hsm.get_key_handle(key_id).await
            .map_err(|e| SecureEnclaveError::HsmError(e.to_string()))?;
        
        self.hsm.sign(key_handle, data).await
            .map_err(|e| SecureEnclaveError::HsmError(e.to_string()))
    }

    pub fn get_public_key(&self) -> Result<Vec<u8>, SecureEnclaveError> {
        if let Some(t2) = &self.t2_emulator {
            t2.get_public_key()
        } else if let Some(silicon) = &self.apple_silicon {
            silicon.get_public_key()
        } else {
            Err(SecureEnclaveError::CryptoError("No enclave initialized".into()))
        }
    }
}

#[derive(Debug, Clone)]
pub enum EnclaveMode {
    T2,
    AppleSilicon,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DeviceInfo {
    pub mlb: String,
    pub rom: String,
    pub ecid: u64,
    pub board_id: String,
    pub model: String,
    pub ap_nonce: Option<Vec<u8>>,
    pub sep_nonce: Option<Vec<u8>>,
}
