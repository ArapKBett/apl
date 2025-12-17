pub mod apple_dap;
pub mod proof_generator;

use crate::secure_enclave::{SecureEnclaveError, DeviceInfo};
use serde::{Serialize, Deserialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestationRequest {
    pub nonce: Vec<u8>,
    pub device_info: DeviceInfo,
    pub attestation_type: AttestationType,
    pub challenge: Option<String>,
    pub timestamp: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestationResponse {
    pub attestation: Vec<u8>,
    pub certificates: Vec<Vec<u8>>,
    pub signature: Vec<u8>,
    pub timestamp: u64,
    pub validity_duration: u64,
    pub server_nonce: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AttestationType {
    T2,
    AppleSilicon,
    iCloud,
    Keychain,
    DeviceCheck,
}

#[derive(Debug, Clone)]
pub struct AttestationResult {
    pub success: bool,
    pub response: Option<AttestationResponse>,
    pub error: Option<String>,
    pub validation_result: ValidationResult,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationResult {
    pub certificate_chain_valid: bool,
    pub signature_valid: bool,
    pub nonce_matches: bool,
    pub timestamp_valid: bool,
    pub hardware_valid: bool,
    pub trust_score: f64,
}
