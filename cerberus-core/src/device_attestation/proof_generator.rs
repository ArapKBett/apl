use crate::device_attestation::{AttestationRequest, AttestationResponse};
use crate::secure_enclave::SecureEnclaveError;
use std::time::{SystemTime, UNIX_EPOCH};

pub struct ProofGenerator;

impl ProofGenerator {
    /// Generate a proof of hardware authenticity
    pub fn generate_hardware_proof(
        request: &AttestationRequest,
        response: &AttestationResponse,
    ) -> Result<Vec<u8>, SecureEnclaveError> {
        let mut proof = Vec::new();
        
        // Header
        proof.extend_from_slice(b"HWPROOF");
        proof.extend_from_slice(&[0x01, 0x00]); // Version 1.0
        
        // Timestamp
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        proof.extend_from_slice(&timestamp.to_le_bytes());
        
        // Include attestation (first 128 bytes)
        let attestation_slice = &response.attestation[..response.attestation.len().min(128)];
        proof.extend_from_slice(&(attestation_slice.len() as u32).to_le_bytes());
        proof.extend_from_slice(attestation_slice);
        
        // Include certificate chain hash
        let chain_hash = Self::hash_certificate_chain(&response.certificates)?;
        proof.extend_from_slice(&chain_hash);
        
        // Include signature
        proof.extend_from_slice(&(response.signature.len() as u32).to_le_bytes());
        proof.extend_from_slice(&response.signature);
        
        // Include nonce
        proof.extend_from_slice(&request.nonce);
        
        // Add proof metadata
        proof.extend_from_slice(b"APPLE_HARDWARE_PROOF");
        
        Ok(proof)
    }
    
    /// Generate iCloud activation proof
    pub fn generate_icloud_proof(
        hardware_proof: &[u8],
        apple_id: &str,
        device_name: &str,
    ) -> Result<Vec<u8>, SecureEnclaveError> {
        let mut proof = Vec::new();
        
        proof.extend_from_slice(b"ICPROOF");
        proof.extend_from_slice(&[0x01, 0x00]);
        
        // Hardware proof reference
        let hw_hash = Self::sha256(hardware_proof);
        proof.extend_from_slice(&hw_hash);
        
        // Apple ID hash (privacy preserving)
        let apple_id_hash = Self::sha256(apple_id.as_bytes());
        proof.extend_from_slice(&apple_id_hash);
        
        // Device name
        proof.extend_from_slice(&(device_name.len() as u32).to_le_bytes());
        proof.extend_from_slice(device_name.as_bytes());
        
        // Activation timestamp
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        proof.extend_from_slice(&timestamp.to_le_bytes());
        
        // Generate activation nonce
        let activation_nonce = Self::generate_activation_nonce();
        proof.extend_from_slice(&activation_nonce);
        
        Ok(proof)
    }
    
    /// Generate Keychain proof
    pub fn generate_keychain_proof(
        hardware_proof: &[u8],
        keychain_id: &str,
        escrow_key: &[u8],
    ) -> Result<Vec<u8>, SecureEnclaveError> {
        use crate::secure_enclave::crypto_engine::AppleCryptoEngine;
        
        let mut proof = Vec::new();
        
        proof.extend_from_slice(b"KCPROOF");
        proof.extend_from_slice(&[0x01, 0x00]);
        
        // Hardware proof
        proof.extend_from_slice(hardware_proof);
        
        // Keychain ID
        proof.extend_from_slice(keychain_id.as_bytes());
        
        // Encrypted escrow key
        let (encrypted_key, tag) = AppleCryptoEngine::apple_aes_gcm_encrypt(
            hardware_proof, // Use hardware proof as key
            escrow_key,
            b"keychain",
            b"escrow",
        )?;
        
        proof.extend_from_slice(&(encrypted_key.len() as u32).to_le_bytes());
        proof.extend_from_slice(&encrypted_key);
        proof.extend_from_slice(&tag);
        
        // Keychain circle identifier
        let circle_id = Self::generate_keychain_circle_id(hardware_proof, keychain_id);
        proof.extend_from_slice(&circle_id);
        
        Ok(proof)
    }
    
    /// Generate DeviceCheck attestation proof
    pub fn generate_devicecheck_proof(
        hardware_proof: &[u8],
        team_id: &str,
        bundle_id: &str,
    ) -> Result<Vec<u8>, SecureEnclaveError> {
        let mut proof = Vec::new();
        
        proof.extend_from_slice(b"DCPROOF");
        proof.extend_from_slice(&[0x02, 0x00]); // DeviceCheck v2
        
        // Team ID and Bundle ID
        proof.extend_from_slice(team_id.as_bytes());
        proof.push(0); // Null separator
        proof.extend_from_slice(bundle_id.as_bytes());
        proof.push(0);
        
        // Hardware proof
        proof.extend_from_slice(hardware_proof);
        
        // DeviceCheck nonce (must match request)
        let dc_nonce = Self::generate_devicecheck_nonce();
        proof.extend_from_slice(&dc_nonce);
        
        // Timestamp
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        proof.extend_from_slice(&timestamp.to_le_bytes());
        
        // Environment (production/sandbox)
        proof.push(0x01); // Production
        
        Ok(proof)
    }
    
    // Helper methods
    fn hash_certificate_chain(certificates: &[Vec<u8>]) -> Result<[u8; 32], SecureEnclaveError> {
        use sha2::{Sha256, Digest};
        
        let mut hasher = Sha256::new();
        
        for cert in certificates {
            hasher.update(cert);
        }
        
        Ok(hasher.finalize().into())
    }
    
    fn sha256(data: &[u8]) -> [u8; 32] {
        use sha2::{Sha256, Digest};
        Sha256::digest(data).into()
    }
    
    fn generate_activation_nonce() -> [u8; 32] {
        use rand::RngCore;
        
        let mut nonce = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut nonce);
        
        // Apply Apple's nonce transformation
        for i in 0..32 {
            nonce[i] ^= 0xAA;
        }
        
        nonce
    }
    
    fn generate_keychain_circle_id(hardware_proof: &[u8], keychain_id: &str) -> [u8; 16] {
        use sha2::{Sha256, Digest};
        
        let mut hasher = Sha256::new();
        hasher.update(hardware_proof);
        hasher.update(keychain_id.as_bytes());
        hasher.update(b"KeychainCircle");
        
        let hash = hasher.finalize();
        let mut circle_id = [0u8; 16];
        circle_id.copy_from_slice(&hash[0..16]);
        
        circle_id
    }
    
    fn generate_devicecheck_nonce() -> [u8; 32] {
        use rand::RngCore;
        
        let mut nonce = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut nonce);
        
        // DeviceCheck nonce format
        nonce[0] = 0xDC; // DeviceCheck marker
        nonce[1] = 0x02; // Version 2
        
        nonce
    }
    
    /// Validate a proof (check integrity and freshness)
    pub fn validate_proof(proof: &[u8], max_age_seconds: u64) -> Result<bool, SecureEnclaveError> {
        if proof.len() < 16 {
            return Ok(false);
        }
        
        // Check magic
        let magic = &proof[0..7];
        if magic != b"HWPROOF" && magic != b"ICPROOF" && magic != b"KCPROOF" && magic != b"DCPROOF" {
            return Ok(false);
        }
        
        // Check version
        let version = &proof[7..9];
        if version != &[0x01, 0x00] && version != &[0x02, 0x00] {
            return Ok(false);
        }
        
        // Extract timestamp (offset depends on proof type)
        let timestamp_offset = match magic {
            b"HWPROOF" => 9,
            b"ICPROOF" => 41, // After hardware proof hash
            b"KCPROOF" => 9,
            b"DCPROOF" => {
                // Skip team_id and bundle_id (variable length)
                let mut offset = 9;
                while offset < proof.len() && proof[offset] != 0 {
                    offset += 1;
                }
                offset += 1; // Skip null
                while offset < proof.len() && proof[offset] != 0 {
                    offset += 1;
                }
                offset + 1 + 32 + 1 // hardware_proof + dc_nonce
            }
            _ => return Ok(false),
        };
        
        if timestamp_offset + 8 > proof.len() {
            return Ok(false);
        }
        
        let timestamp_bytes = &proof[timestamp_offset..timestamp_offset + 8];
        let timestamp = u64::from_le_bytes(timestamp_bytes.try_into().unwrap());
        
        let current_time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        
        // Check if proof is too old
        if current_time - timestamp > max_age_seconds {
            return Ok(false);
        }
        
        Ok(true)
    }
}
