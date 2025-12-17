use crate::error::CerberusError;
use openssl::{
    hash::MessageDigest,
    symm::{Cipher, Crypter, Mode},
    rand::rand_bytes,
};

/// Apple's custom AES-GCM implementation with specific IV generation
pub struct AppleAESGCM;

impl AppleAESGCM {
    /// Encrypt data using Apple's AES-GCM implementation
    pub fn encrypt(key: &[u8], plaintext: &[u8], associated_data: &[u8]) -> Result<Vec<u8>, CerberusError> {
        // Apple uses 12-byte IV for GCM
        let mut iv = [0u8; 12];
        rand_bytes(&mut iv)
            .map_err(|e| CerberusError::CryptoError(e.to_string()))?;
        
        let cipher = Cipher::aes_256_gcm();
        let mut encrypter = Crypter::new(cipher, Mode::Encrypt, key, Some(&iv))
            .map_err(|e| CerberusError::CryptoError(e.to_string()))?;
        
        encrypter.set_tag_len(16)
            .map_err(|e| CerberusError::CryptoError(e.to_string()))?;
        
        // Process associated data if any
        if !associated_data.is_empty() {
            encrypter.aad_update(associated_data)
                .map_err(|e| CerberusError::CryptoError(e.to_string()))?;
        }
        
        let mut ciphertext = vec![0u8; plaintext.len() + cipher.block_size()];
        let count = encrypter.update(plaintext, &mut ciphertext)
            .map_err(|e| CerberusError::CryptoError(e.to_string()))?;
        
        let rest = encrypter.finalize(&mut ciphertext[count..])
            .map_err(|e| CerberusError::CryptoError(e.to_string()))?;
        
        ciphertext.truncate(count + rest);
        
        // Get the tag
        let tag = encrypter.get_tag()
            .map_err(|e| CerberusError::CryptoError(e.to_string()))?;
        
        // Apple format: IV + ciphertext + tag
        let mut result = Vec::new();
        result.extend_from_slice(&iv);
        result.extend_from_slice(&ciphertext);
        result.extend_from_slice(&tag);
        
        Ok(result)
    }
    
    /// Decrypt data using Apple's AES-GCM implementation
    pub fn decrypt(key: &[u8], encrypted: &[u8], associated_data: &[u8]) -> Result<Vec<u8>, CerberusError> {
        if encrypted.len() < 12 + 16 { // IV + minimum tag size
            return Err(CerberusError::CryptoError("Encrypted data too short".to_string()));
        }
        
        let iv = &encrypted[0..12];
        let tag_start = encrypted.len() - 16;
        let ciphertext = &encrypted[12..tag_start];
        let tag = &encrypted[tag_start..];
        
        let cipher = Cipher::aes_256_gcm();
        let mut decrypter = Crypter::new(cipher, Mode::Decrypt, key, Some(iv))
            .map_err(|e| CerberusError::CryptoError(e.to_string()))?;
        
        decrypter.set_tag(tag)
            .map_err(|e| CerberusError::CryptoError(e.to_string()))?;
        
        // Process associated data if any
        if !associated_data.is_empty() {
            decrypter.aad_update(associated_data)
                .map_err(|e| CerberusError::CryptoError(e.to_string()))?;
        }
        
        let mut plaintext = vec![0u8; ciphertext.len() + cipher.block_size()];
        let count = decrypter.update(ciphertext, &mut plaintext)
            .map_err(|e| CerberusError::CryptoError(e.to_string()))?;
        
        let rest = decrypter.finalize(&mut plaintext[count..])
            .map_err(|e| CerberusError::CryptoError(e.to_string()))?;
        
        plaintext.truncate(count + rest);
        
        Ok(plaintext)
    }
}

/// Apple's custom SHA256 context with specific initialization
pub struct AppleSHA256 {
    context: openssl::sha::Sha256,
}

impl AppleSHA256 {
    pub fn new() -> Self {
        let mut context = openssl::sha::Sha256::new();
        
        // Apple-specific initialization (if any)
        // In production, this might include specific constants
        
        Self { context }
    }
    
    pub fn update(&mut self, data: &[u8]) {
        self.context.update(data);
    }
    
    pub fn finalize(mut self) -> [u8; 32] {
        self.context.finish()
    }
    
    /// Apple's specific hash combining algorithm
    pub fn combine_hashes(hashes: &[&[u8; 32]]) -> [u8; 32] {
        let mut combined = AppleSHA256::new();
        
        for hash in hashes {
            combined.update(hash);
        }
        
        // Add Apple-specific constant
        combined.update(b"AppleHashCombine");
        
        combined.finalize()
    }
}

/// Apple's custom PBKDF2 implementation
pub struct ApplePBKDF2;

impl ApplePBKDF2 {
    /// Derive key using Apple's PBKDF2 parameters
    pub fn derive_key(
        password: &[u8],
        salt: &[u8],
        iterations: u32,
        output_len: usize,
    ) -> Result<Vec<u8>, CerberusError> {
        let mut key = vec![0u8; output_len];
        
        openssl::pkcs5::pbkdf2_hmac(
            password,
            salt,
            iterations,
            MessageDigest::sha256(),
            &mut key,
        ).map_err(|e| CerberusError::CryptoError(e.to_string()))?;
        
        Ok(key)
    }
    
    /// Apple's specific key derivation for iCloud Keychain
    pub fn derive_icloud_key(
        password: &[u8],
        salt: &[u8],
        iterations: Option<u32>,
    ) -> Result<([u8; 32], [u8; 32]), CerberusError> {
        let actual_iterations = iterations.unwrap_or(100000);
        
        // Derive 64 bytes, split into key and chain code
        let derived = Self::derive_key(password, salt, actual_iterations, 64)?;
        
        let mut key = [0u8; 32];
        let mut chain_code = [0u8; 32];
        
        key.copy_from_slice(&derived[0..32]);
        chain_code.copy_from_slice(&derived[32..64]);
        
        Ok((key, chain_code))
    }
}
