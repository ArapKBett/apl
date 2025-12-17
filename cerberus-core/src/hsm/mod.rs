pub mod yubihsm;

use async_trait::async_trait;
use crate::error::CerberusError;

#[async_trait]
pub trait HardwareSecurityModule: Send + Sync {
    /// Connect to the HSM
    async fn connect(connection_string: &str) -> Result<Self, CerberusError> where Self: Sized;
    
    /// Generate a new RSA key in the HSM
    async fn generate_rsa_key(&self, bits: u32, label: &str) -> Result<u32, CerberusError>;
    
    /// Generate a new ECC key in the HSM
    async fn generate_ecc_key(&self, curve: &str, label: &str) -> Result<u32, CerberusError>;
    
    /// Sign data with a key in the HSM
    async fn sign(&self, key_handle: u32, data: &[u8]) -> Result<Vec<u8>, CerberusError>;
    
    /// Get public key from HSM
    async fn get_public_key(&self, key_handle: u32) -> Result<Vec<u8>, CerberusError>;
    
    /// Get key handle by label
    async fn get_key_handle(&self, label: &str) -> Result<u32, CerberusError>;
    
    /// Import an existing key into the HSM
    async fn import_key(&self, key_data: &[u8], label: &str) -> Result<u32, CerberusError>;
    
    /// Delete a key from the HSM
    async fn delete_key(&self, key_handle: u32) -> Result<(), CerberusError>;
    
    /// List all keys in the HSM
    async fn list_keys(&self) -> Result<Vec<KeyInfo>, CerberusError>;
    
    /// Get HSM health status
    async fn health_check(&self) -> Result<HSMHealth, CerberusError>;
    
    /// Generate random bytes
    async fn generate_random(&self, length: usize) -> Result<Vec<u8>, CerberusError>;
    
    /// Encrypt data
    async fn encrypt(&self, key_handle: u32, data: &[u8]) -> Result<Vec<u8>, CerberusError>;
    
    /// Decrypt data
    async fn decrypt(&self, key_handle: u32, encrypted: &[u8]) -> Result<Vec<u8>, CerberusError>;
}

#[derive(Debug, Clone)]
pub struct KeyInfo {
    pub handle: u32,
    pub label: String,
    pub algorithm: String,
    pub size: u32,
    pub capabilities: Vec<String>,
    pub created_at: u64,
}

#[derive(Debug, Clone)]
pub struct HSMHealth {
    pub temperature: f32,
    pub uptime_seconds: u64,
    pub total_memory: u64,
    pub free_memory: u64,
    pub key_count: u32,
    pub active_sessions: u32,
    pub max_sessions: u32,
    pub status: HSMStatus,
}

#[derive(Debug, Clone, PartialEq)]
pub enum HSMStatus {
    Healthy,
    Warning,
    Error,
    Unknown,
}

// Dummy HSM implementation for development/testing
pub struct DummyHSM {
    keys: std::sync::RwLock<std::collections::HashMap<u32, DummyKey>>,
    next_handle: std::sync::atomic::AtomicU32,
}

struct DummyKey {
    label: String,
    algorithm: String,
    size: u32,
    private_key: Vec<u8>,
    public_key: Vec<u8>,
    capabilities: Vec<String>,
    created_at: std::time::SystemTime,
}

impl DummyHSM {
    pub fn new() -> Self {
        Self {
            keys: std::sync::RwLock::new(std::collections::HashMap::new()),
            next_handle: std::sync::atomic::AtomicU32::new(1),
        }
    }
}

#[async_trait]
impl HardwareSecurityModule for DummyHSM {
    async fn connect(_connection_string: &str) -> Result<Self, CerberusError> {
        Ok(Self::new())
    }
    
    async fn generate_rsa_key(&self, bits: u32, label: &str) -> Result<u32, CerberusError> {
        use openssl::rsa::Rsa;
        
        let rsa = Rsa::generate(bits)
            .map_err(|e| CerberusError::HsmError(e.to_string()))?;
        
        let private_key = rsa.private_key_to_der()
            .map_err(|e| CerberusError::HsmError(e.to_string()))?;
        
        let public_key = rsa.public_key_to_der()
            .map_err(|e| CerberusError::HsmError(e.to_string()))?;
        
        let handle = self.next_handle.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        
        let key = DummyKey {
            label: label.to_string(),
            algorithm: "RSA".to_string(),
            size: bits,
            private_key,
            public_key,
            capabilities: vec!["SIGN".to_string(), "ENCRYPT".to_string(), "DECRYPT".to_string()],
            created_at: std::time::SystemTime::now(),
        };
        
        self.keys.write().unwrap().insert(handle, key);
        
        Ok(handle)
    }
    
    async fn generate_ecc_key(&self, curve: &str, label: &str) -> Result<u32, CerberusError> {
        use openssl::ec::EcGroup;
        use openssl::nid::Nid;
        
        let group = match curve {
            "prime256v1" => EcGroup::from_curve_name(Nid::X9_62_PRIME256V1),
            "secp384r1" => EcGroup::from_curve_name(Nid::SECP384R1),
            "curve25519" => return Err(CerberusError::HsmError("Curve25519 not supported".to_string())),
            _ => return Err(CerberusError::HsmError(format!("Unknown curve: {}", curve))),
        }.map_err(|e| CerberusError::HsmError(e.to_string()))?;
        
        let ec_key = openssl::ec::EcKey::generate(&group)
            .map_err(|e| CerberusError::HsmError(e.to_string()))?;
        
        let private_key = ec_key.private_key_to_der()
            .map_err(|e| CerberusError::HsmError(e.to_string()))?;
        
        let public_key = ec_key.public_key_to_der()
            .map_err(|e| CerberusError::HsmError(e.to_string()))?;
        
        let handle = self.next_handle.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        
        let key = DummyKey {
            label: label.to_string(),
            algorithm: format!("EC-{}", curve),
            size: match curve {
                "prime256v1" => 256,
                "secp384r1" => 384,
                _ => 256,
            },
            private_key,
            public_key,
            capabilities: vec!["SIGN".to_string(), "KEYAGREEMENT".to_string()],
            created_at: std::time::SystemTime::now(),
        };
        
        self.keys.write().unwrap().insert(handle, key);
        
        Ok(handle)
    }
    
    async fn sign(&self, key_handle: u32, data: &[u8]) -> Result<Vec<u8>, CerberusError> {
        use openssl::{
            hash::MessageDigest,
            sign::Signer,
        };
        
        let keys = self.keys.read().unwrap();
        let key = keys.get(&key_handle)
            .ok_or_else(|| CerberusError::HsmError("Key not found".to_string()))?;
        
        let pkey = openssl::pkey::PKey::private_key_from_der(&key.private_key)
            .map_err(|e| CerberusError::HsmError(e.to_string()))?;
        
        let mut signer = Signer::new(
            MessageDigest::sha256(),
            &pkey,
        ).map_err(|e| CerberusError::HsmError(e.to_string()))?;
        
        signer.update(data)
            .map_err(|e| CerberusError::HsmError(e.to_string()))?;
        
        signer.sign_to_vec()
            .map_err(|e| CerberusError::HsmError(e.to_string()))
    }
    
    async fn get_public_key(&self, key_handle: u32) -> Result<Vec<u8>, CerberusError> {
        let keys = self.keys.read().unwrap();
        let key = keys.get(&key_handle)
            .ok_or_else(|| CerberusError::HsmError("Key not found".to_string()))?;
        
        Ok(key.public_key.clone())
    }
    
    async fn get_key_handle(&self, label: &str) -> Result<u32, CerberusError> {
        let keys = self.keys.read().unwrap();
        
        for (handle, key) in keys.iter() {
            if key.label == label {
                return Ok(*handle);
            }
        }
        
        Err(CerberusError::HsmError(format!("Key with label '{}' not found", label)))
    }
    
    async fn import_key(&self, key_data: &[u8], label: &str) -> Result<u32, CerberusError> {
        // Try to parse as private key
        let pkey = openssl::pkey::PKey::private_key_from_der(key_data)
            .or_else(|_| openssl::pkey::PKey::private_key_from_pem(key_data))
            .map_err(|e| CerberusError::HsmError(e.to_string()))?;
        
        let private_key = pkey.private_key_to_der()
            .map_err(|e| CerberusError::HsmError(e.to_string()))?;
        
        let public_key = pkey.public_key_to_der()
            .map_err(|e| CerberusError::HsmError(e.to_string()))?;
        
        let handle = self.next_handle.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        
        let key = DummyKey {
            label: label.to_string(),
            algorithm: match pkey.id() {
                openssl::pkey::Id::RSA => "RSA".to_string(),
                openssl::pkey::Id::EC => "EC".to_string(),
                openssl::pkey::Id::ED25519 => "ED25519".to_string(),
                _ => "UNKNOWN".to_string(),
            },
            size: pkey.size() as u32 * 8,
            private_key,
            public_key,
            capabilities: vec!["SIGN".to_string(), "ENCRYPT".to_string(), "DECRYPT".to_string()],
            created_at: std::time::SystemTime::now(),
        };
        
        self.keys.write().unwrap().insert(handle, key);
        
        Ok(handle)
    }
    
    async fn delete_key(&self, key_handle: u32) -> Result<(), CerberusError> {
        self.keys.write().unwrap().remove(&key_handle);
        Ok(())
    }
    
    async fn list_keys(&self) -> Result<Vec<KeyInfo>, CerberusError> {
        let keys = self.keys.read().unwrap();
        let mut key_infos = Vec::new();
        
        for (handle, key) in keys.iter() {
            key_infos.push(KeyInfo {
                handle: *handle,
                label: key.label.clone(),
                algorithm: key.algorithm.clone(),
                size: key.size,
                capabilities: key.capabilities.clone(),
                created_at: key.created_at
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs(),
            });
        }
        
        Ok(key_infos)
    }
    
    async fn health_check(&self) -> Result<HSMHealth, CerberusError> {
        Ok(HSMHealth {
            temperature: 35.0,
            uptime_seconds: 3600,
            total_memory: 1024 * 1024 * 1024, // 1GB
            free_memory: 512 * 1024 * 1024, // 512MB
            key_count: self.keys.read().unwrap().len() as u32,
            active_sessions: 1,
            max_sessions: 100,
            status: HSMStatus::Healthy,
        })
    }
    
    async fn generate_random(&self, length: usize) -> Result<Vec<u8>, CerberusError> {
        use rand::RngCore;
        
        let mut rng = rand::thread_rng();
        let mut random = vec![0u8; length];
        rng.fill_bytes(&mut random);
        
        Ok(random)
    }
    
    async fn encrypt(&self, key_handle: u32, data: &[u8]) -> Result<Vec<u8>, CerberusError> {
        use openssl::rsa::Rsa;
        use openssl::pkey::PKey;
        
        let keys = self.keys.read().unwrap();
        let key = keys.get(&key_handle)
            .ok_or_else(|| CerberusError::HsmError("Key not found".to_string()))?;
        
        if key.algorithm != "RSA" {
            return Err(CerberusError::HsmError("Only RSA keys can encrypt".to_string()));
        }
        
        let rsa = Rsa::private_key_from_der(&key.private_key)
            .map_err(|e| CerberusError::HsmError(e.to_string()))?;
        
        let pkey = PKey::from_rsa(rsa)
            .map_err(|e| CerberusError::HsmError(e.to_string()))?;
        
        let mut encrypter = openssl::encrypt::Encrypter::new(&pkey)
            .map_err(|e| CerberusError::HsmError(e.to_string()))?;
        
        encrypter.set_rsa_padding(openssl::rsa::Padding::PKCS1_OAEP)
            .map_err(|e| CerberusError::HsmError(e.to_string()))?;
        
        let buffer_len = encrypter.encrypt_len(data)
            .map_err(|e| CerberusError::HsmError(e.to_string()))?;
        
        let mut encrypted = vec![0u8; buffer_len];
        let encrypted_len = encrypter.encrypt(data, &mut encrypted)
            .map_err(|e| CerberusError::HsmError(e.to_string()))?;
        
        encrypted.truncate(encrypted_len);
        
        Ok(encrypted)
    }
    
    async fn decrypt(&self, key_handle: u32, encrypted: &[u8]) -> Result<Vec<u8>, CerberusError> {
        use openssl::rsa::Rsa;
        use openssl::pkey::PKey;
        
        let keys = self.keys.read().unwrap();
        let key = keys.get(&key_handle)
            .ok_or_else(|| CerberusError::HsmError("Key not found".to_string()))?;
        
        if key.algorithm != "RSA" {
            return Err(CerberusError::HsmError("Only RSA keys can decrypt".to_string()));
        }
        
        let rsa = Rsa::private_key_from_der(&key.private_key)
            .map_err(|e| CerberusError::HsmError(e.to_string()))?;
        
        let pkey = PKey::from_rsa(rsa)
            .map_err(|e| CerberusError::HsmError(e.to_string()))?;
        
        let mut decrypter = openssl::encrypt::Decrypter::new(&pkey)
            .map_err(|e| CerberusError::HsmError(e.to_string()))?;
        
        decrypter.set_rsa_padding(openssl::rsa::Padding::PKCS1_OAEP)
            .map_err(|e| CerberusError::HsmError(e.to_string()))?;
        
        let buffer_len = decrypter.decrypt_len(encrypted)
            .map_err(|e| CerberusError::HsmError(e.to_string()))?;
        
        let mut decrypted = vec![0u8; buffer_len];
        let decrypted_len = decrypter.decrypt(encrypted, &mut decrypted)
            .map_err(|e| CerberusError::HsmError(e.to_string()))?;
        
        decrypted.truncate(decrypted_len);
        
        Ok(decrypted)
    }
}
