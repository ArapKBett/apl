use ::yubihsm::{Client, Credentials, HttpConnector, ObjectInfo, ObjectType};
// The "::" at the start forces Rust to look at the root/external crates
use super::{HardwareSecurityModule, KeyInfo, HSMHealth, HSMStatus};
use crate::error::CerberusError;
use async_trait::async_trait;
use yubihsm::{Client, Credentials, HttpConnector, ObjectInfo, ObjectType};

pub struct YubiHSM {
    client: Client,
}

impl YubiHSM {
    pub async fn connect_with_credentials(
        connector: HttpConnector,
        credentials: Credentials,
    ) -> Result<Self, CerberusError> {
        let client = Client::open(connector, credentials, true)
            .await
            .map_err(|e| CerberusError::HsmError(e.to_string()))?;
        
        Ok(Self { client })
    }
}

#[async_trait]
impl HardwareSecurityModule for YubiHSM {
    async fn connect(connection_string: &str) -> Result<Self, CerberusError> {
        // Parse connection string: http://host:port:authkeyid:password
        let parts: Vec<&str> = connection_string.split(':').collect();
        if parts.len() != 4 {
            return Err(CerberusError::HsmError(
                "Invalid connection string format. Expected: http://host:port:authkeyid:password".to_string()
            ));
        }
        
        let url = format!("{}:{}", parts[0], parts[1]);
        let authkey_id = parts[2].parse::<u16>()
            .map_err(|e| CerberusError::HsmError(format!("Invalid authkey ID: {}", e)))?;
        let password = parts[3].to_string();
        
        let connector = HttpConnector::new(&url)
            .map_err(|e| CerberusError::HsmError(e.to_string()))?;
        
        let credentials = Credentials::new_with_password(authkey_id, password);
        
        Self::connect_with_credentials(connector, credentials).await
    }
    
    async fn generate_rsa_key(&self, bits: u32, label: &str) -> Result<u32, CerberusError> {
        let capabilities = yubihsm::Capability::all();
        let algorithm = match bits {
            2048 => yubihsm::rsa::Algorithm::Rsa2048,
            3072 => yubihsm::rsa::Algorithm::Rsa3072,
            4096 => yubihsm::rsa::Algorithm::Rsa4096,
            _ => return Err(CerberusError::HsmError(
                format!("Unsupported RSA key size: {}", bits)
            )),
        };
        
        let key_id = self.client.generate_asymmetric_key(
            yubihsm::ObjectId::zero(),
            label,
            1, // Domains
            capabilities,
            algorithm,
        ).await
        .map_err(|e| CerberusError::HsmError(e.to_string()))?;
        
        Ok(key_id.into())
    }
    
    async fn generate_ecc_key(&self, curve: &str, label: &str) -> Result<u32, CerberusError> {
        let capabilities = yubihsm::Capability::all();
        let algorithm = match curve {
            "prime256v1" => yubihsm::asymmetric::Algorithm::EcP256,
            "secp384r1" => yubihsm::asymmetric::Algorithm::EcP384,
            "curve25519" => yubihsm::asymmetric::Algorithm::EcCurve25519,
            _ => return Err(CerberusError::HsmError(
                format!("Unsupported curve: {}", curve)
            )),
        };
        
        let key_id = self.client.generate_asymmetric_key(
            yubihsm::ObjectId::zero(),
            label,
            1, // Domains
            capabilities,
            algorithm,
        ).await
        .map_err(|e| CerberusError::HsmError(e.to_string()))?;
        
        Ok(key_id.into())
    }
    
    async fn sign(&self, key_handle: u32, data: &[u8]) -> Result<Vec<u8>, CerberusError> {
        let key_id = yubihsm::ObjectId::from(key_handle);
        
        // First, get the key info to determine algorithm
        let objects = self.client.list_objects().await
            .map_err(|e| CerberusError::HsmError(e.to_string()))?;
        
        let key_info = objects.iter()
            .find(|obj| obj.object_id == key_id)
            .ok_or_else(|| CerberusError::HsmError("Key not found".to_string()))?;
        
        match key_info.object_type {
            ObjectType::AsymmetricKey => {
                let signature = self.client.sign_pkcs1v1_5(
                    key_id,
                    yubihsm::asymmetric::Algorithm::RsaPkcs1Sha256,
                    data,
                ).await
                .map_err(|e| CerberusError::HsmError(e.to_string()))?;
                
                Ok(signature)
            }
            _ => Err(CerberusError::HsmError("Unsupported key type for signing".to_string())),
        }
    }
    
    async fn get_public_key(&self, key_handle: u32) -> Result<Vec<u8>, CerberusError> {
        let key_id = yubihsm::ObjectId::from(key_handle);
        
        let public_key = self.client.get_public_key(key_id).await
            .map_err(|e| CerberusError::HsmError(e.to_string()))?;
        
        Ok(public_key.to_vec())
    }
    
    async fn get_key_handle(&self, label: &str) -> Result<u32, CerberusError> {
        let objects = self.client.list_objects().await
            .map_err(|e| CerberusError::HsmError(e.to_string()))?;
        
        for obj in objects {
            if obj.label == label {
                return Ok(obj.object_id.into());
            }
        }
        
        Err(CerberusError::HsmError(format!("Key with label '{}' not found", label)))
    }
    
    async fn import_key(&self, key_data: &[u8], label: &str) -> Result<u32, CerberusError> {
        // Try to parse as RSA private key
        if let Ok(rsa_key) = openssl::rsa::Rsa::private_key_from_der(key_data) {
            let key_id = self.client.put_asymmetric_key(
                yubihsm::ObjectId::zero(),
                label,
                1, // Domains
                yubihsm::Capability::all(),
                yubihsm::asymmetric::Algorithm::Rsa2048,
                rsa_key,
            ).await
            .map_err(|e| CerberusError::HsmError(e.to_string()))?;
            
            return Ok(key_id.into());
        }
        
        // Try to parse as EC private key
        if let Ok(ec_key) = openssl::ec::EcKey::private_key_from_der(key_data) {
            let algorithm = match ec_key.group().curve_name() {
                Some(openssl::nid::Nid::X9_62_PRIME256V1) => yubihsm::asymmetric::Algorithm::EcP256,
                Some(openssl::nid::Nid::SECP384R1) => yubihsm::asymmetric::Algorithm::EcP384,
                _ => return Err(CerberusError::HsmError("Unsupported EC curve".to_string())),
            };
            
            let key_id = self.client.put_asymmetric_key(
                yubihsm::ObjectId::zero(),
                label,
                1,
                yubihsm::Capability::all(),
                algorithm,
                ec_key,
            ).await
            .map_err(|e| CerberusError::HsmError(e.to_string()))?;
            
            return Ok(key_id.into());
        }
        
        Err(CerberusError::HsmError("Unsupported key format".to_string()))
    }
    
    async fn delete_key(&self, key_handle: u32) -> Result<(), CerberusError> {
        let key_id = yubihsm::ObjectId::from(key_handle);
        
        self.client.delete_object(key_id, ObjectType::AsymmetricKey).await
            .map_err(|e| CerberusError::HsmError(e.to_string()))?;
        
        Ok(())
    }
    
    async fn list_keys(&self) -> Result<Vec<KeyInfo>, CerberusError> {
        let objects = self.client.list_objects().await
            .map_err(|e| CerberusError::HsmError(e.to_string()))?;
        
        let mut key_infos = Vec::new();
        
        for obj in objects {
            if obj.object_type == ObjectType::AsymmetricKey {
                key_infos.push(KeyInfo {
                    handle: obj.object_id.into(),
                    label: obj.label.clone(),
                    algorithm: format!("{:?}", obj.algorithm),
                    size: match obj.algorithm {
                        yubihsm::asymmetric::Algorithm::Rsa2048 => 2048,
                        yubihsm::asymmetric::Algorithm::Rsa3072 => 3072,
                        yubihsm::asymmetric::Algorithm::Rsa4096 => 4096,
                        yubihsm::asymmetric::Algorithm::EcP256 => 256,
                        yubihsm::asymmetric::Algorithm::EcP384 => 384,
                        yubihsm::asymmetric::Algorithm::EcCurve25519 => 256,
                        _ => 0,
                    },
                    capabilities: vec![], // Would need to parse from obj.capabilities
                    created_at: 0, // Not available in basic API
                });
            }
        }
        
        Ok(key_infos)
    }
    
    async fn health_check(&self) -> Result<HSMHealth, CerberusError> {
        // YubiHSM doesn't provide detailed health info via basic API
        // We can at least verify connectivity
        match self.client.get_device_info().await {
            Ok(_) => Ok(HSMHealth {
                temperature: 0.0,
                uptime_seconds: 0,
                total_memory: 0,
                free_memory: 0,
                key_count: 0,
                active_sessions: 0,
                max_sessions: 0,
                status: HSMStatus::Healthy,
            }),
            Err(e) => Ok(HSMHealth {
                temperature: 0.0,
                uptime_seconds: 0,
                total_memory: 0,
                free_memory: 0,
                key_count: 0,
                active_sessions: 0,
                max_sessions: 0,
                status: HSMStatus::Error,
            }),
        }
    }
    
    async fn generate_random(&self, length: usize) -> Result<Vec<u8>, CerberusError> {
        let random = self.client.get_pseudo_random(length as u16).await
            .map_err(|e| CerberusError::HsmError(e.to_string()))?;
        
        Ok(random)
    }
    
    async fn encrypt(&self, key_handle: u32, data: &[u8]) -> Result<Vec<u8>, CerberusError> {
        let key_id = yubihsm::ObjectId::from(key_handle);
        
        let encrypted = self.client.decrypt_pkcs1v1_5(key_id, data).await
            .map_err(|e| CerberusError::HsmError(e.to_string()))?;
        
        Ok(encrypted)
    }
    
    async fn decrypt(&self, key_handle: u32, encrypted: &[u8]) -> Result<Vec<u8>, CerberusError> {
        let key_id = yubihsm::ObjectId::from(key_handle);
        
        let decrypted = self.client.decrypt_pkcs1v1_5(key_id, encrypted).await
            .map_err(|e| CerberusError::HsmError(e.to_string()))?;
        
        Ok(decrypted)
    }
}
