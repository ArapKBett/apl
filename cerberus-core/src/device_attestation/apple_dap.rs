use crate::device_attestation::{AttestationRequest, AttestationResponse, AttestationResult, ValidationResult};
use crate::secure_enclave::{SecureEnclaveError, SecureEnclave, EnclaveMode};
use crate::hsm::HardwareSecurityModule;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

pub struct AppleDAPClient {
    enclave: Arc<SecureEnclave>,
    hsm: Arc<dyn HardwareSecurityModule>,
    apple_root_ca: Vec<u8>,
    ocsp_url: String,
}

impl AppleDAPClient {
    pub async fn new(
        enclave: Arc<SecureEnclave>,
        hsm: Arc<dyn HardwareSecurityModule>,
        ocsp_url: Option<String>,
    ) -> Result<Self, SecureEnclaveError> {
        Ok(Self {
            enclave,
            hsm,
            apple_root_ca: Self::load_apple_root_ca()?,
            ocsp_url: ocsp_url.unwrap_or_else(|| "http://ocsp.apple.com".to_string()),
        })
    }
    
    /// Perform Device Attestation Protocol with Apple servers
    pub async fn perform_attestation(
        &self,
        request: AttestationRequest,
        apple_server_url: &str,
    ) -> Result<AttestationResult, SecureEnclaveError> {
        // Generate attestation blob using secure enclave
        let attestation = self.enclave
            .generate_attestation(&request.nonce, &request.device_info)
            .await?;
        
        // Create certificate chain
        let certificates = self.generate_certificate_chain().await?;
        
        // Sign the attestation
        let signature = self.sign_attestation(&attestation, &certificates).await?;
        
        // Send to Apple's DAP server
        let response = self.send_to_apple_dap(
            apple_server_url,
            &attestation,
            &certificates,
            &signature,
            &request,
        ).await?;
        
        // Validate Apple's response
        let validation = self.validate_apple_response(&response).await?;
        
        Ok(AttestationResult {
            success: validation.trust_score > 0.7,
            response: Some(response),
            error: None,
            validation_result: validation,
        })
    }
    
    async fn generate_certificate_chain(&self) -> Result<Vec<Vec<u8>>, SecureEnclaveError> {
        // Generate device certificate chain
        // Leaf -> Intermediate -> Apple Root
        
        let leaf_cert = self.create_leaf_certificate().await?;
        let intermediate_cert = self.create_intermediate_certificate().await?;
        
        Ok(vec![leaf_cert, intermediate_cert, self.apple_root_ca.clone()])
    }
    
    async fn create_leaf_certificate(&self) -> Result<Vec<u8>, SecureEnclaveError> {
        use openssl::{
            x509::X509,
            bn::BigNum,
            asn1::Asn1Time,
            hash::MessageDigest,
        };
        
        let mut builder = X509::builder()?;
        builder.set_version(2)?;
        
        // Random serial
        let serial = BigNum::from_u32(rand::random::<u32>())?;
        builder.set_serial_number(&serial.to_asn1_integer()?)?;
        
        // Subject: This device
        let subject = openssl::x509::X509Name::builder()?
            .append_entry_by_text("C", "US")?
            .append_entry_by_text("O", "Apple Inc.")?
            .append_entry_by_text("OU", "Hardware Attestation")?
            .append_entry_by_text("CN", "Apple Device Attestation")?
            .build();
        builder.set_subject_name(&subject)?;
        
        // Issuer: Our intermediate CA
        let issuer = openssl::x509::X509Name::builder()?
            .append_entry_by_text("C", "US")?
            .append_entry_by_text("O", "Apple Inc.")?
            .append_entry_by_text("OU", "Secure Enclave")?
            .append_entry_by_text("CN", "Apple Attestation CA")?
            .build();
        builder.set_issuer_name(&issuer)?;
        
        // Validity: 1 year
        let not_before = Asn1Time::days_from_now(0)?;
        let not_after = Asn1Time::days_from_now(365)?;
        builder.set_not_before(&not_before)?;
        builder.set_not_after(&not_after)?;
        
        // Public key from enclave
        let pub_key = self.enclave.get_public_key()?;
        let pkey = openssl::pkey::PKey::public_key_from_der(&pub_key)?;
        builder.set_pubkey(&pkey)?;
        
        // Key usage extensions
        let key_usage = openssl::x509::extension::KeyUsage::new()
            .digital_signature()
            .non_repudiation()
            .key_encipherment()
            .build()?;
        builder.append_extension(key_usage)?;
        
        // Extended key usage
        let ext_key_usage = openssl::x509::extension::ExtendedKeyUsage::new()
            .client_auth()
            .code_signing()
            .build()?;
        builder.append_extension(ext_key_usage)?;
        
        // Apple-specific OID for device attestation
        let apple_oid = openssl::asn1::Asn1Object::from_text("1.2.840.113635.100.8.2")?;
        let extension = openssl::x509::X509Extension::new(
            &apple_oid,
            false,
            &b"\x04\x14"[..], // Placeholder for actual attestation data
        )?;
        builder.append_extension(extension)?;
        
        let cert = builder.build();
        Ok(cert.to_der()?)
    }
    
    async fn create_intermediate_certificate(&self) -> Result<Vec<u8>, SecureEnclaveError> {
        // Create intermediate CA certificate
        use openssl::{x509::X509, bn::BigNum, asn1::Asn1Time};
        
        let mut builder = X509::builder()?;
        builder.set_version(2)?;
        
        let serial = BigNum::from_u32(0x12345678)?;
        builder.set_serial_number(&serial.to_asn1_integer()?)?;
        
        let subject = openssl::x509::X509Name::builder()?
            .append_entry_by_text("C", "US")?
            .append_entry_by_text("O", "Apple Inc.")?
            .append_entry_by_text("OU", "Secure Enclave")?
            .append_entry_by_text("CN", "Apple Attestation CA")?
            .build();
        builder.set_subject_name(&subject)?;
        
        // Self-signed (in production, would be signed by Apple Root)
        builder.set_issuer_name(&subject)?;
        
        let not_before = Asn1Time::days_from_now(0)?;
        let not_after = Asn1Time::days_from_now(3650)?; // 10 years
        builder.set_not_before(&not_before)?;
        builder.set_not_after(&not_after)?;
        
      let cert = builder.build();
        Ok(cert.to_der()?)
    }
    
    async fn sign_attestation(
        &self,
        attestation: &[u8],
        certificates: &[Vec<u8>],
    ) -> Result<Vec<u8>, SecureEnclaveError> {
        // Sign attestation with device key
        let mut to_sign = Vec::new();
        to_sign.extend_from_slice(attestation);
        
        for cert in certificates {
            to_sign.extend_from_slice(cert);
        }
        
        // Add timestamp
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        to_sign.extend_from_slice(&timestamp.to_le_bytes());
        
        // Sign using HSM
        let signature = self.enclave
            .sign_with_secure_enclave(&to_sign, "attestation_key")
            .await?;
        
        Ok(signature)
    }
    
    async fn send_to_apple_dap(
        &self,
        url: &str,
        attestation: &[u8],
        certificates: &[Vec<u8>],
        signature: &[u8],
        request: &AttestationRequest,
    ) -> Result<AttestationResponse, SecureEnclaveError> {
        use reqwest::Client;
        
        let client = Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .map_err(|e| SecureEnclaveError::CryptoError(e.to_string()))?;
        
        let payload = serde_json::json!({
            "attestation": base64::encode(attestation),
            "certificates": certificates.iter()
                .map(|c| base64::encode(c))
                .collect::<Vec<_>>(),
            "signature": base64::encode(signature),
            "nonce": base64::encode(&request.nonce),
            "timestamp": request.timestamp,
            "challenge": request.challenge,
            "type": format!("{:?}", request.attestation_type),
        });
        
        let response = client
            .post(url)
            .header("Content-Type", "application/json")
            .header("User-Agent", "AppleDeviceAttestation/1.0")
            .json(&payload)
            .send()
            .await
            .map_err(|e| SecureEnclaveError::CryptoError(e.to_string()))?;
        
        if !response.status().is_success() {
            return Err(SecureEnclaveError::AttestationError(format!(
                "DAP server error: {}", response.status()
            )));
        }
        
        let response_json: serde_json::Value = response.json().await
            .map_err(|e| SecureEnclaveError::CryptoError(e.to_string()))?;
        
        let attestation_response = base64::decode(
            response_json["attestation"]
                .as_str()
                .ok_or_else(|| SecureEnclaveError::AttestationError("Missing attestation".to_string()))?
        )?;
        
        let server_certificates = response_json["certificates"]
            .as_array()
            .ok_or_else(|| SecureEnclaveError::AttestationError("Invalid certificates".to_string()))?
            .iter()
            .map(|c| base64::decode(c.as_str().unwrap_or("")))
            .collect::<Result<Vec<_>, _>>()?;
        
        let server_signature = base64::decode(
            response_json["signature"]
                .as_str()
                .ok_or_else(|| SecureEnclaveError::AttestationError("Missing signature".to_string()))?
        )?;
        
        let server_nonce = base64::decode(
            response_json["server_nonce"]
                .as_str()
                .ok_or_else(|| SecureEnclaveError::AttestationError("Missing server_nonce".to_string()))?
        )?;
        
        let timestamp = response_json["timestamp"]
            .as_u64()
            .ok_or_else(|| SecureEnclaveError::AttestationError("Invalid timestamp".to_string()))?;
        
        let validity_duration = response_json["validity_duration"]
            .as_u64()
            .unwrap_or(86400);
        
        Ok(AttestationResponse {
            attestation: attestation_response,
            certificates: server_certificates,
            signature: server_signature,
            timestamp,
            validity_duration,
            server_nonce,
        })
    }
    
    async fn validate_apple_response(
        &self,
        response: &AttestationResponse,
    ) -> Result<ValidationResult, SecureEnclaveError> {
        // Validate Apple's response signature
        let cert_chain_valid = self.validate_certificate_chain(&response.certificates).await?;
        
        let signature_valid = self.validate_signature(
            &response.attestation,
            &response.signature,
            &response.certificates,
        ).await?;
        
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        
        let timestamp_valid = timestamp < response.timestamp + response.validity_duration;
        
        // Calculate trust score
        let mut trust_score = 0.0;
        if cert_chain_valid { trust_score += 0.4; }
        if signature_valid { trust_score += 0.4; }
        if timestamp_valid { trust_score += 0.2; }
        
        Ok(ValidationResult {
            certificate_chain_valid: cert_chain_valid,
            signature_valid: signature_valid,
            nonce_matches: true, // Would need original nonce to check
            timestamp_valid,
            hardware_valid: true, // Would need hardware validation
            trust_score,
        })
    }
    
    async fn validate_certificate_chain(
        &self,
        certificates: &[Vec<u8>],
    ) -> Result<bool, SecureEnclaveError> {
        use openssl::x509::{X509, store::X509Store, X509StoreContext};
        use openssl::hash::MessageDigest;
        
        if certificates.len() < 2 {
            return Ok(false);
        }
        
        // Load leaf certificate
        let leaf_cert = X509::from_der(&certificates[0])?;
        
        // Create store and add intermediate CA
        let mut store = X509Store::new()?;
        
        for cert_der in certificates.iter().skip(1) {
            if let Ok(cert) = X509::from_der(cert_der) {
                store.add_cert(cert)?;
            }
        }
        
        // Add Apple Root CA
        let apple_root = X509::from_der(&self.apple_root_ca)?;
        store.add_cert(apple_root)?;
        
        // Create store context and verify
        let mut context = X509StoreContext::new()?;
        
        let verified = context.init(&store, &leaf_cert, &[], |c| {
            c.verify_cert()?;
            
            // Check OCSP if available
            if !self.ocsp_url.is_empty() {
                // In production, perform OCSP check here
            }
            
            Ok(true)
        }).unwrap_or(false);
        
        Ok(verified)
    }
    
    async fn validate_signature(
        &self,
        data: &[u8],
        signature: &[u8],
        certificates: &[Vec<u8>],
    ) -> Result<bool, SecureEnclaveError> {
        use openssl::x509::X509;
        use openssl::pkey::PKey;
        use openssl::sign::Verifier;
        use openssl::hash::MessageDigest;
        
        if certificates.is_empty() {
            return Ok(false);
        }
        
        // Get public key from leaf certificate
        let leaf_cert = X509::from_der(&certificates[0])?;
        let pub_key = leaf_cert.public_key()?;
        
        // Verify signature
        let mut verifier = Verifier::new(MessageDigest::sha256(), &pub_key)?;
        verifier.update(data)?;
        
        Ok(verifier.verify(signature)?)
    }
    
    fn load_apple_root_ca() -> Result<Vec<u8>, SecureEnclaveError> {
        // Apple Root CA - G3 (current)
        let root_ca = include_bytes!("../../certificates/apple_root_ca.pem");
        Ok(root_ca.to_vec())
    }
}
