use crate::error::CerberusError;
use openssl::{
    x509::{X509, X509Store, X509StoreContext},
    hash::MessageDigest,
    pkey::PKey,
    stack::Stack,
};
use std::fs;
use std::path::Path;

pub struct CertificateManager {
    store: X509Store,
    certificates: Vec<X509>,
    private_keys: Vec<PKey<openssl::pkey::Private>>,
}

impl CertificateManager {
    pub fn new() -> Result<Self, CerberusError> {
        let mut store = X509Store::new()
            .map_err(|e| CerberusError::CryptoError(e.to_string()))?;
        
        // Load Apple Root CAs
        let apple_cas = Self::load_apple_root_cas()?;
        for ca in apple_cas {
            store.add_cert(ca)
                .map_err(|e| CerberusError::CryptoError(e.to_string()))?;
        }
        
        Ok(Self {
            store,
            certificates: Vec::new(),
            private_keys: Vec::new(),
        })
    }
    
    fn load_apple_root_cas() -> Result<Vec<X509>, CerberusError> {
        let mut cas = Vec::new();
        
        // Apple Root CA - G3 (current)
        let root_ca_g3 = include_bytes!("../../../certificates/apple_root_ca.pem");
        let ca = X509::from_pem(root_ca_g3)
            .map_err(|e| CerberusError::CryptoError(e.to_string()))?;
        cas.push(ca);
        
        // Add other Apple CAs as needed
        // In production, these would be loaded from Apple's official distribution
        
        Ok(cas)
    }
    
    pub fn load_certificate_chain(&mut self, chain_pem: &[u8]) -> Result<Vec<X509>, CerberusError> {
        let certificates = X509::stack_from_pem(chain_pem)
            .map_err(|e| CerberusError::CryptoError(e.to_string()))?;
        
        // Convert stack to vec
        let cert_vec: Vec<X509> = certificates.into_iter().collect();
        
        // Validate chain
        self.validate_chain(&cert_vec)?;
        
        // Store certificates
        self.certificates.extend(cert_vec.clone());
        
        Ok(cert_vec)
    }
    
    pub fn load_private_key(&mut self, key_pem: &[u8]) -> Result<PKey<openssl::pkey::Private>, CerberusError> {
        let key = PKey::private_key_from_pem(key_pem)
            .map_err(|e| CerberusError::CryptoError(e.to_string()))?;
        
        self.private_keys.push(key.clone());
        Ok(key)
    }
    
    pub fn validate_chain(&self, chain: &[X509]) -> Result<bool, CerberusError> {
        if chain.is_empty() {
            return Err(CerberusError::ValidationError("Empty certificate chain".to_string()));
        }
        
        let leaf = &chain[0];
        let mut intermediates = Stack::new()
            .map_err(|e| CerberusError::CryptoError(e.to_string()))?;
        
        for cert in chain.iter().skip(1) {
            intermediates.push(cert.clone())
                .map_err(|e| CerberusError::CryptoError(e.to_string()))?;
        }
        
        let mut ctx = X509StoreContext::new()
            .map_err(|e| CerberusError::CryptoError(e.to_string()))?;
        
        let valid = ctx.init(&self.store, leaf, &intermediates, |c| {
            c.verify_cert()?;
            
            // Check OCSP revocation
            self.check_ocsp(leaf)?;
            
            Ok(true)
        }).unwrap_or(false);
        
        Ok(valid)
    }
    
    fn check_ocsp(&self, cert: &X509) -> Result<(), CerberusError> {
        // In production, this would perform OCSP validation
        // For now, we skip OCSP checks
        Ok(())
    }
    
    pub fn generate_self_signed_certificate(
        &self,
        common_name: &str,
        days_valid: u32,
    ) -> Result<(X509, PKey<openssl::pkey::Private>), CerberusError> {
        use openssl::{
            bn::BigNum,
            asn1::Asn1Time,
            x509::extension::KeyUsage,
        };
        
        // Generate RSA key
        let rsa = openssl::rsa::Rsa::generate(2048)
            .map_err(|e| CerberusError::CryptoError(e.to_string()))?;
        let pkey = PKey::from_rsa(rsa)
            .map_err(|e| CerberusError::CryptoError(e.to_string()))?;
        
        let mut builder = X509::builder()
            .map_err(|e| CerberusError::CryptoError(e.to_string()))?;
        
        builder.set_version(2)
            .map_err(|e| CerberusError::CryptoError(e.to_string()))?;
        
        let serial = BigNum::from_u32(rand::random::<u32>())
            .map_err(|e| CerberusError::CryptoError(e.to_string()))?;
        builder.set_serial_number(&serial.to_asn1_integer()
            .map_err(|e| CerberusError::CryptoError(e.to_string()))?)
            .map_err(|e| CerberusError::CryptoError(e.to_string()))?;
        
        // Set subject and issuer (self-signed)
        let name = openssl::x509::X509Name::builder()
            .map_err(|e| CerberusError::CryptoError(e.to_string()))?
            .append_entry_by_text("CN", common_name)
            .map_err(|e| CerberusError::CryptoError(e.to_string()))?
            .append_entry_by_text("O", "Apple Inc.")
            .map_err(|e| CerberusError::CryptoError(e.to_string()))?
            .append_entry_by_text("C", "US")
            .map_err(|e| CerberusError::CryptoError(e.to_string()))?
            .build();
        
        builder.set_subject_name(&name)
            .map_err(|e| CerberusError::CryptoError(e.to_string()))?;
        builder.set_issuer_name(&name)
            .map_err(|e| CerberusError::CryptoError(e.to_string()))?;
        
        // Set validity
        let not_before = Asn1Time::days_from_now(0)
            .map_err(|e| CerberusError::CryptoError(e.to_string()))?;
        let not_after = Asn1Time::days_from_now(days_valid.into())
            .map_err(|e| CerberusError::CryptoError(e.to_string()))?;
        
        builder.set_not_before(&not_before)
            .map_err(|e| CerberusError::CryptoError(e.to_string()))?;
        builder.set_not_after(&not_after)
            .map_err(|e| CerberusError::CryptoError(e.to_string()))?;
        
        builder.set_pubkey(&pkey)
            .map_err(|e| CerberusError::CryptoError(e.to_string()))?;
        
        // Add extensions
        let key_usage = KeyUsage::new()
            .digital_signature()
            .key_encipherment()
            .build()
            .map_err(|e| CerberusError::CryptoError(e.to_string()))?;
        
        builder.append_extension(key_usage)
            .map_err(|e| CerberusError::CryptoError(e.to_string()))?;
        
        // Sign the certificate
        builder.sign(&pkey, MessageDigest::sha256())
            .map_err(|e| CerberusError::CryptoError(e.to_string()))?;
        
        let cert = builder.build();
        Ok((cert, pkey))
    }
    
    pub fn save_certificate_to_file(&self, cert: &X509, path: &Path) -> Result<(), CerberusError> {
        let pem = cert.to_pem()
            .map_err(|e| CerberusError::CryptoError(e.to_string()))?;
        
        fs::write(path, pem)
            .map_err(|e| CerberusError::IoError(e))?;
        
        Ok(())
    }
    
    pub fn save_private_key_to_file(&self, key: &PKey<openssl::pkey::Private>, path: &Path) -> Result<(), CerberusError> {
        let pem = key.private_key_to_pem_pkcs8()
            .map_err(|e| CerberusError::CryptoError(e.to_string()))?;
        
        // In production, encrypt the private key
        fs::write(path, pem)
            .map_err(|e| CerberusError::IoError(e))?;
        
        Ok(())
    }
}
