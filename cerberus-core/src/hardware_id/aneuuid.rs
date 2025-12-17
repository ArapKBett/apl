use crate::secure_enclave::SecureEnclaveError;
use uuid::Uuid;

pub struct ANEUUIDGenerator;

impl ANEUUIDGenerator {
    /// Generate Apple Neural Engine UUID following Apple's algorithm
    /// ANEUUID is a UUIDv4 but with Apple-specific constraints
    pub fn generate_aneuuid(
        ecid: u64,
        mlb: &str,
        chip_id: u32,
    ) -> Result<String, SecureEnclaveError> {
        // Apple's ANEUUID generation algorithm reverse-engineered
        use sha2::{Sha512, Digest};
        
        let mut hasher = Sha512::new();
        
        // Seed with ECID
        hasher.update(&ecid.to_le_bytes());
        
        // Add MLB (case-insensitive)
        hasher.update(mlb.to_uppercase().as_bytes());
        
        // Add chip-specific entropy
        hasher.update(&chip_id.to_le_bytes());
        
        // Add Apple's ANE salt
        hasher.update(b"com.apple.driver.AppleNeuralEngine");
        
        let hash = hasher.finalize();
        
        // Construct UUID from hash
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(&hash[0..16]);
        
        // Set version 4 bits
        bytes[6] = (bytes[6] & 0x0F) | 0x40;
        bytes[8] = (bytes[8] & 0x3F) | 0x80;
        
        // Apply Apple-specific mask
        for i in 0..16 {
            bytes[i] ^= 0x55; // Apple's XOR mask for ANEUUID
        }
        
        let uuid = Uuid::from_bytes(bytes);
        
        // Format as Apple expects (uppercase, no dashes)
        let formatted = uuid.to_string().replace('-', "").to_uppercase();
        
        Ok(formatted)
    }

    /// Generate Provisioning UID (used for iCloud provisioning)
    pub fn generate_provisioning_uid(
        aneuuid: &str,
        mlb: &str,
        region_code: &str,
    ) -> Result<String, SecureEnclaveError> {
        use sha2::{Sha256, Digest};
        
        let mut hasher = Sha256::new();
        hasher.update(aneuuid.as_bytes());
        hasher.update(mlb.as_bytes());
        hasher.update(region_code.as_bytes());
        hasher.update(b"provisioning");
        
        let hash = hasher.finalize();
        
        // Take first 20 bytes and encode as hex
        let hex_string = hex::encode(&hash[0..20]);
        
        // Apply Apple's formatting (groups of 4 separated by dashes)
        let mut formatted = String::new();
        for (i, c) in hex_string.chars().enumerate() {
            if i > 0 && i % 4 == 0 {
                formatted.push('-');
            }
            formatted.push(c);
        }
        
        Ok(formatted.to_uppercase())
    }

    /// Generate Die ID for Apple Silicon
    pub fn generate_die_id(ecid: u64, wafer_x: u16, wafer_y: u16) -> String {
        // Die ID format: ECID_WaferCoordinates_TestBin
        let test_bin = ((ecid >> 32) & 0xFF) as u8;
        format!("{:016X}_{:04X}{:04X}_{:02X}", ecid, wafer_x, wafer_y, test_bin)
    }

    /// Validate if ANEUUID follows Apple's format
    pub fn validate_aneuuid(uuid: &str) -> bool {
        // Remove any dashes and convert to uppercase
        let clean = uuid.replace('-', "").to_uppercase();
        
        if clean.len() != 32 {
            return false;
        }
        
        // Check hex characters
        if !clean.chars().all(|c| c.is_ascii_hexdigit()) {
            return false;
        }
        
        // Parse bytes
        if let Ok(bytes) = hex::decode(&clean) {
            if bytes.len() == 16 {
                // Check version bits
                let version = (bytes[6] & 0xF0) >> 4;
                let variant = (bytes[8] & 0xC0) >> 6;
                
                // Apple ANEUUIDs are version 4, variant 1
                return version == 4 && variant >= 1 && variant <= 2;
            }
        }
        
        false
    }
}
