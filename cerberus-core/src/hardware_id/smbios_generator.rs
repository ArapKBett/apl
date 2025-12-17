use crate::hardware_id::{AppleHardwareIDs, HardwareConfig, BoardType, ChipType};
use crate::secure_enclave::SecureEnclaveError;
use std::collections::HashMap;

pub struct SMBIOSGenerator;

impl SMBIOSGenerator {
    pub fn generate_smbios(
        config: &HardwareConfig,
        hw_ids: &AppleHardwareIDs,
    ) -> Result<HashMap<String, Vec<u8>>, SecureEnclaveError> {
        let mut smbios = HashMap::new();
        
        // Type 0 - BIOS Information
        smbios.insert("BIOS".to_string(), Self::generate_type0(config, hw_ids)?);
        
        // Type 1 - System Information
        smbios.insert("System".to_string(), Self::generate_type1(config, hw_ids)?);
        
        // Type 2 - Base Board Information
        smbios.insert("BaseBoard".to_string(), Self::generate_type2(config, hw_ids)?);
        
        // Type 3 - Chassis Information
        smbios.insert("Chassis".to_string(), Self::generate_type3(config, hw_ids)?);
        
        // Type 4 - Processor Information
        smbios.insert("Processor".to_string(), Self::generate_type4(config, hw_ids)?);
        
        // Type 17 - Memory Device
        smbios.insert("Memory".to_string(), Self::generate_type17(config, hw_ids)?);
        
        // Apple-specific types
        smbios.insert("Apple".to_string(), Self::generate_apple_type(config, hw_ids)?);
        
        Ok(smbios)
    }

    fn generate_type0(
        config: &HardwareConfig,
        hw_ids: &AppleHardwareIDs,
    ) -> Result<Vec<u8>, SecureEnclaveError> {
        let mut data = Vec::new();
        
        // SMBIOS header
        data.push(0); // Type 0
        data.push(24); // Length
        data.push(1); // Handle (LSB)
        data.push(0); // Handle (MSB)
        
        // Vendor = "Apple Inc."
        let vendor = b"Apple Inc.\0";
        data.push(1); // Vendor string index
        data.extend_from_slice(&[0x00; 7]); // BIOS Version, Date, etc.
        
        // BIOS Characteristics
        data.extend_from_slice(&[0x00, 0x00, 0x00, 0x80]); // UEFI supported
        
        // BIOS Characteristics Extension Byte 1
        data.push(0x0C); // ACPI, USB Legacy
        
        // BIOS Revision
        data.push(0x01);
        data.push(0x00);
        
        // Strings
        data.extend_from_slice(vendor);
        data.push(0); // End of structure
        
        Ok(data)
    }

    fn generate_type1(
        config: &HardwareConfig,
        hw_ids: &AppleHardwareIDs,
    ) -> Result<Vec<u8>, SecureEnclaveError> {
        let mut data = Vec::new();
        
        // SMBIOS header
        data.push(1); // Type 1
        data.push(27); // Length
        data.push(2); // Handle (LSB)
        data.push(0); // Handle (MSB)
        
        // Manufacturer string index
        data.push(1); // "Apple Inc."
        
        // Product Name
        let product_name = match config.model.as_str() {
            "MacBookPro" => "MacBook Pro\0",
            "MacBookAir" => "MacBook Air\0",
            "MacMini" => "Mac mini\0",
            "iMac" => "iMac\0",
            "MacPro" => "Mac Pro\0",
            "MacStudio" => "Mac Studio\0",
            _ => "Apple Computer\0",
        };
        data.push(2); // Product name string index
        
        // Version, Serial, UUID, SKU, Family
        data.push(0); // Version - none
        data.push(3); // Serial number string index
        data.push(0); // UUID - filled later
        data.push(0); // Wake-up Type
        data.push(4); // SKU string index
        data.push(5); // Family string index
        
        // Strings
        data.extend_from_slice(b"Apple Inc.\0");
        data.extend_from_slice(product_name.as_bytes());
        data.extend_from_slice(hw_ids.serial.as_bytes());
        data.push(0);
        
        // SKU
        let sku = format!("{}-{}", config.model, config.year);
        data.extend_from_slice(sku.as_bytes());
        data.push(0);
        
        // Family
        data.extend_from_slice(b"Mac\0");
        
        // Insert UUID (16 bytes) at offset 8
        let uuid = Self::generate_smbios_uuid(&hw_ids.ecid);
        data.splice(8..24, uuid.iter().cloned());
        
        data.push(0); // End of structure
        
        Ok(data)
    }

    fn generate_smbios_uuid(ecid: &u64) -> [u8; 16] {
        // Generate SMBIOS UUID from ECID and Apple's algorithm
        use sha2::{Sha256, Digest};
        
        let mut hasher = Sha256::new();
        hasher.update(ecid.to_le_bytes());
        hasher.update(b"AppleSMBIOSUUID");
        
        let hash = hasher.finalize();
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&hash[0..16]);
        
        // Set version bits for UUID v4
        uuid[6] = (uuid[6] & 0x0F) | 0x40; // Version 4
        uuid[8] = (uuid[8] & 0x3F) | 0x80; // Variant 1
        
        uuid
    }

    fn generate_type2(
        config: &HardwareConfig,
        hw_ids: &AppleHardwareIDs,
    ) -> Result<Vec<u8>, SecureEnclaveError> {
        let mut data = Vec::new();
        
        data.push(2); // Type 2
        data.push(15); // Length
        data.push(3); // Handle
        data.push(0);
        
        // Manufacturer, Product, Version, Serial, Asset Tag
        data.push(1); // Manufacturer "Apple Inc."
        data.push(6); // Product string index
        data.push(0); // Version
        data.push(7); // Serial (MLB)
        data.push(0); // Asset Tag
        data.push(0x02); // Feature Flags (Replaceable)
        data.push(0x00); // Location in Chassis
        data.push(0x03); // Chassis Handle (points to Type 3)
        data.push(0x03); // Board Type (Motherboard)
        
        // Strings
        data.extend_from_slice(b"Apple Inc.\0");
        
        // Product (Board ID)
        data.extend_from_slice(hw_ids.board_id.as_bytes());
        data.push(0);
        
        // MLB as serial
        data.extend_from_slice(hw_ids.mlb.as_bytes());
        data.push(0);
        
        data.push(0); // End
        
        Ok(data)
    }

    fn generate_apple_type(
        config: &HardwareConfig,
        hw_ids: &AppleHardwareIDs,
    ) -> Result<Vec<u8>, SecureEnclaveError> {
        // Apple-specific SMBIOS type (type 133)
        let mut data = Vec::new();
        
        data.push(133); // Apple-specific type
        data.push(32); // Length
        data.push(0xFF); // Handle LSB
        data.push(0x00); // Handle MSB
        
        // Model identifier
        data.extend_from_slice(hw_ids.model.as_bytes());
        for _ in hw_ids.model.len()..16 {
            data.push(0);
        }
        
        // Chip type
        let chip_type = match config.chip_type {
            ChipType::M1 => b"M1\0",
            ChipType::M2 => b"M2\0",
            ChipType::M3 => b"M3\0",
            _ => b"Apple\0",
        };
        data.extend_from_slice(chip_type);
        
        // ECID
        data.extend_from_slice(&hw_ids.ecid.to_le_bytes());
        
        // Security epoch
        data.push(0x02); // Current epoch
        
        data.push(0); // End
        
        Ok(data)
    }

    // ... additional type generators for completeness
}
