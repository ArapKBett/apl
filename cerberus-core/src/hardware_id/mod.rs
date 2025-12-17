pub mod smbios_generator;
pub mod aneuuid;
pub mod board_serial;

use crate::secure_enclave::SecureEnclaveError;
use serde::{Serialize, Deserialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppleHardwareIDs {
    // Main identifiers
    pub mlb: String,           // Main Logic Board serial
    pub rom: String,           // ROM/MLB 3-byte code
    pub board_id: String,      // Board identifier (12 chars)
    pub model: String,         // Model identifier (e.g., MacBookPro18,3)
    pub serial: String,        // 12-character serial number
    pub smc_serial: String,    // SMC serial number
    pub ecid: u64,            // Exclusive Chip ID
    
    // Extended identifiers
    pub aneuuid: String,       // Apple Neural Engine UUID
    pub die_id: String,        // Silicon die identifier
    pub provisioning_uid: String, // Provisioning unique ID
    pub chip_id: u32,         // Apple Silicon chip ID
    
    // SMBIOS structures
    pub smbios: HashMap<String, Vec<u8>>,
}

pub trait HardwareIDGenerator {
    fn generate_mlb(&self, model: &str, year: u16, week: u8) -> Result<String, SecureEnclaveError>;
    fn generate_rom(&self, mlb: &str) -> Result<String, SecureEnclaveError>;
    fn generate_board_id(&self, model: &str, board_type: BoardType) -> Result<String, SecureEnclaveError>;
    fn generate_serial(&self, mlb: &str, model: &str) -> Result<String, SecureEnclaveError>;
    fn generate_all(&self, config: &HardwareConfig) -> Result<AppleHardwareIDs, SecureEnclaveError>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareConfig {
    pub model: String,
    pub year: u16,
    pub week: u8,
    pub region: AppleRegion,
    pub board_type: BoardType,
    pub chip_type: ChipType,
    pub memory_size: u32, // in GB
    pub storage_size: u32, // in GB
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AppleRegion {
    US,
    EU,
    AP,
    CN,
    JP,
    KR,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum BoardType {
    MacBookPro,
    MacBookAir,
    MacMini,
    iMac,
    MacPro,
    MacStudio,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ChipType {
    T2,
    M1,
    M1Pro,
    M1Max,
    M1Ultra,
    M2,
    M2Pro,
    M2Max,
    M3,
    M3Pro,
    M3Max,
}
