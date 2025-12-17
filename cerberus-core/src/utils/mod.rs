pub mod apple_crypto;
pub mod time_sync;

use crate::error::CerberusError;
use std::time::{SystemTime, UNIX_EPOCH};

/// Apple-specific timestamp format (nanoseconds since 2001-01-01)
pub fn apple_timestamp() -> u64 {
    let apple_epoch = UNIX_EPOCH + std::time::Duration::from_secs(978307200);
    let now = SystemTime::now()
        .duration_since(apple_epoch)
        .unwrap_or_default();
    
    now.as_nanos() as u64
}

/// Convert Unix timestamp to Apple timestamp
pub fn unix_to_apple_timestamp(unix_timestamp: u64) -> u64 {
    let apple_epoch = 978307200; // 2001-01-01 in Unix seconds
    if unix_timestamp < apple_epoch {
        return 0;
    }
    
    (unix_timestamp - apple_epoch) * 1_000_000_000
}

/// Generate Apple-style UUID (version 4 with specific constraints)
pub fn generate_apple_uuid() -> String {
    let uuid = uuid::Uuid::new_v4();
    
    // Apple typically uses uppercase without dashes
    uuid.to_string().replace('-', "").to_uppercase()
}

/// Validate Apple hardware identifier format
pub fn validate_hardware_id(id: &str, id_type: HardwareIdType) -> bool {
    match id_type {
        HardwareIdType::MLB => validate_mlb(id),
        HardwareIdType::Serial => validate_serial(id),
        HardwareIdType::BoardId => validate_board_id(id),
        HardwareIdType::ROM => validate_rom(id),
    }
}

fn validate_mlb(mlb: &str) -> bool {
    // MLB format: CXXYWWUUUULL
    // C = Plant, XX = Part, Y = Year, W = Week, UUUU = Unique, LL = Line
    mlb.len() == 12 && mlb.chars().all(|c| c.is_ascii_alphanumeric())
}

fn validate_serial(serial: &str) -> bool {
    // Apple serial numbers are 12 characters alphanumeric
    serial.len() == 12 && serial.chars().all(|c| c.is_ascii_alphanumeric())
}

fn validate_board_id(board_id: &str) -> bool {
    // Board ID format varies, but typically alphanumeric
    !board_id.is_empty() && board_id.len() <= 20 && board_id.chars().all(|c| c.is_ascii_alphanumeric())
}

fn validate_rom(rom: &str) -> bool {
    // ROM is typically 3 characters (hex)
    rom.len() == 3 && rom.chars().all(|c| c.is_ascii_hexdigit())
}

pub enum HardwareIdType {
    MLB,
    Serial,
    BoardId,
    ROM,
}

/// Calculate Apple's trust score based on various factors
pub fn calculate_trust_score(
    hardware_age_days: u64,
    activation_count: u32,
    last_activation_days: u64,
    has_valid_attestation: bool,
    has_apns_registration: bool,
) -> f64 {
    let mut score = 0.0;
    
    // Hardware age (max 30 points)
    let age_score = (hardware_age_days as f64).min(365.0) / 365.0 * 30.0;
    score += age_score;
    
    // Activation count (max 20 points)
    let activation_score = (activation_count as f64).min(10.0) / 10.0 * 20.0;
    score += activation_score;
    
    // Recent activity (max 20 points)
    let recency_score = if last_activation_days <= 7 {
        20.0
    } else if last_activation_days <= 30 {
        15.0
    } else if last_activation_days <= 90 {
        10.0
    } else {
        5.0
    };
    score += recency_score;
    
    // Valid attestation (20 points)
    if has_valid_attestation {
        score += 20.0;
    }
    
    // APNS registration (10 points)
    if has_apns_registration {
        score += 10.0;
    }
    
    score.min(100.0)
}

/// Format Apple-style error message
pub fn format_apple_error(domain: &str, code: i32, description: &str) -> String {
    format!("{} Error {}: {}", domain, code, description)
}

/// Parse Apple-style version string (e.g., "10.15.7")
pub fn parse_apple_version(version: &str) -> Result<(u16, u16, u16), CerberusError> {
    let parts: Vec<&str> = version.split('.').collect();
    
    if parts.is_empty() || parts.len() > 3 {
        return Err(CerberusError::ValidationError(
            "Invalid version format".to_string()
        ));
    }
    
    let major = parts[0].parse::<u16>()
        .map_err(|e| CerberusError::ValidationError(e.to_string()))?;
    
    let minor = if parts.len() > 1 {
        parts[1].parse::<u16>()
            .map_err(|e| CerberusError::ValidationError(e.to_string()))?
    } else {
        0
    };
    
    let patch = if parts.len() > 2 {
        parts[2].parse::<u16>()
            .map_err(|e| CerberusError::ValidationError(e.to_string()))?
    } else {
        0
    };
    
    Ok((major, minor, patch))
}

/// Generate Apple-style nonce for attestation
pub fn generate_apple_nonce() -> Vec<u8> {
    use rand::RngCore;
    
    let mut nonce = vec![0u8; 32];
    rand::thread_rng().fill_bytes(&mut nonce);
    
    // Apple often prefixes nonces with a version byte
    let mut result = vec![0x01]; // Version 1
    result.extend_from_slice(&nonce);
    
    result
}
