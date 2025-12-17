use crate::hardware_id::ChipType;
use crate::secure_enclave::SecureEnclaveError;
use crate::hardware_id::{HardwareConfig, AppleRegion, BoardType};
use rand::Rng;
use std::time::{SystemTime, UNIX_EPOCH};

pub struct BoardSerialGenerator;

impl BoardSerialGenerator {
    /// Generate Main Logic Board serial (MLB) following Apple's algorithm
    /// Format: CPPPYWWUUUULL
    /// C = Plant code (C = China, F = US, etc.)
    /// PPP = Part identifier
    /// Y = Year digit (0-9, then A-Z)
    /// W = Week (1-9, then A-Z for 10-35)
    /// UUUU = Unique identifier
    /// LL = Line number
    pub fn generate_mlb(
        config: &HardwareConfig,
        unique_id: Option<u32>,
    ) -> Result<String, SecureEnclaveError> {
        // Plant code based on region
        let plant_code = match config.region {
            AppleRegion::CN => 'C',
            AppleRegion::US => 'F',
            AppleRegion::EU => 'E',
            AppleRegion::JP => 'J',
            AppleRegion::KR => 'K',
            AppleRegion::AP => 'A',
        };
        
        // Part identifier based on model and chip
        let part_id = Self::get_part_identifier(&config.model, &config.chip_type);
        
        // Year code (0-9 for 2010-2019, A-Z for 2020-2045)
        let year_code = Self::year_to_code(config.year);
        
        // Week code (1-9 for weeks 1-9, A-Z for weeks 10-35)
        let week_code = Self::week_to_code(config.week);
        
        // Unique identifier (4 digits/letters)
        let unique = unique_id.unwrap_or_else(|| rand::thread_rng().gen_range(0..46656)); // 36^3
        
        // Convert to base-36
        let unique_str = Self::to_base36(unique, 4);
        
        // Line number (2 digits)
        let line_number = format!("{:02}", rand::thread_rng().gen_range(1..99));
        
        // Construct MLB
        let mlb = format!(
            "{}{}{}{}{}{}",
            plant_code, part_id, year_code, week_code, unique_str, line_number
        );
        
        // Validate length
        if mlb.len() != 12 && mlb.len() != 13 {
            return Err(SecureEnclaveError::CryptoError(format!(
                "Invalid MLB length: {}", mlb.len()
            )));
        }
        
        Ok(mlb)
    }
    
    /// Generate ROM/MLB 3-byte code
    /// This is a checksum-like value derived from MLB
    pub fn generate_rom(mlb: &str) -> Result<String, SecureEnclaveError> {
        // Apple's ROM generation algorithm
        let bytes = mlb.as_bytes();
        
        if bytes.len() < 12 {
            return Err(SecureEnclaveError::CryptoError(
                "MLB too short for ROM generation".to_string()
            ));
        }
        
        // XOR all bytes with different masks based on position
        let mut xor_result = 0u8;
        for (i, &byte) in bytes.iter().enumerate().take(12) {
            let mask = match i % 4 {
                0 => 0xAA,
                1 => 0x55,
                2 => 0x33,
                3 => 0xCC,
                _ => 0x00,
            };
            xor_result ^= byte ^ mask;
        }
        
        // Apply Apple's specific transformation
        let rom1 = ((xor_result >> 4) & 0x0F) as char;
        let rom2 = (xor_result & 0x0F) as char;
        
        // Convert to hex characters
        let hex1 = Self::nibble_to_hex(rom1 as u8);
        let hex2 = Self::nibble_to_hex(rom2 as u8);
        
        // Add plant code from MLB as third character
        let plant_char = mlb.chars().next().unwrap_or('C');
        
        Ok(format!("{}{}{}", hex1, hex2, plant_char))
    }
    
    /// Generate Board ID (12 characters)
    /// Format varies by model and generation
    pub fn generate_board_id(
        model: &str,
        board_type: BoardType,
        chip_type: &ChipType,
    ) -> Result<String, SecureEnclaveError> {
        let prefix = match board_type {
            BoardType::MacBookPro => "Mac",
            BoardType::MacBookAir => "Mac",
            BoardType::MacMini => "Mac",
            BoardType::iMac => "iMac",
            BoardType::MacPro => "MacPro",
            BoardType::MacStudio => "MacStudio",
        };
        
        let model_number = match chip_type {
            ChipType::M1 => "H1",
            ChipType::M1Pro => "J1",
            ChipType::M1Max => "J2",
            ChipType::M1Ultra => "J3",
            ChipType::M2 => "H2",
            ChipType::M2Pro => "J4",
            ChipType::M2Max => "J5",
            ChipType::M3 => "H3",
            ChipType::M3Pro => "J6",
            ChipType::M3Max => "J7",
            ChipType::T2 => "T2",
        };
        
        // Generate random suffix (4 hex digits)
        let suffix = format!("{:04X}", rand::thread_rng().gen_range(0..65536));
        
        Ok(format!("{}{}{}", prefix, model_number, suffix))
    }
    
    /// Generate 12-character serial number from MLB
    pub fn generate_serial_from_mlb(mlb: &str, model: &str) -> Result<String, SecureEnclaveError> {
        // Apple's serial number generation algorithm
        // Serial = Plant + Year + Week + ModelID + Unique
        
        let plant = mlb.chars().next().unwrap_or('C');
        
        // Extract year and week from MLB (positions 4 and 5 if 0-indexed)
        let chars: Vec<char> = mlb.chars().collect();
        if chars.len() < 6 {
            return Err(SecureEnclaveError::CryptoError(
                "MLB too short for serial generation".to_string()
            ));
        }
        
        let year_char = chars[3];
        let week_char = chars[4];
        
        // Model identifier (last 3 characters of model)
        let model_id = if model.len() >= 3 {
            &model[model.len()-3..]
        } else {
            "AAP"
        };
        
        // Unique identifier from MLB (positions 6-9)
        let unique = if chars.len() >= 10 {
            chars[5..9].iter().collect::<String>()
        } else {
            "0000".to_string()
        };
        
        Ok(format!("{}{}{}{}{}", plant, year_char, week_char, model_id, unique))
    }
    
    // Helper functions
    fn get_part_identifier(model: &str, chip_type: &ChipType) -> &'static str {
        match (model, chip_type) {
            ("MacBookPro", ChipType::M3Max) => "D22",
            ("MacBookPro", ChipType::M3Pro) => "D21",
            ("MacBookPro", ChipType::M2Max) => "D17",
            ("MacBookPro", ChipType::M2Pro) => "D16",
            ("MacBookAir", ChipType::M2) => "D14",
            ("MacMini", ChipType::M2) => "D15",
            ("iMac", ChipType::M3) => "D23",
            ("MacStudio", ChipType::M2Max) => "D18",
            _ => "D00", // Default
        }
    }
    
    fn year_to_code(year: u16) -> char {
        // Convert year to Apple's coding scheme
        match year {
            2010..=2019 => char::from_digit((year - 2010) as u32, 10).unwrap_or('0'),
            2020..=2045 => {
                let offset = year - 2020;
                char::from_u32(('A' as u32) + offset as u32).unwrap_or('A')
            }
            _ => '0',
        }
    }
    
    fn week_to_code(week: u8) -> char {
        // Convert week to Apple's coding scheme
        match week {
            1..=9 => char::from_digit(week as u32, 10).unwrap_or('1'),
            10..=35 => char::from_u32(('A' as u32) + (week - 10) as u32).unwrap_or('A'),
            _ => '1',
        }
    }
    
    fn to_base36(mut num: u32, width: usize) -> String {
        const CHARS: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        let mut result = Vec::new();
        
        while num > 0 {
            result.push(CHARS[(num % 36) as usize]);
            num /= 36;
        }
        
        // Pad to width
        while result.len() < width {
            result.push(b'0');
        }
        
        result.reverse();
        String::from_utf8(result).unwrap_or_default()
    }
    
    fn nibble_to_hex(nibble: u8) -> char {
        match nibble & 0x0F {
            0..=9 => char::from_digit(nibble as u32, 10).unwrap(),
            10..=15 => char::from_u32(('A' as u32) + (nibble - 10) as u32).unwrap(),
            _ => '0',
        }
    }
}
