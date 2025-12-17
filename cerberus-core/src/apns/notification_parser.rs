use crate::secure_enclave::SecureEnclaveError;
use serde::{Serialize, Deserialize};
use plist::Value;
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplePushNotification {
    pub aps: APS,
    pub account: Option<AccountInfo>,
    pub server: Option<ServerInfo>,
    pub data: Option<HashMap<String, Value>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct APS {
    pub alert: Option<Alert>,
    pub badge: Option<u32>,
    pub sound: Option<String>,
    pub category: Option<String>,
    #[serde(rename = "content-available")]
    pub content_available: Option<u32>,
    #[serde(rename = "mutable-content")]
    pub mutable_content: Option<u32>,
    #[serde(rename = "thread-id")]
    pub thread_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Alert {
    pub title: Option<String>,
    pub subtitle: Option<String>,
    pub body: Option<String>,
    pub title_loc_key: Option<String>,
    pub title_loc_args: Option<Vec<String>>,
    pub loc_key: Option<String>,
    pub loc_args: Option<Vec<String>>,
    pub launch_image: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountInfo {
    #[serde(rename = "ac")]
    pub account_code: Option<String>,
    #[serde(rename = "dt")]
    pub device_token: Option<String>,
    #[serde(rename = "i")]
    pub identifier: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerInfo {
    pub url: String,
    pub nonce: String,
    pub session: String,
}

pub struct NotificationParser;

impl NotificationParser {
    /// Parse APNs notification payload
    pub fn parse_notification(payload: &[u8]) -> Result<ApplePushNotification, SecureEnclaveError> {
        // Try JSON first (modern APNs)
        if let Ok(json) = serde_json::from_slice::<ApplePushNotification>(payload) {
            return Ok(json);
        }
        
        // Try plist (legacy APNs)
        if let Ok(plist) = plist::from_bytes::<ApplePushNotification>(payload) {
            return Ok(plist);
        }
        
        // Try to extract 2FA code from raw payload
        if let Some(code) = Self::extract_2fa_code_from_raw(payload) {
            let notification = ApplePushNotification {
                aps: APS {
                    alert: Some(Alert {
                        title: Some("2FA Code".to_string()),
                        body: Some(format!("Your code is: {}", code)),
                        subtitle: None,
                        title_loc_key: None,
                        title_loc_args: None,
                        loc_key: None,
                        loc_args: None,
                        launch_image: None,
                    }),
                    badge: None,
                    sound: Some("default".to_string()),
                    category: Some("2FA".to_string()),
                    content_available: Some(1),
                    mutable_content: Some(1),
                    thread_id: Some("2fa".to_string()),
                },
                account: None,
                server: None,
                data: None,
            };
            return Ok(notification);
        }
        
        Err(SecureEnclaveError::CryptoError(
            "Failed to parse notification payload".to_string()
        ))
    }
    
    /// Extract 2FA code from raw payload (heuristic approach)
    fn extract_2fa_code_from_raw(payload: &[u8]) -> Option<String> {
        // Convert to string for pattern matching
        if let Ok(text) = std::str::from_utf8(payload) {
            // Look for 6-digit codes
            let re = regex::Regex::new(r"\b\d{6}\b").unwrap();
            if let Some(mat) = re.find(text) {
                return Some(mat.as_str().to_string());
            }
            
            // Look for "code: 123456" patterns
            let re_code = regex::Regex::new(r"(?i)code[:\s]*(\d{6})").unwrap();
            if let Some(caps) = re_code.captures(text) {
                return Some(caps[1].to_string());
            }
            
            // Look for "verification: 123456"
            let re_verify = regex::Regex::new(r"(?i)verif[^\d]*(\d{6})").unwrap();
            if let Some(caps) = re_verify.captures(text) {
                return Some(caps[1].to_string());
            }
        }
        
        None
    }
    
    /// Extract 2FA code specifically from iCloud notifications
    pub fn extract_icloud_2fa_code(
        notification: &ApplePushNotification,
    ) -> Option<String> {
        // Check alert body
        if let Some(alert) = &notification.aps.alert {
            if let Some(body) = &alert.body {
                // iCloud 2FA codes are typically in the format "123456 is your Apple ID code"
                let re = regex::Regex::new(r"(\d{6})\s+is your Apple ID code").unwrap();
                if let Some(caps) = re.captures(body) {
                    return Some(caps[1].to_string());
                }
                
                // Alternative format
                let re_alt = regex::Regex::new(r"Apple ID code:\s*(\d{6})").unwrap();
                if let Some(caps) = re_alt.captures(body) {
                    return Some(caps[1].to_string());
                }
            }
        }
        
        // Check data payload
        if let Some(data) = &notification.data {
            if let Some(Value::String(code)) = data.get("code") {
                if code.len() == 6 && code.chars().all(char::is_numeric) {
                    return Some(code.clone());
                }
            }
            
            // Check for nested code
            if let Some(Value::Dictionary(dict)) = data.get("verification") {
                if let Some(Value::String(code)) = dict.get("code") {
                    if code.len() == 6 && code.chars().all(char::is_numeric) {
                        return Some(code.clone());
                    }
                }
            }
        }
        
        None
    }
    
    /// Extract device token from notification
    pub fn extract_device_token(
        notification: &ApplePushNotification,
    ) -> Option<String> {
        if let Some(account) = &notification.account {
            return account.device_token.clone();
        }
        
        // Try to extract from data
        if let Some(data) = &notification.data {
            if let Some(Value::String(token)) = data.get("device-token") {
                return Some(token.clone());
            }
            
            if let Some(Value::String(token)) = data.get("dt") {
                return Some(token.clone());
            }
        }
        
        None
    }
    
    /// Validate notification signature (if present)
    pub fn validate_notification_signature(
        notification: &ApplePushNotification,
        public_key: &[u8],
    ) -> Result<bool, SecureEnclaveError> {
        // Extract signature from notification
        let signature = if let Some(data) = &notification.data {
            if let Some(Value::Data(sig)) = data.get("signature") {
                Some(sig.clone())
            } else {
                None
            }
        } else {
            None
        };
        
        // If no signature, assume valid (older notifications)
        let Some(signature) = signature else {
            return Ok(true);
        };
        
        // Extract signed data
        let mut to_verify = Vec::new();
        if let Some(account) = &notification.account {
            if let Some(code) = &account.account_code {
                to_verify.extend_from_slice(code.as_bytes());
            }
            if let Some(id) = &account.identifier {
                to_verify.extend_from_slice(id.as_bytes());
            }
        }
        
        // Verify signature
        use openssl::pkey::PKey;
        use openssl::sign::Verifier;
        use openssl::hash::MessageDigest;
        
        let pkey = PKey::public_key_from_der(public_key)
            .map_err(|e| SecureEnclaveError::CryptoError(e.to_string()))?;
        
        let mut verifier = Verifier::new(MessageDigest::sha256(), &pkey)
            .map_err(|e| SecureEnclaveError::CryptoError(e.to_string()))?;
        
        verifier.update(&to_verify)
            .map_err(|e| SecureEnclaveError::CryptoError(e.to_string()))?;
        
        let valid = verifier.verify(&signature)
            .map_err(|e| SecureEnclaveError::CryptoError(e.to_string()))?;
        
        Ok(valid)
    }
}
