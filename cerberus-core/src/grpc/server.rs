use crate::hsm::HSMStatus;
use crate::protobuf::cerberus::enclave_request::EnclaveType;
use super::*;
use tonic::transport::Server;
use std::net::SocketAddr;
use tracing::info;

#[tonic::async_trait]
impl CerberusService for CerberusServer {
    async fn generate_hardware_i_ds(
        &self,
        request: Request<HardwareRequest>,
    ) -> Result<Response<HardwareResponse>, Status> {
        let req = request.into_inner();
        
        // Update metrics
        crate::metrics::HARDWARE_IDS_GENERATED.inc();
        
        let config = HardwareConfig {
            model: req.model,
            year: req.year,
            week: req.week,
            region: match req.region.as_str() {
                "US" => crate::hardware_id::AppleRegion::US,
                "EU" => crate::hardware_id::AppleRegion::EU,
                "CN" => crate::hardware_id::AppleRegion::CN,
                "JP" => crate::hardware_id::AppleRegion::JP,
                "KR" => crate::hardware_id::AppleRegion::KR,
                "AP" => crate::hardware_id::AppleRegion::AP,
                _ => crate::hardware_id::AppleRegion::US,
            },
            board_type: crate::hardware_id::BoardType::MacBookPro, // Default
            chip_type: match req.chip_type.as_str() {
                "T2" => crate::hardware_id::ChipType::T2,
                "M1" => crate::hardware_id::ChipType::M1,
                "M2" => crate::hardware_id::ChipType::M2,
                "M3" => crate::hardware_id::ChipType::M3,
                _ => crate::hardware_id::ChipType::M2,
            },
            memory_size: 16,
            storage_size: 512,
        };
        
        let hw_ids = self.hardware_generator.generate_all(&config)
            .map_err(|e| Status::internal(format!("Failed to generate hardware IDs: {}", e)))?;
        
        let smbios_data = crate::hardware_id::smbios_generator::SMBIOSGenerator::generate_smbios(&config, &hw_ids)
            .map_err(|e| Status::internal(format!("Failed to generate SMBIOS: {}", e)))?;
        
        // Flatten SMBIOS data
        let mut flattened_smbios = Vec::new();
        for (key, value) in smbios_data {
            flattened_smbios.extend_from_slice(key.as_bytes());
            flattened_smbios.push(0); // Null separator
            flattened_smbios.extend_from_slice(&value);
            flattened_smbios.push(0); // Null separator
        }
        
        let response = HardwareResponse {
            mlb: hw_ids.mlb,
            rom: hw_ids.rom,
            board_id: hw_ids.board_id,
            model: hw_ids.model,
            serial: hw_ids.serial,
            smc_serial: hw_ids.smc_serial,
            ecid: hw_ids.ecid,
            aneuuid: hw_ids.aneuuid,
            die_id: hw_ids.die_id,
            provisioning_uid: hw_ids.provisioning_uid,
            chip_id: hw_ids.chip_id,
            smbios_data: flattened_smbios,
        };
        
        Ok(Response::new(response))
    }
    
    async fn create_secure_enclave(
        &self,
        request: Request<EnclaveRequest>,
    ) -> Result<Response<EnclaveResponse>, Status> {
        let req = request.into_inner();
        
        crate::metrics::SECURE_ENCLAVE_CREATIONS.inc();
        
        let enclave_mode = match req.r#type() {
            EnclaveType::T2 => EnclaveMode::T2,
            EnclaveType::AppleSilicon => EnclaveMode::AppleSilicon,
        };
        
        let enclave = SecureEnclave::new(
            self.hsm.clone(),
            self.cert_store.clone(),
            enclave_mode,
        ).await
        .map_err(|e| Status::internal(format!("Failed to create secure enclave: {}", e)))?;
        
        let enclave_id = Uuid::new_v4().to_string();
        
        let public_key = enclave.get_public_key()
            .map_err(|e| Status::internal(format!("Failed to get public key: {}", e)))?;
        
        // Store enclave
        self.enclaves.write().await.insert(enclave_id.clone(), Arc::new(enclave));
        
        let response = EnclaveResponse {
            enclave_id,
            public_key,
            certificate: Vec::new(), // Would be actual certificate in production
        };
        
        Ok(Response::new(response))
    }
    
    async fn generate_attestation(
        &self,
        request: Request<AttestationRequest>,
    ) -> Result<Response<AttestationResponse>, Status> {
        let req = request.into_inner();
        
        crate::metrics::ATTESTATIONS_GENERATED.inc();
        
        let enclave_id = "default".to_string(); // Would come from request in production
        
        let enclaves = self.enclaves.read().await;
        let enclave = enclaves.get(&enclave_id)
            .ok_or_else(|| Status::not_found("Secure enclave not found"))?;
        
        let device_info = crate::secure_enclave::DeviceInfo {
            mlb: req.hardware.as_ref().unwrap().mlb.clone(),
            rom: req.hardware.as_ref().unwrap().rom.clone(),
            ecid: req.hardware.as_ref().unwrap().ecid,
            board_id: req.hardware.as_ref().unwrap().board_id.clone(),
            model: req.hardware.as_ref().unwrap().model.clone(),
            ap_nonce: None,
            sep_nonce: None,
        };
        
        let attestation = enclave.generate_attestation(&req.nonce, &device_info).await
            .map_err(|e| Status::internal(format!("Failed to generate attestation: {}", e)))?;
        
        // Generate certificate chain
        let certificates = vec![
            self.cert_store.get_certificate("AppleRootCA")
                .map_err(|e| Status::internal(format!("Failed to get certificate: {}", e)))?,
        ];
        
        // Sign the attestation
        let signature = enclave.sign_with_secure_enclave(&attestation, "attestation_key").await
            .map_err(|e| Status::internal(format!("Failed to sign attestation: {}", e)))?;
        
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        
        let response = AttestationResponse {
            attestation_blob: attestation,
            certificate_chain: certificates,
            signature,
            timestamp,
            validity_duration: 86400, // 24 hours
        };
        
        // Update success rate
        crate::metrics::ATTESTATION_SUCCESS_RATE.set(1.0);
        
        Ok(Response::new(response))
    }
    
    async fn register_apns_device(
        &self,
        request: Request<ApnsRegistration>,
    ) -> Result<Response<ApnsRegistrationResponse>, Status> {
        let req = request.into_inner();
        
        let mut pool = self.apns_pool.lock().await;
        let pool = pool.as_mut()
            .ok_or_else(|| Status::failed_precondition("APNS not configured"))?;
        
        // In production, this would actually register with Apple's servers
        // For now, we just acknowledge the registration
        
        let response = ApnsRegistrationResponse {
            success: true,
            apns_id: Uuid::new_v4().to_string(),
            error: "".to_string(),
        };
        
        Ok(Response::new(response))
    }
    
    async fn get_pending2_fa_codes(
        &self,
        request: Request<DeviceQuery>,
    ) -> Result<Response<tonic::codec::Streaming<TwoFactorCode>>, Status> {
        // This would stream 2FA codes as they arrive
        // For now, return an empty stream
        let (tx, rx) = tokio::sync::mpsc::channel(100);
        
        // In production, this would listen for incoming APNS notifications
        // and forward them through the channel
        
        let stream = tokio_stream::wrappers::ReceiverStream::new(rx);
        Ok(Response::new(Box::pin(stream) as _))
    }
    
    async fn perform_device_attestation(
        &self,
        request: Request<DeviceAttestationRequest>,
    ) -> Result<Response<DeviceAttestationResponse>, Status> {
        let req = request.into_inner();
        
        crate::metrics::DEVICE_ATTESTATIONS.inc();
        
        let dap_client = AppleDAPClient::new(
            self.enclaves.read().await.get("default").unwrap().clone(),
            self.hsm.clone(),
            Some("http://ocsp.apple.com".to_string()),
        ).await
        .map_err(|e| Status::internal(format!("Failed to create DAP client: {}", e)))?;
        
        let hardware = req.hardware.as_ref()
            .ok_or_else(|| Status::invalid_argument("Hardware information required"))?;
        
        let device_info = crate::secure_enclave::DeviceInfo {
            mlb: hardware.mlb.clone(),
            rom: hardware.rom.clone(),
            ecid: hardware.ecid,
            board_id: hardware.board_id.clone(),
            model: hardware.model.clone(),
            ap_nonce: None,
            sep_nonce: None,
        };
        
        let internal_request = InternalAttestationRequest {
            nonce: req.server_nonce,
            device_info,
            attestation_type: match req.attestation_type.as_str() {
                "iCloud" => crate::device_attestation::AttestationType::iCloud,
                "Keychain" => crate::device_attestation::AttestationType::Keychain,
                "DeviceCheck" => crate::device_attestation::AttestationType::DeviceCheck,
                _ => crate::device_attestation::AttestationType::T2,
            },
            challenge: None,
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        };
        
        let result = dap_client.perform_attestation(internal_request, &req.server_url).await
            .map_err(|e| Status::internal(format!("Attestation failed: {}", e)))?;
        
        if result.success {
            crate::metrics::DEVICE_ATTESTATION_SUCCESS.inc();
        }
        
        let validation = ValidationResult {
            certificate_chain_valid: result.validation_result.certificate_chain_valid,
            signature_valid: result.validation_result.signature_valid,
            nonce_matches: result.validation_result.nonce_matches,
            timestamp_valid: result.validation_result.timestamp_valid,
            hardware_valid: result.validation_result.hardware_valid,
            trust_score: result.validation_result.trust_score,
        };
        
        let response = DeviceAttestationResponse {
            attestation_proof: result.response.unwrap().attestation,
            validation,
            trust_score: (result.validation_result.trust_score * 100.0) as u64,
            certificates: vec![],
        };
        
        Ok(Response::new(response))
    }
    
    async fn get_health(
        &self,
        _request: Request<HealthRequest>,
    ) -> Result<Response<HealthResponse>, Status> {
        let mut components = std::collections::HashMap::new();
        
        // Check HSM health
        let hsm_health = self.hsm.health_check().await
            .map_err(|e| Status::internal(format!("HSM health check failed: {}", e)))?;
        
        components.insert("hsm".to_string(), format!("{:?}", hsm_health.status));
        
        // Check enclave status
        let enclave_count = self.enclaves.read().await.len();
        components.insert("enclaves".to_string(), format!("{} active", enclave_count));
        
        // Check APNS status
        let apns_status = if self.apns_pool.lock().await.is_some() {
            "connected"
        } else {
            "disabled"
        };
        components.insert("apns".to_string(), apns_status.to_string());
        
        let status = if hsm_health.status == HSMStatus::Healthy {
            super::HealthResponse::Status::Healthy
        } else {
            super::HealthResponse::Status::Degraded
        };
        
        let response = HealthResponse {
            status: status as i32,
            message: "System operational".to_string(),
            components,
            uptime_seconds: 3600, // Would be actual uptime
        };
        
        Ok(Response::new(response))
    }
}

pub async fn run_server(
    server: CerberusServer,
    addr: SocketAddr,
) -> Result<(), Box<dyn std::error::Error>> {
    let svc = CerberusServiceServer::new(server);
    
    info!("Starting Cerberus gRPC server on {}", addr);
    
    Server::builder()
        .add_service(svc)
        .serve(addr)
        .await?;
    
    Ok(())
}
