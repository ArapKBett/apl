use crate::protobuf::cerberus::enclave_request::EnclaveType;
use tonic::transport::Channel;
use crate::protobuf::cerberus::{
    cerberus_service_client::CerberusServiceClient,
    *,
};

#[derive(Clone)]
pub struct CerberusClient {
    client: CerberusServiceClient<Channel>,
}

impl CerberusClient {
    pub async fn connect(addr: String) -> Result<Self, tonic::transport::Error> {
        let client = CerberusServiceClient::connect(addr).await?;
        Ok(Self { client })
    }
    
    pub async fn generate_hardware_i_ds(
        &mut self,
        model: &str,
        chip_type: &str,
        year: u16,
        week: u8,
        region: &str,
    ) -> Result<HardwareResponse, tonic::Status> {
        let request = HardwareRequest {
            model: model.to_string(),
            chip_type: chip_type.to_string(),
            year,
            week,
            region: region.to_string(),
            custom_ecid: None,
        };
        
        self.client.generate_hardware_i_ds(request).await
            .map(|r| r.into_inner())
    }
    
    pub async fn create_t2_enclave(&mut self, seed: Vec<u8>) -> Result<EnclaveResponse, tonic::Status> {
        let request = EnclaveRequest {
            r#type: EnclaveType::T2 as i32,
            seed,
            key_id: None,
        };
        
        self.client.create_secure_enclave(request).await
            .map(|r| r.into_inner())
    }
    
    pub async fn generate_attestation(
        &mut self,
        nonce: Vec<u8>,
        hardware: HardwareResponse,
        attestation_type: &str,
    ) -> Result<AttestationResponse, tonic::Status> {
        let request = AttestationRequest {
            nonce,
            hardware: Some(hardware),
            attestation_type: attestation_type.to_string(),
        };
        
        self.client.generate_attestation(request).await
            .map(|r| r.into_inner())
    }
    
    pub async fn register_apns_device(
        &mut self,
        device_token: String,
        bundle_id: String,
        team_id: String,
        key_id: String,
        hardware: HardwareResponse,
        environment: &str,
    ) -> Result<ApnsRegistrationResponse, tonic::Status> {
        let request = ApnsRegistration {
            device_token,
            bundle_id,
            team_id,
            key_id,
            hardware: Some(hardware),
            apns_environment: environment.to_string(),
        };
        
        self.client.register_apns_device(request).await
            .map(|r| r.into_inner())
    }
    
    pub async fn perform_device_attestation(
        &mut self,
        server_nonce: Vec<u8>,
        hardware: HardwareResponse,
        server_url: String,
        attestation_type: &str,
    ) -> Result<DeviceAttestationResponse, tonic::Status> {
        let request = DeviceAttestationRequest {
            server_nonce,
            hardware: Some(hardware),
            server_url,
            attestation_type: attestation_type.to_string(),
        };
        
        self.client.perform_device_attestation(request).await
            .map(|r| r.into_inner())
    }
    
    pub async fn get_health(&mut self) -> Result<HealthResponse, tonic::Status> {
        let request = HealthRequest {};
        
        self.client.get_health(request).await
            .map(|r| r.into_inner())
    }
}
