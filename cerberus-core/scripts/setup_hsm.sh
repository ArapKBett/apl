#!/bin/bash
# Cerberus Core HSM Setup Script
# Run this on production servers to configure Hardware Security Module

set -e

echo "🔐 Cerberus Core HSM Setup"
echo "==========================="

# Check if running as root
if [ "$EUID" -ne 0 ]; then 
    echo "Please run as root"
    exit 1
fi

# Detect HSM type
HSM_TYPE=""
if command -v yubihsm-shell &> /dev/null; then
    HSM_TYPE="yubihsm"
    echo "✓ YubiHSM detected"
elif [ -d "/opt/nfast" ]; then
    HSM_TYPE="nfast"
    echo "✓ nCipher HSM detected"
elif [ -f "/etc/ssl/engine.cnf" ]; then
    HSM_TYPE="openssl-engine"
    echo "✓ OpenSSL Engine HSM detected"
else
    echo "⚠ No HSM detected, using software emulation"
    HSM_TYPE="software"
fi

# Configure HSM based on type
case $HSM_TYPE in
    "yubihsm")
        echo "🔧 Configuring YubiHSM..."
        
        # Install YubiHSM SDK if not present
        if ! dpkg -l | grep -q yubihsm2-sdk; then
            echo "Installing YubiHSM SDK..."
            apt-get update
            apt-get install -y yubihsm2-sdk
        fi
        
        # Start YubiHSM connector
        systemctl enable yubihsm-connector
        systemctl start yubihsm-connector
        
        # Create HSM authentication key
        echo "Creating HSM authentication key..."
        yubihsm-shell -a root -p password --connect http://localhost:12345 \
            --object-id 1 --type authentication-key --algorithm yubihsm-auth-key \
            --delegated capabilities=all --delegated all-domains \
            --label="Cerberus Auth Key" --import
        
        # Generate Apple Root CA key in HSM
        echo "Generating Apple Root CA key in HSM..."
        yubihsm-shell -a 1 -p password --connect http://localhost:12345 \
            --generate-asymmetric 0x00010001 --label="Apple Root CA" \
            --algorithm rsa2048 --capabilities sign-pkcs,sign-pss,sign-ecdsa,exportable-under-wrap
        
        # Generate T2 Secure Enclave key in HSM
        echo "Generating T2 Secure Enclave key in HSM..."
        yubihsm-shell -a 1 -p password --connect http://localhost:12345 \
            --generate-asymmetric 0x00010002 --label="T2 Secure Enclave" \
            --algorithm rsa2048 --capabilities sign-pkcs,sign-pss
        
        # Generate Apple Silicon Secure Enclave key in HSM
        echo "Generating Apple Silicon Secure Enclave key in HSM..."
        yubihsm-shell -a 1 -p password --connect http://localhost:12345 \
            --generate-asymmetric 0x00010003 --label="Apple Silicon Secure Enclave" \
            --algorithm ecp256 --capabilities sign-ecdsa
        
        # Generate APNS signing key in HSM
        echo "Generating APNS signing key in HSM..."
        yubihsm-shell -a 1 -p password --connect http://localhost:12345 \
            --generate-asymmetric 0x00010004 --label="APNS Signing Key" \
            --algorithm ecp256 --capabilities sign-ecdsa
        
        echo "✅ YubiHSM configured successfully"
        ;;
    
    "nfast")
        echo "🔧 Configuring nCipher HSM..."
        
        # Initialize nCipher HSM
        /opt/nfast/bin/nfkminit
        
        # Create Operator Card Set
        /opt/nfast/bin/new-world
        
        # Generate keys
        /opt/nfast/bin/generatekey -t AppleRootCA -s RSA-2048
        /opt/nfast/bin/generatekey -t T2SecureEnclave -s RSA-2048
        /opt/nfast/bin/generatekey -t AppleSiliconEnclave -s EC-P256
        /opt/nfast/bin/generatekey -t APNSSigningKey -s EC-P256
        
        echo "✅ nCipher HSM configured successfully"
        ;;
    
    "openssl-engine")
        echo "🔧 Configuring OpenSSL Engine HSM..."
        
        # Load HSM engine
        openssl engine -t -c hsm
        
        # Generate keys using engine
        openssl genrsa -engine hsm -out apple_root_ca.key 4096
        openssl genrsa -engine hsm -out t2_enclave.key 2048
        openssl ecparam -engine hsm -name prime256v1 -genkey -out apple_silicon_enclave.key
        openssl ecparam -engine hsm -name prime256v1 -genkey -out apns_signing.key
        
        echo "✅ OpenSSL Engine HSM configured successfully"
        ;;
    
    "software")
        echo "⚠ Using software emulation - NOT FOR PRODUCTION"
        
        # Create software key directory
        mkdir -p /etc/cerberus/keys
        chmod 700 /etc/cerberus/keys
        
        # Generate software keys
        openssl genrsa -out /etc/cerberus/keys/apple_root_ca.key 4096
        openssl genrsa -out /etc/cerberus/keys/t2_enclave.key 2048
        openssl ecparam -name prime256v1 -genkey -out /etc/cerberus/keys/apple_silicon_enclave.key
        openssl ecparam -name prime256v1 -genkey -out /etc/cerberus/keys/apns_signing.key
        
        # Secure permissions
        chmod 600 /etc/cerberus/keys/*
        
        echo "⚠ Software keys generated - SECURITY RISK IN PRODUCTION"
        ;;
esac

# Create Cerberus system user
if ! id cerberus &>/dev/null; then
    echo "👤 Creating Cerberus system user..."
    useradd -r -s /bin/false -d /var/lib/cerberus cerberus
fi

# Create directories
echo "📁 Creating directories..."
mkdir -p /var/lib/cerberus/{data,certificates,logs,keys}
mkdir -p /etc/cerberus
mkdir -p /var/log/cerberus

# Set permissions
chown -R cerberus:cerberus /var/lib/cerberus
chown -R cerberus:cerberus /etc/cerberus
chown -R cerberus:cerberus /var/log/cerberus
chmod 750 /var/lib/cerberus
chmod 750 /etc/cerberus
chmod 750 /var/log/cerberus

# Generate certificates if not using HSM
if [ "$HSM_TYPE" = "software" ]; then
    echo "📄 Generating certificates..."
    cd /var/lib/cerberus/certificates
    
    # Generate Apple Root CA
    openssl req -x509 -new -nodes -key /etc/cerberus/keys/apple_root_ca.key \
        -sha256 -days 3650 -out apple_root_ca.pem \
        -subj "/C=US/O=Apple Inc./OU=Certification Authority/CN=Apple Root CA"
    
    # Generate intermediate CA
    openssl req -new -key /etc/cerberus/keys/t2_enclave.key \
        -out apple_intermediate_ca.csr \
        -subj "/C=US/O=Apple Inc./OU=Secure Enclave/CN=Apple Hardware CA"
    
    openssl x509 -req -in apple_intermediate_ca.csr \
        -CA apple_root_ca.pem -CAkey /etc/cerberus/keys/apple_root_ca.key \
        -CAcreateserial -out apple_intermediate_ca.pem \
        -days 1825 -sha256
    
    # Generate device certificates
    openssl req -new -key /etc/cerberus/keys/apple_silicon_enclave.key \
        -out apple_device.csr \
        -subj "/C=US/O=Apple Inc./OU=Hardware Attestation/CN=Apple Silicon Device"
    
    openssl x509 -req -in apple_device.csr \
        -CA apple_intermediate_ca.pem -CAkey /etc/cerberus/keys/t2_enclave.key \
        -CAcreateserial -out apple_device.pem \
        -days 365 -sha256
    
    # Generate APNS certificate
    openssl req -new -key /etc/cerberus/keys/apns_signing.key \
        -out apns_signing.csr \
        -subj "/C=US/O=Apple Inc./OU=Push Services/CN=APNs Signing Key"
    
    openssl x509 -req -in apns_signing.csr \
        -CA apple_intermediate_ca.pem -CAkey /etc/cerberus/keys/t2_enclave.key \
        -CAcreateserial -out apns_signing.pem \
        -days 365 -sha256
    
    # Clean up
    rm -f *.csr *.srl
    
    echo "✅ Certificates generated"
fi

# Create systemd service
echo "⚙ Creating systemd service..."
cat > /etc/systemd/system/cerberus-core.service << EOF
[Unit]
Description=Cerberus Core - Apple Hardware Emulation Engine
After=network.target
Requires=network.target

[Service]
Type=simple
User=cerberus
Group=cerberus
WorkingDirectory=/var/lib/cerberus
Environment=CERBERUS_CONFIG=/etc/cerberus/config.yaml
Environment=RUST_LOG=info
ExecStart=/usr/local/bin/cerberus-core
Restart=always
RestartSec=10
StandardOutput=journal
StandardError=journal
SyslogIdentifier=cerberus-core

# Security hardening
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/cerberus /var/log/cerberus

[Install]
WantedBy=multi-user.target
EOF

# Create default configuration
echo "⚙ Creating default configuration..."
cat > /etc/cerberus/config.yaml << EOF
# Cerberus Core Configuration
hsm_socket: "/var/run/yubihsm/yubihsm.sock"
hsm_auth_key_id: 1
hsm_auth_password: "password"

grpc_host: "0.0.0.0"
grpc_port: 50051
grpc_max_connections: 100

apns_host: "api.push.apple.com"
apns_port: 443
apns_team_id: ""
apns_key_id: ""
apns_bundle_id: ""
apns_connection_pool_size: 10
apns_environment: "production"

default_region: "US"
default_year: 2024
default_week_range: [1, 52]

t2_key_size: 2048
apple_silicon_key_size: 256
attestation_validity_days: 365

database_url: "postgresql://localhost/cerberus"
redis_url: "redis://localhost/"

key_rotation_days: 90
max_concurrent_requests: 1000
request_timeout_seconds: 30

log_level: "info"
log_file: "/var/log/cerberus/core.log"
enable_metrics: true
metrics_port: 9090
EOF

# Reload systemd
systemctl daemon-reload

echo ""
echo "✅ Cerberus Core HSM setup complete!"
echo ""
echo "Next steps:"
echo "1. Edit /etc/cerberus/config.yaml with your actual settings"
echo "2. Place APNS certificates in /var/lib/cerberus/certificates/"
echo "3. Start the service: systemctl start cerberus-core"
echo "4. Enable auto-start: systemctl enable cerberus-core"
echo ""
echo "For production use, ensure:"
echo "- HSM is properly initialized and secured"
echo "- APNS credentials are correctly configured"
echo "- Firewall allows gRPC traffic on port 50051"
echo "- Regular backups of HSM keys"
echo ""
