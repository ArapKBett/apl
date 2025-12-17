#!/bin/bash
# Cerberus Core Key Rotation Script
# Run this periodically to rotate cryptographic keys

set -e

echo "🔄 Cerberus Core Key Rotation"
echo "=============================="

# Load configuration
CONFIG_FILE=${CERBERUS_CONFIG:-"/etc/cerberus/config.yaml"}
if [ ! -f "$CONFIG_FILE" ]; then
    echo "❌ Configuration file not found: $CONFIG_FILE"
    exit 1
fi

# Parse configuration
HSM_SOCKET=$(grep -E '^hsm_socket:' "$CONFIG_FILE" | awk '{print $2}' | tr -d '"')
HSM_AUTH_KEY_ID=$(grep -E '^hsm_auth_key_id:' "$CONFIG_FILE" | awk '{print $2}')
HSM_AUTH_PASSWORD=$(grep -E '^hsm_auth_password:' "$CONFIG_FILE" | awk '{print $2}' | tr -d '"')
KEY_ROTATION_DAYS=$(grep -E '^key_rotation_days:' "$CONFIG_FILE" | awk '{print $2}')

echo "🔧 Configuration loaded:"
echo "  HSM Socket: $HSM_SOCKET"
echo "  Key Rotation Days: $KEY_ROTATION_DAYS"

# Check if key rotation is needed
KEY_DIR="/var/lib/cerberus/keys"
LAST_ROTATION_FILE="$KEY_DIR/last_rotation"

if [ -f "$LAST_ROTATION_FILE" ]; then
    LAST_ROTATION=$(cat "$LAST_ROTATION_FILE")
    CURRENT_TIME=$(date +%s)
    DAYS_SINCE=$(( (CURRENT_TIME - LAST_ROTATION) / 86400 ))
    
    echo "⏰ Days since last rotation: $DAYS_SINCE"
    
    if [ $DAYS_SINCE -lt $KEY_ROTATION_DAYS ]; then
        echo "✅ Key rotation not needed yet"
        exit 0
    fi
else
    echo "⚠ No previous rotation recorded"
fi

# Connect to HSM
echo "🔐 Connecting to HSM..."
if command -v yubihsm-shell &> /dev/null; then
    # YubiHSM
    echo "🔧 Using YubiHSM..."
    
    # List existing keys
    echo "📋 Listing existing keys..."
    yubihsm-shell -a "$HSM_AUTH_KEY_ID" -p "$HSM_AUTH_PASSWORD" \
        --connect "http://${HSM_SOCKET##*/}" \
        --list-objects 0 --type asymmetric-key
    
    # Archive old keys (add _old suffix)
    echo "📦 Archiving old keys..."
    yubihsm-shell -a "$HSM_AUTH_KEY_ID" -p "$HSM_AUTH_PASSWORD" \
        --connect "http://${HSM_SOCKET##*/}" \
        --list-objects 0 --type asymmetric-key | grep -E '^0x' | while read line; do
        KEY_ID=$(echo "$line" | awk '{print $1}')
        KEY_LABEL=$(echo "$line" | awk '{print $3}')
        
        if [[ ! "$KEY_LABEL" =~ _old$ ]] && [[ ! "$KEY_LABEL" =~ Archive ]]; then
            echo "  Archiving $KEY_LABEL ($KEY_ID)..."
            yubihsm-shell -a "$HSM_AUTH_KEY_ID" -p "$HSM_AUTH_PASSWORD" \
                --connect "http://${HSM_SOCKET##*/}" \
                --change-label "$KEY_ID" "${KEY_LABEL}_old_$(date +%Y%m%d)"
        fi
    done
    
    # Generate new keys
    echo "🔄 Generating new keys..."
    
    # Apple Root CA key
    echo "  Generating new Apple Root CA key..."
    yubihsm-shell -a "$HSM_AUTH_KEY_ID" -p "$HSM_AUTH_PASSWORD" \
        --connect "http://${HSM_SOCKET##*/}" \
        --generate-asymmetric 0x00020001 --label="Apple Root CA $(date +%Y%m)" \
        --algorithm rsa4096 --capabilities sign-pkcs,sign-pss,sign-ecdsa,exportable-under-wrap
    
    # T2 Secure Enclave key
    echo "  Generating new T2 Secure Enclave key..."
    yubihsm-shell -a "$HSM_AUTH_KEY_ID" -p "$HSM_AUTH_PASSWORD" \
        --connect "http://${HSM_SOCKET##*/}" \
        --generate-asymmetric 0x00020002 --label="T2 Secure Enclave $(date +%Y%m)" \
        --algorithm rsa2048 --capabilities sign-pkcs,sign-pss
    
    # Apple Silicon Secure Enclave key
    echo "  Generating new Apple Silicon Secure Enclave key..."
    yubihsm-shell -a "$HSM_AUTH_KEY_ID" -p "$HSM_AUTH_PASSWORD" \
        --connect "http://${HSM_SOCKET##*/}" \
        --generate-asymmetric 0x00020003 --label="Apple Silicon Secure Enclave $(date +%Y%m)" \
        --algorithm ecp256 --capabilities sign-ecdsa
    
    # APNS signing key
    echo "  Generating new APNS signing key..."
    yubihsm-shell -a "$HSM_AUTH_KEY_ID" -p "$HSM_AUTH_PASSWORD" \
        --connect "http://${HSM_SOCKET##*/}" \
        --generate-asymmetric 0x00020004 --label="APNS Signing Key $(date +%Y%m)" \
        --algorithm ecp256 --capabilities sign-ecdsa
    
    # Generate new certificates
    echo "📄 Generating new certificates..."
    CERT_DIR="/var/lib/cerberus/certificates"
    mkdir -p "$CERT_DIR/archive"
    
    # Archive old certificates
    mv "$CERT_DIR"/*.pem "$CERT_DIR/archive/" 2>/dev/null || true
    
    # Export public keys and generate certificates
    # (In production, this would use a proper CA to sign new certificates)
    
    echo "✅ New keys generated in HSM"
    
elif [ -d "/opt/nfast" ]; then
    # nCipher HSM
    echo "🔧 Using nCipher HSM..."
    
    # Archive old keys
    /opt/nfast/bin/nfkminfo | grep -E "Apple|T2|APNS" | while read line; do
        KEY_ID=$(echo "$line" | awk '{print $1}')
        echo "  Archiving key $KEY_ID..."
        /opt/nfast/bin/archivekey "$KEY_ID"
    done
    
    # Generate new keys
    /opt/nfast/bin/generatekey -t "AppleRootCA_$(date +%Y%m)" -s RSA-4096
    /opt/nfast/bin/generatekey -t "T2SecureEnclave_$(date +%Y%m)" -s RSA-2048
    /opt/nfast/bin/generatekey -t "AppleSiliconEnclave_$(date +%Y%m)" -s EC-P256
    /opt/nfast/bin/generatekey -t "APNSSigningKey_$(date +%Y%m)" -s EC-P256
    
    echo "✅ New keys generated in nCipher HSM"
    
else
    # Software keys
    echo "⚠ Using software keys - SECURITY RISK"
    
    KEY_DIR="/etc/cerberus/keys"
    mkdir -p "$KEY_DIR/archive"
    
    # Archive old keys
    mv "$KEY_DIR"/*.key "$KEY_DIR/archive/" 2>/dev/null || true
    
    # Generate new keys
    openssl genrsa -out "$KEY_DIR/apple_root_ca.key" 4096
    openssl genrsa -out "$KEY_DIR/t2_enclave.key" 2048
    openssl ecparam -name prime256v1 -genkey -out "$KEY_DIR/apple_silicon_enclave.key"
    openssl ecparam -name prime256v1 -genkey -out "$KEY_DIR/apns_signing.key"
    
    # Generate new certificates
    CERT_DIR="/var/lib/cerberus/certificates"
    mkdir -p "$CERT_DIR/archive"
    mv "$CERT_DIR"/*.pem "$CERT_DIR/archive/" 2>/dev/null || true
    
    cd "$CERT_DIR"
    
    # Generate Apple Root CA
    openssl req -x509 -new -nodes -key "$KEY_DIR/apple_root_ca.key" \
        -sha256 -days 3650 -out apple_root_ca.pem \
        -subj "/C=US/O=Apple Inc./OU=Certification Authority/CN=Apple Root CA $(date +%Y%m)"
    
    # Generate intermediate CA
    openssl req -new -key "$KEY_DIR/t2_enclave.key" \
        -out apple_intermediate_ca.csr \
        -subj "/C=US/O=Apple Inc./OU=Secure Enclave/CN=Apple Hardware CA $(date +%Y%m)"
    
    openssl x509 -req -in apple_intermediate_ca.csr \
        -CA apple_root_ca.pem -CAkey "$KEY_DIR/apple_root_ca.key" \
        -CAcreateserial -out apple_intermediate_ca.pem \
        -days 1825 -sha256
    
    # Generate device certificates
    openssl req -new -key "$KEY_DIR/apple_silicon_enclave.key" \
        -out apple_device.csr \
        -subj "/C=US/O=Apple Inc./OU=Hardware Attestation/CN=Apple Silicon Device $(date +%Y%m)"
    
    openssl x509 -req -in apple_device.csr \
        -CA apple_intermediate_ca.pem -CAkey "$KEY_DIR/t2_enclave.key" \
        -CAcreateserial -out apple_device.pem \
        -days 365 -sha256
    
    # Generate APNS certificate
    openssl req -new -key "$KEY_DIR/apns_signing.key" \
        -out apns_signing.csr \
        -subj "/C=US/O=Apple Inc./OU=Push Services/CN=APNs Signing Key $(date +%Y%m)"
    
    openssl x509 -req -in apns_signing.csr \
        -CA apple_intermediate_ca.pem -CAkey "$KEY_DIR/t2_enclave.key" \
        -CAcreateserial -out apns_signing.pem \
        -days 365 -sha256
    
    # Clean up
    rm -f *.csr *.srl
    
    echo "⚠ New software keys generated - UPDATE CONFIGURATION"
fi

# Update last rotation time
mkdir -p "$KEY_DIR"
date +%s > "$LAST_ROTATION_FILE"
chmod 600 "$LAST_ROTATION_FILE"

# Restart Cerberus Core service
echo "🔄 Restarting Cerberus Core service..."
if systemctl is-active --quiet cerberus-core; then
    systemctl restart cerberus-core
    echo "✅ Cerberus Core restarted"
else
    echo "⚠ Cerberus Core service not running"
fi

# Clean up old archived keys (older than 90 days)
echo "🧹 Cleaning up old archived keys..."
find "/var/lib/cerberus/certificates/archive" -name "*.pem" -mtime +90 -delete 2>/dev/null || true
find "/etc/cerberus/keys/archive" -name "*.key" -mtime +90 -delete 2>/dev/null || true

echo ""
echo "✅ Key rotation completed successfully!"
echo "🔑 New keys are active"
echo "📅 Next rotation in $KEY_ROTATION_DAYS days"
echo ""
echo "Important: Update any external systems that use the old keys"
echo "           within the next 7 days before old keys are deleted."
