#!/bin/bash
# Generate Apple-like certificates for testing

set -e

# Create certificates directory
mkdir -p certificates
cd certificates

# Generate Apple Root CA (simulated)
openssl genrsa -out apple_root_ca.key 4096
openssl req -x509 -new -nodes -key apple_root_ca.key \
  -sha256 -days 3650 -out apple_root_ca.pem \
  -subj "/C=US/O=Apple Inc./OU=Certification Authority/CN=Apple Root CA"

# Generate Intermediate CA
openssl genrsa -out apple_intermediate_ca.key 2048
openssl req -new -key apple_intermediate_ca.key \
  -out apple_intermediate_ca.csr \
  -subj "/C=US/O=Apple Inc./OU=Secure Enclave/CN=Apple Hardware CA"

openssl x509 -req -in apple_intermediate_ca.csr \
  -CA apple_root_ca.pem -CAkey apple_root_ca.key \
  -CAcreateserial -out apple_intermediate_ca.pem \
  -days 1825 -sha256

# Generate Device Certificate
openssl genrsa -out apple_device.key 2048
openssl req -new -key apple_device.key \
  -out apple_device.csr \
  -subj "/C=US/O=Apple Inc./OU=Hardware Attestation/CN=Apple Device"

openssl x509 -req -in apple_device.csr \
  -CA apple_intermediate_ca.pem -CAkey apple_intermediate_ca.key \
  -CAcreateserial -out apple_device.pem \
  -days 365 -sha256

# Generate APNs Signing Key
openssl ecparam -name prime256v1 -genkey -noout -out apns_signing.key
openssl req -new -key apns_signing.key \
  -out apns_signing.csr \
  -subj "/C=US/O=Apple Inc./OU=Push Services/CN=APNs Signing Key"

openssl x509 -req -in apns_signing.csr \
  -CA apple_intermediate_ca.pem -CAkey apple_intermediate_ca.key \
  -CAcreateserial -out apns_signing.pem \
  -days 365 -sha256

# Create certificate bundles
cat apple_device.pem apple_intermediate_ca.pem apple_root_ca.pem > device_chain.pem
cat apns_signing.pem apple_intermediate_ca.pem apple_root_ca.pem > apns_chain.pem

# Generate HSM-compatible formats
openssl pkcs8 -topk8 -inform PEM -outform PEM -nocrypt \
  -in apple_device.key -out apple_device_pkcs8.key

openssl pkcs8 -topk8 -inform PEM -outform PEM -nocrypt \
  -in apns_signing.key -out apns_signing_pkcs8.key

# Clean up
rm -f *.csr *.srl

echo "Certificates generated in certificates/"
echo "Root CA: apple_root_ca.pem"
echo "Device Chain: device_chain.pem"
echo "APNs Chain: apns_chain.pem"
