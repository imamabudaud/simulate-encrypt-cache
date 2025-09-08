#!/bin/bash

# Load environment variables
source .env

echo "Testing Substack Redis Vault demo..."

echo ""
echo "=== Testing Bare Cache (No Encryption) ==="
curl -X PUT http://localhost:${BARE_CACHE_PORT}/cache \
  -H "Content-Type: application/json" \
  -d '{"key":"bare-test","value":"This is plain text data"}' \
  -w "\nStatus: %{http_code}\n"

curl http://localhost:${BARE_CACHE_PORT}/cache?key=bare-test \
  -w "\nStatus: %{http_code}\n"

echo ""
echo "=== Testing Basic Cache (AES Encryption) ==="
curl -X PUT http://localhost:${BASIC_CACHE_PORT}/cache \
  -H "Content-Type: application/json" \
  -d '{"key":"basic-test","value":"This is encrypted data"}' \
  -w "\nStatus: %{http_code}\n"

curl http://localhost:${BASIC_CACHE_PORT}/cache?key=basic-test \
  -w "\nStatus: %{http_code}\n"

echo ""
echo "=== Testing Vault Cache (Vault Encryption) ==="
curl -X PUT http://localhost:${VAULT_CACHE_PORT}/cache \
  -H "Content-Type: application/json" \
  -d '{"key":"vault-test","value":"This is highly sensitive data"}' \
  -w "\nStatus: %{http_code}\n"

curl http://localhost:${VAULT_CACHE_PORT}/cache?key=vault-test \
  -w "\nStatus: %{http_code}\n"

echo ""
echo "=== Testing Vault Local Cache (Vault Encryption) ==="
curl -X PUT http://localhost:${VAULT_LOCAL_CACHE_PORT}/cache \
  -H "Content-Type: application/json" \
  -d '{"key":"vault-local-test","value":"This is highly sensitive data"}' \
  -w "\nStatus: %{http_code}\n"

curl http://localhost:${VAULT_LOCAL_CACHE_PORT}/cache?key=vault-local-test \
  -w "\nStatus: %{http_code}\n"

echo ""
echo "=== Dumping All Cache Contents ==="
cd toolings/cmd
go run . dump-all

echo ""
echo "=== Dumping Basic Cache with Decryption ==="
go run . dump-basic --key "${ENCRYPTION_KEY}"

echo ""
echo "=== Simulating Cache Operations ==="
go run . simulate-bare
echo ""
go run . simulate-basic
echo ""
go run . simulate-vault
echo ""
go run . simulate-vault-local