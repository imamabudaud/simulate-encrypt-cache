#!/bin/bash

# Load environment variables
source .env

echo "Starting Substack Redis Vault demo..."

echo "Starting infrastructure (Valkey + Vault)..."
docker-compose up -d

echo "Waiting for Vault to initialize..."
sleep 3

echo "Initializing Vault transit engine..."
./init-vault.sh

echo "Starting cache services..."

echo "Starting bare-cache on port ${BARE_CACHE_PORT}..."
cd bare-cache
go run main.go &
BARE_PID=$!

echo "Starting basic-cache on port ${BASIC_CACHE_PORT}..."
cd ../basic-cache
go run main.go &
BASIC_PID=$!

echo "Starting vault-cache on port ${VAULT_CACHE_PORT}..."
cd ../vault-cache
go run main.go &
VAULT_PID=$!

echo "Starting vault-cache-local on port ${VAULT_LOCAL_CACHE_PORT}..."
cd ../vault-cache-local
go run main.go &
VAULT_LOCAL_PID=$!

echo ""
echo "All services started!"
echo "Bare cache: http://localhost:${BARE_CACHE_PORT}"
echo "Basic cache: http://localhost:${BASIC_CACHE_PORT}"
echo "Vault cache: http://localhost:${VAULT_CACHE_PORT}"
echo "Vault local cache: http://localhost:${VAULT_LOCAL_CACHE_PORT}"
echo ""
echo "Press Ctrl+C to stop all services"

# Function to cleanup on exit
cleanup() {
    echo ""
    echo "Stopping services..."
    kill $BARE_PID $BASIC_PID $VAULT_PID $VAULT_LOCAL_PID 2>/dev/null
    docker-compose down
    exit 0
}

# Set trap to cleanup on script exit
trap cleanup SIGINT SIGTERM

# Wait for any process to exit
wait
