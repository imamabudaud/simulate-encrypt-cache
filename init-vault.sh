#!/bin/bash

# Load environment variables
source .env

echo "Initializing Vault..."

# Wait for Vault to be ready
echo "Waiting for Vault to be ready..."
until curl -s ${VAULT_ADDR}/v1/sys/health > /dev/null 2>&1; do
  echo "Waiting for Vault..."
  sleep 2
done

echo "Vault is ready, initializing transit engine..."

# Run vault commands inside the Docker container
docker-compose exec -T vault sh -c "
  export VAULT_ADDR=${VAULT_ADDR} &&
  export VAULT_TOKEN=${VAULT_TOKEN} &&
  vault secrets enable -path=transit transit &&
  vault write -f transit/keys/cache-key
"

echo "Vault initialization complete!"
echo "You can now start the cache services."
