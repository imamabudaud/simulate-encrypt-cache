# Substack Redis Vault

A demonstration of different levels of cache security using Redis/Valkey with various encryption strategies.

## Architecture

This project consists of three cache services with increasing levels of security:

1. **bare-cache** (port 8001) - No encryption, stores data as-is in Redis DB 1
2. **basic-cache** (port 8002) - Basic symmetric encryption using AES-GCM, stores in Redis DB 2
3. **vault-cache** (port 8003) - HashiCorp Vault encryption using DEK (Data Encryption Key), stores in Redis DB 3

## Prerequisites

- Go 1.24+
- Docker and Docker Compose

## Configuration

All configuration is centralized in the `.env` file. You can customize:

- **Redis/Valkey settings**: Host, port, and database numbers
- **Service ports**: Ports for each cache service
- **Vault settings**: Address, token, and transit path
- **Encryption key**: Key for basic cache encryption
- **Logging level**: Log verbosity

### Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `REDIS_HOST` | localhost | Redis/Valkey host |
| `REDIS_PORT` | 6379 | Redis/Valkey port |
| `REDIS_DB_BARE` | 1 | Database for bare cache |
| `REDIS_DB_BASIC` | 2 | Database for basic cache |
| `REDIS_DB_VAULT` | 3 | Database for vault cache |
| `BARE_CACHE_PORT` | 8001 | Port for bare cache service |
| `BASIC_CACHE_PORT` | 8002 | Port for basic cache service |
| `VAULT_CACHE_PORT` | 8003 | Port for vault cache service |
| `VAULT_ADDR` | http://localhost:8200 | Vault server address |
| `VAULT_TOKEN` | myroot | Vault authentication token |
| `VAULT_TRANSIT_PATH` | transit/encrypt/cache-key | Vault transit path |
| `ENCRYPTION_KEY` | my-secret-key-32-characters-long | AES encryption key |
| `LOG_LEVEL` | info | Logging level |

## Quick Start

1. Start the infrastructure and initialize Vault:
```bash
docker-compose up -d
./init-vault.sh
```

2. Start the services:
```bash
# Terminal 1 - Bare cache
cd bare-cache && go run main.go

# Terminal 2 - Basic cache
cd basic-cache && ENCRYPTION_KEY="my-secret-key-32-characters-long" go run main.go

# Terminal 3 - Vault cache
cd vault-cache && go run main.go
```

3. Test the services:
```bash
# Test bare cache
curl -X PUT http://localhost:8001/cache -H "Content-Type: application/json" -d '{"key":"test1","value":"hello world"}'
curl http://localhost:8001/cache?key=test1

# Test basic cache
curl -X PUT http://localhost:8002/cache -H "Content-Type: application/json" -d '{"key":"test2","value":"secret data"}'
curl http://localhost:8002/cache?key=test2

# Test vault cache
curl -X PUT http://localhost:8003/cache -H "Content-Type: application/json" -d '{"key":"test3","value":"highly sensitive data"}'
curl http://localhost:8003/cache?key=test3
```

4. Use the tooling to inspect cache contents:
```bash
# Dump all caches
cd toolings/cmd && go run main.go dump-all

# Dump specific caches
go run main.go dump-bare
go run main.go dump-basic --key "my-secret-key-32-characters-long"
go run main.go dump-vault

# Reset all caches
go run main.go reset-all

# Dump raw data (no decryption)
go run main.go dump-raw

# Simulate cache operations
go run main.go simulate-bare
go run main.go simulate-basic
go run main.go simulate-vault
```

## Security Levels

### Bare Cache
- **Security**: None
- **Use case**: Non-sensitive data, development/testing
- **Risk**: Data visible in plain text in Redis

### Basic Cache
- **Security**: Symmetric encryption (AES-GCM)
- **Use case**: Sensitive data with local key management
- **Risk**: Encryption key stored in environment variables on the same server

### Vault Cache
- **Security**: HashiCorp Vault DEK encryption
- **Use case**: Highly sensitive data with external key management
- **Risk**: Minimal - encryption keys managed externally by Vault

## API Endpoints

All services expose the same REST API:

- `PUT /cache` - Store a key-value pair
  - Body: `{"key": "string", "value": "string"}`
  - Response: 200 OK (empty body)

- `GET /cache?key=<key>` - Retrieve a value by key
  - Response: 200 OK with plain text value, or 404 if not found

## Tooling

The `toolings/cmd/main.go` provides commands to inspect, manage, and test cache contents:

- `dump-all` - Dump all caches from all databases
- `dump-bare` - Dump only bare cache (DB 1)
- `dump-basic [--key <key>]` - Dump basic cache (DB 2), optionally decrypt with provided key
- `dump-vault` - Dump vault cache (DB 3) with automatic decryption
- `dump-raw` - Dump all cache contents as raw encrypted data (no decryption)
- `reset-all` - Clear all cache content from all databases (DB 1, 2, and 3)
- `simulate-bare` - Test bare cache with 5 random fruit names
- `simulate-basic` - Test basic cache with 5 random fruit names
- `simulate-vault` - Test vault cache with 5 random fruit names

## Environment Variables

- `ENCRYPTION_KEY` - 32-character key for basic-cache encryption (defaults to insecure default)
- Vault token is hardcoded as "myroot" for development (use proper authentication in production)
