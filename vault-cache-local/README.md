# Vault Cache Local - Envelope Encryption

This service implements envelope encryption using HashiCorp Vault's data key generation feature.

## DTO Structures

### VaultDataKeyResponse
Response from Vault's `transit/datakey/plaintext/cache-key` endpoint:

```go
type VaultDataKeyResponse struct {
    Plaintext  string `json:"plaintext"`   // Base64-encoded plaintext data key (32 bytes)
    Ciphertext string `json:"ciphertext"`  // Encrypted data key (wrapped by Vault's master key)
    KeyVersion int    `json:"key_version"` // Version of the encryption key used
}
```

### EnvelopeData
Data stored in Redis after envelope encryption:

```go
type EnvelopeData struct {
    Ciphertext   string `json:"ciphertext"`    // The encrypted data (AES-GCM encrypted)
    EncryptedKey string `json:"encrypted_key"` // The encrypted data key from Vault
    KeyVersion   int    `json:"key_version"`   // Version of the encryption key used
}
```

## Example Data Flow

1. **Generate Data Key**: Request from Vault
2. **Encrypt Locally**: Use plaintext key with AES-GCM
3. **Store Envelope**: Save encrypted data + encrypted key
4. **Decrypt**: Get plaintext key from Vault, decrypt locally
