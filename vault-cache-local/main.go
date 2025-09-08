package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"

	"substack-redisvault/config"

	"github.com/gin-gonic/gin"
	"github.com/hashicorp/vault/api"
	"github.com/mitchellh/mapstructure"
	"github.com/redis/go-redis/v9"
)

// VaultDataKeyResponse represents the response from Vault's datakey generation
// This is the DTO for the response from: vault write -f transit/datakey/plaintext/cache-key
type VaultDataKeyResponse struct {
	Plaintext  string `json:"plaintext"`   // Base64-encoded plaintext data key (32 bytes)
	Ciphertext string `json:"ciphertext"`  // Encrypted data key (wrapped by Vault's master key)
	KeyVersion int    `json:"key_version"` // Version of the encryption key used (for key rotation)
}

// Example Vault response:
// {
//   "data": {
//     "plaintext": "dGVzdC1kYXRhLWtleS1mb3ItZW5jcnlwdGlvbg==",
//     "ciphertext": "vault:v1:abcd1234...",
//     "key_version": 1
//   }
// }

// EnvelopeData represents the encrypted data and encrypted key stored in Redis
// This is what gets stored in the cache after envelope encryption
type EnvelopeData struct {
	Ciphertext   string `json:"ciphertext"`    // The encrypted data (AES-GCM encrypted)
	EncryptedKey string `json:"encrypted_key"` // The encrypted data key from Vault
	KeyVersion   int    `json:"key_version"`   // Version of the encryption key used
}

// Example EnvelopeData stored in Redis:
// {
//   "ciphertext": "base64-encoded-aes-gcm-encrypted-data",
//   "encrypted_key": "vault:v1:abcd1234...",
//   "key_version": 1
// }

type VaultDataKeyEncryptor struct {
	client *api.Client
	path   string
}

func NewVaultDataKeyEncryptor() (*VaultDataKeyEncryptor, error) {
	vaultConfig := api.DefaultConfig()
	vaultConfig.Address = config.AppConfig.Vault.Addr

	client, err := api.NewClient(vaultConfig)
	if err != nil {
		return nil, err
	}

	client.SetToken(config.AppConfig.Vault.Token)

	return &VaultDataKeyEncryptor{
		client: client,
		path:   config.AppConfig.Vault.TransitPath,
	}, nil
}

// Encrypt generates a data key from Vault, encrypts data locally, and returns envelope data
func (v *VaultDataKeyEncryptor) Encrypt(plaintext string) (*EnvelopeData, error) {
	// Step 1: Generate a data key from Vault
	secret, err := v.client.Logical().Write("transit/datakey/plaintext/cache-key", map[string]interface{}{})
	if err != nil {
		return nil, fmt.Errorf("failed to generate data key: %v", err)
	}

	// Parse the response using our DTO
	var dataKeyResp VaultDataKeyResponse
	if err := mapstructure.Decode(secret.Data, &dataKeyResp); err != nil {
		return nil, fmt.Errorf("failed to parse data key response: %v", err)
	}

	// Validate required fields
	if dataKeyResp.Plaintext == "" {
		return nil, fmt.Errorf("empty plaintext key in vault response")
	}
	if dataKeyResp.Ciphertext == "" {
		return nil, fmt.Errorf("empty ciphertext key in vault response")
	}

	// Step 2: Decode the base64 encoded plaintext key
	keyBytes, err := base64.StdEncoding.DecodeString(dataKeyResp.Plaintext)
	if err != nil {
		return nil, fmt.Errorf("failed to decode plaintext key: %v", err)
	}

	// Step 3: Encrypt data locally using AES-GCM
	ciphertext, err := v.encryptWithAES(plaintext, keyBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to encrypt data locally: %v", err)
	}

	// Step 4: Return envelope data (plaintext key is discarded from memory)
	return &EnvelopeData{
		Ciphertext:   ciphertext,
		EncryptedKey: dataKeyResp.Ciphertext,
		KeyVersion:   dataKeyResp.KeyVersion,
	}, nil
}

// Decrypt retrieves the data key from Vault and decrypts data locally
func (v *VaultDataKeyEncryptor) Decrypt(envelopeData *EnvelopeData) (string, error) {
	// Step 1: Decrypt the data key using Vault
	secret, err := v.client.Logical().Write("transit/decrypt/cache-key", map[string]interface{}{
		"ciphertext": envelopeData.EncryptedKey,
	})
	if err != nil {
		return "", fmt.Errorf("failed to decrypt data key: %v", err)
	}

	plaintextKey, ok := secret.Data["plaintext"].(string)
	if !ok {
		return "", fmt.Errorf("invalid plaintext key response from vault")
	}

	// Step 2: Decode the base64 encoded plaintext key
	keyBytes, err := base64.StdEncoding.DecodeString(plaintextKey)
	if err != nil {
		return "", fmt.Errorf("failed to decode plaintext key: %v", err)
	}

	// Step 3: Decrypt data locally using AES-GCM
	plaintext, err := v.decryptWithAES(envelopeData.Ciphertext, keyBytes)
	if err != nil {
		return "", fmt.Errorf("failed to decrypt data locally: %v", err)
	}

	// Step 4: Return plaintext (plaintext key is discarded from memory)
	return plaintext, nil
}

// encryptWithAES encrypts data using AES-GCM
func (v *VaultDataKeyEncryptor) encryptWithAES(plaintext string, key []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}

	ciphertext := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

// decryptWithAES decrypts data using AES-GCM
func (v *VaultDataKeyEncryptor) decryptWithAES(ciphertext string, key []byte) (string, error) {
	data, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		return "", err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	nonceSize := gcm.NonceSize()
	if len(data) < nonceSize {
		return "", fmt.Errorf("ciphertext too short")
	}

	nonce, ciphertextBytes := data[:nonceSize], data[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ciphertextBytes, nil)
	if err != nil {
		return "", err
	}

	return string(plaintext), nil
}

func main() {
	if err := config.Load(); err != nil {
		panic(err)
	}

	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))
	slog.SetDefault(logger)

	encryptor, err := NewVaultDataKeyEncryptor()
	if err != nil {
		logger.Error("Failed to create Vault data key encryptor", "error", err)
		os.Exit(1)
	}

	rdb := redis.NewClient(&redis.Options{
		Addr: config.GetRedisAddr(),
		DB:   config.AppConfig.Redis.DB.VaultLocal,
	})

	ctx := context.Background()
	if err := rdb.Ping(ctx).Err(); err != nil {
		logger.Error("Failed to connect to Redis", "error", err)
		os.Exit(1)
	}

	r := gin.Default()

	r.PUT("/cache", func(c *gin.Context) {
		var req struct {
			Key   string `json:"key" binding:"required"`
			Value string `json:"value" binding:"required"`
		}

		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}

		envelopeData, err := encryptor.Encrypt(req.Value)
		if err != nil {
			logger.Error("Failed to encrypt value with envelope encryption", "key", req.Key, "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to encrypt value"})
			return
		}

		// Serialize envelope data to JSON
		envelopeJSON, err := json.Marshal(envelopeData)
		if err != nil {
			logger.Error("Failed to serialize envelope data", "key", req.Key, "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to serialize envelope data"})
			return
		}

		if err := rdb.Set(ctx, req.Key, string(envelopeJSON), 0).Err(); err != nil {
			logger.Error("Failed to set cache", "key", req.Key, "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to set cache"})
			return
		}

		logger.Info("Envelope-encrypted cache set", "key", req.Key)
		c.Status(http.StatusOK)
	})

	r.GET("/cache", func(c *gin.Context) {
		key := c.Query("key")
		if key == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "key parameter is required"})
			return
		}

		envelopeJSON, err := rdb.Get(ctx, key).Result()
		if err != nil {
			if err == redis.Nil {
				c.JSON(http.StatusNotFound, gin.H{"error": "key not found"})
				return
			}
			logger.Error("Failed to get cache", "key", key, "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get cache"})
			return
		}

		// Deserialize envelope data from JSON
		var envelopeData EnvelopeData
		if err := json.Unmarshal([]byte(envelopeJSON), &envelopeData); err != nil {
			logger.Error("Failed to deserialize envelope data", "key", key, "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to deserialize envelope data"})
			return
		}

		decryptedValue, err := encryptor.Decrypt(&envelopeData)
		if err != nil {
			logger.Error("Failed to decrypt value with envelope encryption", "key", key, "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to decrypt value"})
			return
		}

		logger.Info("Envelope-decrypted cache retrieved", "key", key)
		c.String(http.StatusOK, decryptedValue)
	})

	logger.Info("Starting vault-cache-local server", "port", config.AppConfig.Cache.VaultLocalPort)
	if err := r.Run(":" + config.AppConfig.Cache.VaultLocalPort); err != nil {
		logger.Error("Failed to start server", "error", err)
		os.Exit(1)
	}
}
