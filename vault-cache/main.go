package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"log/slog"
	"net/http"
	"os"

	"substack-redisvault/config"

	"github.com/gin-gonic/gin"
	"github.com/hashicorp/vault/api"
	"github.com/redis/go-redis/v9"
)

type VaultEncryptor struct {
	client *api.Client
	path   string
}

func NewVaultEncryptor() (*VaultEncryptor, error) {
	vaultConfig := api.DefaultConfig()
	vaultConfig.Address = config.AppConfig.Vault.Addr

	client, err := api.NewClient(vaultConfig)
	if err != nil {
		return nil, err
	}

	client.SetToken(config.AppConfig.Vault.Token)

	return &VaultEncryptor{
		client: client,
		path:   config.AppConfig.Vault.TransitPath,
	}, nil
}

func (v *VaultEncryptor) Encrypt(plaintext string) (string, error) {
	// Vault transit engine expects base64 encoded plaintext
	encodedPlaintext := base64.StdEncoding.EncodeToString([]byte(plaintext))

	secret, err := v.client.Logical().Write("transit/encrypt/cache-key", map[string]interface{}{
		"plaintext": encodedPlaintext,
	})
	if err != nil {
		return "", err
	}

	ciphertext, ok := secret.Data["ciphertext"].(string)
	if !ok {
		return "", fmt.Errorf("invalid response from vault")
	}

	return ciphertext, nil
}

func (v *VaultEncryptor) Decrypt(ciphertext string) (string, error) {
	secret, err := v.client.Logical().Write("transit/decrypt/cache-key", map[string]interface{}{
		"ciphertext": ciphertext,
	})
	if err != nil {
		return "", err
	}

	encodedPlaintext, ok := secret.Data["plaintext"].(string)
	if !ok {
		return "", fmt.Errorf("invalid response from vault")
	}

	// Decode the base64 encoded plaintext
	plaintext, err := base64.StdEncoding.DecodeString(encodedPlaintext)
	if err != nil {
		return "", fmt.Errorf("failed to decode plaintext: %v", err)
	}

	return string(plaintext), nil
}

func main() {
	if err := config.Load(); err != nil {
		panic(err)
	}

	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))
	slog.SetDefault(logger)

	encryptor, err := NewVaultEncryptor()
	if err != nil {
		logger.Error("Failed to create Vault encryptor", "error", err)
		os.Exit(1)
	}

	rdb := redis.NewClient(&redis.Options{
		Addr: config.GetRedisAddr(),
		DB:   config.AppConfig.Redis.DB.Vault,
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

		encryptedValue, err := encryptor.Encrypt(req.Value)
		if err != nil {
			logger.Error("Failed to encrypt value with Vault", "key", req.Key, "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to encrypt value"})
			return
		}

		if err := rdb.Set(ctx, req.Key, encryptedValue, 0).Err(); err != nil {
			logger.Error("Failed to set cache", "key", req.Key, "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to set cache"})
			return
		}

		logger.Info("Vault-encrypted cache set", "key", req.Key)
		c.Status(http.StatusOK)
	})

	r.GET("/cache", func(c *gin.Context) {
		key := c.Query("key")
		if key == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "key parameter is required"})
			return
		}

		encryptedValue, err := rdb.Get(ctx, key).Result()
		if err != nil {
			if err == redis.Nil {
				c.JSON(http.StatusNotFound, gin.H{"error": "key not found"})
				return
			}
			logger.Error("Failed to get cache", "key", key, "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get cache"})
			return
		}

		decryptedValue, err := encryptor.Decrypt(encryptedValue)
		if err != nil {
			logger.Error("Failed to decrypt value with Vault", "key", key, "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to decrypt value"})
			return
		}

		logger.Info("Vault-decrypted cache retrieved", "key", key)
		c.String(http.StatusOK, decryptedValue)
	})

	logger.Info("Starting vault-cache server", "port", config.AppConfig.Cache.VaultPort)
	if err := r.Run(":" + config.AppConfig.Cache.VaultPort); err != nil {
		logger.Error("Failed to start server", "error", err)
		os.Exit(1)
	}
}
