package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
	"os"

	"substack-redisvault/config"

	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
)

type Encryptor struct {
	key []byte
}

func NewEncryptor(key string) *Encryptor {
	keyBytes := make([]byte, 32)
	copy(keyBytes, []byte(key))
	return &Encryptor{key: keyBytes}
}

func (e *Encryptor) Encrypt(plaintext string) (string, error) {
	block, err := aes.NewCipher(e.key)
	if err != nil {
		return "", err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err = io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}

	ciphertext := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

func (e *Encryptor) Decrypt(ciphertext string) (string, error) {
	data, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		return "", err
	}

	block, err := aes.NewCipher(e.key)
	if err != nil {
		return "", err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	nonceSize := gcm.NonceSize()
	if len(data) < nonceSize {
		return "", err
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

	encryptionKey := config.AppConfig.EncryptionKey
	if encryptionKey == "default-encryption-key-32-chars" {
		logger.Warn("Using default encryption key - not recommended for production")
	}

	encryptor := NewEncryptor(encryptionKey)

	rdb := redis.NewClient(&redis.Options{
		Addr: config.GetRedisAddr(),
		DB:   config.AppConfig.Redis.DB.Basic,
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
			logger.Error("Failed to encrypt value", "key", req.Key, "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to encrypt value"})
			return
		}

		if err := rdb.Set(ctx, req.Key, encryptedValue, 0).Err(); err != nil {
			logger.Error("Failed to set cache", "key", req.Key, "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to set cache"})
			return
		}

		logger.Info("Encrypted cache set", "key", req.Key)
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
			logger.Error("Failed to decrypt value", "key", key, "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to decrypt value"})
			return
		}

		logger.Info("Decrypted cache retrieved", "key", key)
		c.String(http.StatusOK, decryptedValue)
	})

	logger.Info("Starting basic-cache server", "port", config.AppConfig.Cache.BasicPort)
	if err := r.Run(":" + config.AppConfig.Cache.BasicPort); err != nil {
		logger.Error("Failed to start server", "error", err)
		os.Exit(1)
	}
}
