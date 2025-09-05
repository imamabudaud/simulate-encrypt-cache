package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/rand"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"substack-redisvault/config"

	"github.com/hashicorp/vault/api"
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

type VaultDecryptor struct {
	client *api.Client
}

func NewVaultDecryptor() (*VaultDecryptor, error) {
	config := api.DefaultConfig()
	config.Address = "http://localhost:8200"

	client, err := api.NewClient(config)
	if err != nil {
		return nil, err
	}

	client.SetToken("myroot")

	return &VaultDecryptor{client: client}, nil
}

func (v *VaultDecryptor) Decrypt(ciphertext string) (string, error) {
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

func dumpAll() {
	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))
	slog.SetDefault(logger)

	rdb := redis.NewClient(&redis.Options{
		Addr: config.GetRedisAddr(),
	})

	ctx := context.Background()
	if err := rdb.Ping(ctx).Err(); err != nil {
		logger.Error("Failed to connect to Redis", "error", err)
		os.Exit(1)
	}

	dbs := []int{config.AppConfig.Redis.DB.Bare, config.AppConfig.Redis.DB.Basic, config.AppConfig.Redis.DB.Vault}
	for i, db := range dbs {
		rdb = redis.NewClient(&redis.Options{
			Addr: config.GetRedisAddr(),
			DB:   db,
		})

		keys, err := rdb.Keys(ctx, "*").Result()
		if err != nil {
			logger.Error("Failed to get keys", "db", db, "error", err)
			continue
		}

		fmt.Printf("\n=== Database %d ===\n", i+1)
		for _, key := range keys {
			val, err := rdb.Get(ctx, key).Result()
			if err != nil {
				logger.Error("Failed to get value", "key", key, "error", err)
				continue
			}
			fmt.Printf("Key: %s\nValue: %s\n\n", key, val)
		}
	}
}

func dumpBare() {
	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))
	slog.SetDefault(logger)

	rdb := redis.NewClient(&redis.Options{
		Addr: "localhost:6379",
		DB:   1,
	})

	ctx := context.Background()
	if err := rdb.Ping(ctx).Err(); err != nil {
		logger.Error("Failed to connect to Redis", "error", err)
		os.Exit(1)
	}

	keys, err := rdb.Keys(ctx, "*").Result()
	if err != nil {
		logger.Error("Failed to get keys", "error", err)
		os.Exit(1)
	}

	fmt.Println("=== Bare Cache (DB 1) ===")
	for _, key := range keys {
		val, err := rdb.Get(ctx, key).Result()
		if err != nil {
			logger.Error("Failed to get value", "key", key, "error", err)
			continue
		}
		fmt.Printf("Key: %s\nValue: %s\n\n", key, val)
	}
}

func dumpBasic(decryptKey string) {
	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))
	slog.SetDefault(logger)

	rdb := redis.NewClient(&redis.Options{
		Addr: "localhost:6379",
		DB:   2,
	})

	ctx := context.Background()
	if err := rdb.Ping(ctx).Err(); err != nil {
		logger.Error("Failed to connect to Redis", "error", err)
		os.Exit(1)
	}

	keys, err := rdb.Keys(ctx, "*").Result()
	if err != nil {
		logger.Error("Failed to get keys", "error", err)
		os.Exit(1)
	}

	fmt.Println("=== Basic Cache (DB 2) ===")
	for _, key := range keys {
		encryptedVal, err := rdb.Get(ctx, key).Result()
		if err != nil {
			logger.Error("Failed to get value", "key", key, "error", err)
			continue
		}

		if decryptKey != "" {
			encryptor := NewEncryptor(decryptKey)
			decryptedVal, err := encryptor.Decrypt(encryptedVal)
			if err != nil {
				logger.Error("Failed to decrypt value", "key", key, "error", err)
				fmt.Printf("Key: %s\nEncrypted Value: %s\n\n", key, encryptedVal)
				continue
			}
			fmt.Printf("Key: %s\nDecrypted Value: %s\n\n", key, decryptedVal)
		} else {
			fmt.Printf("Key: %s\nEncrypted Value: %s\n\n", key, encryptedVal)
		}
	}
}

func dumpVault() {
	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))
	slog.SetDefault(logger)

	rdb := redis.NewClient(&redis.Options{
		Addr: "localhost:6379",
		DB:   3,
	})

	ctx := context.Background()
	if err := rdb.Ping(ctx).Err(); err != nil {
		logger.Error("Failed to connect to Redis", "error", err)
		os.Exit(1)
	}

	keys, err := rdb.Keys(ctx, "*").Result()
	if err != nil {
		logger.Error("Failed to get keys", "error", err)
		os.Exit(1)
	}

	decryptor, err := NewVaultDecryptor()
	if err != nil {
		logger.Error("Failed to create Vault decryptor", "error", err)
		os.Exit(1)
	}

	fmt.Println("=== Vault Cache (DB 3) ===")
	for _, key := range keys {
		encryptedVal, err := rdb.Get(ctx, key).Result()
		if err != nil {
			logger.Error("Failed to get value", "key", key, "error", err)
			continue
		}

		decryptedVal, err := decryptor.Decrypt(encryptedVal)
		if err != nil {
			logger.Error("Failed to decrypt value with Vault", "key", key, "error", err)
			fmt.Printf("Key: %s\nEncrypted Value: %s\n\n", key, encryptedVal)
			continue
		}
		fmt.Printf("Key: %s\nDecrypted Value: %s\n\n", key, decryptedVal)
	}
}

func resetAll() {
	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))
	slog.SetDefault(logger)

	rdb := redis.NewClient(&redis.Options{
		Addr: "localhost:6379",
	})

	ctx := context.Background()
	if err := rdb.Ping(ctx).Err(); err != nil {
		logger.Error("Failed to connect to Redis", "error", err)
		os.Exit(1)
	}

	for db := 1; db <= 3; db++ {
		rdb = redis.NewClient(&redis.Options{
			Addr: "localhost:6379",
			DB:   db,
		})

		keys, err := rdb.Keys(ctx, "*").Result()
		if err != nil {
			logger.Error("Failed to get keys", "db", db, "error", err)
			continue
		}

		if len(keys) > 0 {
			if err := rdb.Del(ctx, keys...).Err(); err != nil {
				logger.Error("Failed to delete keys", "db", db, "error", err)
				continue
			}
			fmt.Printf("Reset database %d: deleted %d keys\n", db, len(keys))
		} else {
			fmt.Printf("Database %d: no keys to delete\n", db)
		}
	}

	fmt.Println("All caches have been reset")
}

func dumpRaw() {
	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))
	slog.SetDefault(logger)

	rdb := redis.NewClient(&redis.Options{
		Addr: "localhost:6379",
	})

	ctx := context.Background()
	if err := rdb.Ping(ctx).Err(); err != nil {
		logger.Error("Failed to connect to Redis", "error", err)
		os.Exit(1)
	}

	for db := 1; db <= 3; db++ {
		rdb = redis.NewClient(&redis.Options{
			Addr: "localhost:6379",
			DB:   db,
		})

		keys, err := rdb.Keys(ctx, "*").Result()
		if err != nil {
			logger.Error("Failed to get keys", "db", db, "error", err)
			continue
		}

		fmt.Printf("\n=== Database %d (Raw Data) ===\n", db)
		if len(keys) == 0 {
			fmt.Println("No keys found")
			continue
		}

		for _, key := range keys {
			val, err := rdb.Get(ctx, key).Result()
			if err != nil {
				logger.Error("Failed to get value", "key", key, "error", err)
				continue
			}
			fmt.Printf("Key: %s\nRaw Value: %s\n\n", key, val)
		}
	}
}

var fruits = []string{
	"apple", "banana", "orange", "grape", "strawberry", "blueberry", "raspberry",
	"blackberry", "cherry", "peach", "pear", "plum", "kiwi", "mango", "pineapple",
	"watermelon", "cantaloupe", "honeydew", "lemon", "lime", "coconut", "avocado",
	"pomegranate", "fig", "date", "apricot", "nectarine", "papaya", "guava",
}

func getRandomFruit() string {
	return fruits[rand.Intn(len(fruits))]
}

func simulateBare() {
	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))
	slog.SetDefault(logger)

	baseURL := "http://localhost:" + config.AppConfig.Cache.BarePort
	client := &http.Client{Timeout: 10 * time.Second}

	fmt.Println("=== Simulating Bare Cache (No Encryption) ===")

	for i := 1; i <= 5; i++ {
		fruit := getRandomFruit()
		key := fmt.Sprintf("fruit-%d", i)

		// PUT request
		putData := map[string]string{
			"key":   key,
			"value": fruit,
		}
		putJSON, _ := json.Marshal(putData)

		putReq, err := http.NewRequest("PUT", baseURL+"/cache", bytes.NewBuffer(putJSON))
		if err != nil {
			logger.Error("Failed to create PUT request", "key", key, "error", err)
			continue
		}
		putReq.Header.Set("Content-Type", "application/json")

		putResp, err := client.Do(putReq)
		if err != nil {
			logger.Error("Failed to PUT", "key", key, "error", err)
			continue
		}
		putResp.Body.Close()

		if putResp.StatusCode != 200 {
			logger.Error("PUT failed", "key", key, "status", putResp.StatusCode)
			continue
		}

		// GET request
		getResp, err := client.Get(baseURL + "/cache?key=" + key)
		if err != nil {
			logger.Error("Failed to GET", "key", key, "error", err)
			continue
		}

		if getResp.StatusCode != 200 {
			logger.Error("GET failed", "key", key, "status", getResp.StatusCode)
			getResp.Body.Close()
			continue
		}

		var result bytes.Buffer
		result.ReadFrom(getResp.Body)
		getResp.Body.Close()

		fmt.Printf("Iteration %d: PUT key='%s' value='%s' -> GET returned='%s' ✓\n",
			i, key, fruit, result.String())
	}
}

func simulateBasic() {
	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))
	slog.SetDefault(logger)

	baseURL := "http://localhost:" + config.AppConfig.Cache.BasicPort
	client := &http.Client{Timeout: 10 * time.Second}

	fmt.Println("=== Simulating Basic Cache (AES Encryption) ===")

	for i := 1; i <= 5; i++ {
		fruit := getRandomFruit()
		key := fmt.Sprintf("fruit-%d", i)

		// PUT request
		putData := map[string]string{
			"key":   key,
			"value": fruit,
		}
		putJSON, _ := json.Marshal(putData)

		putReq, err := http.NewRequest("PUT", baseURL+"/cache", bytes.NewBuffer(putJSON))
		if err != nil {
			logger.Error("Failed to create PUT request", "key", key, "error", err)
			continue
		}
		putReq.Header.Set("Content-Type", "application/json")

		putResp, err := client.Do(putReq)
		if err != nil {
			logger.Error("Failed to PUT", "key", key, "error", err)
			continue
		}
		putResp.Body.Close()

		if putResp.StatusCode != 200 {
			logger.Error("PUT failed", "key", key, "status", putResp.StatusCode)
			continue
		}

		// GET request
		getResp, err := client.Get(baseURL + "/cache?key=" + key)
		if err != nil {
			logger.Error("Failed to GET", "key", key, "error", err)
			continue
		}

		if getResp.StatusCode != 200 {
			logger.Error("GET failed", "key", key, "status", getResp.StatusCode)
			getResp.Body.Close()
			continue
		}

		var result bytes.Buffer
		result.ReadFrom(getResp.Body)
		getResp.Body.Close()

		fmt.Printf("Iteration %d: PUT key='%s' value='%s' -> GET returned='%s' ✓\n",
			i, key, fruit, result.String())
	}
}

func simulateVault() {
	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))
	slog.SetDefault(logger)

	baseURL := "http://localhost:" + config.AppConfig.Cache.VaultPort
	client := &http.Client{Timeout: 10 * time.Second}

	fmt.Println("=== Simulating Vault Cache (Vault Encryption) ===")

	for i := 1; i <= 5; i++ {
		fruit := getRandomFruit()
		key := fmt.Sprintf("fruit-%d", i)

		// PUT request
		putData := map[string]string{
			"key":   key,
			"value": fruit,
		}
		putJSON, _ := json.Marshal(putData)

		putReq, err := http.NewRequest("PUT", baseURL+"/cache", bytes.NewBuffer(putJSON))
		if err != nil {
			logger.Error("Failed to create PUT request", "key", key, "error", err)
			continue
		}
		putReq.Header.Set("Content-Type", "application/json")

		putResp, err := client.Do(putReq)
		if err != nil {
			logger.Error("Failed to PUT", "key", key, "error", err)
			continue
		}
		putResp.Body.Close()

		if putResp.StatusCode != 200 {
			logger.Error("PUT failed", "key", key, "status", putResp.StatusCode)
			continue
		}

		// GET request
		getResp, err := client.Get(baseURL + "/cache?key=" + key)
		if err != nil {
			logger.Error("Failed to GET", "key", key, "error", err)
			continue
		}

		if getResp.StatusCode != 200 {
			logger.Error("GET failed", "key", key, "status", getResp.StatusCode)
			getResp.Body.Close()
			continue
		}

		var result bytes.Buffer
		result.ReadFrom(getResp.Body)
		getResp.Body.Close()

		fmt.Printf("Iteration %d: PUT key='%s' value='%s' -> GET returned='%s' ✓\n",
			i, key, fruit, result.String())
	}
}

func copyEnvFile() {
	// Check if .env already exists in current directory
	if _, err := os.Stat(".env"); err == nil {
		return // .env already exists locally
	}

	// Look for .env in the root directory (two levels up)
	rootEnvPath := filepath.Join("..", "..", ".env")
	if _, err := os.Stat(rootEnvPath); os.IsNotExist(err) {
		return // No .env file in root either
	}

	// Copy .env from root to current directory
	sourceFile, err := os.Open(rootEnvPath)
	if err != nil {
		return // Silently fail if can't open source
	}
	defer sourceFile.Close()

	destFile, err := os.Create(".env")
	if err != nil {
		return // Silently fail if can't create destination
	}
	defer destFile.Close()

	_, err = io.Copy(destFile, sourceFile)
	if err != nil {
		// Clean up on error
		os.Remove(".env")
		return
	}
}

func main() {
	// Copy .env from root directory if it doesn't exist locally
	copyEnvFile()

	if err := config.Load(); err != nil {
		panic(err)
	}

	rand.Seed(time.Now().UnixNano())

	if len(os.Args) < 2 {
		fmt.Println("Usage: go run main.go <command> [options]")
		fmt.Println("Commands:")
		fmt.Println("  dump-all")
		fmt.Println("  dump-bare")
		fmt.Println("  dump-basic [--key <decryption_key>]")
		fmt.Println("  dump-vault")
		fmt.Println("  dump-raw")
		fmt.Println("  reset-all")
		fmt.Println("  simulate-bare")
		fmt.Println("  simulate-basic")
		fmt.Println("  simulate-vault")
		os.Exit(1)
	}

	command := os.Args[1]

	switch command {
	case "dump-all":
		dumpAll()
	case "dump-bare":
		dumpBare()
	case "dump-basic":
		decryptKey := ""
		if len(os.Args) > 2 && os.Args[2] == "--key" && len(os.Args) > 3 {
			decryptKey = os.Args[3]
		}
		dumpBasic(decryptKey)
	case "dump-vault":
		dumpVault()
	case "dump-raw":
		dumpRaw()
	case "reset-all":
		resetAll()
	case "simulate-bare":
		simulateBare()
	case "simulate-basic":
		simulateBasic()
	case "simulate-vault":
		simulateVault()
	default:
		fmt.Printf("Unknown command: %s\n", command)
		os.Exit(1)
	}
}
