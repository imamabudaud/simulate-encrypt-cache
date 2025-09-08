package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"math/rand"
	"net/http"
	"os"
	"time"

	"substack-redisvault/config"

	"github.com/redis/go-redis/v9"
)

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

	dbs := []int{config.AppConfig.Redis.DB.Bare, config.AppConfig.Redis.DB.Basic, config.AppConfig.Redis.DB.Vault, config.AppConfig.Redis.DB.VaultLocal}
	for i, db := range dbs {
		rdb = connectRedis(db)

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
		Addr: os.Getenv("REDIS_HOST") + ":" + os.Getenv("REDIS_PORT"),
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

	rdb := connectRedis(config.AppConfig.Redis.DB.Basic)
	ctx := context.Background()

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

	rdb := connectRedis(config.AppConfig.Redis.DB.Vault)

	ctx := context.Background()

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

func dumpVaultLocal() {
	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))
	slog.SetDefault(logger)
	rdb := connectRedis(config.AppConfig.Redis.DB.VaultLocal)

	ctx := context.Background()

	keys, err := rdb.Keys(ctx, "*").Result()
	if err != nil {
		logger.Error("Failed to get keys", "error", err)
		os.Exit(1)
	}

	decryptor, err := NewVaultDataKeyDecryptor()
	if err != nil {
		logger.Error("Failed to create Vault data key decryptor", "error", err)
		os.Exit(1)
	}

	fmt.Println("=== Vault Local Cache (DB 4) ===")
	for _, key := range keys {
		envelopeJSON, err := rdb.Get(ctx, key).Result()
		if err != nil {
			logger.Error("Failed to get value", "key", key, "error", err)
			continue
		}

		// Parse envelope data
		var envelopeData struct {
			Ciphertext   string `json:"ciphertext"`
			EncryptedKey string `json:"encrypted_key"`
			KeyVersion   int    `json:"key_version"`
		}
		if err := json.Unmarshal([]byte(envelopeJSON), &envelopeData); err != nil {
			logger.Error("Failed to parse envelope data", "key", key, "error", err)
			fmt.Printf("Key: %s\nRaw Value: %s\n\n", key, envelopeJSON)
			continue
		}

		decryptedVal, err := decryptor.Decrypt(&envelopeData)
		if err != nil {
			logger.Error("Failed to decrypt value with envelope encryption", "key", key, "error", err)
			fmt.Printf("Key: %s\nEncrypted Value: %s\nEncrypted Key: %s\n\n", key, envelopeData.Ciphertext, envelopeData.EncryptedKey)
			continue
		}
		fmt.Printf("Key: %s\nDecrypted Value: %s\n\n", key, decryptedVal)
	}
}

func resetAll() {
	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))
	slog.SetDefault(logger)

	ctx := context.Background()

	for db := 1; db <= 4; db++ {
		rdb := connectRedis(db)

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

	ctx := context.Background()
	for db := 1; db <= 4; db++ {
		rdb := connectRedis(db)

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

func simulateVaultLocal() {
	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))
	slog.SetDefault(logger)

	baseURL := "http://localhost:" + config.AppConfig.Cache.VaultLocalPort
	client := &http.Client{Timeout: 10 * time.Second}

	fmt.Println("=== Simulating Vault Local Cache (Envelope Encryption) ===")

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
		fmt.Println("  dump-vault-local")
		fmt.Println("  dump-raw")
		fmt.Println("  reset-all")
		fmt.Println("  simulate-bare")
		fmt.Println("  simulate-basic")
		fmt.Println("  simulate-vault")
		fmt.Println("  simulate-vault-local")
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
	case "dump-vault-local":
		dumpVaultLocal()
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
	case "simulate-vault-local":
		simulateVaultLocal()
	default:
		fmt.Printf("Unknown command: %s\n", command)
		os.Exit(1)
	}
}
