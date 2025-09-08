package main

import (
	"context"
	"io"
	"log/slog"
	"math/rand"
	"os"
	"path/filepath"

	"github.com/redis/go-redis/v9"
)

func connectRedis(db int) *redis.Client {
	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))

	rdb := redis.NewClient(&redis.Options{
		Addr: os.Getenv("REDIS_HOST") + ":" + os.Getenv("REDIS_PORT"),
		DB:   db,
	})

	ctx := context.Background()
	if err := rdb.Ping(ctx).Err(); err != nil {
		logger.Error("Failed to connect to Redis", "error", err)
		os.Exit(1)
	}

	return rdb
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
