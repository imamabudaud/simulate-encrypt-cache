package config

import (
	"log/slog"
	"os"
	"strconv"

	"github.com/joho/godotenv"
)

type Config struct {
	Redis         RedisConfig
	Vault         VaultConfig
	Cache         CacheConfig
	Log           LogConfig
	EncryptionKey string
}

type RedisConfig struct {
	Host string
	Port string
	DB   struct {
		Bare       int
		Basic      int
		Vault      int
		VaultLocal int
	}
}

type VaultConfig struct {
	Addr        string
	Token       string
	TransitPath string
}

type CacheConfig struct {
	BarePort       string
	BasicPort      string
	VaultPort      string
	VaultLocalPort string
}

type LogConfig struct {
	Level string
}

var AppConfig *Config

func Load() error {
	// Load .env file
	if err := godotenv.Load(); err != nil {
		slog.Warn("No .env file found, using system environment variables", "error", err)
	}

	AppConfig = &Config{
		Redis: RedisConfig{
			Host: getEnv("REDIS_HOST", "localhost"),
			Port: getEnv("REDIS_PORT", "6379"),
			DB: struct {
				Bare       int
				Basic      int
				Vault      int
				VaultLocal int
			}{
				Bare:       getEnvAsInt("REDIS_DB_BARE", 1),
				Basic:      getEnvAsInt("REDIS_DB_BASIC", 2),
				Vault:      getEnvAsInt("REDIS_DB_VAULT", 3),
				VaultLocal: getEnvAsInt("REDIS_DB_VAULT_LOCAL", 4),
			},
		},
		Vault: VaultConfig{
			Addr:        getEnv("VAULT_ADDR", "http://localhost:8200"),
			Token:       getEnv("VAULT_TOKEN", "myroot"),
			TransitPath: getEnv("VAULT_TRANSIT_PATH", "transit/encrypt/cache-key"),
		},
		Cache: CacheConfig{
			BarePort:       getEnv("BARE_CACHE_PORT", "8001"),
			BasicPort:      getEnv("BASIC_CACHE_PORT", "8002"),
			VaultPort:      getEnv("VAULT_CACHE_PORT", "8003"),
			VaultLocalPort: getEnv("VAULT_LOCAL_CACHE_PORT", "8004"),
		},
		Log: LogConfig{
			Level: getEnv("LOG_LEVEL", "info"),
		},
		EncryptionKey: getEnv("ENCRYPTION_KEY", "default-encryption-key-32-chars"),
	}

	return nil
}

func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

func getEnvAsInt(key string, defaultValue int) int {
	if value := os.Getenv(key); value != "" {
		if intValue, err := strconv.Atoi(value); err == nil {
			return intValue
		}
	}
	return defaultValue
}

func GetRedisAddr() string {
	return AppConfig.Redis.Host + ":" + AppConfig.Redis.Port
}
