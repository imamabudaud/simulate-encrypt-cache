package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"substack-redisvault/config"

	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
)

func main() {
	if err := config.Load(); err != nil {
		panic(err)
	}

	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))
	slog.SetDefault(logger)

	rdb := redis.NewClient(&redis.Options{
		Addr: config.GetRedisAddr(),
		DB:   config.AppConfig.Redis.DB.Bare,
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

		if err := rdb.Set(ctx, req.Key, req.Value, 0).Err(); err != nil {
			logger.Error("Failed to set cache", "key", req.Key, "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to set cache"})
			return
		}

		logger.Info("Cache set", "key", req.Key)
		c.Status(http.StatusOK)
	})

	r.GET("/cache", func(c *gin.Context) {
		key := c.Query("key")
		if key == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "key parameter is required"})
			return
		}

		val, err := rdb.Get(ctx, key).Result()
		if err != nil {
			if err == redis.Nil {
				c.JSON(http.StatusNotFound, gin.H{"error": "key not found"})
				return
			}
			logger.Error("Failed to get cache", "key", key, "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get cache"})
			return
		}

		logger.Info("Cache retrieved", "key", key)
		c.String(http.StatusOK, val)
	})

	logger.Info("Starting bare-cache server", "port", config.AppConfig.Cache.BarePort)
	if err := r.Run(":" + config.AppConfig.Cache.BarePort); err != nil {
		logger.Error("Failed to start server", "error", err)
		os.Exit(1)
	}
}
