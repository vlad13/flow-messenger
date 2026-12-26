package config

import (
	"fmt"
	"os"
	"time"
)

type Config struct {
	Port               string
	DatabaseURL        string
	JWTPrivateKeyPath  string
	JWTPublicKeyPath   string
	JWTIssuer          string
	JWTAccessTokenTTL  time.Duration
	JWTRefreshTokenTTL time.Duration
	ResendApiKey       string
	EmailFrom          string
}

func Load() (*Config, error) {

	cfg := &Config{
		Port:              os.Getenv("AUTH_PORT"),
		DatabaseURL:       os.Getenv("DATABASE_URL"),
		JWTPrivateKeyPath: os.Getenv("JWT_PRIVATE_KEY_PATH"),
		JWTPublicKeyPath:  os.Getenv("JWT_PUBLIC_KEY_PATH"),
		JWTIssuer:         getEnv("JWT_ISSUER", "flow-auth-service"),
		ResendApiKey:      os.Getenv("RESEND_API_KEY"),
		EmailFrom:         os.Getenv("EMAIL_FROM"),
	}

	var err error

	cfg.JWTAccessTokenTTL, err = time.ParseDuration(
		getEnv("JWT_ACCESS_TOKEN_TTL", "15m"),
	)
	if err != nil {
		return nil, fmt.Errorf("invalid JWT_ACCESS_TOKEN_TTL: %w", err)
	}

	cfg.JWTRefreshTokenTTL, err = time.ParseDuration(
		getEnv("JWT_REFRESH_TOKEN_TTL", "720h"),
	)
	if err != nil {
		return nil, fmt.Errorf("invalid JWT_REFRESH_TOKEN_TTL: %w", err)
	}

	if cfg.JWTPrivateKeyPath == "" {
		return nil, fmt.Errorf("JWT_PRIVATE_KEY_PATH is required")
	}

	if cfg.JWTPublicKeyPath == "" {
		return nil, fmt.Errorf("JWT_PUBLIC_KEY_PATH is required")
	}

	if cfg.ResendApiKey == "" {
		return nil, fmt.Errorf("RESEND_API_KEY is required")
	}

	if cfg.EmailFrom == "" {
		return nil, fmt.Errorf("EMAIL_FROM is required")
	}

	return cfg, nil
}

// функция получает значение из переменных окружения (Environment Variables),
// которые уже установлены в операционной системе или переданы процессу
// их можно передать так - в docker-compose.yml указать:
// auth-service:
//
//	build: ./auth-service
//	env_file:
//	  - .env
//
// - в этом случае переменные из .env попадут в переменные окружения
func getEnv(key, fallback string) string {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}

	return value
}
