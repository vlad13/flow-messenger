package config

import (
	"os"
	"time"
)

type Config struct {
	Port        string
	DatabaseURL string

	JWKSURL     string
	JWTIssuer   string
	JWTCacheTTL time.Duration
}

func Load() (*Config, error) {

	cfg := &Config{
		Port:        os.Getenv("CALL_PORT"),
		DatabaseURL: os.Getenv("DATABASE_URL"),
		JWKSURL:     os.Getenv("JWKS_URL"),
		JWTIssuer:   os.Getenv("JWT_ISSUER"),
		JWTCacheTTL: 5 * time.Minute,
	}

	return cfg, nil
}
