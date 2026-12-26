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
		Port:        os.Getenv("CHAT_PORT"),
		DatabaseURL: os.Getenv("DATABASE_URL"),
		JWKSURL:     os.Getenv("JWKS_URL"),
		JWTIssuer:   os.Getenv("JWT_ISSUER"),
		JWTCacheTTL: 5 * time.Minute,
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
// func getEnv(key, fallback string) string {
// 	value := os.Getenv(key)
// 	if value == "" {
// 		return fallback
// 	}

// 	return value
// }
