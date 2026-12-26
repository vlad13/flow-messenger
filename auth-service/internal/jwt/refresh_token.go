package jwt

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

const refreshTokenSize = 32

// GenerateRefreshToken generates a cryptographically secure refresh token.
// генерируем 32 случайных байта через crypto/rand, затем преобразуем их в HEX-строку 64 символа
func GenerateRefreshToken() (string, error) {
	token := make([]byte, refreshTokenSize)

	if _, err := rand.Read(token); err != nil {
		return "", fmt.Errorf("generate refresh token: %w", err)
	}

	return hex.EncodeToString(token), nil
}

// HashRefreshToken returns the SHA-256 hash of a refresh token - получаем другие 64 символа
func HashRefreshToken(token string) string {
	hash := sha256.Sum256([]byte(token))

	return hex.EncodeToString(hash[:])
}
