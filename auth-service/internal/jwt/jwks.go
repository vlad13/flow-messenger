package jwt

import (
	"encoding/base64"
)

type JWKS struct {
	Keys []JWK `json:"keys"`
}

type JWK struct {
	KeyType   string `json:"kty"`
	Use       string `json:"use"`
	Algorithm string `json:"alg"`
	KeyID     string `json:"kid"`
	Modulus   string `json:"n"`
	Exponent  string `json:"e"`
}

func (m *Manager) GetJWKS() JWKS {
	key := m.publicKey

	n := base64.RawURLEncoding.EncodeToString(key.N.Bytes())

	eBytes := []byte{
		byte(key.E >> 24),
		byte(key.E >> 16),
		byte(key.E >> 8),
		byte(key.E),
	}

	// Убираем ведущие нулевые байты.
	for len(eBytes) > 1 && eBytes[0] == 0 {
		eBytes = eBytes[1:]
	}

	e := base64.RawURLEncoding.EncodeToString(eBytes)

	// RFC 7638: формируем thumbprint публичного ключа.
	// canonical := `{"e":"` + e + `","kty":"RSA","n":"` + n + `"}`

	// hash := sha256.Sum256([]byte(canonical))
	// kid := base64.RawURLEncoding.EncodeToString(hash[:])

	return JWKS{
		Keys: []JWK{
			{
				KeyType:   "RSA",
				Use:       "sig",
				Algorithm: "RS256",
				// KeyID:     kid,
				KeyID:    m.keyID,
				Modulus:  n,
				Exponent: e,
			},
		},
	}
}

// Проверка, что используем RSA public key.
// var _ *rsa.PublicKey
