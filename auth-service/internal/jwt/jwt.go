package jwt

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"
	"os"
	"time"

	jwtlib "github.com/golang-jwt/jwt/v5"
)

type Claims struct {
	jwtlib.RegisteredClaims
}

type Manager struct {
	privateKey *rsa.PrivateKey
	publicKey  *rsa.PublicKey
	issuer     string // эмитент, выпускающий, издатель
	accessTTL  time.Duration
	keyID      string
}

func NewManager(privateKeyPath string, publicKeyPath string, issuer string, accessTTL time.Duration,
) (*Manager, error) {

	privateKeyData, err := os.ReadFile(privateKeyPath)
	if err != nil {
		return nil, fmt.Errorf("read private key: %w", err)
	}

	privateKey, err := jwtlib.ParseRSAPrivateKeyFromPEM(privateKeyData)
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}

	publicKeyData, err := os.ReadFile(publicKeyPath)
	if err != nil {
		return nil, fmt.Errorf("read public key: %w", err)
	}

	publicKey, err := jwtlib.ParseRSAPublicKeyFromPEM(publicKeyData)
	if err != nil {
		return nil, fmt.Errorf("parse public key: %w", err)
	}

	if privateKey.N.Cmp(publicKey.N) != 0 ||
		privateKey.E != publicKey.E {
		return nil, fmt.Errorf("private and public keys do not match")
	}

	if issuer == "" {
		return nil, fmt.Errorf("JWT issuer is required")
	}

	if accessTTL <= 0 {
		return nil, fmt.Errorf("access token TTL must be positive")
	}

	keyID := generateKeyID(publicKey)

	return &Manager{
		privateKey: privateKey,
		publicKey:  publicKey,
		issuer:     issuer,
		accessTTL:  accessTTL,
		keyID:      keyID,
	}, nil
}

func generateKeyID(key *rsa.PublicKey) string {
	n := base64.RawURLEncoding.EncodeToString(key.N.Bytes())

	eBytes := big.NewInt(int64(key.E)).Bytes()
	e := base64.RawURLEncoding.EncodeToString(eBytes)

	canonical := `{"e":"` + e + `","kty":"RSA","n":"` + n + `"}`

	hash := sha256.Sum256([]byte(canonical))

	return base64.RawURLEncoding.EncodeToString(hash[:])
}

func generateTokenID() (string, error) {
	b := make([]byte, 16)

	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate token ID: %w", err)
	}

	return hex.EncodeToString(b), nil
}

func (m *Manager) GenerateAccessToken(userID int64) (string, error) {
	if userID <= 0 {
		return "", fmt.Errorf("invalid user ID")
	}

	now := time.Now()

	tokenID, err := generateTokenID()
	if err != nil {
		return "", err
	}

	claims := Claims{
		RegisteredClaims: jwtlib.RegisteredClaims{
			Subject:   fmt.Sprintf("%d", userID),
			Issuer:    m.issuer,
			IssuedAt:  jwtlib.NewNumericDate(now),
			ExpiresAt: jwtlib.NewNumericDate(now.Add(m.accessTTL)),
			ID:        tokenID,
		},
	}

	token := jwtlib.NewWithClaims(
		jwtlib.SigningMethodRS256,
		claims,
	)
	token.Header["kid"] = m.keyID

	signedToken, err := token.SignedString(m.privateKey)
	if err != nil {
		return "", fmt.Errorf("sign access token: %w", err)
	}

	return signedToken, nil
}

func (m *Manager) ValidateAccessToken(tokenString string) (*Claims, error) {
	claims := &Claims{}

	token, err := jwtlib.ParseWithClaims(
		tokenString,
		claims,
		func(token *jwtlib.Token) (interface{}, error) {
			kid, ok := token.Header["kid"].(string)
			if !ok || kid == "" {
				return nil, fmt.Errorf("missing or invalid kid")
			}

			if kid != m.keyID {
				return nil, fmt.Errorf("unknown signing key: %s", kid)
			}

			return m.publicKey, nil
		},
		jwtlib.WithValidMethods([]string{
			jwtlib.SigningMethodRS256.Alg(),
		}),
		jwtlib.WithIssuer(m.issuer),
		jwtlib.WithExpirationRequired(),
		jwtlib.WithIssuedAt(),
	)

	if err != nil {
		return nil, fmt.Errorf("validate access token: %w", err)
	}

	if !token.Valid {
		return nil, fmt.Errorf("invalid access token")
	}

	return claims, nil
}
