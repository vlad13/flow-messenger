package jwt

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strconv"
	"sync"
	"time"

	jwtlib "github.com/golang-jwt/jwt/v5"
)

type Claims struct {
	jwtlib.RegisteredClaims
}

type Verifier struct {
	jwksURL  string
	issuer   string
	client   *http.Client
	cacheTTL time.Duration

	mu sync.RWMutex
	// keys - кеш публичных RSA-ключей, где ключом служит kid
	keys      map[string]*rsa.PublicKey
	fetchedAt time.Time

	refreshMu sync.Mutex
}

type jwksResponse struct {
	Keys []jwk `json:"keys"`
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
}

func NewVerifier(jwksURL string, issuer string, cacheTTL time.Duration) (*Verifier, error) {
	if jwksURL == "" {
		return nil, errors.New("JWKS URL is required")
	}

	if issuer == "" {
		return nil, errors.New("JWT issuer is required")
	}

	if cacheTTL <= 0 {
		return nil, errors.New("cache TTL must be positive")
	}

	return &Verifier{
		jwksURL: jwksURL,
		issuer:  issuer,
		client: &http.Client{
			Timeout: 5 * time.Second,
		},
		cacheTTL: cacheTTL,
		keys:     make(map[string]*rsa.PublicKey),
	}, nil
}

func (v *Verifier) Verify(ctx context.Context, tokenString string) (int64, error) {
	claims := &Claims{}

	token, err := jwtlib.ParseWithClaims(
		tokenString,
		claims,
		func(token *jwtlib.Token) (any, error) {
			if token.Method != jwtlib.SigningMethodRS256 {
				return nil, errors.New("unexpected signing method")
			}

			kid, ok := token.Header["kid"].(string)
			if !ok || kid == "" {
				return nil, errors.New("missing kid")
			}

			return v.getPublicKey(ctx, kid)
		},
		jwtlib.WithValidMethods([]string{
			jwtlib.SigningMethodRS256.Alg(),
		}),
		jwtlib.WithIssuer(v.issuer),
		jwtlib.WithExpirationRequired(),
		jwtlib.WithIssuedAt(),
	)

	if err != nil {
		return 0, fmt.Errorf("verify access token: %w", err)
	}

	if !token.Valid {
		return 0, errors.New("invalid access token")
	}

	if claims.IssuedAt == nil {
		return 0, errors.New("missing issued at claim")
	}

	userID, err := strconv.ParseInt(claims.Subject, 10, 64)
	if err != nil || userID <= 0 {
		return 0, errors.New("invalid user ID in token")
	}

	return userID, nil
}

// здесь ключ берется из кэша или если прошло время cacheTTL (~5 минут), то обновляется ключ
func (v *Verifier) getPublicKey(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	v.mu.RLock()
	key := v.keys[kid]
	fresh := !v.fetchedAt.IsZero() && time.Since(v.fetchedAt) < v.cacheTTL
	v.mu.RUnlock()

	// Ключ есть в актуальном кеше.
	if key != nil && fresh {
		return key, nil
	}

	// Кеша нет, он устарел или встретился неизвестный kid.
	if err := v.refreshKeys(ctx); err != nil {
		// Если ключ уже известен, допускаем его использование
		// при временной недоступности Auth Service.
		if key != nil {
			return key, nil
		}

		return nil, fmt.Errorf("refresh JWKS: %w", err)
	}

	v.mu.RLock()
	key = v.keys[kid]
	v.mu.RUnlock()

	if key == nil {
		return nil, fmt.Errorf("public key with kid %q not found", kid)
	}

	return key, nil
}

// отправляется запрос например в http://auth-service:1301/.well-known/jwks.json чтобы получить новые ключи
func (v *Verifier) refreshKeys(ctx context.Context) error {

	v.refreshMu.Lock()
	defer v.refreshMu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.jwksURL, nil)
	if err != nil {
		return err
	}

	resp, err := v.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("JWKS endpoint returned status %d", resp.StatusCode)
	}

	const maxResponseSize = 1 << 20 // 1 MB

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize+1))
	if err != nil {
		return err
	}

	if len(body) > maxResponseSize {
		return errors.New("JWKS response is too large")
	}

	var jwks jwksResponse

	if err := json.Unmarshal(body, &jwks); err != nil {
		return err
	}

	keys := make(map[string]*rsa.PublicKey)

	for _, item := range jwks.Keys {
		if item.Kty != "RSA" || item.Kid == "" {
			continue
		}

		if item.Use != "" && item.Use != "sig" {
			continue
		}

		if item.Alg != "" && item.Alg != "RS256" {
			continue
		}

		key, err := parseRSAKey(item)
		if err != nil {
			return fmt.Errorf("parse JWK %q: %w", item.Kid, err)
		}

		keys[item.Kid] = key
	}

	if len(keys) == 0 {
		return errors.New("JWKS contains no usable RSA keys")
	}

	v.mu.Lock()
	v.keys = keys
	v.fetchedAt = time.Now()
	v.mu.Unlock()

	return nil
}

func parseRSAKey(item jwk) (*rsa.PublicKey, error) {
	nBytes, err := base64.RawURLEncoding.DecodeString(item.N)
	if err != nil {
		return nil, fmt.Errorf("decode modulus: %w", err)
	}

	eBytes, err := base64.RawURLEncoding.DecodeString(item.E)
	if err != nil {
		return nil, fmt.Errorf("decode exponent: %w", err)
	}

	n := new(big.Int).SetBytes(nBytes)
	e := new(big.Int).SetBytes(eBytes)

	if n.Sign() <= 0 || !e.IsInt64() {
		return nil, errors.New("invalid RSA public key parameters")
	}

	exponent := e.Int64()
	if exponent < 3 || exponent%2 == 0 {
		return nil, errors.New("invalid RSA public exponent")
	}

	return &rsa.PublicKey{
		N: n,
		E: int(exponent),
	}, nil
}
