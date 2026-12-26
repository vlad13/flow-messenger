package service

import (
	"context"
	"fmt"
	"time"

	"github.com/vlad13/flow-messenger/auth-service/internal/domain"
	"github.com/vlad13/flow-messenger/auth-service/internal/jwt"
)

type RefreshTokenRepository interface {
	Create(ctx context.Context, token *domain.RefreshToken) error
	GetByHash(ctx context.Context, tokenHash string) (*domain.RefreshToken, error)
	Rotate(ctx context.Context, oldTokenHash string, newToken *domain.RefreshToken) error
	// Revoke(ctx context.Context, tokenID int64) error
	RevokeByHash(ctx context.Context, tokenHash string) error
}

type RefreshToken struct {
	ID        int64
	UserID    int64
	TokenHash string
	ExpiresAt time.Time
	CreatedAt time.Time
	RevokedAt *time.Time
}

type TokenPair struct {
	AccessToken  string
	RefreshToken string
}

type TokenService struct {
	jwtManager       *jwt.Manager
	refreshTokenRepo RefreshTokenRepository
	refreshTokenTTL  time.Duration
}

func NewTokenService(jwtManager *jwt.Manager, refreshTokenRepo RefreshTokenRepository,
	refreshTokenTTL time.Duration,
) (*TokenService, error) {

	if jwtManager == nil {
		return nil, fmt.Errorf("JWT manager is required")
	}

	if refreshTokenRepo == nil {
		return nil, fmt.Errorf("refresh token repository is required")
	}

	if refreshTokenTTL <= 0 {
		return nil, fmt.Errorf("refresh token TTL must be positive")
	}

	return &TokenService{
		jwtManager:       jwtManager,
		refreshTokenRepo: refreshTokenRepo,
		refreshTokenTTL:  refreshTokenTTL,
	}, nil
}

func (s *TokenService) GenerateTokenPair(ctx context.Context, userID int64) (*TokenPair, error) {
	accessToken, err := s.jwtManager.GenerateAccessToken(userID)
	if err != nil {
		return nil, fmt.Errorf("generate access token: %w", err)
	}

	refreshToken, err := jwt.GenerateRefreshToken()
	if err != nil {
		return nil, fmt.Errorf("generate refresh token: %w", err)
	}

	tokenHash := jwt.HashRefreshToken(refreshToken)

	now := time.Now()

	err = s.refreshTokenRepo.Create(ctx, &domain.RefreshToken{
		UserID:    userID,
		TokenHash: tokenHash,
		ExpiresAt: now.Add(s.refreshTokenTTL),
		CreatedAt: now,
	})
	if err != nil {
		return nil, fmt.Errorf("save refresh token: %w", err)
	}

	return &TokenPair{
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
	}, nil
}

func (s *TokenService) RefreshTokens(ctx context.Context, refreshToken string) (*TokenPair, error) {
	if refreshToken == "" {
		return nil, domain.ErrRefreshTokenInvalid
	}

	oldHash := jwt.HashRefreshToken(refreshToken)

	oldToken, err := s.refreshTokenRepo.GetByHash(ctx, oldHash)
	if err != nil {
		return nil, domain.ErrRefreshTokenInvalid
	}

	if oldToken.RevokedAt != nil || !oldToken.ExpiresAt.After(time.Now()) {
		return nil, domain.ErrRefreshTokenInvalid
	}

	newRefreshToken, err := jwt.GenerateRefreshToken()
	if err != nil {
		return nil, fmt.Errorf("generate refresh token: %w", err)
	}

	newAccessToken, err := s.jwtManager.GenerateAccessToken(oldToken.UserID)
	if err != nil {
		return nil, fmt.Errorf("generate access token: %w", err)
	}

	now := time.Now()

	newToken := &domain.RefreshToken{
		UserID:    oldToken.UserID,
		TokenHash: jwt.HashRefreshToken(newRefreshToken),
		ExpiresAt: now.Add(s.refreshTokenTTL),
		CreatedAt: now,
	}

	err = s.refreshTokenRepo.Rotate(ctx, oldHash, newToken)
	if err != nil {
		return nil, fmt.Errorf("rotate refresh token: %w", err)
	}

	return &TokenPair{
		AccessToken:  newAccessToken,
		RefreshToken: newRefreshToken,
	}, nil
}

func (s *TokenService) RevokeRefreshToken(ctx context.Context, refreshToken string) error {
	if refreshToken == "" {
		return domain.ErrRefreshTokenInvalid
	}

	tokenHash := jwt.HashRefreshToken(refreshToken)

	return s.refreshTokenRepo.RevokeByHash(ctx, tokenHash)
}
