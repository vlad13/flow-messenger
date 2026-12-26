package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/vlad13/flow-messenger/auth-service/internal/domain"
	"github.com/vlad13/flow-messenger/auth-service/internal/service"
)

type RefreshTokenRepository struct {
	db *sql.DB
}

func NewRefreshTokenRepository(db *sql.DB) *RefreshTokenRepository {
	return &RefreshTokenRepository{
		db: db,
	}
}

func (r *RefreshTokenRepository) Create(ctx context.Context, token *domain.RefreshToken) error {
	query := `
		INSERT INTO refresh_tokens (
			user_id,
			token_hash,
			expires_at
		)
		VALUES ($1, $2, $3)
		RETURNING id, created_at
	`

	err := r.db.QueryRowContext(
		ctx,
		query,
		token.UserID,
		token.TokenHash,
		token.ExpiresAt,
	).Scan(&token.ID, &token.CreatedAt)

	if err != nil {
		return fmt.Errorf("create refresh token: %w", err)
	}

	return nil
}

func (r *RefreshTokenRepository) GetByHash(ctx context.Context, tokenHash string) (*domain.RefreshToken, error) {
	query := `
		SELECT
			id,
			user_id,
			token_hash,
			expires_at,
			created_at,
			revoked_at
		FROM refresh_tokens
		WHERE token_hash = $1
	`

	token := &domain.RefreshToken{}

	err := r.db.QueryRowContext(
		ctx,
		query,
		tokenHash,
	).Scan(
		&token.ID,
		&token.UserID,
		&token.TokenHash,
		&token.ExpiresAt,
		&token.CreatedAt,
		&token.RevokedAt,
	)

	if err != nil {
		return nil, fmt.Errorf("get refresh token by hash: %w", err)
	}

	return token, nil
}

func (r *RefreshTokenRepository) Rotate(ctx context.Context, oldTokenHash string, newToken *domain.RefreshToken) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin transaction: %w", err)
	}
	defer tx.Rollback()

	var oldToken domain.RefreshToken

	err = tx.QueryRowContext(ctx, `
		SELECT id, expires_at, revoked_at
		FROM refresh_tokens
		WHERE token_hash = $1
		FOR UPDATE
	`, oldTokenHash).Scan(
		&oldToken.ID,
		&oldToken.ExpiresAt,
		&oldToken.RevokedAt,
	)

	if errors.Is(err, sql.ErrNoRows) {
		return domain.ErrRefreshTokenInvalid
	}
	if err != nil {
		return fmt.Errorf("find old refresh token: %w", err)
	}

	if oldToken.RevokedAt != nil || !oldToken.ExpiresAt.After(time.Now()) {
		return domain.ErrRefreshTokenInvalid
	}

	_, err = tx.ExecContext(ctx, `
		UPDATE refresh_tokens
		SET revoked_at = NOW()
		WHERE id = $1
	`, oldToken.ID)
	if err != nil {
		return fmt.Errorf("revoke old refresh token: %w", err)
	}

	err = tx.QueryRowContext(ctx, `
		INSERT INTO refresh_tokens (
			user_id,
			token_hash,
			expires_at
		)
		VALUES ($1, $2, $3)
		RETURNING id, created_at
	`,
		newToken.UserID,
		newToken.TokenHash,
		newToken.ExpiresAt,
	).Scan(&newToken.ID, &newToken.CreatedAt)

	if err != nil {
		return fmt.Errorf("create new refresh token: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit refresh token rotation: %w", err)
	}

	return nil
}

/*
func (r *RefreshTokenRepository) Revoke(ctx context.Context, tokenID int64) error {
	query := `
		UPDATE refresh_tokens
		SET revoked_at = NOW()
		WHERE id = $1
		  AND revoked_at IS NULL
	`

	result, err := r.db.ExecContext(ctx, query, tokenID)
	if err != nil {
		return fmt.Errorf("revoke refresh token: %w", err)
	}

	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("get affected rows: %w", err)
	}

	if rowsAffected == 0 {
		return sql.ErrNoRows
	}

	return nil
}*/

func (r *RefreshTokenRepository) RevokeByHash(ctx context.Context, tokenHash string) error {
	result, err := r.db.ExecContext(ctx, `
		UPDATE refresh_tokens
		SET revoked_at = NOW()
		WHERE token_hash = $1
		  AND revoked_at IS NULL
		  AND expires_at > NOW()
	`, tokenHash)

	if err != nil {
		return fmt.Errorf("revoke refresh token: %w", err)
	}

	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("get affected rows: %w", err)
	}

	if rowsAffected == 0 {
		return domain.ErrRefreshTokenInvalid
	}

	return nil
}

// var _ interface {
// 	Create(context.Context, *domain.RefreshToken) error
// 	GetByHash(context.Context, string) (*domain.RefreshToken, error)
// 	Revoke(context.Context, int64) error
// } = (*RefreshTokenRepository)(nil)

// var _ interface {
// 	Create(context.Context, *domain.RefreshToken) error
// 	GetByHash(context.Context, string) (*domain.RefreshToken, error)
// 	Rotate(ctx context.Context, oldTokenHash string, newToken *domain.RefreshToken) error
// 	RevokeByHash(ctx context.Context, tokenHash string) error
// } = (*RefreshTokenRepository)(nil)

// Зачем это нужно?
// Если RefreshTokenRepository не реализует хотя бы один метод интерфейса или сигнатура метода отличается, Go выдаст ошибку компиляции.
// Например, если забыть реализовать GetByHash, проект не скомпилируется.
// такая проверка необязательна, но полезна.
// Она позволяет обнаружить несовместимость реализации с интерфейсом ещё при компиляции, а не во время выполнения
var _ service.RefreshTokenRepository = (*RefreshTokenRepository)(nil)
