package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/vlad13/flow-messenger/auth-service/internal/domain"
	"github.com/vlad13/flow-messenger/auth-service/internal/service"
	"golang.org/x/crypto/bcrypt"
)

type UserRepository struct {
	db *sql.DB
}

// т.к. для связи сервиса с репозиторием используем интерфейс, то здесь не стоит объявлять структуру, которую
// в итоге придется использовать с интерфейсе, и появится завимость "независимого" интерфейса от postgres (от реализации)
// => поэтому объявляем эту структуру в сервисном слое, в user_service.go
/*
type CreateUserParams struct {
	Email       string
	DisplayName string
	Password    string
}
*/

func NewUserRepository(db *sql.DB) *UserRepository {
	return &UserRepository{
		db: db,
	}
}

func (r *UserRepository) FindUserByEmail(ctx context.Context, email string) (*domain.User, string, error) {

	var user domain.User
	var user_password_hash string

	query := `SELECT id, email, display_name, password_hash, email_verified, created_at, updated_at FROM users WHERE email = $1`

	err := r.db.QueryRowContext(
		ctx,
		query,
		email,
	).Scan(
		&user.ID,
		&user.Email,
		&user.DisplayName,
		&user_password_hash,
		&user.EmailVerified,
		&user.CreatedAt,
		&user.UpdatedAt,
	)
	if err != nil {
		return nil, "", fmt.Errorf("user by email not found: %w", err)
	}

	return &user, user_password_hash, nil

}

func (r *UserRepository) UpdateDisplayName(ctx context.Context, userID int64, displayName string,
) (*domain.User, error) {
	var user domain.User

	query := `
        UPDATE users
        SET display_name = $1,
            updated_at = NOW()
        WHERE id = $2
        RETURNING id, email, display_name, email_verified, created_at, updated_at
    `

	err := r.db.QueryRowContext(ctx, query, displayName, userID).Scan(
		&user.ID,
		&user.Email,
		&user.DisplayName,
		&user.EmailVerified,
		&user.CreatedAt,
		&user.UpdatedAt,
	)

	if err != nil {
		if err == sql.ErrNoRows {
			return nil, sql.ErrNoRows
		}

		return nil, err
	}

	return &user, nil
}

func (r *UserRepository) SaveVerificationCode(ctx context.Context, userId int64, verificationCodeHash string) error {

	query := `
        UPDATE users
        SET verification_code_hash = $1,
			verification_code_expires_at = NOW() + INTERVAL '10 minutes',
            updated_at = NOW()
        WHERE id = $2
    `
	_, err := r.db.ExecContext(ctx, query, verificationCodeHash, userId)
	if err != nil {
		return err
	}

	return nil
}

func (r *UserRepository) CreateUser(ctx context.Context, params service.CreateUserParams) (*domain.User, error) {

	// Почему здесь bcrypt хэширование, а не SHA-256:
	// SHA-256 очень быстрый, а bcrypt специально разработан для медленного хэширования паролей.
	// поэтому пароль медленно но качественно хэшируют с помощью bcrypt, а код верификации email с помощью SHA-256
	passwordHash, err := bcrypt.GenerateFromPassword(
		[]byte(params.Password),
		bcrypt.DefaultCost,
	)
	if err != nil {
		return nil, err
	}
	user := domain.User{}

	err = r.db.QueryRowContext(ctx, `
		INSERT INTO users (email, display_name, password_hash, email_verified)
		VALUES ($1, $2, $3, $4)
		RETURNING id, email, display_name, created_at, updated_at
	`,
		params.Email,
		params.DisplayName,
		passwordHash,
		false,
	).Scan(&user.ID, &user.Email, &user.DisplayName, &user.CreatedAt, &user.UpdatedAt)

	if err != nil {
		return nil, errors.New("create new refresh token: " + err.Error())
	}

	return &user, nil
}

func (r *UserRepository) GetVerificationFields(ctx context.Context, userId int64) (
	codeHash string, сodeExpiresAt string, err error) {

	query := `SELECT verification_code_hash, verification_code_expires_at FROM users WHERE ID = $1`

	err = r.db.QueryRowContext(ctx, query, userId).Scan(&codeHash, &сodeExpiresAt)
	if err != nil {
		return "", "", fmt.Errorf("can`t read user data: %w", err)
	}

	return codeHash, сodeExpiresAt, nil
}

func (r *UserRepository) SetVerificationFields(ctx context.Context, userId int64) (err error) {

	query := `
        UPDATE users
        SET email_verified = true,
		    verification_code_hash = NULL,
			verification_code_expires_at = NULL,
            updated_at = NOW()
        WHERE id = $1
    `
	_, err = r.db.ExecContext(ctx, query, userId)
	if err != nil {
		return err
	}

	return nil
}
