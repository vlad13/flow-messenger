package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"time"

	"github.com/vlad13/flow-messenger/auth-service/internal/domain"
	"golang.org/x/crypto/bcrypt"
)

var (
	ErrInvalidDisplayName = errors.New("invalid display name")
	ErrUserNotFound       = errors.New("user not found")
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrNotUniqueUserEmail = errors.New("user with this email already exist")
)

type CreateUserParams struct {
	Email       string
	DisplayName string
	Password    string
}

type UserRepository interface {
	UpdateDisplayName(ctx context.Context, userID int64, displayName string) (*domain.User, error)
	FindUserByEmail(ctx context.Context, email string) (*domain.User, string, error)
	SaveVerificationCode(ctx context.Context, userId int64, verificationCode string) error
	CreateUser(ctx context.Context, params CreateUserParams) (*domain.User, error)
	GetVerificationFields(ctx context.Context, userId int64) (codeHash string, сodeExpiresAt string, err error)
	SetVerificationFields(ctx context.Context, userId int64) (err error)
}

type UserService struct {
	userRepo    UserRepository
	emailSender EmailSender
}

type RegisterInput struct {
	Email       string
	DisplayName string
	Password    string
}

// на вход передается переменная интерфейсного типа, а не напрямую posgtgres.UserRepository по правилу Dependency Inversion (инверсии зависимостей)
// чтобы не было прямой зависимости от postgres
func NewUserService(userRepo UserRepository, emailSender EmailSender) *UserService {
	return &UserService{
		userRepo:    userRepo,
		emailSender: emailSender,
	}
}

func (d *UserService) Register(ctx context.Context, input RegisterInput) (*domain.User, error) {

	// вначале проверим что нет пользователя с таким email
	oldUser, _, err := d.userRepo.FindUserByEmail(ctx, input.Email)
	if oldUser != nil {
		return nil, ErrNotUniqueUserEmail
	}

	// сохраним нового пользователя
	params := CreateUserParams{
		Email:       input.Email,
		DisplayName: input.DisplayName,
		Password:    input.Password,
	}
	user, err := d.userRepo.CreateUser(ctx, params)
	if err != nil {
		return nil, errors.New("saving user error: " + err.Error())
	}

	// создадим, сохраним и отправим ссылку верификации email (верификации аккаунта)
	verificationCode, err := randomString(6)
	if err != nil {
		return nil, errors.New("generate string error:" + err.Error())
	}

	if err := d.emailSender.SendVerificationEmail(user.Email, verificationCode); err != nil {
		return nil, err
	}

	// хэшируем код для большей безопасности
	verificationCodeHash := getVerificationCodeHash(verificationCode)

	d.userRepo.SaveVerificationCode(ctx, user.ID, verificationCodeHash)

	return user, nil
}

func getVerificationCodeHash(verificationCode string) string {
	hash := sha256.Sum256([]byte(verificationCode))
	return hex.EncodeToString(hash[:])
}

func (d *UserService) VerifyCode(ctx context.Context, email string, code string) error {

	user, _, err := d.userRepo.FindUserByEmail(ctx, email)
	if err != nil {
		return err
	}
	if user == nil {
		return ErrInvalidCredentials
	}

	oldCodeHash, сodeExpiresAt, err := d.userRepo.GetVerificationFields(ctx, user.ID)
	if err != nil {
		return err
	}

	dt, err := time.Parse(time.RFC3339Nano, сodeExpiresAt)
	if err != nil {
		return errors.New("parse data error: " + err.Error())
	}

	if time.Now().After(dt) {
		return errors.New("the code has expired. Please request a new code")
	}

	if oldCodeHash != getVerificationCodeHash(code) {
		return errors.New("wrong code")
	}

	// После успешной проверки удаляй код и срок его действия!
	err = d.userRepo.SetVerificationFields(ctx, user.ID)
	if err != nil {
		return err
	}

	return nil
}

func randomString(length int) (string, error) {
	const charset = "0123456789"
	out := make([]byte, length)
	max := big.NewInt(int64(len(charset)))

	for i := range out {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		out[i] = charset[n.Int64()]
	}
	return string(out), nil
}

func (s *UserService) UpdateProfile(ctx context.Context, userID int64, displayName string,
) (*domain.User, error) {
	displayName = strings.TrimSpace(displayName)

	// валидировать нужно на уровне контроллера, но для теста сойдет
	if len(displayName) < 2 || len(displayName) > 50 {
		return nil, ErrInvalidDisplayName
	}

	return s.userRepo.UpdateDisplayName(ctx, userID, displayName)
}

func (s *UserService) Authenticate(ctx context.Context, email string, password string) (*domain.User, error) {

	user, user_password_hash, err := s.userRepo.FindUserByEmail(ctx, email)
	if err != nil {
		return nil, ErrUserNotFound
	}

	err = bcrypt.CompareHashAndPassword(
		[]byte(user_password_hash),
		[]byte(password),
	)
	if err != nil {
		return nil, ErrInvalidCredentials
	}

	return user, nil

}
