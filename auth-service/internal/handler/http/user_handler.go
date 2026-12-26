package http

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"unicode"

	"github.com/vlad13/flow-messenger/auth-service/internal/service"
)

type UserHandler struct {
	userService *service.UserService
}

func NewUserHandler(userService *service.UserService) *UserHandler {
	return &UserHandler{
		userService: userService,
	}
}

type updateProfileRequest struct {
	DisplayName string `json:"display_name"`
}

type RegisterRequest struct {
	Email           string `json:"email"`
	DisplayName     string `json:"display_name"`
	Password        string `json:"password"`
	ConfirmPassword string `json:"confirm_password"`
}

type VerifyEmailRequest struct {
	Email string `json:"email"`
	Code  string `json:"code"`
}

func (h *UserHandler) Register(w http.ResponseWriter, r *http.Request) {

	var req RegisterRequest

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	if req.Email == "" {
		http.Error(w, "Email is required", http.StatusUnprocessableEntity)
		return
	}
	if !isValidEmail(req.Email) {
		http.Error(w, "Email is not valid", http.StatusUnprocessableEntity)
		return
	}
	if err := validatePassword(req.Password, 8); err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	if req.Password != req.ConfirmPassword {
		http.Error(w, "The password and confirmation password do not match", http.StatusUnprocessableEntity)
		return
	}
	if req.DisplayName != "" {
		if len([]rune(req.DisplayName)) > 255 {
			http.Error(w, "Display name cannot be longer than 255 characters", http.StatusUnprocessableEntity)
			return
		}
	}

	input := service.RegisterInput{
		Email:       req.Email,
		DisplayName: req.DisplayName,
		Password:    req.Password,
	}

	user, err := h.userService.Register(r.Context(), input)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(user)
}

func (h *UserHandler) VerifyEmail(w http.ResponseWriter, r *http.Request) {

	var req VerifyEmailRequest

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	if req.Email == "" {
		http.Error(w, "Email is required", http.StatusUnprocessableEntity)
		return
	}
	if !isValidEmail(req.Email) {
		http.Error(w, "Email is not valid", http.StatusUnprocessableEntity)
		return
	}

	if len([]rune(req.Code)) != 6 {
		http.Error(w, "The code must consist of 6 digits", http.StatusUnprocessableEntity)
		return
	}

	err := h.userService.VerifyCode(r.Context(), req.Email, req.Code)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
	}
}

func (h *UserHandler) UpdateProfile(w http.ResponseWriter, r *http.Request) {

	userID, ok := r.Context().Value(userIDKey{}).(int64)
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	var req updateProfileRequest

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	user, err := h.userService.UpdateProfile(r.Context(), userID, req.DisplayName)
	if err != nil {
		if errors.Is(err, service.ErrInvalidDisplayName) {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		if errors.Is(err, service.ErrUserNotFound) {
			http.Error(w, "User not found", http.StatusNotFound)
			return
		}

		http.Error(w, "Internal server error", http.StatusBadRequest)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(user)
}

func validatePassword(password string, minLength int) error {
	var (
		hasUpper   bool // заглавная буква
		hasLower   bool // строчная буква
		hasDigit   bool // цифра
		hasSpecial bool // спецсимвол / знак препинания
	)

	for _, r := range password {
		switch {
		case unicode.IsUpper(r):
			hasUpper = true
		case unicode.IsLower(r):
			hasLower = true
		case unicode.IsDigit(r):
			hasDigit = true
		case unicode.IsPunct(r) || unicode.IsSymbol(r):
			hasSpecial = true
		}
	}

	if len([]rune(password)) < minLength {
		return fmt.Errorf("The password must contain at least %d characters", minLength)
	}

	if len([]rune(password)) > 255 {
		return fmt.Errorf("The password cannot be longer than 255 characters")
	}

	// var missing []string
	missing := []string{}
	if !hasUpper {
		missing = append(missing, "an uppercase letter")
	}
	if !hasLower {
		missing = append(missing, "an lowcase letter")
	}
	if !hasDigit {
		missing = append(missing, "a digit")
	}
	if !hasSpecial {
		missing = append(missing, "a special character")
	}

	if len(missing) > 0 {
		return errors.New("the password must contain: " + strings.Join(missing, ", "))
	}

	return nil
}

var emailRegex = regexp.MustCompile(`^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$`)

func isValidEmail(email string) bool {
	if len([]rune(email)) > 255 {
		return false
	}
	return emailRegex.MatchString(email)
}
