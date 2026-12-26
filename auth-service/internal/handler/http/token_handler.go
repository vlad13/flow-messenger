package http

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/vlad13/flow-messenger/auth-service/internal/domain"
	"github.com/vlad13/flow-messenger/auth-service/internal/service"
)

type UserAuthenticator interface {
	Authenticate(ctx context.Context, email string, password string) (*domain.User, error)
}

type TokenHandler struct {
	userService  UserAuthenticator
	tokenService *service.TokenService
}

func NewTokenHandler(
	userService UserAuthenticator,
	tokenService *service.TokenService,
) *TokenHandler {
	return &TokenHandler{
		userService:  userService,
		tokenService: tokenService,
	}
}

type loginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type refreshRequest struct {
	RefreshToken string `json:"refresh_token"`
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
}

func (h *TokenHandler) Login(w http.ResponseWriter, r *http.Request) {

	var req loginRequest

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}

	user, err := h.userService.Authenticate(r.Context(), req.Email, req.Password)
	if err != nil {
		http.Error(w, "invalid credentials", http.StatusUnauthorized)
		return
	}

	tokens, err := h.tokenService.GenerateTokenPair(
		r.Context(),
		user.ID,
	)
	if err != nil {
		http.Error(w, "failed to generate tokens", http.StatusInternalServerError)
		return
	}

	writeTokenResponse(w, tokens)
}

func (h *TokenHandler) Refresh(w http.ResponseWriter, r *http.Request) {
	var req refreshRequest

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}

	tokens, err := h.tokenService.RefreshTokens(
		r.Context(),
		req.RefreshToken,
	)
	if err != nil {
		http.Error(w, "invalid refresh token", http.StatusUnauthorized)
		return
	}

	writeTokenResponse(w, tokens)
}

func (h *TokenHandler) Logout(w http.ResponseWriter, r *http.Request) {
	var req refreshRequest

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}

	err := h.tokenService.RevokeRefreshToken(
		r.Context(),
		req.RefreshToken,
	)
	if err != nil {
		http.Error(w, "invalid refresh token", http.StatusUnauthorized)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func writeTokenResponse(w http.ResponseWriter, tokens *service.TokenPair) {
	w.Header().Set("Content-Type", "application/json")

	json.NewEncoder(w).Encode(tokenResponse{
		AccessToken:  tokens.AccessToken,
		RefreshToken: tokens.RefreshToken,
		TokenType:    "Bearer",
	})
}
