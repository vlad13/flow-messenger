package http

import (
	"encoding/json"
	"net/http"

	"github.com/vlad13/flow-messenger/auth-service/internal/jwt"
)

type JWKSHandler struct {
	jwtManager *jwt.Manager
}

func NewJWKSHandler(jwtManager *jwt.Manager) *JWKSHandler {
	return &JWKSHandler{
		jwtManager: jwtManager,
	}
}

func (h *JWKSHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")

	if err := json.NewEncoder(w).Encode(h.jwtManager.GetJWKS()); err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
}
