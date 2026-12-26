package http

import (
	"net/http"
)

func NewRouter(userHandler *UserHandler, tokenHandler *TokenHandler, jwksHandler *JWKSHandler) http.Handler {
	mux := http.NewServeMux()

	mux.Handle("GET /.well-known/jwks.json", jwksHandler)

	// User routes
	mux.HandleFunc("POST /register", userHandler.Register)
	mux.HandleFunc("POST /verify-email", userHandler.VerifyEmail)
	mux.Handle("PATCH /users/me", AuthMiddleware(jwksHandler.jwtManager, http.HandlerFunc(userHandler.UpdateProfile)))

	// Token routes
	mux.HandleFunc("POST /login", tokenHandler.Login)
	mux.HandleFunc("POST /refresh", tokenHandler.Refresh)
	mux.HandleFunc("POST /logout", tokenHandler.Logout)

	return mux
}
