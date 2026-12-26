package main

import (
	"database/sql"
	"log"
	"net/http"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/vlad13/flow-messenger/auth-service/internal/config"
	"github.com/vlad13/flow-messenger/auth-service/internal/database"
	httpHandler "github.com/vlad13/flow-messenger/auth-service/internal/handler/http"
	"github.com/vlad13/flow-messenger/auth-service/internal/infrastructure/email"
	"github.com/vlad13/flow-messenger/auth-service/internal/jwt"
	"github.com/vlad13/flow-messenger/auth-service/internal/repository/postgres"
	"github.com/vlad13/flow-messenger/auth-service/internal/service"
)

func main() {

	cfg, err := config.Load()
	if err != nil {
		log.Fatal(err)
	}

	if err := database.RunMigrations(cfg.DatabaseURL); err != nil {
		log.Fatal(err)
	}

	db, err := sql.Open("pgx", cfg.DatabaseURL)
	if err != nil {
		log.Fatal(err)
	}

	defer db.Close()

	if err := db.Ping(); err != nil {
		log.Fatal(err)
	}

	tokenManager, err := jwt.NewManager(
		cfg.JWTPrivateKeyPath,
		cfg.JWTPublicKeyPath,
		cfg.JWTIssuer,
		cfg.JWTAccessTokenTTL,
	)
	if err != nil {
		log.Fatalf("failed to initialize JWT manager: %v", err)
	}

	refreshTokenRepo := postgres.NewRefreshTokenRepository(db)
	tokenService, err := service.NewTokenService(
		tokenManager,
		refreshTokenRepo,
		cfg.JWTRefreshTokenTTL,
	)
	if err != nil {
		log.Fatal(err)
	}

	resend := email.NewResend(cfg.ResendApiKey, cfg.EmailFrom)
	userRepo := postgres.NewUserRepository(db)
	userService := service.NewUserService(userRepo, resend) // здесь в функцию передается не *postgres.UserRepository, а interface UserRepository

	userHandler := httpHandler.NewUserHandler(userService)
	tokenHandler := httpHandler.NewTokenHandler(userService, tokenService)
	jwksHandler := httpHandler.NewJWKSHandler(tokenManager)

	router := httpHandler.NewRouter(userHandler, tokenHandler, jwksHandler)

	server := &http.Server{
		Addr:    ":" + cfg.Port,
		Handler: router,
	}

	log.Printf("Auth Service started on port %s", cfg.Port)

	if err := server.ListenAndServe(); err != nil {
		log.Fatal(err)
	}

}
