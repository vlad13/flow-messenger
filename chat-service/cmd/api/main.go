package main

import (
	"database/sql"
	"fmt"
	"log"
	"net/http"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/vlad13/flow-messenger/chat-service/internal/config"
	httpHandler "github.com/vlad13/flow-messenger/chat-service/internal/handler/http"
	"github.com/vlad13/flow-messenger/chat-service/internal/jwt"
	"github.com/vlad13/flow-messenger/chat-service/internal/middleware"
	postgres "github.com/vlad13/flow-messenger/chat-service/internal/repository"
	"github.com/vlad13/flow-messenger/chat-service/internal/service"
)

func main() {
	fmt.Println("Chat service")

	cfg, err := config.Load()
	if err != nil {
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

	jwtVerifier, err := jwt.NewVerifier(
		cfg.JWKSURL,
		cfg.JWTIssuer,
		cfg.JWTCacheTTL,
	)
	if err != nil {
		log.Fatalf("failed to initialize JWT verifier: %v", err)
	}

	fmt.Printf("jwtVerifier: %#v\n", jwtVerifier)

	testRepo := postgres.NewTestRepository(db)
	testService := service.NewTestService(testRepo)
	testHandler := httpHandler.NewTestHandler(testService)

	authMiddleware := middleware.Auth(jwtVerifier)
	router := httpHandler.NewRouter(authMiddleware, testHandler)

	server := &http.Server{
		Addr:    ":" + cfg.Port,
		Handler: router, // Handler: mux,
	}

	log.Println("Chat service started on :", cfg.Port)

	if err := server.ListenAndServe(); err != nil {
		log.Fatal(err)
	}
}
