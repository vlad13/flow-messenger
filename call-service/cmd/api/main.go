package main

import (
	"database/sql"
	"fmt"
	"log"
	"net/http"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/vlad13/flow-messenger/call-service/internal/config"
	httpHandler "github.com/vlad13/flow-messenger/call-service/internal/handler/http"
	"github.com/vlad13/flow-messenger/call-service/internal/jwt"
	"github.com/vlad13/flow-messenger/call-service/internal/middleware"
	postgres "github.com/vlad13/flow-messenger/call-service/internal/repository"
	"github.com/vlad13/flow-messenger/call-service/internal/service"
)

func main() {
	fmt.Println("Call service")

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
		Handler: router,
	}

	log.Println("Call service started on :", cfg.Port)

	if err := server.ListenAndServe(); err != nil {
		log.Fatal(err)
	}
}
