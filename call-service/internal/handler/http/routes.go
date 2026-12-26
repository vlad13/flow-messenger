package http

import (
	"fmt"
	"net/http"
)

func NewRouter(authMiddleware func(http.Handler) http.Handler, testHandler *TestHandler) http.Handler {

	mux := http.NewServeMux()

	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "health: call service is running")
	})

	mux.Handle(
		"POST /some-request",
		authMiddleware(http.HandlerFunc(testHandler.SomeRequest)),
	)

	return mux
}
