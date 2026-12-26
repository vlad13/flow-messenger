package http

import (
	"fmt"
	"net/http"
	"strconv"

	"github.com/vlad13/flow-messenger/chat-service/internal/middleware"
	"github.com/vlad13/flow-messenger/chat-service/internal/service"
)

type TestHandler struct {
	testService *service.TestService
}

func NewTestHandler(testService *service.TestService) *TestHandler {
	return &TestHandler{
		testService: testService,
	}
}

func (h *TestHandler) SomeRequest(w http.ResponseWriter, r *http.Request) {

	fmt.Println("TestHandler SomeRequest")

	userID, ok := middleware.UserIDFromContext(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	fmt.Println("userID:", userID)

	_, err := w.Write([]byte("userID:" + strconv.FormatInt(userID, 10)))
	if err != nil {
		fmt.Println("SomeRequest err:", err)
	}
}
