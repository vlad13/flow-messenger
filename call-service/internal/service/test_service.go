package service

// интерфейс нужен чтобы сервис напрямую не зависил от переменных репозитория, а значит не зависил от postgres
// у TestRepository пока нет функций, поэтому интерфейс пуст
type TestRepository interface {
}

type TestService struct {
	testRepo TestRepository
}

func NewTestService(testRepo TestRepository) *TestService {
	return &TestService{
		testRepo: testRepo,
	}
}
