package postgres

import "database/sql"

type TestRepository struct {
	db *sql.DB
}

func NewTestRepository(db *sql.DB) *TestRepository {
	return &TestRepository{
		db: db,
	}
}
