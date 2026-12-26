package database

import (
	"errors"
	"fmt"
	"log"

	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/postgres"
	_ "github.com/golang-migrate/migrate/v4/source/file"
)

func RunMigrations(dsn string) error {
	m, err := migrate.New("file:///app/migrations", dsn)
	if err != nil {
		return fmt.Errorf("create migration instance: %w", err)
	}

	defer m.Close()

	// откатить все миграции
	err = m.Down()
	if err != nil && !errors.Is(err, migrate.ErrNoChange) {
		log.Fatal(err)
	}

	// откатить одну миграцию
	// err = m.Steps(-1)
	// if err != nil && !errors.Is(err, migrate.ErrNoChange) {
	// 	log.Fatal(err)
	// }

	if err := m.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		return fmt.Errorf("apply migrations: %w", err)
	}

	log.Println("Database migrations completed")

	return nil
}
