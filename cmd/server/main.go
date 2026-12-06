package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/AIProgramIngeneering2026/team-finir/internal/api"
	"github.com/AIProgramIngeneering2026/team-finir/internal/osv"
	"github.com/AIProgramIngeneering2026/team-finir/internal/storage/postgres"
)

func main() {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		log.Fatal("DATABASE_URL is required")
	}
	store, err := postgres.Open(context.Background(), dsn)
	if err != nil {
		log.Fatal("cannot connect to PostgreSQL or apply migrations")
	}
	defer store.Close()
	if err := store.AcquireWorkerLock(context.Background()); err != nil {
		log.Fatal("cannot acquire scan worker lock; run only one service instance per database")
	}
	runner, err := api.NewCoreRunner(osv.New())
	if err != nil {
		log.Fatal("cannot initialize scanner")
	}
	server := api.New(store, runner)
	if err = server.Resume(context.Background()); err != nil {
		log.Fatal("cannot recover scans")
	}
	addr := os.Getenv("ADDR")
	if addr == "" {
		addr = ":8080"
	}
	httpServer := &http.Server{Addr: addr, Handler: server.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second}
	shutdownCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-shutdownCtx.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(ctx)
	}()
	log.Printf("VulnScout listening on %s", addr)
	if err = httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
