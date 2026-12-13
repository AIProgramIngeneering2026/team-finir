package main

import (
	"context"
	"log/slog"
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
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(logger)
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		slog.Error("service.startup_failed", "stage", "configuration", "error_code", "database_url_missing")
		os.Exit(1)
	}
	store, err := postgres.Open(context.Background(), dsn)
	if err != nil {
		slog.Error("service.startup_failed", "stage", "database", "error_code", "database_unavailable")
		os.Exit(1)
	}
	defer store.Close()
	if err := store.AcquireWorkerLock(context.Background()); err != nil {
		slog.Error("service.startup_failed", "stage", "worker_lock", "error_code", "worker_lock_unavailable")
		os.Exit(1)
	}
	var vulnSource *osv.Client
	if baseURL := os.Getenv("OSV_BASE_URL"); baseURL == "" {
		vulnSource = osv.New()
	} else {
		vulnSource, err = osv.NewWithOptions(osv.Options{BaseURL: baseURL, MaxRetries: 1})
		if err != nil {
			slog.Error("service.startup_failed", "stage", "osv_configuration", "error_code", "invalid_osv_base_url")
			os.Exit(1)
		}
	}
	runner, err := api.NewCoreRunner(vulnSource)
	if err != nil {
		slog.Error("service.startup_failed", "stage", "scanner", "error_code", "scanner_initialization_failed")
		os.Exit(1)
	}
	server := api.NewWithLogger(store, runner, logger)
	if err = server.Resume(context.Background()); err != nil {
		slog.Error("service.startup_failed", "stage", "recovery", "error_code", "recovery_failed")
		os.Exit(1)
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
	slog.Info("service.started", "event", "service.started", "operation", "http.listen", "addr", addr)
	if err = httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		slog.Error("service.stopped", "event", "service.stopped", "operation", "http.listen", "error_code", "http_server_failed")
		os.Exit(1)
	}
}
