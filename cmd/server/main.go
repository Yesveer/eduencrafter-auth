// Command server runs the EduEncrafters auth service.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
	_ "time/tzdata" // timezone data for minimal containers (TZ=Asia/Kolkata)

	"github.com/webxterm/eduencrafters-lms/auth/internal/bootstrap"
	"github.com/webxterm/eduencrafters-lms/auth/internal/config"
	"github.com/webxterm/eduencrafters-lms/auth/internal/logx"
	"github.com/webxterm/eduencrafters-lms/auth/internal/mailer"
	"github.com/webxterm/eduencrafters-lms/auth/internal/server"
	"github.com/webxterm/eduencrafters-lms/auth/internal/store"
)

func fatal(msg string, err error) {
	slog.Error(msg, "err", err)
	os.Exit(1)
}

func main() {
	config.LoadDotEnv(".env")
	logx.Setup(os.Getenv("LOG_FORMAT"), os.Getenv("LOG_LEVEL"))

	cfg, err := config.Load()
	if err != nil {
		fatal("Configuration invalid", err)
	}
	slog.Info("Configuration loaded", "env", cfg.Env, "port", cfg.Port, "database", cfg.MongoDB)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	st, err := store.Connect(ctx, cfg.MongoURI, cfg.MongoDB)
	if err != nil {
		fatal("MongoDB connection failed", err)
	}
	slog.Info("Connected to MongoDB", "database", cfg.MongoDB)
	slog.Info("Database indexes ready", "collections", store.CollectionNames)

	if err := bootstrap.Run(ctx, st, cfg); err != nil {
		fatal("Bootstrap failed", err)
	}

	slog.Info("Auth configured", "sessionTTL", cfg.SessionTTL, "otpTTL", cfg.OTPTTL, "cookie", cfg.CookieName, "secureCookie", cfg.CookieSecure)
	if sc, _ := mailer.New(st, cfg).Resolve(ctx); sc == nil {
		attrs := []any{"fix", "configure SMTP in the portal → Global Settings → Email (SMTP)"}
		if cfg.DevLogOTP {
			attrs = append(attrs, "note", "DEV_LOG_OTP is on: OTPs and temporary passwords are written to this log")
		}
		slog.Warn("Email is off", attrs...)
	} else {
		slog.Info("Email is on", "host", sc.Host, "port", sc.Port, "from", sc.From)
	}
	slog.Info("CORS allow-list", "origins", cfg.AllowedOrigins)
	cancel()

	api := server.New(st, cfg)
	if api.LogShippingOn() {
		api.StartLogShipping()
		slog.Info("Activity logs", "to", cfg.LogManagerURL)
	} else {
		slog.Warn("Activity logs go to this database only", "fix", "set LOG_MANAGER_URL and LOG_INGEST_KEY to send them to the log-manager")
	}

	srv := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           api.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	go func() {
		slog.Info("API listening", "url", "http://localhost:"+cfg.Port, "health", "/healthz")
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			fatal("Server stopped", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop
	slog.Info("Shutting down")
	sctx, scancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer scancel()
	_ = srv.Shutdown(sctx)
	api.Close(sctx) // send queued log events
	_ = st.Client.Disconnect(sctx)
	slog.Info("Stopped")
}
