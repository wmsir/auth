package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	authcrypto "fwpt-auth/internal/crypto"
	"fwpt-auth/internal/server"
	"fwpt-auth/internal/store"
)

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	bindAddr := envOr("AUTH_BIND", ":8092")
	issuer := envOr("AUTH_ISSUER", "https://fwpt.cn/auth")
	keyDir := envOr("AUTH_KEY_DIR", "/data/keys")
	mysqlDSN := os.Getenv("AUTH_MYSQL_DSN")
	if mysqlDSN == "" {
		log.Fatal("AUTH_MYSQL_DSN is required")
	}
	redisAddr := envOr("AUTH_REDIS_ADDR", "")
	redisPass := envOr("AUTH_REDIS_PASSWORD", "")

	km, err := authcrypto.LoadOrCreateKeyManager(keyDir, issuer)
	if err != nil {
		log.Fatalf("init key manager: %v", err)
	}
	st, err := store.New(mysqlDSN, redisAddr, redisPass)
	if err != nil {
		log.Fatalf("init store: %v", err)
	}
	srvLogic, err := server.New(st, km, issuer)
	if err != nil {
		log.Fatalf("init http server: %v", err)
	}

	httpSrv := &http.Server{
		Addr:              bindAddr,
		Handler:           srvLogic.Routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		log.Printf("fwpt-auth listening on %s (issuer=%s kid=%s)", bindAddr, issuer, km.Kid)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("listen failed: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(ctx)
}
