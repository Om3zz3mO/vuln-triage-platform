package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math/rand/v2"
	"net/http"
	"os/signal"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

func healthHandler(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
	fmt.Fprint(w, "ok")
}

func main() {
	cfg, err := loadConfig()
	if err != nil {
		log.Fatal(err)
	}
	store, err := OpenStore(cfg.DBPath)
	if err != nil {
		log.Fatal(err)
	}
	reg := prometheus.NewRegistry()
	srv := NewServer(store, NewScorerClient(cfg.ScorerURL, cfg.ScorerTimeout), NewMetrics(reg), reg,
		cfg.AuditProbs, cfg.ScorerTimeout, rand.Float64)
	srv.policy.EscalateNoCVSS = cfg.EscalateNoCVSS
	log.Printf("findings without a CVSS vector are escalated: %v", cfg.EscalateNoCVSS)

	httpSrv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           srv.Routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if cfg.KEVPath != "" {
		srv.kev = NewKEV(cfg.KEVPath)
		n, err := srv.kev.Reload()
		if err != nil {
			log.Fatalf("KEV_PATH: %v", err)
		}
		srv.metrics.KEVEntries.Set(float64(n))
		srv.recheck(ctx)
		go srv.watchKEV(ctx, cfg.KEVReload)
	} else {
		log.Print("WARNING: KEV_PATH is not set; listed CVEs are not overridden")
	}
	done := make(chan struct{})
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(sctx)
		close(done)
	}()

	log.Printf("triage-api listening on %s (scorer %s)", cfg.Addr, cfg.ScorerURL)
	if err := httpSrv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
	<-done
	_ = store.Close()
}
