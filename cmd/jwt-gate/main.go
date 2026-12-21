// Command jwt-gate is a ForwardAuth server for Traefik that validates bearer
// JWTs per route and serves OAuth 2.0 Protected Resource Metadata.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/DevSecNinja/jwt-gate/internal/gate"
)

const defaultConfig = "/config/jwt-gate.json"

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "healthcheck":
			os.Exit(healthcheck(os.Args[2:], os.Stderr))
		case "check-config":
			os.Exit(checkConfig(os.Args[2:], os.Stdout, os.Stderr))
		}
	}
	os.Exit(run())
}

func run() int {
	configPath := flag.String("config", defaultConfig, "path to the JSON configuration file")
	listen := flag.String("listen", ":8080", "listen address")
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfg, err := gate.LoadConfig(*configPath)
	if err != nil {
		log.Error("invalid configuration", "path", *configPath, "error", err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	g := gate.New(cfg, log, nil)
	go func() {
		if err := g.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
			log.Error("key loading stopped", "error", err)
		}
	}()

	srv := gate.NewServer(*listen, g)
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	log.Info("listening", "addr", *listen, "routes", len(cfg.Routes))

	select {
	case err := <-errc:
		log.Error("server stopped", "error", err)
		return 1
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdown); err != nil {
		log.Error("shutdown", "error", err)
		return 1
	}
	return 0
}

// checkConfig validates a configuration and its upstream tokens without
// starting the server. Errors name the problem, never a secret.
func checkConfig(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check-config", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", defaultConfig, "path to the JSON configuration file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, err := gate.LoadConfig(*configPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: invalid configuration:\n%v\n", *configPath, err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "%s: valid, %d routes\n", *configPath, len(cfg.Routes))
	return 0
}

// healthcheck probes /healthz on the local listener; the static image has no
// shell or HTTP client for a Docker health check.
func healthcheck(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	fs.SetOutput(stderr)
	url := fs.String("url", "http://127.0.0.1:8080/healthz", "health endpoint")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, *url, nil)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_, _ = fmt.Fprintln(stderr, "status", resp.StatusCode)
		return 1
	}
	return 0
}
