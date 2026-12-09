// Command dnslookup is a web app for DNS lookups, in a browser or with curl
package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/joho/godotenv"

	"github.com/sbroekhoven/dnslookup_app/internal/config"
	"github.com/sbroekhoven/dnslookup_app/internal/dnsquery"
	"github.com/sbroekhoven/dnslookup_app/internal/web"
)

func main() {
	healthcheck := flag.Bool("healthcheck", false, "check that the server on PORT is healthy and exit")
	flag.Parse()

	// Settings from .env, if there is one. Variables that are already set,
	// for example by Docker, take precedence.
	if err := godotenv.Load(); err != nil && !os.IsNotExist(err) {
		slog.Error("reading .env", "error", err)
		os.Exit(1)
	}

	if *healthcheck {
		port, ok := os.LookupEnv("PORT")
		if !ok {
			port = "8082"
		}
		os.Exit(web.CheckHealth(port))
	}

	cfg, err := config.Load(os.LookupEnv)
	if err != nil {
		slog.Error("invalid settings", "error", err)
		os.Exit(1)
	}
	slog.SetLogLoggerLevel(cfg.LogLevel)

	srv, err := web.New(cfg, &dnsquery.Client{Timeout: cfg.QueryTimeout})
	if err != nil {
		slog.Error("starting", "error", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := srv.Run(ctx); err != nil {
		slog.Error("server stopped", "error", err)
		os.Exit(1)
	}
}
