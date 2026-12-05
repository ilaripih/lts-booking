package main

import (
	"context"
	"crypto/tls"
	"log"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/acme/autocert"
)

func main() {
	loc, err := time.LoadLocation("Europe/Helsinki")
	if err != nil {
		log.Panic("Unable to set IANA location:", err)
	}

	initCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	mongoURL := os.Getenv("MONGO_URL")
	slog.Info("Connecting to MongoDB")
	mongoClient, db, err := connectMongo(initCtx, mongoURL)
	if err != nil {
		log.Panic("Unable to establish MongoDB connection:", err)
	}
	defer func() {
		disconnectCtx, disconnectCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer disconnectCancel()
		if err := mongoClient.Disconnect(disconnectCtx); err != nil {
			slog.Error("Error disconnecting MongoDB", "err", err)
		}
	}()
	slog.Info("Connected to MongoDB", "database", db.Name())

	if err := ensureValidators(initCtx, db); err != nil {
		log.Panic("Unable to ensure MongoDB schema validators:", err)
	}
	if err := ensureIndexes(initCtx, db); err != nil {
		log.Panic("Unable to ensure MongoDB indexes:", err)
	}

	appDir := os.Getenv("LTS_BOOKING_APP_DIR")
	if appDir == "" {
		appDir = "./app"
	}

	srv := NewServer(db, loc, appDir)
	srv.mailer = newEmailSenderFromEnv()
	srv.baseURL = baseURLFromEnv()
	port := os.Getenv("LTS_BOOKING_PORT")
	if port == "" || strings.HasPrefix(strings.ToLower(srv.baseURL), "https://") {
		srv.secureCookies = true
	}
	if rawProxies, hasEnv := os.LookupEnv("TRUSTED_PROXIES"); hasEnv {
		proxies, parseErr := parseTrustedProxies(rawProxies)
		if parseErr != nil {
			log.Panic("Invalid TRUSTED_PROXIES configuration:", parseErr)
		}
		srv.trustedProxies = proxies
	} else if port != "" {
		// In HTTP reverse-proxy mode (e.g. behind Nginx in Docker), trust loopback and private bridge ranges by default.
		srv.trustedProxies = defaultTrustedProxies()
	}
	handler := srv.Routes()

	if port != "" {
		httpServer := &http.Server{
			Addr:              ":" + port,
			Handler:           handler,
			ReadHeaderTimeout: 10 * time.Second,
		}
		slog.Info("Listening on HTTP", "port", port)
		err = httpServer.ListenAndServe()
	} else {
		domain := os.Getenv("LTS_BOOKING_DOMAIN")
		certManager := autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(domain),
			Cache:      autocert.DirCache("certs"),
		}
		httpRedirectServer := &http.Server{
			Addr:              ":http",
			Handler:           certManager.HTTPHandler(nil),
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() {
			if httpErr := httpRedirectServer.ListenAndServe(); httpErr != nil {
				slog.Error("HTTP redirect server error", "err", httpErr)
			}
		}()

		httpsServer := &http.Server{
			Addr:              ":https",
			Handler:           handler,
			ReadHeaderTimeout: 10 * time.Second,
			TLSConfig: &tls.Config{
				MinVersion:     tls.VersionTLS12,
				GetCertificate: certManager.GetCertificate,
			},
		}
		slog.Info("Listening on HTTPS", "port", 443, "domain", domain)
		err = httpsServer.ListenAndServeTLS("", "")
	}
	if err != nil {
		slog.Error("Server exited with error", "err", err)
	}
}
