package main

import (
	"context"
	"crypto/tls"
	"log"
	"log/slog"
	"net/http"
	"os"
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

	sessionSecret := os.Getenv("SESSION_SECRET")
	if sessionSecret == "" {
		sessionSecret = "lts-cookie-store"
	}
	appDir := os.Getenv("LTS_BOOKING_APP_DIR")
	if appDir == "" {
		appDir = "./app"
	}

	srv := NewServer(db, []byte(sessionSecret), loc, appDir)
	srv.mailer = newEmailSenderFromEnv()
	srv.baseURL = baseURLFromEnv()
	handler := srv.Routes()

	port := os.Getenv("LTS_BOOKING_PORT")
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
