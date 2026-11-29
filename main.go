package main

import (
	"context"
	"crypto/tls"
	"log"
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
	log.Printf("Connecting to MongoDB...")
	mongoClient, db, err := connectMongo(initCtx, mongoURL)
	if err != nil {
		log.Panic("Unable to establish MongoDB connection:", err)
	}
	defer func() {
		disconnectCtx, disconnectCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer disconnectCancel()
		if err := mongoClient.Disconnect(disconnectCtx); err != nil {
			log.Println("Error disconnecting MongoDB:", err)
		}
	}()
	log.Printf("Connected to MongoDB database %q", db.Name())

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
	handler := srv.Routes()

	port := os.Getenv("LTS_BOOKING_PORT")
	if port != "" {
		httpServer := &http.Server{
			Addr:              ":" + port,
			Handler:           handler,
			ReadHeaderTimeout: 10 * time.Second,
		}
		log.Println("Listening at localhost:" + port)
		err = httpServer.ListenAndServe()
	} else {
		certManager := autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(os.Getenv("LTS_BOOKING_DOMAIN")),
			Cache:      autocert.DirCache("certs"),
		}
		httpRedirectServer := &http.Server{
			Addr:              ":http",
			Handler:           certManager.HTTPHandler(nil),
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() {
			if httpErr := httpRedirectServer.ListenAndServe(); httpErr != nil {
				log.Println("HTTP redirect server error:", httpErr)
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
		log.Println("Listening at port 443, domain", os.Getenv("LTS_BOOKING_DOMAIN"))
		err = httpsServer.ListenAndServeTLS("", "")
	}
	if err != nil {
		log.Println(err)
	}
}
