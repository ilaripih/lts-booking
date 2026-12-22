package main

import (
	"context"
	"crypto/tls"
	"log"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/mongo"
	"golang.org/x/crypto/acme/autocert"
)

func initTenantServer(
	ctx context.Context,
	db *mongo.Database,
	loc *time.Location,
	appDir string,
	baseURL string,
	port string,
	trustedProxies []netip.Prefix,
	encryptionKey []byte,
) (*Server, error) {
	if err := ensureValidators(ctx, db); err != nil {
		return nil, err
	}
	if err := ensureIndexes(ctx, db); err != nil {
		return nil, err
	}

	srv := NewServer(db, loc, appDir)
	srv.baseURL = baseURL
	srv.encryptionKey = encryptionKey
	srv.trustedProxies = trustedProxies
	if port == "" || strings.HasPrefix(strings.ToLower(srv.baseURL), "https://") {
		srv.secureCookies = true
	}
	return srv, nil
}

func main() {
	loc, err := time.LoadLocation("Europe/Helsinki")
	if err != nil {
		log.Panic("Unable to set IANA location:", err)
	}

	warnDeprecatedSMTPEnvVars()

	encryptionKey, err := loadEncryptionKeyFromEnv()
	if err != nil {
		log.Panic("Invalid encryption key configuration:", err)
	}
	if len(encryptionKey) == 0 {
		slog.Warn("LTS_BOOKING_ENCRYPTION_KEY is not set; SMTP passwords cannot be saved until configured")
	}

	tenantConfigs, isMultiTenant, err := loadTenantConfigsFromEnv()
	if err != nil {
		log.Panic("Invalid tenant configuration:", err)
	}

	port := os.Getenv("LTS_BOOKING_PORT")
	var trustedProxies []netip.Prefix
	if rawProxies, hasEnv := os.LookupEnv("TRUSTED_PROXIES"); hasEnv {
		proxies, parseErr := parseTrustedProxies(rawProxies)
		if parseErr != nil {
			log.Panic("Invalid TRUSTED_PROXIES configuration:", parseErr)
		}
		trustedProxies = proxies
	} else if port != "" {
		// In HTTP reverse-proxy mode (e.g. behind Nginx in Docker), trust loopback and private bridge ranges by default.
		trustedProxies = defaultTrustedProxies()
	}

	initCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	mongoURL := os.Getenv("MONGO_URL")
	slog.Info("Connecting to MongoDB")
	mongoClient, defaultDB, err := connectMongo(initCtx, mongoURL)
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

	appDir := os.Getenv("LTS_BOOKING_APP_DIR")
	if appDir == "" {
		appDir = "./app"
	}

	var handler http.Handler
	var autocertDomains []string

	if isMultiTenant {
		tenants := make([]*Tenant, 0, len(tenantConfigs))
		for _, tc := range tenantConfigs {
			db := mongoClient.Database(tc.Database)
			srv, initErr := initTenantServer(initCtx, db, loc, appDir, tc.BaseURL, port, trustedProxies, encryptionKey)
			if initErr != nil {
				log.Panicf("Unable to initialize tenant database %q: %v", tc.Database, initErr)
			}
			tenants = append(tenants, &Tenant{
				Config:  tc,
				Server:  srv,
				Handler: srv.Routes(),
			})
			slog.Info("Initialized tenant", "database", tc.Database, "domains", strings.Join(tc.Domains, ", "), "base_url", tc.BaseURL)
		}
		router, routerErr := NewTenantRouter(tenants)
		if routerErr != nil {
			log.Panic("Unable to construct tenant router:", routerErr)
		}
		handler = router
		autocertDomains = router.AllDomains()
	} else {
		slog.Info("Connected to MongoDB", "database", defaultDB.Name())
		srv, initErr := initTenantServer(initCtx, defaultDB, loc, appDir, baseURLFromEnv(), port, trustedProxies, encryptionKey)
		if initErr != nil {
			log.Panic("Unable to initialize database:", initErr)
		}
		handler = srv.Routes()
		if domain := strings.TrimSpace(os.Getenv("LTS_BOOKING_DOMAIN")); domain != "" {
			autocertDomains = []string{domain}
		}
	}

	if port != "" {
		httpServer := &http.Server{
			Addr:              ":" + port,
			Handler:           handler,
			ReadHeaderTimeout: 10 * time.Second,
		}
		slog.Info("Listening on HTTP", "port", port)
		err = httpServer.ListenAndServe()
	} else {
		certManager := autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(autocertDomains...),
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
		slog.Info("Listening on HTTPS", "port", 443, "domains", strings.Join(autocertDomains, ", "))
		err = httpsServer.ListenAndServeTLS("", "")
	}
	if err != nil {
		slog.Error("Server exited with error", "err", err)
	}
}
