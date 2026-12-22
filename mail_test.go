package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func generateSelfSignedCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(cert)

	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}, pool
}

type mockSMTPServer struct {
	addr         string
	closeFn      func()
	mu           sync.Mutex
	mailFrom     string
	rcptTo       string
	data         string
	usedStartTLS bool
	authed       bool
}

func startMockSMTPServer(t *testing.T, implicitTLS, supportStartTLS, requireAuth bool, cert tls.Certificate) *mockSMTPServer {
	t.Helper()

	var ln net.Listener
	var err error
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}
	if implicitTLS {
		var lc net.ListenConfig
		rawLn, listenErr := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
		if listenErr != nil {
			t.Fatalf("listen mock smtp: %v", listenErr)
		}
		ln = tls.NewListener(rawLn, tlsCfg)
	} else {
		var lc net.ListenConfig
		ln, err = lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	}
	if err != nil {
		t.Fatalf("listen mock smtp: %v", err)
	}

	srv := &mockSMTPServer{
		addr:    ln.Addr().String(),
		closeFn: func() { _ = ln.Close() },
	}
	t.Cleanup(srv.closeFn)

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.handleConn(conn, tlsCfg, supportStartTLS, requireAuth)
		}
	}()

	return srv
}

func (m *mockSMTPServer) handleConn(conn net.Conn, tlsCfg *tls.Config, supportStartTLS, requireAuth bool) {
	defer func() { _ = conn.Close() }()

	rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
	writeLine := func(line string) {
		_, _ = rw.WriteString(line + "\r\n")
		_ = rw.Flush()
	}

	writeLine("220 localhost MockSMTP")
	inTLS := false
	for {
		line, err := rw.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		upper := strings.ToUpper(line)

		switch {
		case strings.HasPrefix(upper, "EHLO ") || strings.HasPrefix(upper, "HELO "):
			caps := []string{"250-localhost"}
			if supportStartTLS && !inTLS {
				caps = append(caps, "250-STARTTLS")
			}
			if requireAuth {
				caps = append(caps, "250-AUTH PLAIN")
			}
			caps[len(caps)-1] = "250 " + strings.TrimPrefix(caps[len(caps)-1], "250-")
			for _, c := range caps {
				writeLine(c)
			}
		case upper == "STARTTLS":
			writeLine("220 Ready to start TLS")
			tlsConn := tls.Server(conn, tlsCfg)
			if err := tlsConn.HandshakeContext(context.Background()); err != nil {
				return
			}
			conn = tlsConn
			rw = bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
			inTLS = true
			m.mu.Lock()
			m.usedStartTLS = true
			m.mu.Unlock()
		case strings.HasPrefix(upper, "AUTH PLAIN"):
			m.mu.Lock()
			m.authed = true
			m.mu.Unlock()
			writeLine("235 Authentication successful")
		case strings.HasPrefix(upper, "MAIL FROM:"):
			m.mu.Lock()
			m.mailFrom = strings.TrimSpace(line[len("MAIL FROM:"):])
			m.mu.Unlock()
			writeLine("250 OK")
		case strings.HasPrefix(upper, "RCPT TO:"):
			m.mu.Lock()
			m.rcptTo = strings.TrimSpace(line[len("RCPT TO:"):])
			m.mu.Unlock()
			writeLine("250 OK")
		case upper == "DATA":
			writeLine("354 End data with <CR><LF>.<CR><LF>")
			var body strings.Builder
			for {
				dataLine, err := rw.ReadString('\n')
				if err != nil {
					return
				}
				if strings.TrimRight(dataLine, "\r\n") == "." {
					break
				}
				body.WriteString(dataLine)
			}
			m.mu.Lock()
			m.data = body.String()
			m.mu.Unlock()
			writeLine("250 OK queued")
		case upper == "QUIT":
			writeLine("221 Bye")
			return
		default:
			writeLine("250 OK")
		}
	}
}

func TestStdoutEmailSender(t *testing.T) {
	var buf bytes.Buffer
	sender := NewStdoutEmailSender(&buf, "LTS Booking <noreply@lts.fi>")

	err := sender.Send(context.Background(), EmailMessage{
		To:      "matti@example.fi",
		Subject: "Aktivoi tilisi",
		Body:    "Linkki: http://localhost:8080/activate?token=abc",
	})
	if err != nil {
		t.Fatalf("StdoutEmailSender.Send: %v", err)
	}
	out := buf.String()
	for _, want := range []string{"From: LTS Booking <noreply@lts.fi>", "To: matti@example.fi", "Subject: Aktivoi tilisi", "http://localhost:8080/activate?token=abc"} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout output missing %q:\n%s", want, out)
		}
	}

	// Reject header injection.
	if err := sender.Send(context.Background(), EmailMessage{To: "a@b.fi\r\nBcc: evil@x.fi", Subject: "Hi", Body: "test"}); err == nil {
		t.Fatalf("expected error on CRLF in To header")
	}
	if err := sender.Send(context.Background(), EmailMessage{To: "a@b.fi", Subject: "Hi\nInjected: yes", Body: "test"}); err == nil {
		t.Fatalf("expected error on newline in Subject header")
	}
}

func TestSMTPEmailSenderModes(t *testing.T) {
	cert, pool := generateSelfSignedCert(t)

	t.Run("plain SMTP", func(t *testing.T) {
		mock := startMockSMTPServer(t, false, false, false, cert)
		host, port, _ := net.SplitHostPort(mock.addr)
		sender := NewSMTPEmailSender(SMTPConfig{
			Host:    host,
			Port:    port,
			From:    "LTS Ajanvaraus <noreply@lts.fi>",
			TLSMode: "none",
		})

		err := sender.Send(context.Background(), EmailMessage{
			To:      "matti@example.fi",
			Subject: "Ajanvaraus – Aktivoi käyttäjätilisi",
			Body:    "Hei Matti,\nKlikkaa linkkiä.",
		})
		if err != nil {
			t.Fatalf("plain SMTP Send: %v", err)
		}

		mock.mu.Lock()
		defer mock.mu.Unlock()
		if mock.mailFrom != "<noreply@lts.fi>" {
			t.Fatalf("mailFrom = %q", mock.mailFrom)
		}
		if mock.rcptTo != "<matti@example.fi>" {
			t.Fatalf("rcptTo = %q", mock.rcptTo)
		}
		if !strings.Contains(mock.data, "Hei Matti,") {
			t.Fatalf("unexpected DATA:\n%s", mock.data)
		}
	})

	t.Run("STARTTLS with PLAIN auth", func(t *testing.T) {
		mock := startMockSMTPServer(t, false, true, true, cert)
		_, port, _ := net.SplitHostPort(mock.addr)
		sender := NewSMTPEmailSender(SMTPConfig{
			Host:     "127.0.0.1",
			Port:     port,
			Username: "smtpuser",
			Password: "smtppassword",
			From:     "noreply@lts.fi",
			TLSMode:  "starttls",
		})
		sender.tlsConfig = &tls.Config{
			ServerName: "localhost",
			RootCAs:    pool,
			MinVersion: tls.VersionTLS12,
		}

		err := sender.Send(context.Background(), EmailMessage{
			To:      "liisa@example.fi",
			Subject: "Password reset",
			Body:    "Reset link here",
		})
		if err != nil {
			t.Fatalf("STARTTLS SMTP Send: %v", err)
		}

		mock.mu.Lock()
		defer mock.mu.Unlock()
		if !mock.usedStartTLS {
			t.Fatalf("expected STARTTLS to be negotiated")
		}
		if !mock.authed {
			t.Fatalf("expected PLAIN auth to be performed")
		}
		if !strings.Contains(mock.data, "Reset link here") {
			t.Fatalf("unexpected DATA:\n%s", mock.data)
		}
	})

	t.Run("implicit TLS", func(t *testing.T) {
		mock := startMockSMTPServer(t, true, false, false, cert)
		_, port, _ := net.SplitHostPort(mock.addr)
		sender := NewSMTPEmailSender(SMTPConfig{
			Host:    "127.0.0.1",
			Port:    port,
			From:    "noreply@lts.fi",
			TLSMode: "tls",
		})
		sender.tlsConfig = &tls.Config{
			ServerName: "localhost",
			RootCAs:    pool,
			MinVersion: tls.VersionTLS12,
		}

		if err := sender.Send(context.Background(), EmailMessage{
			To:      "pekka@example.fi",
			Subject: "Implicit TLS",
			Body:    "Secure body",
		}); err != nil {
			t.Fatalf("implicit TLS Send: %v", err)
		}
	})

	t.Run("missing host error", func(t *testing.T) {
		sender := NewSMTPEmailSender(SMTPConfig{})
		if err := sender.Send(context.Background(), EmailMessage{To: "a@b.fi", Subject: "Hi", Body: "x"}); err == nil {
			t.Fatalf("expected error when SMTP host is empty")
		}
	})
}

func TestEmailEnvAndTemplates(t *testing.T) {
	t.Setenv("LTS_BOOKING_DOMAIN", "varaus.example.fi")
	t.Setenv("LTS_BOOKING_BASE_URL", "")

	if got := baseURLFromEnv(); got != "https://varaus.example.fi" {
		t.Fatalf("baseURLFromEnv from domain = %q", got)
	}
	t.Setenv("LTS_BOOKING_BASE_URL", "http://localhost:8080/")
	if got := baseURLFromEnv(); got != "http://localhost:8080" {
		t.Fatalf("baseURLFromEnv explicit = %q", got)
	}

	// Ensure deprecated SMTP env warning helper runs cleanly without panic.
	t.Setenv("SMTP_HOST", "smtp.example.com")
	warnDeprecatedSMTPEnvVars()

	// StdoutEmailSender includes orgLabel when set.
	var labeledBuf bytes.Buffer
	labeledSender := NewStdoutEmailSender(&labeledBuf, "noreply@example.com")
	labeledSender.orgLabel = "org-alpha"
	if err := labeledSender.Send(context.Background(), EmailMessage{To: "a@example.com", Subject: "Hi", Body: "Body"}); err != nil {
		t.Fatalf("labeled stdout send: %v", err)
	}
	if !strings.Contains(labeledBuf.String(), "org-alpha") {
		t.Fatalf("expected orgLabel in stdout output:\n%s", labeledBuf.String())
	}

	// Email validation cases.
	for _, valid := range []string{"user@example.fi", " first.last+1@sub.example.com "} {
		if _, err := validateEmail(valid); err != nil {
			t.Fatalf("validateEmail(%q) unexpectedly failed: %v", valid, err)
		}
	}
	for _, invalid := range []string{"", "plain", "a@localhost", "a@.com", "Name <a@b.fi>", "a b@example.fi", "a@b.fi\r\n"} {
		if _, err := validateEmail(invalid); err == nil {
			t.Fatalf("validateEmail(%q) unexpectedly succeeded", invalid)
		}
	}

	// Localized templates.
	fiAct := buildActivationEmail("a@b.fi", "matti", "", "https://x/activate?token=1", "fi", 24*time.Hour)
	if !strings.Contains(fiAct.Subject, "Ajanvaraus") || !strings.Contains(fiAct.Body, "matti") {
		t.Fatalf("unexpected fi activation email: %+v", fiAct)
	}
	enAct := buildActivationEmail("a@b.fi", "matti", "Club Booking", "https://x/activate?token=1", "en-US", 24*time.Hour)
	if !strings.Contains(enAct.Subject, "Club Booking") || !strings.Contains(enAct.Body, "24 hours") {
		t.Fatalf("unexpected en activation email: %+v", enAct)
	}
	fiReset := buildPasswordResetEmail("a@b.fi", "matti", "", "https://x/reset-password?token=2", "fi", time.Hour)
	if !strings.Contains(fiReset.Body, "1 tunnin") {
		t.Fatalf("unexpected fi reset email: %+v", fiReset)
	}
	enReset := buildPasswordResetEmail("a@b.fi", "matti", "", "https://x/reset-password?token=2", "en", time.Hour)
	if !strings.Contains(enReset.Body, "1 hour") {
		t.Fatalf("unexpected en reset email: %+v", enReset)
	}
	fiTest := buildTestEmail("a@b.fi", "", "fi")
	if !strings.Contains(fiTest.Subject, "Testisähköposti") {
		t.Fatalf("unexpected fi test email: %+v", fiTest)
	}
	enTest := buildTestEmail("a@b.fi", "Club Booking", "en")
	if !strings.Contains(enTest.Subject, "Club Booking") || !strings.Contains(enTest.Subject, "Test email") {
		t.Fatalf("unexpected en test email: %+v", enTest)
	}
}
