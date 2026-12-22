package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	defaultEmailFrom = "noreply@localhost"
	defaultSMTPPort  = "587"
)

type EmailMessage struct {
	To      string
	Subject string
	Body    string
}

type EmailSender interface {
	Send(ctx context.Context, msg EmailMessage) error
}

type SMTPConfig struct {
	Host     string
	Port     string
	Username string
	Password string
	From     string
	TLSMode  string // "starttls" (default except port 465), "tls"/"smtps", or "none"
}

var deprecatedSMTPEnvVars = []string{
	"SMTP_HOST",
	"SMTP_PORT",
	"SMTP_USERNAME",
	"SMTP_PASSWORD",
	"SMTP_FROM",
	"SMTP_TLS",
}

func warnDeprecatedSMTPEnvVars() {
	var present []string
	for _, key := range deprecatedSMTPEnvVars {
		if strings.TrimSpace(os.Getenv(key)) != "" {
			present = append(present, key)
		}
	}
	if len(present) > 0 {
		slog.Warn(
			"SMTP environment variables are no longer used; configure per-organization SMTP settings in the UI as an owner",
			"ignored_env_vars", strings.Join(present, ", "),
		)
	}
}

func baseURLFromEnv() string {
	if raw := strings.TrimSpace(os.Getenv("LTS_BOOKING_BASE_URL")); raw != "" {
		return strings.TrimRight(raw, "/")
	}
	if domain := strings.TrimSpace(os.Getenv("LTS_BOOKING_DOMAIN")); domain != "" {
		return "https://" + strings.TrimRight(domain, "/")
	}
	return ""
}

type StdoutEmailSender struct {
	mu       sync.Mutex
	out      io.Writer
	from     string
	orgLabel string
}

func NewStdoutEmailSender(out io.Writer, from string) *StdoutEmailSender {
	if out == nil {
		out = os.Stdout
	}
	if strings.TrimSpace(from) == "" {
		from = defaultEmailFrom
	}
	return &StdoutEmailSender{
		out:  out,
		from: from,
	}
}

func (s *StdoutEmailSender) Send(_ context.Context, msg EmailMessage) error {
	if err := validateHeaderValue(msg.To); err != nil {
		return err
	}
	if err := validateHeaderValue(msg.Subject); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	header := "OUTGOING EMAIL (DEV)"
	if s.orgLabel != "" {
		header = fmt.Sprintf("OUTGOING EMAIL (DEV — %s)", s.orgLabel)
	}

	_, err := fmt.Fprintf(
		s.out,
		"\n==================== %s ====================\nFrom: %s\nTo: %s\nSubject: %s\n--------------------------------------------------------------\n%s\n==============================================================\n\n",
		header,
		s.from,
		msg.To,
		msg.Subject,
		strings.TrimRight(msg.Body, "\r\n"),
	)
	return err
}

func (s *Server) sendEmail(ctx context.Context, msg EmailMessage) error {
	if s.mailer != nil {
		return s.mailer.Send(ctx, msg)
	}

	cfg, err := s.loadSMTPConfig(ctx)
	if err != nil {
		return err
	}
	if cfg.Host == "" {
		sender := NewStdoutEmailSender(s.stdoutOut, defaultEmailFrom)
		if s.db != nil {
			sender.orgLabel = s.db.Name()
		}
		return sender.Send(ctx, msg)
	}
	return s.newSMTPSender(cfg).Send(ctx, msg)
}

type SMTPEmailSender struct {
	cfg       SMTPConfig
	tlsConfig *tls.Config
	timeout   time.Duration
}

func NewSMTPEmailSender(cfg SMTPConfig) *SMTPEmailSender {
	if cfg.Port == "" {
		cfg.Port = defaultSMTPPort
	}
	if cfg.From == "" {
		cfg.From = defaultEmailFrom
	}
	if cfg.TLSMode == "" {
		if cfg.Port == "465" {
			cfg.TLSMode = "tls"
		} else {
			cfg.TLSMode = "starttls"
		}
	}
	return &SMTPEmailSender{
		cfg:     cfg,
		timeout: 15 * time.Second,
	}
}

func (s *SMTPEmailSender) clientTLSConfig() *tls.Config {
	if s.tlsConfig != nil {
		cfg := s.tlsConfig.Clone()
		if cfg.ServerName == "" {
			cfg.ServerName = s.cfg.Host
		}
		if cfg.MinVersion == 0 {
			cfg.MinVersion = tls.VersionTLS12
		}
		return cfg
	}
	return &tls.Config{
		ServerName: s.cfg.Host,
		MinVersion: tls.VersionTLS12,
	}
}

func (s *SMTPEmailSender) Send(ctx context.Context, msg EmailMessage) error {
	if s.cfg.Host == "" {
		return errors.New("smtp_host_missing")
	}

	rawMsg, envelopeFrom, envelopeTo, err := formatRFC5322Message(s.cfg.From, msg.To, msg.Subject, msg.Body)
	if err != nil {
		return err
	}

	addr := net.JoinHostPort(s.cfg.Host, s.cfg.Port)
	dialer := &net.Dialer{Timeout: s.timeout}

	var conn net.Conn
	tlsMode := strings.ToLower(strings.TrimSpace(s.cfg.TLSMode))
	if tlsMode == "tls" || tlsMode == "smtps" {
		tlsDialer := &tls.Dialer{
			NetDialer: dialer,
			Config:    s.clientTLSConfig(),
		}
		conn, err = tlsDialer.DialContext(ctx, "tcp", addr)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("smtp dial %s: %w", addr, err)
	}

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(s.timeout))
	}

	client, err := smtp.NewClient(conn, s.cfg.Host)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("smtp client init: %w", err)
	}
	defer func() {
		_ = client.Close()
	}()

	if tlsMode == "starttls" {
		if ok, _ := client.Extension("STARTTLS"); ok {
			if err := client.StartTLS(s.clientTLSConfig()); err != nil {
				return fmt.Errorf("smtp starttls: %w", err)
			}
		}
	}

	if s.cfg.Username != "" {
		auth := smtp.PlainAuth("", s.cfg.Username, s.cfg.Password, s.cfg.Host)
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("smtp auth: %w", err)
		}
	}

	// #nosec G707 -- envelopeFrom and envelopeTo are parsed via net/mail.ParseAddress and checked against CR/LF in formatRFC5322Message
	if err := client.Mail(envelopeFrom); err != nil {
		return fmt.Errorf("smtp mail from: %w", err)
	}
	// #nosec G707 -- envelopeFrom and envelopeTo are parsed via net/mail.ParseAddress and checked against CR/LF in formatRFC5322Message
	if err := client.Rcpt(envelopeTo); err != nil {
		return fmt.Errorf("smtp rcpt to: %w", err)
	}

	wc, err := client.Data()
	if err != nil {
		return fmt.Errorf("smtp data: %w", err)
	}
	if _, err := wc.Write(rawMsg); err != nil {
		_ = wc.Close()
		return fmt.Errorf("smtp write body: %w", err)
	}
	if err := wc.Close(); err != nil {
		return fmt.Errorf("smtp close data: %w", err)
	}

	if err := client.Quit(); err != nil {
		return fmt.Errorf("smtp quit: %w", err)
	}
	return nil
}

func validateHeaderValue(v string) error {
	if strings.ContainsAny(v, "\r\n") {
		return errors.New("invalid_email_header")
	}
	return nil
}

func formatRFC5322Message(from, to, subject, body string) ([]byte, string, string, error) {
	if err := validateHeaderValue(from); err != nil {
		return nil, "", "", err
	}
	if err := validateHeaderValue(to); err != nil {
		return nil, "", "", err
	}
	if err := validateHeaderValue(subject); err != nil {
		return nil, "", "", err
	}

	fromAddr, err := mail.ParseAddress(from)
	if err != nil {
		return nil, "", "", fmt.Errorf("invalid from address: %w", err)
	}
	toAddr, err := mail.ParseAddress(to)
	if err != nil {
		return nil, "", "", fmt.Errorf("invalid to address: %w", err)
	}

	encodedSubject := mime.QEncoding.Encode("utf-8", subject)
	normalizedBody := strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\n", "\r\n")

	var sb strings.Builder
	sb.WriteString("From: ")
	sb.WriteString(fromAddr.String())
	sb.WriteString("\r\nTo: ")
	sb.WriteString(toAddr.Address)
	sb.WriteString("\r\nSubject: ")
	sb.WriteString(encodedSubject)
	sb.WriteString("\r\nDate: ")
	sb.WriteString(time.Now().UTC().Format(time.RFC1123Z))
	sb.WriteString("\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n")
	sb.WriteString(normalizedBody)
	if !strings.HasSuffix(normalizedBody, "\r\n") {
		sb.WriteString("\r\n")
	}

	return []byte(sb.String()), fromAddr.Address, toAddr.Address, nil
}

func validateEmail(raw string) (string, error) {
	if strings.ContainsAny(raw, "\r\n") {
		return "", errors.New("invalid_email")
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, " \t") {
		return "", errors.New("invalid_email")
	}
	addr, err := mail.ParseAddress(trimmed)
	if err != nil || addr.Address != trimmed {
		return "", errors.New("invalid_email")
	}
	parts := strings.Split(trimmed, "@")
	if len(parts) != 2 || parts[0] == "" || !strings.Contains(parts[1], ".") ||
		strings.HasPrefix(parts[1], ".") || strings.HasSuffix(parts[1], ".") {
		return "", errors.New("invalid_email")
	}
	return trimmed, nil
}

func normalizeEmailLanguage(raw string) string {
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(raw)), "en") {
		return "en"
	}
	return "fi"
}

func buildActivationEmail(to, username, systemName, link, lang string, ttl time.Duration) EmailMessage {
	hours := max(int(ttl.Hours()), 1)
	if normalizeEmailLanguage(lang) == "en" {
		if systemName == "" {
			systemName = "Booking"
		}
		return EmailMessage{
			To:      to,
			Subject: fmt.Sprintf("%s – Activate your account", systemName),
			Body: fmt.Sprintf(
				"Hello,\n\nAn account has been created for you in %s.\n\nUsername: %s\n\nPlease click the link below to choose a password and activate your account:\n%s\n\nThis link is valid for %d hours and can only be used once.\nIf you did not expect this email, you can safely ignore it.\n",
				systemName,
				username,
				link,
				hours,
			),
		}
	}

	if systemName == "" {
		systemName = "Ajanvaraus"
	}
	return EmailMessage{
		To:      to,
		Subject: fmt.Sprintf("%s – Aktivoi käyttäjätilisi", systemName),
		Body: fmt.Sprintf(
			"Hei,\n\nSinulle on luotu käyttäjätili järjestelmään %s.\n\nKäyttäjätunnus: %s\n\nValitse salasana ja aktivoi tilisi avaamalla alla oleva linkki:\n%s\n\nLinkki on voimassa %d tuntia ja sitä voi käyttää vain kerran.\nJos et pyytänyt tätä viestiä, voit jättää sen huomiotta.\n",
			systemName,
			username,
			link,
			hours,
		),
	}
}

func buildPasswordResetEmail(to, username, systemName, link, lang string, ttl time.Duration) EmailMessage {
	hours := max(int(ttl.Hours()), 1)
	if normalizeEmailLanguage(lang) == "en" {
		if systemName == "" {
			systemName = "Booking"
		}
		hourLabel := "hours"
		if hours == 1 {
			hourLabel = "hour"
		}
		return EmailMessage{
			To:      to,
			Subject: fmt.Sprintf("%s – Password reset", systemName),
			Body: fmt.Sprintf(
				"Hello,\n\nWe received a request to reset the password for your %s account.\n\nUsername: %s\n\nClick the link below to choose a new password:\n%s\n\nThis link is valid for %d %s and can only be used once.\nIf you did not request a password reset, you can safely ignore this email.\n",
				systemName,
				username,
				link,
				hours,
				hourLabel,
			),
		}
	}

	if systemName == "" {
		systemName = "Ajanvaraus"
	}
	hourLabel := "tuntia"
	if hours == 1 {
		hourLabel = "tunnin"
	}
	return EmailMessage{
		To:      to,
		Subject: fmt.Sprintf("%s – Salasanan palautus", systemName),
		Body: fmt.Sprintf(
			"Hei,\n\nSaimme pyynnön palauttaa %s-tilisi salasana.\n\nKäyttäjätunnus: %s\n\nAseta uusi salasana avaamalla alla oleva linkki:\n%s\n\nLinkki on voimassa %d %s ja sitä voi käyttää vain kerran.\nJos et pyytänyt salasanan palautusta, voit jättää tämän viestin huomiotta.\n",
			systemName,
			username,
			link,
			hours,
			hourLabel,
		),
	}
}

func buildTwoFactorResetEmail(to, username, systemName, lang string) EmailMessage {
	if normalizeEmailLanguage(lang) == "en" {
		if systemName == "" {
			systemName = "Booking"
		}
		return EmailMessage{
			To:      to,
			Subject: fmt.Sprintf("%s – Two-factor authentication disabled", systemName),
			Body: fmt.Sprintf(
				"Hello,\n\nAn administrator has disabled two-factor authentication for your %s account.\n\nUsername: %s\n\nAll active sessions have been signed out. You can log in again with your password and re-enable two-factor authentication from your account settings.\nIf you did not request this change, please contact an administrator immediately.\n",
				systemName,
				username,
			),
		}
	}

	if systemName == "" {
		systemName = "Ajanvaraus"
	}
	return EmailMessage{
		To:      to,
		Subject: fmt.Sprintf("%s – Kaksivaiheinen tunnistautuminen poistettu käytöstä", systemName),
		Body: fmt.Sprintf(
			"Hei,\n\nPääkäyttäjä on poistanut kaksivaiheisen tunnistautumisen käytöstä %s-tililtäsi.\n\nKäyttäjätunnus: %s\n\nKaikki aktiiviset istunnot on kirjattu ulos. Voit kirjautua sisään salasanallasi ja ottaa kaksivaiheisen tunnistautumisen uudelleen käyttöön Omat tiedot -sivulta.\nJos et pyytänyt tätä muutosta, ota välittömästi yhteyttä pääkäyttäjään.\n",
			systemName,
			username,
		),
	}
}

func buildTestEmail(to, systemName, lang string) EmailMessage {
	if normalizeEmailLanguage(lang) == "en" {
		if systemName == "" {
			systemName = "Booking"
		}
		return EmailMessage{
			To:      to,
			Subject: fmt.Sprintf("%s – Test email", systemName),
			Body: fmt.Sprintf(
				"Hello,\n\nThis is a test email from %s. If you received this message, your SMTP settings are working correctly.\n",
				systemName,
			),
		}
	}

	if systemName == "" {
		systemName = "Ajanvaraus"
	}
	return EmailMessage{
		To:      to,
		Subject: fmt.Sprintf("%s – Testisähköposti", systemName),
		Body: fmt.Sprintf(
			"Hei,\n\nTämä on testisähköposti järjestelmästä %s. Jos sait tämän viestin, SMTP-asetuksesi toimivat oikein.\n",
			systemName,
		),
	}
}
