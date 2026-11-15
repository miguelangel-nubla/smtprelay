// smtpcheck sends one message through an SMTP server over implicit TLS (smtps, port 465) with AUTH PLAIN, and
// exits non-zero if any step fails. It exists so the image needs no curl: run it periodically to send a message
// to a dead man's switch (e.g. a healthchecks.io email address) and the whole path is checked, from the TLS
// certificate and the login to the delivery upstream.
//
//	smtpcheck -server smtp.example.com:465 -auth-file /data/check-auth -to <uuid>@hc-ping.com -message /data/email.txt
//
// The auth file holds "user:password" on its first line. The message file is a complete message (headers, blank
// line, body), sent as is.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/smtp"
	"os"
	"strings"
	"time"
)

type config struct {
	server   string // host:port, implicit TLS
	authFile string
	from     string // envelope sender, empty = null sender <>
	to       string
	message  string
	timeout  time.Duration
	rootCAs  *x509.CertPool // nil = system roots (tests use their own)
}

func main() {
	var cfg config
	flag.StringVar(&cfg.server, "server", "", "SMTP server host:port, implicit TLS (e.g. smtp.example.com:465)")
	flag.StringVar(&cfg.authFile, "auth-file", "", `file with "user:password" on its first line`)
	flag.StringVar(&cfg.from, "from", "", "envelope sender (default: null sender <>)")
	flag.StringVar(&cfg.to, "to", "", "recipient")
	flag.StringVar(&cfg.message, "message", "", "file with the complete message (headers, blank line, body)")
	flag.DurationVar(&cfg.timeout, "timeout", 30*time.Second, "time limit for the whole exchange")
	flag.Parse()

	if err := run(cfg); err != nil {
		fmt.Fprintln(os.Stderr, "smtpcheck:", err)
		os.Exit(1)
	}
	fmt.Println("smtpcheck: sent to", cfg.to)
}

func run(cfg config) error {
	if cfg.server == "" || cfg.authFile == "" || cfg.to == "" || cfg.message == "" {
		return errors.New("-server, -auth-file, -to and -message are required")
	}
	host, _, err := net.SplitHostPort(cfg.server)
	if err != nil {
		return fmt.Errorf("-server: %w", err)
	}
	user, password, err := readAuth(cfg.authFile)
	if err != nil {
		return err
	}
	message, err := os.ReadFile(cfg.message)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), cfg.timeout)
	defer cancel()
	dialer := &tls.Dialer{Config: &tls.Config{ServerName: host, RootCAs: cfg.rootCAs, MinVersion: tls.VersionTLS12}}
	conn, err := dialer.DialContext(ctx, "tcp", cfg.server)
	if err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	conn.SetDeadline(deadline) // the SMTP exchange below has no context of its own

	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return fmt.Errorf("greeting: %w", err)
	}
	defer c.Close()
	if err := c.Auth(smtp.PlainAuth("", user, password, host)); err != nil {
		return fmt.Errorf("auth: %w", err)
	}
	if err := c.Mail(cfg.from); err != nil {
		return fmt.Errorf("MAIL FROM: %w", err)
	}
	if err := c.Rcpt(cfg.to); err != nil {
		return fmt.Errorf("RCPT TO: %w", err)
	}
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("DATA: %w", err)
	}
	if _, err := w.Write(message); err != nil { // the DATA writer turns \n into \r\n and escapes leading dots
		return fmt.Errorf("DATA: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("message not accepted: %w", err)
	}
	return c.Quit()
}

func readAuth(path string) (user, password string, err error) {
	f, err := os.Open(path)
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	line, err := bufio.NewReader(f).ReadString('\n')
	if err != nil && line == "" {
		return "", "", fmt.Errorf("%s: empty", path)
	}
	user, password, ok := strings.Cut(strings.TrimRight(line, "\r\n"), ":")
	if !ok || user == "" || password == "" {
		return "", "", fmt.Errorf(`%s: want "user:password" on the first line`, path)
	}
	return user, password, nil
}
