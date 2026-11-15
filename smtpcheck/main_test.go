package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeSMTP is a minimal implicit-TLS SMTP server accepting AUTH PLAIN for user "check" / password "s3cret:x".
type fakeSMTP struct {
	addr string
	pool *x509.CertPool
	from chan string
	to   chan string
	data chan string
}

func newFakeSMTP(t *testing.T) *fakeSMTP {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "127.0.0.1"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	f := &fakeSMTP{addr: ln.Addr().String(), pool: pool,
		from: make(chan string, 1), to: make(chan string, 1), data: make(chan string, 1)}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(conn)
		}
	}()
	return f
}

func (f *fakeSMTP) serve(conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	say := func(s string) { conn.Write([]byte(s + "\r\n")) }
	say("220 fake ESMTP")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.TrimRight(line, "\r\n")
		switch {
		case strings.HasPrefix(cmd, "EHLO"):
			say("250-fake")
			say("250 AUTH PLAIN")
		case strings.HasPrefix(cmd, "AUTH PLAIN "):
			raw, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(cmd, "AUTH PLAIN "))
			if string(raw) == "\x00check\x00s3cret:x" {
				say("235 ok")
			} else {
				say("535 bad credentials")
			}
		case strings.HasPrefix(cmd, "MAIL FROM:"):
			f.from <- strings.TrimPrefix(cmd, "MAIL FROM:")
			say("250 ok")
		case strings.HasPrefix(cmd, "RCPT TO:"):
			f.to <- strings.TrimPrefix(cmd, "RCPT TO:")
			say("250 ok")
		case cmd == "DATA":
			say("354 go")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			f.data <- b.String()
			say("250 queued")
		case cmd == "QUIT":
			say("221 bye")
			return
		default:
			say("502 unknown")
		}
	}
}

func files(t *testing.T, auth string) (authFile, messageFile string) {
	dir := t.TempDir()
	authFile, messageFile = filepath.Join(dir, "auth"), filepath.Join(dir, "message")
	os.WriteFile(authFile, []byte(auth), 0o600)
	os.WriteFile(messageFile, []byte("Subject: ping\n\nhello\n.leading dot\n"), 0o600)
	return
}

func TestSendsTheMessage(t *testing.T) {
	f := newFakeSMTP(t)
	auth, msg := files(t, "check:s3cret:x\n") // the password may contain ':'
	err := run(config{server: f.addr, authFile: auth, to: "ping@example.com", message: msg, timeout: 5 * time.Second, rootCAs: f.pool})
	if err != nil {
		t.Fatal(err)
	}
	if from := <-f.from; from != "<>" {
		t.Errorf("MAIL FROM %q, want the null sender <>", from)
	}
	if to := <-f.to; to != "<ping@example.com>" {
		t.Errorf("RCPT TO %q", to)
	}
	if data := <-f.data; data != "Subject: ping\r\n\r\nhello\r\n..leading dot\r\n" {
		t.Errorf("DATA %q: want CRLF line ends and the leading dot escaped", data)
	}
}

func TestFailures(t *testing.T) {
	f := newFakeSMTP(t)
	for name, tc := range map[string]struct {
		auth    string
		rootCAs *x509.CertPool
		want    string
	}{
		"wrong password":      {"check:wrong", f.pool, "auth:"},
		"untrusted cert":      {"check:s3cret:x", nil, "connect:"},
		"no password in file": {"check", f.pool, `want "user:password"`},
		"empty auth file":     {"", f.pool, "empty"},
	} {
		auth, msg := files(t, tc.auth)
		err := run(config{server: f.addr, authFile: auth, to: "ping@example.com", message: msg, timeout: 5 * time.Second, rootCAs: tc.rootCAs})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want an error containing %q", name, err, tc.want)
		}
	}
	if err := run(config{}); err == nil || !strings.Contains(err.Error(), "required") {
		t.Errorf("no flags: got %v", err)
	}
}
