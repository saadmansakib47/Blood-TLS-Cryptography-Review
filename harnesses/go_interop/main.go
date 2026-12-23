package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

type testCase struct {
	name       string
	cfg        func(pool *x509.CertPool) *tls.Config
	expectPass bool
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintf(os.Stderr, "usage: %s <port> <root.pem>\n", os.Args[0])
		os.Exit(2)
	}
	addr := "127.0.0.1:" + os.Args[1]
	rootPEM, err := os.ReadFile(os.Args[2])
	if err != nil {
		fmt.Fprintf(os.Stderr, "read root.pem: %v\n", err)
		os.Exit(2)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(rootPEM) {
		fmt.Fprintf(os.Stderr, "failed to parse root.pem\n")
		os.Exit(2)
	}

	cases := []testCase{
		{
			name: "tls13 default (X25519/P-256) ALPN http/1.1",
			cfg: func(p *x509.CertPool) *tls.Config {
				return &tls.Config{
					MinVersion: tls.VersionTLS13,
					MaxVersion: tls.VersionTLS13,
					ServerName: "example.test",
					RootCAs:    p,
					NextProtos: []string{"http/1.1"},
				}
			},
			expectPass: true,
		},
		{
			name: "tls13 X25519 only",
			cfg: func(p *x509.CertPool) *tls.Config {
				return &tls.Config{
					MinVersion:       tls.VersionTLS13,
					MaxVersion:       tls.VersionTLS13,
					CurvePreferences: []tls.CurveID{tls.X25519},
					ServerName:       "example.test",
					RootCAs:          p,
					NextProtos:       []string{"http/1.1"},
				}
			},
			expectPass: true,
		},
		{
			name: "tls13 P-256 only",
			cfg: func(p *x509.CertPool) *tls.Config {
				return &tls.Config{
					MinVersion:       tls.VersionTLS13,
					MaxVersion:       tls.VersionTLS13,
					CurvePreferences: []tls.CurveID{tls.CurveP256},
					ServerName:       "example.test",
					RootCAs:          p,
					NextProtos:       []string{"http/1.1"},
				}
			},
			expectPass: true,
		},
		{
			name: "tls13 HRR P-384 then P-256",
			cfg: func(p *x509.CertPool) *tls.Config {
				return &tls.Config{
					MinVersion:       tls.VersionTLS13,
					MaxVersion:       tls.VersionTLS13,
					CurvePreferences: []tls.CurveID{tls.CurveP384, tls.CurveP256},
					ServerName:       "example.test",
					RootCAs:          p,
					NextProtos:       []string{"http/1.1"},
				}
			},
			expectPass: true,
		},
		{
			name: "tls13 HRR P-384 then X25519",
			cfg: func(p *x509.CertPool) *tls.Config {
				return &tls.Config{
					MinVersion:       tls.VersionTLS13,
					MaxVersion:       tls.VersionTLS13,
					CurvePreferences: []tls.CurveID{tls.CurveP384, tls.X25519},
					ServerName:       "example.test",
					RootCAs:          p,
					NextProtos:       []string{"http/1.1"},
				}
			},
			expectPass: true,
		},
		{
			name: "reject wrong hostname",
			cfg: func(p *x509.CertPool) *tls.Config {
				return &tls.Config{
					MinVersion: tls.VersionTLS13,
					MaxVersion: tls.VersionTLS13,
					ServerName: "wrong.test",
					RootCAs:    p,
					NextProtos: []string{"http/1.1"},
				}
			},
			expectPass: false,
		},
		{
			name: "reject untrusted CA",
			cfg: func(_ *x509.CertPool) *tls.Config {
				return &tls.Config{
					MinVersion: tls.VersionTLS13,
					MaxVersion: tls.VersionTLS13,
					ServerName: "example.test",
					RootCAs:    x509.NewCertPool(),
					NextProtos: []string{"http/1.1"},
				}
			},
			expectPass: false,
		},
		{
			name: "reject tls1_2 downgrade",
			cfg: func(p *x509.CertPool) *tls.Config {
				return &tls.Config{
					MinVersion: tls.VersionTLS12,
					MaxVersion: tls.VersionTLS12,
					ServerName: "example.test",
					RootCAs:    p,
					NextProtos: []string{"http/1.1"},
				}
			},
			expectPass: false,
		},
		{
			name: "reject unsupported group P-384 only",
			cfg: func(p *x509.CertPool) *tls.Config {
				return &tls.Config{
					MinVersion:       tls.VersionTLS13,
					MaxVersion:       tls.VersionTLS13,
					CurvePreferences: []tls.CurveID{tls.CurveP384},
					ServerName:       "example.test",
					RootCAs:          p,
					NextProtos:       []string{"http/1.1"},
				}
			},
			expectPass: false,
		},
	}

	passed, failed := 0, 0
	for _, tc := range cases {
		conn, err := tls.Dial("tcp", addr, tc.cfg(pool))
		if tc.expectPass {
			if err != nil {
				fmt.Printf("FAIL: %s (dial error: %v)\n", tc.name, err)
				failed++
				continue
			}
			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			state := conn.ConnectionState()
			body, rerr := io.ReadAll(conn)
			_ = conn.Close()
			if state.Version != tls.VersionTLS13 || state.NegotiatedProtocol != "http/1.1" || rerr != nil || !strings.Contains(string(body), "blood-tls-ok") {
				fmt.Printf("FAIL: %s (ver=0x%x alpn=%q rerr=%v body=%q)\n",
					tc.name, state.Version, state.NegotiatedProtocol, rerr, string(body))
				failed++
				continue
			}
			fmt.Printf("PASS: %s (cipher=%s)\n", tc.name, tls.CipherSuiteName(state.CipherSuite))
			passed++
		} else {
			if err == nil {
				_ = conn.Close()
				fmt.Printf("FAIL: %s (expected reject, got success)\n", tc.name)
				failed++
				continue
			}
			fmt.Printf("PASS (expected reject): %s (%v)\n", tc.name, err)
			passed++
		}
	}

	fmt.Printf("=== GO SUMMARY: PASS=%d FAIL=%d ===\n", passed, failed)
	if failed != 0 {
		os.Exit(1)
	}
}
