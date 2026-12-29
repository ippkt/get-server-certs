package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseTarget(t *testing.T) {
	tests := []struct {
		input    string
		wantHost string
		wantAddr string
		wantErr  bool
	}{
		{"https://www.baidu.com", "www.baidu.com", "www.baidu.com:443", false},
		{"https://www.baidu.com:8443", "www.baidu.com", "www.baidu.com:8443", false},
		{"www.baidu.com", "www.baidu.com", "www.baidu.com:443", false},
		{"www.baidu.com:8443", "www.baidu.com", "www.baidu.com:8443", false},
		{"https://www.baidu.com/path?a=1", "www.baidu.com", "www.baidu.com:443", false},
		{"[::1]:8443", "::1", "[::1]:8443", false},
		{"", "", "", true},
	}

	for _, tt := range tests {
		host, addr, err := parseTarget(tt.input)
		if (err != nil) != tt.wantErr {
			t.Errorf("parseTarget(%q) err = %v, wantErr %v", tt.input, err, tt.wantErr)
			continue
		}
		if host != tt.wantHost || addr != tt.wantAddr {
			t.Errorf("parseTarget(%q) = (%q, %q), want (%q, %q)", tt.input, host, addr, tt.wantHost, tt.wantAddr)
		}
	}
}

func generateTestCertChain(t *testing.T) (tls.Certificate, *x509.Certificate) {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Root CA", Organization: []string{"Test Org"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}

	return tls.Certificate{
		Certificate: [][]byte{leafDER, caDER},
		PrivateKey:  leafKey,
	}, caCert
}

func startTestTLSServer(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func TestFetchTLSInfoAndWriteFiles(t *testing.T) {
	serverCert, caCert := generateTestCertChain(t)

	t.Run("no client CAs", func(t *testing.T) {
		addr := startTestTLSServer(t, &tls.Config{
			Certificates: []tls.Certificate{serverCert},
		})

		res, err := fetchTLSInfo("localhost", addr, 5*time.Second)
		if err != nil {
			t.Fatalf("fetchTLSInfo failed: %v", err)
		}
		if len(res.RawCerts) != 2 {
			t.Fatalf("expected 2 certs, got %d", len(res.RawCerts))
		}
		if len(res.AcceptableCAs) != 0 {
			t.Fatalf("expected 0 acceptable CAs, got %d", len(res.AcceptableCAs))
		}

		summaries := formatCertSummaries(res.RawCerts)
		if len(summaries) != 2 {
			t.Fatalf("expected 2 cert summaries, got %d", len(summaries))
		}
		if !strings.Contains(summaries[0], "Subject: CN=localhost") || !strings.Contains(summaries[0], "Issuer:  CN=Test Root CA") {
			t.Fatalf("unexpected leaf summary: %s", summaries[0])
		}
		if !strings.Contains(summaries[1], "Subject: CN=Test Root CA") || !strings.Contains(summaries[1], "Issuer:  CN=Test Root CA") {
			t.Fatalf("unexpected CA summary: %s", summaries[1])
		}

		leafCert, err := x509.ParseCertificate(res.RawCerts[0])
		if err != nil {
			t.Fatalf("parse leaf cert: %v", err)
		}
		if isSelfSigned(leafCert) {
			t.Fatalf("expected CA-signed leaf cert not to be self-signed")
		}
		rootCert, err := x509.ParseCertificate(res.RawCerts[1])
		if err != nil {
			t.Fatalf("parse root cert: %v", err)
		}
		if !isSelfSigned(rootCert) {
			t.Fatalf("expected root CA cert to be self-signed")
		}

		tmpDir := t.TempDir()
		if err := writeCertFiles(tmpDir, res.RawCerts); err != nil {
			t.Fatalf("writeCertFiles failed: %v", err)
		}

		for _, name := range []string{"cert0.cer", "cert1.cer", "cert-chain.cer"} {
			data, err := os.ReadFile(filepath.Join(tmpDir, name))
			if err != nil {
				t.Fatalf("missing %s: %v", name, err)
			}
			block, rest := pem.Decode(data)
			if block == nil || block.Type != "CERTIFICATE" {
				t.Fatalf("%s does not contain valid PEM certificate", name)
			}
			if name == "cert-chain.cer" {
				block2, _ := pem.Decode(rest)
				if block2 == nil || block2.Type != "CERTIFICATE" {
					t.Fatalf("cert-chain.cer expected 2 PEM blocks")
				}
			}
		}
	})

	for _, maxVer := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		verName := "TLS1.3"
		if maxVer == tls.VersionTLS12 {
			verName = "TLS1.2"
		}
		t.Run("with strict mTLS client CAs "+verName, func(t *testing.T) {
			pool := x509.NewCertPool()
			pool.AddCert(caCert)
			addr := startTestTLSServer(t, &tls.Config{
				Certificates: []tls.Certificate{serverCert},
				ClientAuth:   tls.RequireAndVerifyClientCert,
				ClientCAs:    pool,
				MaxVersion:   maxVer,
			})

			res, err := fetchTLSInfo("localhost", addr, 5*time.Second)
			if err != nil {
				t.Fatalf("fetchTLSInfo failed: %v", err)
			}
			if len(res.RawCerts) != 2 {
				t.Fatalf("expected 2 certs, got %d", len(res.RawCerts))
			}
			caNames := formatClientCAs(res.AcceptableCAs)
			if len(caNames) != 1 || !strings.Contains(caNames[0], "CN=Test Root CA") {
				t.Fatalf("unexpected client CA names: %v", caNames)
			}
		})
	}
}
