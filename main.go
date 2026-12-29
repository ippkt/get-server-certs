package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type handshakeResult struct {
	RawCerts      [][]byte
	AcceptableCAs [][]byte
}

func parseTarget(raw string) (host, addr string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", errors.New("target cannot be empty")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", "", fmt.Errorf("invalid target %q: %w", raw, err)
	}
	host = u.Hostname()
	if host == "" {
		return "", "", fmt.Errorf("invalid target %q: missing host", raw)
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return host, net.JoinHostPort(host, port), nil
}

func fetchTLSInfo(host, addr string, timeout time.Duration) (*handshakeResult, error) {
	res := &handshakeResult{}

	tlsConfig := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			res.RawCerts = make([][]byte, len(rawCerts))
			for i, c := range rawCerts {
				cp := make([]byte, len(c))
				copy(cp, c)
				res.RawCerts[i] = cp
			}
			return nil
		},
		GetClientCertificate: func(info *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			res.AcceptableCAs = make([][]byte, len(info.AcceptableCAs))
			for i, ca := range info.AcceptableCAs {
				cp := make([]byte, len(ca))
				copy(cp, ca)
				res.AcceptableCAs[i] = cp
			}
			return &tls.Certificate{}, nil
		},
	}

	dialer := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, tlsConfig)
	if conn != nil {
		defer conn.Close()
		if len(res.RawCerts) == 0 {
			for _, cert := range conn.ConnectionState().PeerCertificates {
				res.RawCerts = append(res.RawCerts, cert.Raw)
			}
		}
	}

	if err != nil && len(res.RawCerts) == 0 {
		return nil, err
	}
	if len(res.RawCerts) == 0 {
		return nil, errors.New("server presented no certificates")
	}

	return res, nil
}

func writeCertFiles(outDir string, rawCerts [][]byte) error {
	var chainPEM []byte
	for i, der := range rawCerts {
		pemBytes := pem.EncodeToMemory(&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: der,
		})
		chainPEM = append(chainPEM, pemBytes...)

		certPath := filepath.Join(outDir, fmt.Sprintf("cert%d.cer", i))
		if err := os.WriteFile(certPath, pemBytes, 0o644); err != nil {
			return fmt.Errorf("write %s: %w", certPath, err)
		}
	}

	chainPath := filepath.Join(outDir, "cert-chain.cer")
	if err := os.WriteFile(chainPath, chainPEM, 0o644); err != nil {
		return fmt.Errorf("write %s: %w", chainPath, err)
	}
	return nil
}

func formatClientCAs(acceptableCAs [][]byte) []string {
	names := make([]string, 0, len(acceptableCAs))
	for _, caDER := range acceptableCAs {
		var rdn pkix.RDNSequence
		if _, err := asn1.Unmarshal(caDER, &rdn); err != nil {
			names = append(names, fmt.Sprintf("<unparseable DN: %x>", caDER))
			continue
		}
		var name pkix.Name
		name.FillFromRDNSequence(&rdn)
		names = append(names, name.String())
	}
	return names
}

func isSelfSigned(cert *x509.Certificate) bool {
	if !bytes.Equal(cert.RawSubject, cert.RawIssuer) {
		return false
	}
	return cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil
}

func formatCertSummaries(rawCerts [][]byte) []string {
	summaries := make([]string, 0, len(rawCerts))
	for i, der := range rawCerts {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			summaries = append(summaries, fmt.Sprintf("cert%d.cer:\n  Error: %v", i, err))
			continue
		}
		summaries = append(summaries, fmt.Sprintf("cert%d.cer:\n  Subject: %s\n  Issuer:  %s", i, cert.Subject.String(), cert.Issuer.String()))
	}
	return summaries
}

func printUsage(prog string) {
	fmt.Fprintf(os.Stderr, `Usage: %s <host|host:port|https://host[:port]>

Examples:
  %s https://www.baidu.com
  %s https://www.baidu.com:8443
  %s www.baidu.com
  %s www.baidu.com:8443
`, prog, prog, prog, prog, prog)
}

func main() {
	if len(os.Args) != 2 || os.Args[1] == "-h" || os.Args[1] == "--help" {
		printUsage(os.Args[0])
		os.Exit(1)
	}

	host, addr, err := parseTarget(os.Args[1])
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	res, err := fetchTLSInfo(host, addr, 10*time.Second)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error fetching TLS certificates from %s: %v\n", addr, err)
		os.Exit(1)
	}

	if err := writeCertFiles(".", res.RawCerts); err != nil {
		fmt.Fprintf(os.Stderr, "Error writing certificate files: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("Certificate chain:")
	for _, summary := range formatCertSummaries(res.RawCerts) {
		fmt.Println(summary)
	}

	lastIdx := len(res.RawCerts) - 1
	if lastCert, err := x509.ParseCertificate(res.RawCerts[lastIdx]); err != nil {
		fmt.Printf("Warning: failed to parse cert%d.cer: %v\n", lastIdx, err)
	} else if !isSelfSigned(lastCert) {
		fmt.Printf("Warning: cert%d.cer (last certificate in chain) is not self-signed\n", lastIdx)
	}

	fmt.Println()
	caNames := formatClientCAs(res.AcceptableCAs)
	if len(caNames) == 0 {
		fmt.Println("No client certificate CA names sent")
	} else {
		fmt.Println("Acceptable client certificate CA names:")
		for _, name := range caNames {
			fmt.Println(name)
		}
	}
}
