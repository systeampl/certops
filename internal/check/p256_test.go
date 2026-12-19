package check

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var p256TestSerial atomic.Int64

func p256TestKey(t *testing.T, kind string) crypto.Signer {
	t.Helper()
	var (
		key crypto.Signer
		err error
	)
	switch kind {
	case "p256":
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "p384":
		key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	default:
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	}
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func p256TestCert(t *testing.T, cn string, key crypto.Signer, parent *x509.Certificate, parentKey crypto.Signer, ca bool) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(p256TestSerial.Add(1)),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(90 * 24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  ca,
	}
	if ca {
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature
	} else {
		tmpl.DNSNames = []string{cn}
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	if parent == nil {
		parent, parentKey = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// p256TestChain returns leaf, intermediate, root and the leaf key.
func p256TestChain(t *testing.T, leafKind, interKind, rootKind string) ([]*x509.Certificate, crypto.Signer) {
	t.Helper()
	rootKey, interKey, leafKey := p256TestKey(t, rootKind), p256TestKey(t, interKind), p256TestKey(t, leafKind)
	root := p256TestCert(t, "Test Root", rootKey, nil, nil, true)
	inter := p256TestCert(t, "Test Intermediate", interKey, root, rootKey, true)
	leaf := p256TestCert(t, "api.example.test", leafKey, inter, interKey, false)
	return []*x509.Certificate{leaf, inter, root}, leafKey
}

func p256Findings(chain []*x509.Certificate) []Finding {
	report := Report{Status: "ok"}
	checkP256CAKeys(&report, chain)
	return report.Findings
}

func TestP256CAKeysIntermediateWarns(t *testing.T) {
	chain, _ := p256TestChain(t, "rsa", "p256", "p384")
	findings := p256Findings(chain[:2])
	if len(findings) != 1 {
		t.Fatalf("findings = %+v", findings)
	}
	f := findings[0]
	if f.Severity != SeverityWarn || f.Scope != ScopeChain || !strings.Contains(f.Message, "(Test Intermediate)") || !strings.Contains(f.Message, "without P-256 CA keys") {
		t.Fatalf("finding = %+v", f)
	}
	if aggregateStatus(findings) != "warn" {
		t.Fatalf("status = %s", aggregateStatus(findings))
	}
}

func TestP256CAKeysIntermediateAndLeafWarns(t *testing.T) {
	chain, _ := p256TestChain(t, "p256", "p256", "rsa")
	if findings := p256Findings(chain); len(findings) != 1 || !strings.Contains(findings[0].Message, "(Test Intermediate)") {
		t.Fatalf("findings = %+v", findings)
	}
}

func TestP256CAKeysServedRootWarns(t *testing.T) {
	chain, _ := p256TestChain(t, "rsa", "p384", "p256")
	if findings := p256Findings(chain); len(findings) != 1 || !strings.Contains(findings[0].Message, "(Test Root)") {
		t.Fatalf("findings = %+v", findings)
	}
}

func TestP256CAKeysNoWarning(t *testing.T) {
	cases := map[string][3]string{
		"p384 CA":              {"p256", "p384", "p384"},
		"rsa CA":               {"rsa", "rsa", "rsa"},
		"p256 leaf, rsa CA":    {"p256", "rsa", "rsa"},
		"rsa leaf, p384 chain": {"rsa", "p384", "rsa"},
	}
	for name, kinds := range cases {
		t.Run(name, func(t *testing.T) {
			chain, _ := p256TestChain(t, kinds[0], kinds[1], kinds[2])
			if findings := p256Findings(chain); len(findings) != 0 {
				t.Fatalf("findings = %+v", findings)
			}
		})
	}
}

func TestP256CAKeysIgnoresMissingAndNonCACertificates(t *testing.T) {
	chain, _ := p256TestChain(t, "p256", "rsa", "rsa")
	if findings := p256Findings(nil); len(findings) != 0 {
		t.Fatalf("nil chain findings = %+v", findings)
	}
	if findings := p256Findings(chain[:1]); len(findings) != 0 {
		t.Fatalf("leaf-only findings = %+v", findings)
	}
	if findings := p256Findings([]*x509.Certificate{chain[0], nil, chain[0]}); len(findings) != 0 {
		t.Fatalf("repeated P-256 leaf findings = %+v", findings)
	}
	stray := p256TestCert(t, "stray.example.test", p256TestKey(t, "p256"), nil, nil, false)
	if findings := p256Findings([]*x509.Certificate{chain[0], stray}); len(findings) != 0 {
		t.Fatalf("non-CA P-256 certificate findings = %+v", findings)
	}
}

func TestRunReportsP256IntermediateAsWarning(t *testing.T) {
	chain, leafKey := p256TestChain(t, "rsa", "p256", "rsa")
	serverName := chain[0].Subject.CommonName
	certificate := tls.Certificate{Certificate: [][]byte{chain[0].Raw, chain[1].Raw}, PrivateKey: leafKey}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000")
			w.WriteHeader(http.StatusNoContent)
		}),
		ErrorLog: log.New(io.Discard, "", 0),
	}
	go func() {
		_ = server.Serve(tls.NewListener(listener, &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12}))
	}()
	t.Cleanup(func() { _ = server.Close() })

	caPath := filepath.Join(t.TempDir(), "root.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain[2].Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	report := Run(context.Background(), serverName, listener.Addr().String(), Options{CABundle: caPath, Timeout: 2 * time.Second})
	if !report.Certificate.Trusted {
		t.Fatalf("chain not trusted: %+v", report.Findings)
	}
	var p256 []Finding
	for _, finding := range report.Findings {
		if finding.Scope == ScopeChain {
			p256 = append(p256, finding)
		}
		if finding.Severity == SeverityCritical {
			t.Fatalf("unexpected critical finding: %+v", finding)
		}
	}
	if len(p256) != 1 || p256[0].Severity != SeverityWarn || !strings.Contains(p256[0].Message, "Test Intermediate") {
		t.Fatalf("P-256 findings = %+v", p256)
	}
	if report.Status != "warn" {
		t.Fatalf("status = %s, findings = %+v", report.Status, report.Findings)
	}
}
