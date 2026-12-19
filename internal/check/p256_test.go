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

// trustPublicly makes the given roots the public root pool for one test.
func trustPublicly(t *testing.T, roots ...*x509.Certificate) {
	t.Helper()
	pool := x509.NewCertPool()
	for _, root := range roots {
		pool.AddCert(root)
	}
	previous := publicRootPool
	publicRootPool = pool
	t.Cleanup(func() { publicRootPool = previous })
}

func onlyChainFinding(t *testing.T, findings []Finding, severity string) Finding {
	t.Helper()
	if len(findings) != 1 || findings[0].Severity != severity || findings[0].Scope != ScopeChain {
		t.Fatalf("want one %s chain finding, got %+v", severity, findings)
	}
	return findings[0]
}

func TestP256CAKeysPublicIntermediateWarns(t *testing.T) {
	chain, _ := p256TestChain(t, "rsa", "p256", "p384")
	trustPublicly(t, chain[2])
	findings := p256Findings(chain[:2])
	f := onlyChainFinding(t, findings, SeverityWarn)
	if !strings.Contains(f.Message, "(Test Intermediate)") || !strings.Contains(f.Message, "without P-256 CA keys") {
		t.Fatalf("finding = %+v", f)
	}
	if aggregateStatus(findings) != "warn" {
		t.Fatalf("status = %s", aggregateStatus(findings))
	}
}

func TestP256CAKeysPublicIntermediateAndLeafWarnsOnce(t *testing.T) {
	chain, _ := p256TestChain(t, "p256", "p256", "rsa")
	trustPublicly(t, chain[2])
	if f := onlyChainFinding(t, p256Findings(chain), SeverityWarn); !strings.Contains(f.Message, "(Test Intermediate)") || strings.Contains(f.Message, "api.example.test") {
		t.Fatalf("finding = %+v", f)
	}
}

func TestP256CAKeysPublicRootWarnsEvenWhenNotServed(t *testing.T) {
	chain, _ := p256TestChain(t, "rsa", "p384", "p256")
	trustPublicly(t, chain[2])
	for name, served := range map[string][]*x509.Certificate{"served root": chain, "root not served": chain[:2]} {
		t.Run(name, func(t *testing.T) {
			if f := onlyChainFinding(t, p256Findings(served), SeverityWarn); !strings.Contains(f.Message, "(Test Root)") {
				t.Fatalf("finding = %+v", f)
			}
		})
	}
}

func TestP256CAKeysPrivatePKIIsInfoOnly(t *testing.T) {
	chain, _ := p256TestChain(t, "rsa", "p256", "p256")
	other, _ := p256TestChain(t, "rsa", "rsa", "rsa")
	trustPublicly(t, other[2])
	findings := p256Findings(chain)
	f := onlyChainFinding(t, findings, SeverityInfo)
	if !strings.Contains(f.Message, "not publicly trusted") || !strings.Contains(f.Message, "Test Intermediate, Test Root") {
		t.Fatalf("finding = %+v", f)
	}
	if aggregateStatus(findings) != "ok" {
		t.Fatalf("status = %s", aggregateStatus(findings))
	}
}

func TestP256CAKeysNoFinding(t *testing.T) {
	cases := map[string][3]string{
		"p384 CA":              {"p256", "p384", "p384"},
		"rsa CA":               {"rsa", "rsa", "rsa"},
		"p256 leaf, rsa CA":    {"p256", "rsa", "rsa"},
		"rsa leaf, p384 chain": {"rsa", "p384", "rsa"},
	}
	for name, kinds := range cases {
		t.Run(name, func(t *testing.T) {
			chain, _ := p256TestChain(t, kinds[0], kinds[1], kinds[2])
			trustPublicly(t, chain[2])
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

func serveP256TestChain(t *testing.T, chain []*x509.Certificate, leafKey crypto.Signer) string {
	t.Helper()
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
	return listener.Addr().String()
}

func chainFindings(t *testing.T, report Report) []Finding {
	t.Helper()
	var out []Finding
	for _, finding := range report.Findings {
		if finding.Scope == ScopeChain {
			out = append(out, finding)
		}
		if finding.Severity == SeverityCritical {
			t.Fatalf("unexpected critical finding: %+v", finding)
		}
	}
	return out
}

func TestRunReportsPublicP256IntermediateAsWarning(t *testing.T) {
	chain, leafKey := p256TestChain(t, "rsa", "p256", "rsa")
	trustPublicly(t, chain[2])
	address := serveP256TestChain(t, chain, leafKey)
	report := Run(context.Background(), chain[0].Subject.CommonName, address, Options{Timeout: 2 * time.Second})
	if !report.Certificate.Trusted {
		t.Fatalf("chain not trusted: %+v", report.Findings)
	}
	if f := onlyChainFinding(t, chainFindings(t, report), SeverityWarn); !strings.Contains(f.Message, "Test Intermediate") {
		t.Fatalf("finding = %+v", f)
	}
	if report.Status != "warn" {
		t.Fatalf("status = %s, findings = %+v", report.Status, report.Findings)
	}
}

func TestRunPrivatePKIWithCABundleDoesNotWarnForP256CA(t *testing.T) {
	chain, leafKey := p256TestChain(t, "rsa", "p256", "p256")
	public, _ := p256TestChain(t, "rsa", "rsa", "rsa")
	trustPublicly(t, public[2])
	address := serveP256TestChain(t, chain, leafKey)
	caPath := filepath.Join(t.TempDir(), "root.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain[2].Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	report := Run(context.Background(), chain[0].Subject.CommonName, address, Options{CABundle: caPath, Timeout: 2 * time.Second})
	if !report.Certificate.Trusted {
		t.Fatalf("chain not trusted by CA bundle: %+v", report.Findings)
	}
	onlyChainFinding(t, chainFindings(t, report), SeverityInfo)
	withoutChain := Report{}
	for _, finding := range report.Findings {
		if finding.Scope != ScopeChain {
			withoutChain.Findings = append(withoutChain.Findings, finding)
		}
	}
	if report.Status != aggregateStatus(withoutChain.Findings) {
		t.Fatalf("P-256 info note changed status: %s vs %s", report.Status, aggregateStatus(withoutChain.Findings))
	}
}
