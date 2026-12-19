package check

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"fmt"
	"strings"
)

// P256CADistrustDate is when Chrome has announced (Chrome security blog, 2026-12-03)
// it stops trusting CA keys using ECDSA P-256.
const P256CADistrustDate = "2027-03-15"

// ScopeChain is the finding scope used for checks on the CA certificates of the
// served chain.
const ScopeChain = "chain"

// checkP256CAKeys adds a warning when a CA certificate in the served chain (every CA
// certificate after the leaf: intermediates, and the root when the server sends it)
// has an ECDSA P-256 public key. A P-256 leaf key does not count.
func checkP256CAKeys(report *Report, chain []*x509.Certificate) {
	names := p256CANames(chain)
	if len(names) == 0 {
		return
	}
	add(report, SeverityWarn, ScopeChain, fmt.Sprintf(
		"certificate chain includes a CA with an ECDSA P-256 key (%s). "+
			"Chrome has announced it will stop trusting such chains on %s. "+
			"Ask your CA/host for a chain without P-256 CA keys.",
		strings.Join(names, ", "), P256CADistrustDate,
	))
}

func p256CANames(chain []*x509.Certificate) []string {
	if len(chain) < 2 || chain[0] == nil {
		return nil
	}
	leaf := chain[0]
	var names []string
	seen := map[string]bool{}
	for _, cert := range chain[1:] {
		// Position after the leaf is not enough: the handshake skips verification, so a
		// server can send any certificate there. Count only certificates whose
		// BasicConstraints say CA.
		if cert == nil || bytes.Equal(cert.Raw, leaf.Raw) || !cert.BasicConstraintsValid || !cert.IsCA {
			continue
		}
		key, ok := cert.PublicKey.(*ecdsa.PublicKey)
		if !ok || key.Curve != elliptic.P256() {
			continue
		}
		name := cert.Subject.CommonName
		if name == "" {
			name = cert.Subject.String()
		}
		if name == "" {
			name = "unnamed CA"
		}
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	return names
}
