package check

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"fmt"
	"strings"
)

// P256CADistrustDate is when Chrome has announced (Chrome Security blog
// "Keeping HTTPS connections safe in Chrome", 2026-12-03, updated 2026-12-11)
// it intends to stop trusting CA keys using ECDSA P-256 in chains that lead to
// a root in the Chrome Root Store.
const P256CADistrustDate = "2027-03-15"

// ScopeChain is the finding scope used for checks on the CA certificates of the
// served chain.
const ScopeChain = "chain"

// publicRootPool is the root pool that decides whether a chain is publicly
// trusted. nil means the system roots. Tests replace it.
var publicRootPool *x509.CertPool

// checkP256CAKeys reports CA certificates with an ECDSA P-256 public key. A P-256
// leaf key does not count. Chrome's distrust only covers chains that lead to a
// publicly trusted root, so the finding is a warning only when the chain
// verifies against the public (system) roots; then every CA of the verified
// chain counts, including a root the server did not send. A P-256 CA in a chain
// that is not publicly trusted (private PKI, --ca-bundle) gets an info note.
func checkP256CAKeys(report *Report, served []*x509.Certificate) {
	if len(served) == 0 || served[0] == nil {
		return
	}
	if names := publicP256CANames(served); len(names) > 0 {
		add(report, SeverityWarn, ScopeChain, fmt.Sprintf(
			"certificate chain includes a CA with an ECDSA P-256 key (%s). "+
				"Chrome has announced it will stop trusting such chains on %s. "+
				"Ask your CA/host for a chain without P-256 CA keys.",
			strings.Join(names, ", "), P256CADistrustDate,
		))
		return
	}
	if names := p256CANames(served); len(names) > 0 {
		add(report, SeverityInfo, ScopeChain, fmt.Sprintf(
			"certificate chain includes a CA with an ECDSA P-256 key (%s), "+
				"but the chain is not publicly trusted, so Chrome's P-256 CA distrust does not apply.",
			strings.Join(names, ", "),
		))
	}
}

// publicP256CANames returns the P-256 CA names when the leaf verifies against the
// public roots and every verified chain contains a P-256 CA. Empty otherwise.
func publicP256CANames(served []*x509.Certificate) []string {
	leaf := served[0]
	pool := x509.NewCertPool()
	for _, cert := range served[1:] {
		if cert != nil {
			pool.AddCert(cert)
		}
	}
	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots:         publicRootPool,
		Intermediates: pool,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if err != nil || len(chains) == 0 {
		return nil
	}
	var names []string
	seen := map[string]bool{}
	for _, chain := range chains {
		chainNames := p256CANames(chain)
		if len(chainNames) == 0 {
			// A publicly trusted path without a P-256 CA exists.
			return nil
		}
		for _, name := range chainNames {
			if !seen[name] {
				seen[name] = true
				names = append(names, name)
			}
		}
	}
	return names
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
