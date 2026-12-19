package main

import (
	"testing"

	checker "github.com/systeampl/certops/internal/check"
)

func TestCAKeysRowFollowsChainFindings(t *testing.T) {
	chain := []checker.ChainCertificate{{Subject: "CN=leaf"}, {Subject: "CN=Test Intermediate", IsCA: true}}
	clean := checker.Report{Status: "ok", Chain: chain}
	if got := caKeysSeverity(clean); got != "ok" || caKeysCell(clean) != "no P-256 CA key" {
		t.Fatalf("clean row = %q / %q", caKeysCell(clean), got)
	}
	warned := checker.Report{
		Status: "warn",
		Chain:  chain,
		Findings: []checker.Finding{
			{Severity: checker.SeverityWarn, Scope: checker.ScopeChain, Message: "certificate chain includes a CA with an ECDSA P-256 key (Test Intermediate)."},
		},
	}
	if got := caKeysSeverity(warned); got != "warn" || caKeysCell(warned) != "P-256 CA key" {
		t.Fatalf("warned row = %q / %q", caKeysCell(warned), got)
	}
	private := checker.Report{
		Status:   "ok",
		Chain:    chain,
		Findings: []checker.Finding{{Severity: checker.SeverityInfo, Scope: checker.ScopeChain, Message: "not publicly trusted"}},
	}
	if got := caKeysSeverity(private); got != "info" || caKeysCell(private) != "P-256 CA key (not publicly trusted, not affected)" {
		t.Fatalf("private row = %q / %q", caKeysCell(private), got)
	}
	if got := caKeysCell(checker.Report{Chain: chain[:1]}); got != "-" {
		t.Fatalf("leaf-only row = %q", got)
	}
}
