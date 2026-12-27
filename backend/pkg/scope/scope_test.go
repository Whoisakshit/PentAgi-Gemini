package scope

import (
	"errors"
	"testing"
)

func TestPolicyCheckTarget(t *testing.T) {
	pol := ParsePolicy("10.10.0.0/16,*.example.local,app.test", "10.10.0.1,169.254.169.254")

	allowed := []string{
		"10.10.1.25",
		"https://api.example.local:8443/v1",
		"example.local",
		"app.test",
	}
	for _, target := range allowed {
		if err := pol.CheckTarget(target); err != nil {
			t.Errorf("expected %q to be allowed, got: %v", target, err)
		}
	}

	if err := pol.CheckTarget("10.10.0.1"); !errors.Is(err, ErrBlockedScope) {
		t.Errorf("expected ErrBlockedScope for 10.10.0.1, got: %v", err)
	}
	if err := pol.CheckTarget("https://169.254.169.254/latest"); !errors.Is(err, ErrBlockedScope) {
		t.Errorf("expected ErrBlockedScope for metadata IP, got: %v", err)
	}
	if err := pol.CheckTarget("evil.com"); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("expected ErrOutOfScope for evil.com, got: %v", err)
	}
}

func TestPolicyCheckCommand(t *testing.T) {
	pol := ParsePolicy("192.168.50.0/24,staging.local", "169.254.169.254")

	if err := pol.CheckCommand("nmap -sV 192.168.50.10"); err != nil {
		t.Errorf("expected in-scope nmap command to pass, got: %v", err)
	}
	if err := pol.CheckCommand("curl https://staging.local/health"); err != nil {
		t.Errorf("expected in-scope URL to pass, got: %v", err)
	}
	if err := pol.CheckCommand("curl http://169.254.169.254/latest/meta-data"); !errors.Is(err, ErrBlockedScope) {
		t.Errorf("expected ErrBlockedScope, got: %v", err)
	}
	if err := pol.CheckCommand("nmap 8.8.8.8"); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("expected ErrOutOfScope for 8.8.8.8, got: %v", err)
	}
}
