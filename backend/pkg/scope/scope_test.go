package scope

import (
	"context"
	"errors"
	"net"
	"net/url"
	"testing"
)

func TestPolicyCheckTarget(t *testing.T) {
	pol := ParsePolicy("10.10.0.0/16,*.example.local,app.test,2001:db8::/32", "10.10.0.1,169.254.169.254,fd00:ec2::254")

	allowed := []string{
		"10.10.1.25",
		"https://api.example.local:8443/v1",
		"example.local",
		"app.test",
		"http://[2001:db8::10]:8080/api",
		"2001:db8::42",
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
	if err := pol.CheckTarget("http://[fd00:ec2::254]/latest/meta-data"); !errors.Is(err, ErrBlockedScope) {
		t.Errorf("expected ErrBlockedScope for IPv6 metadata IP, got: %v", err)
	}
	if err := pol.CheckTarget("evil.com"); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("expected ErrOutOfScope for evil.com, got: %v", err)
	}
	if err := pol.CheckTarget("file:///etc/passwd"); !errors.Is(err, ErrUnsafeScheme) {
		t.Errorf("expected ErrUnsafeScheme for file://, got: %v", err)
	}
}

func TestPolicyCheckCommandHardened(t *testing.T) {
	pol := ParsePolicy("192.168.50.0/24,staging.local,*.allowed.test", "169.254.169.254,fd00:ec2::254")

	passing := []string{
		"nmap -sV 192.168.50.10",
		"curl https://staging.local/health",
		`sqlmap -u="https://api.allowed.test/item?id=1" --batch`,
		`ffuf -u https://staging.local/FUZZ -w /usr/share/wordlists/common.txt -o out.json`,
	}
	for _, cmd := range passing {
		if err := pol.CheckCommand(cmd); err != nil {
			t.Errorf("expected command %q to pass, got: %v", cmd, err)
		}
	}

	blocked := []struct {
		cmd  string
		want error
	}{
		{"curl http://169.254.169.254/latest/meta-data", ErrBlockedScope},
		{`curl "https://evil.com/steal"`, ErrOutOfScope},
		{`sqlmap -u=https://evil.com/login`, ErrOutOfScope},
		{`nmap evil.com`, ErrOutOfScope},
		{`curl -H "Host: evil.com" https://staging.local/`, ErrOutOfScope},
		{`curl http://[fd00:ec2::254]/latest`, ErrBlockedScope},
		{`ping6 fd00:ec2::254`, ErrBlockedScope},
		{`echo ok && curl https://evil.com/x`, ErrOutOfScope},
		{`curl file:///etc/passwd`, ErrUnsafeScheme},
		{"nmap 8.8.8.8", ErrOutOfScope},
	}
	for _, tc := range blocked {
		if err := pol.CheckCommand(tc.cmd); !errors.Is(err, tc.want) {
			t.Errorf("command %q: got %v, want %v", tc.cmd, err, tc.want)
		}
	}
}

func TestPolicyCheckTargetWithDNSAndRedirect(t *testing.T) {
	pol := ParsePolicy("*.example.test", "")
	pol.BlockMetadata = true
	pol.BlockPrivate = true
	pol.resolver = func(_ context.Context, host string) ([]net.IP, error) {
		switch host {
		case "rebind.example.test":
			return []net.IP{net.ParseIP("169.254.169.254")}, nil
		case "internal.example.test":
			return []net.IP{net.ParseIP("10.0.0.5")}, nil
		default:
			return []net.IP{net.ParseIP("93.184.216.34")}, nil
		}
	}

	if err := pol.CheckTargetWithDNS(context.Background(), "https://app.example.test"); err != nil {
		t.Fatalf("expected public allowed target to pass, got: %v", err)
	}
	if err := pol.CheckTargetWithDNS(context.Background(), "https://rebind.example.test"); !errors.Is(err, ErrDNSResolution) {
		t.Fatalf("expected ErrDNSResolution for metadata rebind, got: %v", err)
	}
	if err := pol.CheckTargetWithDNS(context.Background(), "https://internal.example.test"); !errors.Is(err, ErrDNSResolution) {
		t.Fatalf("expected ErrDNSResolution for private IP rebind, got: %v", err)
	}

	prev, _ := url.Parse("https://app.example.test/start")
	if err := pol.CheckRedirect(context.Background(), prev, "https://attacker.com/steal"); !errors.Is(err, ErrInvalidRedirect) {
		t.Fatalf("expected ErrInvalidRedirect for cross-scope redirect, got: %v", err)
	}
	if err := pol.CheckRedirect(context.Background(), prev, "/next"); err != nil {
		t.Fatalf("expected relative in-scope redirect to pass, got: %v", err)
	}
}
