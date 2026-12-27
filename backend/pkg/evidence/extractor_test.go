package evidence

import (
	"testing"
	"time"
)

func TestCaptureFromCommandOutput(t *testing.T) {
	store := NewStore(t.TempDir())

	nmapOut := `
Starting Nmap 7.94
Nmap scan report for target.local (10.10.20.5)
PORT    STATE SERVICE
22/tcp  open  ssh
80/tcp  open  http
443/tcp open  https
`
	if err := CaptureFromCommandOutput(9, "nmap -sV 10.10.20.5", nmapOut, store); err != nil {
		t.Fatalf("CaptureFromCommandOutput nmap failed: %v", err)
	}

	nucleiOut := `[http-missing-security-headers] [http] [info] https://10.10.20.5 [strict-transport-security]`
	if err := CaptureFromCommandOutput(9, "nuclei -u https://10.10.20.5", nucleiOut, store); err != nil {
		t.Fatalf("CaptureFromCommandOutput nuclei failed: %v", err)
	}

	// Running same nmap again should deduplicate
	if err := CaptureFromCommandOutput(9, "nmap -sV 10.10.20.5", nmapOut, store); err != nil {
		t.Fatalf("CaptureFromCommandOutput duplicate failed: %v", err)
	}

	fa, err := store.Load(9)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if len(fa.Assets) != 3 {
		t.Fatalf("expected 3 deduplicated assets, got %d", len(fa.Assets))
	}
	if len(fa.Findings) != 1 {
		t.Fatalf("expected 1 nuclei finding, got %d", len(fa.Findings))
	}
	if fa.Findings[0].Severity != SeverityInfo || fa.Findings[0].Status != StatusNeedsReview {
		t.Fatalf("unexpected finding metadata: %+v", fa.Findings[0])
	}
}

func TestUpsertFinding(t *testing.T) {
	store := NewStore(t.TempDir())
	f := Finding{
		Title:          "SQL Injection in login",
		Severity:       SeverityCritical,
		Status:         StatusConfirmed,
		AffectedTarget: "https://10.10.20.5/login",
		Evidence: []EvidenceItem{
			{Type: "http_response", Source: "pentester", Summary: "Boolean-based error confirmed", Timestamp: time.Now().UTC()},
		},
	}
	if err := UpsertFinding(12, f, store); err != nil {
		t.Fatalf("UpsertFinding failed: %v", err)
	}
	fa, err := store.Load(12)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if len(fa.Findings) != 1 || fa.Findings[0].ID == "" {
		t.Fatalf("expected 1 persisted finding with ID, got %+v", fa.Findings)
	}
}

func TestCaptureWebToolsHttpxAndDalfox(t *testing.T) {
	store := NewStore(t.TempDir())

	httpxOut := `{"url":"https://app.local:8443","host":"10.10.20.10","port":"8443","scheme":"https","webserver":"nginx","tech":["React","Nginx"],"status_code":200,"title":"App"}`
	if err := CaptureFromCommandOutput(15, "web-recon https://app.local:8443", httpxOut, store); err != nil {
		t.Fatalf("CaptureFromCommandOutput httpx failed: %v", err)
	}

	dalfoxOut := `[V][G][Reflected] https://app.local:8443/search?q=<script>alert(1)</script>`
	if err := CaptureFromCommandOutput(15, "dalfox url https://app.local:8443/search?q=test", dalfoxOut, store); err != nil {
		t.Fatalf("CaptureFromCommandOutput dalfox failed: %v", err)
	}

	fa, err := store.Load(15)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if len(fa.Assets) != 1 || fa.Assets[0].Port != 8443 || fa.Assets[0].State != "http 200" {
		t.Fatalf("unexpected httpx asset: %+v", fa.Assets)
	}
	if len(fa.Findings) != 1 || fa.Findings[0].Severity != SeverityHigh || fa.Findings[0].Status != StatusConfirmed {
		t.Fatalf("unexpected dalfox finding: %+v", fa.Findings)
	}

	authDiffOut := `[IDOR_CANDIDATE] https://app.local:8443/api/orders/101 | A=200(412B) B=200(412B)`
	if err := CaptureFromCommandOutput(15, "auth-diff --url ...", authDiffOut, store); err != nil {
		t.Fatalf("CaptureFromCommandOutput auth-diff failed: %v", err)
	}
	fa2, err := store.Load(15)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if len(fa2.Findings) != 2 || fa2.Findings[1].Status != StatusNeedsReview {
		t.Fatalf("unexpected auth-diff finding: %+v", fa2.Findings)
	}

	fullOut := "10.10.20.10:22\n[TECH_HIT] https://app.local:8443/actuator/env (200)\n[CORS_MISCONFIG] https://app.local:8443/api | reflected origin + credentials"
	if err := CaptureFromCommandOutput(15, "naabu + web-probes", fullOut, store); err != nil {
		t.Fatalf("CaptureFromCommandOutput fullOut failed: %v", err)
	}
	fa3, err := store.Load(15)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if len(fa3.Assets) != 2 || len(fa3.Endpoints) != 1 || len(fa3.Findings) != 3 {
		t.Fatalf("unexpected counts after fullOut: assets=%d endpoints=%d findings=%d",
			len(fa3.Assets), len(fa3.Endpoints), len(fa3.Findings))
	}
	ctxText, err := FormatCompactContext(15, store)
	if err != nil || ctxText == "" {
		t.Fatalf("FormatCompactContext failed: %v", err)
	}
}
