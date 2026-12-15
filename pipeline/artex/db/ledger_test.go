package db

import (
	"strings"
	"testing"
	"time"
)

func TestLedgerHashChainAndRedactionAndExport(t *testing.T) {
	redacted := RedactSensitiveDetail(map[string]any{
		"user":          "alice",
		"api_key":       "sk-secret-123",
		"Authorization": "Bearer abc",
		"nested": map[string]any{
			"password": "hunter2",
			"safe":     "ok",
		},
	})
	if redacted["api_key"] != "[REDACTED]" || redacted["Authorization"] != "[REDACTED]" {
		t.Fatalf("expected secret keys redacted, got %+v", redacted)
	}
	sub := redacted["nested"].(map[string]any)
	if sub["password"] != "[REDACTED]" || sub["safe"] != "ok" {
		t.Fatalf("expected nested password redacted, got %+v", sub)
	}

	h1 := ComputeLedgerEntryHash(1, "GENESIS", "admin", "user", "governance", "scan.start", "success", "127.0.0.1", "started", "aaa")
	h2 := ComputeLedgerEntryHash(2, h1, "quickscan", "agent", "dast", "gate.pass", "success", "127.0.0.1", "passed", "bbb")
	h2Tampered := ComputeLedgerEntryHash(2, h1, "quickscan", "agent", "dast", "gate.pass", "denied", "127.0.0.1", "passed", "bbb")

	if len(h1) != 64 || len(h2) != 64 || h1 == h2 || h2 == h2Tampered {
		t.Fatalf("unexpected hash chain output: h1=%s h2=%s tampered=%s", h1, h2, h2Tampered)
	}

	entries := []LedgerEntry{
		{SeqNo: 1, CreatedAt: time.Now().UTC(), Actor: "admin", Category: "governance", Action: "scan.start", Result: "success", IP: "127.0.0.1", Message: "started", PrevHash: "GENESIS", EntryHash: h1},
		{SeqNo: 2, CreatedAt: time.Now().UTC(), Actor: "quickscan", Category: "dast", Action: "gate.pass", Result: "success", IP: "127.0.0.1", Message: "passed", PrevHash: h1, EntryHash: h2},
	}
	proof := LedgerVerifyResult{Valid: true, TotalChained: 2, HeadSeq: 2, HeadHash: h2}

	ct, cef := FormatLedgerExport(entries, "cef", proof)
	if !strings.Contains(ct, "text/plain") || !strings.Contains(cef, "CEF:0|ProjectMalaria|ARTEX|2.0|") || !strings.Contains(cef, h2) {
		t.Fatalf("unexpected CEF output: %s", cef)
	}
	_, sysl := FormatLedgerExport(entries, "syslog", proof)
	if !strings.Contains(sysl, "<134>1 ") || !strings.Contains(sysl, "chainValid=\"true\"") {
		t.Fatalf("unexpected Syslog output: %s", sysl)
	}
	ctND, nd := FormatLedgerExport(entries, "ndjson", proof)
	if !strings.Contains(ctND, "ndjson") || !strings.Contains(nd, "malaria_ledger_proof") {
		t.Fatalf("unexpected NDJSON output: %s", nd)
	}
}
