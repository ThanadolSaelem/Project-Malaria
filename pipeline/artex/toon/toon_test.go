package toon

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestEncodeCompactTableAndQuoting(t *testing.T) {
	rows := []map[string]any{
		{
			"id":          int64(1),
			"method":      "POST",
			"url":         "https://example.com/api/login?a=1,2",
			"status":      200,
			"resp_len":    412,
			"empty_field": "",
		},
		{
			"id":          int64(2),
			"method":      "GET",
			"url":         "https://example.com/api/me",
			"status":      401,
			"resp_len":    38,
			"empty_field": "",
		},
	}
	tbl := CompactTable("traffic", []string{"id", "method", "url", "status", "resp_len", "empty_field"}, rows, "id")
	out := Encode([]KV{{Key: "count", Value: len(rows)}}, tbl)

	if strings.Contains(out, "empty_field") {
		t.Fatalf("expected empty column to be pruned, got:\n%s", out)
	}
	if !strings.Contains(out, "traffic[2]{id,method,url,status,resp_len}:") {
		t.Fatalf("missing TOON header, got:\n%s", out)
	}
	// URLs contain ':' and ',' so they must be quoted per TOON spec.
	if !strings.Contains(out, `"https://example.com/api/login?a=1,2"`) {
		t.Fatalf("expected URL with colon/comma to be quoted, got:\n%s", out)
	}
	if !strings.Contains(out, "  2,GET,\"https://example.com/api/me\",401,38") {
		t.Fatalf("unexpected row 2:\n%s", out)
	}
}

func TestTokenSavingsVsJSON(t *testing.T) {
	rows := make([]map[string]any, 25)
	for i := range rows {
		rows[i] = map[string]any{
			"id":          int64(i + 1),
			"type":        "endpoint",
			"domain":      "app.example.local",
			"method":      "GET",
			"url":         "https://app.example.local/api/v1/items",
			"status_code": 200,
		}
	}
	jsonBytes, _ := json.Marshal(map[string]any{"count": len(rows), "assets": rows})
	tbl := CompactTable("assets", []string{"id", "type", "domain", "method", "url", "status_code"}, rows, "id")
	toonStr := Encode([]KV{{Key: "count", Value: len(rows)}}, tbl)

	if len(toonStr) >= int(float64(len(jsonBytes))*0.65) {
		t.Fatalf("expected >=35%% byte reduction: json=%d toon=%d", len(jsonBytes), len(toonStr))
	}
}

func TestQuoteEdgeCases(t *testing.T) {
	cases := map[string]string{
		"simple":       "simple",
		"hello world":  "hello world",
		"true":         `"true"`,
		"42":           `"42"`,
		"a,b":          `"a,b"`,
		"http://a:80":  `"http://a:80"`,
		"has \"quote\"": `"has \"quote\""`,
		"line1\nline2": `"line1\nline2"`,
		"-dash":        `"-dash"`,
	}
	for in, want := range cases {
		if got := Quote(in); got != want {
			t.Errorf("Quote(%q) = %q, want %q", in, got, want)
		}
	}
}
