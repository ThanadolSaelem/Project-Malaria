package server

import (
	"crypto/sha256"
	"encoding/asn1"
	"path/filepath"
	"strings"
	"testing"
)

func TestDSSESignVerifyAndTamperRejection(t *testing.T) {
	t.Setenv("MALARIA_EVIDENCE_KEY_PATH", filepath.Join(t.TempDir(), "test_ed25519.key"))
	evidenceKeyMu.Lock()
	evidencePrivKey = nil
	evidencePubKey = nil
	evidenceKeyID = ""
	evidenceKeyMu.Unlock()

	payload := []byte(`{"task_id":42,"findings":3}`)
	env, pubHex, err := SignDSSE("application/vnd.in-toto+json", payload)
	if err != nil {
		t.Fatalf("SignDSSE error: %v", err)
	}
	if len(pubHex) != 64 || len(env.Signatures) != 1 {
		t.Fatalf("unexpected DSSE envelope: pub=%s sigs=%d", pubHex, len(env.Signatures))
	}

	ok, decoded, msg := VerifyDSSE(env, pubHex)
	if !ok || string(decoded) != string(payload) {
		t.Fatalf("expected DSSE verification to pass, ok=%v msg=%s decoded=%s", ok, msg, string(decoded))
	}

	// Tamper payloadType -> MUST fail verification
	tampered := env
	tampered.PayloadType = "application/json"
	if ok2, _, _ := VerifyDSSE(tampered, pubHex); ok2 {
		t.Fatal("expected DSSE verification to reject tampered payloadType")
	}
}

func TestRFC3161TimeStampReqDERAndSecretRedaction(t *testing.T) {
	imprint := sha256.Sum256([]byte("malaria-chain-head-test"))
	der, err := BuildRFC3161TimeStampReq(imprint)
	if err != nil {
		t.Fatalf("BuildRFC3161TimeStampReq error: %v", err)
	}
	var parsed rfc3161TimeStampReq
	if _, err := asn1.Unmarshal(der, &parsed); err != nil {
		t.Fatalf("ASN.1 unmarshal failed: %v", err)
	}
	if parsed.Version != 1 || !parsed.CertReq || len(parsed.MessageImprint.HashedMessage) != 32 {
		t.Fatalf("unexpected parsed RFC 3161 request: %+v", parsed)
	}

	rawLog := "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abcdef1234567890 api_key=sk-proj-1234567890abcdefghij"
	clean := redactFixOutput(rawLog)
	if strings.Contains(clean, "eyJhbGci") || strings.Contains(clean, "sk-proj-") {
		t.Fatalf("expected secrets redacted, got %q", clean)
	}
}
