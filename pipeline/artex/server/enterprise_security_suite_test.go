package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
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

func TestWebhookHMACAndSAMLAndSIEMFormatters(t *testing.T) {
	body := []byte(`{"action":"opened","number":7}`)
	secret := "whsec_malaria_test_secret"
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	goodSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))

	req := httptest.NewRequest("POST", "/api/enterprise/sentinels/webhook", nil)
	req.Header.Set("X-Hub-Signature-256", goodSig)
	if !verifyWebhookSignature("github", secret, body, req) {
		t.Fatal("expected valid GitHub HMAC-SHA256 webhook signature to pass")
	}
	// Fail-closed on wrong secret or empty secret
	if verifyWebhookSignature("github", "wrong", body, req) {
		t.Fatal("expected mismatched webhook secret to fail")
	}
	if verifyWebhookSignature("github", "", body, req) {
		t.Fatal("expected empty webhook secret to fail closed")
	}

	// SAML 2.0 AuthnRequest URL builder
	urlStr, reqID, err := BuildSAMLAuthnRequestURL(SAMLConfig{
		SPEntityID: "urn:project-malaria:artex:sp",
		ACSURL:     "https://malaria.local/api/auth/saml/acs",
		IdPSSOURL:  "https://idp.example.com/sso/saml",
	})
	if err != nil || !strings.HasPrefix(urlStr, "https://idp.example.com/sso/saml?SAMLRequest=") || !strings.HasPrefix(reqID, "id-") {
		t.Fatalf("unexpected SAML AuthnRequest URL: url=%s id=%s err=%v", urlStr, reqID, err)
	}

	// Durable SIEM Datadog / Splunk / Elastic formatters
	entries := []db.LedgerEntry{{
		SeqNo: 1, CreatedAt: time.Now().UTC(), Actor: "admin", Category: "governance", Action: "test", Result: "success", Message: "ok", EntryHash: "abc", PrevHash: "GENESIS",
	}}
	proof := db.LedgerVerifyResult{Valid: true, HeadSeq: 1, HeadHash: "abc"}
	ctDD, bodyDD := formatSIEMPayload(db.SIEMSink{Provider: "datadog"}, entries, proof)
	if ctDD != "application/json" || !strings.Contains(string(bodyDD), `"ddsource":"project-malaria"`) {
		t.Fatalf("unexpected Datadog SIEM payload: %s", string(bodyDD))
	}
	ctEl, bodyEl := formatSIEMPayload(db.SIEMSink{Provider: "elastic", IndexName: "sec-audit"}, entries, proof)
	if ctEl != "application/x-ndjson" || !strings.Contains(string(bodyEl), `"_index":"sec-audit"`) {
		t.Fatalf("unexpected Elastic SIEM payload: %s", string(bodyEl))
	}
}

func TestEnterpriseSecurityGuardsAndRealSAMLXMLDSig(t *testing.T) {
	// 1) Path confinement MUST reject /app/keys, /etc/passwd, and jwt.key
	for _, bad := range []string{"/app/keys", "/app/keys/jwt.key", "/etc/passwd", "/proc/self/environ"} {
		if _, err := confineEnterprisePath(bad); err == nil {
			t.Errorf("expected confineEnterprisePath(%q) to fail", bad)
		}
	}
	if _, err := confineEnterprisePath(t.TempDir()); err != nil {
		t.Errorf("expected TempDir to be allowed, got %v", err)
	}

	// 2) verify-fix command allowlist MUST reject python3 -c, go run, shell metachars, and ..
	for _, badCmd := range [][]string{
		{"python3", "-c", "import os; print(open('/app/keys/jwt.key').read())"},
		{"go", "run", "evil.go"},
		{"npm", "run", "pwn"},
		{"go", "test", "../../etc"},
	} {
		if _, _, err := validateSafeVerifyCommand(badCmd); err == nil {
			t.Errorf("expected validateSafeVerifyCommand(%v) to reject", badCmd)
		}
	}
	if bin, args, err := validateSafeVerifyCommand([]string{"go", "test", "-race", "./..."}); err != nil || bin != "go" || len(args) != 3 {
		t.Errorf("expected safe 'go test -race ./...' allowed, got bin=%s args=%v err=%v", bin, args, err)
	}

	// 3) Real SAML XML-DSig verification: valid signed assertion passes, forged/tampered fails, replay fails!
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-idp"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))

	rawResp := `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_resp1"><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_assert1"><saml:Issuer>https://idp.test</saml:Issuer><saml:Subject><saml:NameID>alice@example.org</saml:NameID></saml:Subject></saml:Assertion></samlp:Response>`
	doc := etree.NewDocument()
	if err := doc.ReadFromString(rawResp); err != nil {
		t.Fatal(err)
	}
	ks := dsig.TLSCertKeyStore(tls.Certificate{
		Certificate: [][]byte{certDER},
		PrivateKey:  priv,
	})
	ctx := dsig.NewDefaultSigningContext(ks)
	ctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	assertionEl := findDescendantByLocalName(doc.Root(), "Assertion")
	signedAssertion, err := ctx.SignEnveloped(assertionEl)
	if err != nil {
		t.Fatal(err)
	}
	doc.Root().RemoveChild(assertionEl)
	doc.Root().AddChild(signedAssertion)
	signedXML, _ := doc.WriteToBytes()

	// Valid signed XML MUST pass
	got, err := verifySAMLXMLSignature(signedXML, certPEM)
	if err != nil || got == nil {
		t.Fatalf("expected valid signed SAML assertion to pass XML-DSig, got err=%v", err)
	}
	// Tampering NameID after signing MUST fail cryptographic XML-DSig!
	tampered := strings.Replace(string(signedXML), "alice@example.org", "admin@example.org", 1)
	if _, err := verifySAMLXMLSignature([]byte(tampered), certPEM); err == nil {
		t.Fatal("CRITICAL: tampered SAML NameID MUST fail XML-DSig verification!")
	}
	// Replay cache MUST reject duplicate Assertion ID
	if err := checkAndRecordSAMLReplay("_assert_replay_test", time.Now().Add(5*time.Minute)); err != nil {
		t.Fatalf("first replay check failed: %v", err)
	}
	if err := checkAndRecordSAMLReplay("_assert_replay_test", time.Now().Add(5*time.Minute)); err == nil {
		t.Fatal("expected duplicate Assertion ID to be rejected as replay")
	}
}
