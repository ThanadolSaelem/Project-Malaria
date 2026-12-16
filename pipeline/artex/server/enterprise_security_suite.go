package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/quickscan"
)

// --- Pillar 4: Ed25519 Keypair, DSSE Evidence Signing & RFC 3161 Timestamp Imprint ---

type DSSESignature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"` // base64 Ed25519 signature over DSSE PAE
}

type DSSEEnvelope struct {
	PayloadType string          `json:"payloadType"`
	Payload     string          `json:"payload"` // base64 payload bytes
	Signatures  []DSSESignature `json:"signatures"`
}

var (
	evidenceKeyMu   sync.Mutex
	evidencePrivKey ed25519.PrivateKey
	evidencePubKey  ed25519.PublicKey
	evidenceKeyID   string
)

func loadOrCreateEvidenceKey() (ed25519.PrivateKey, ed25519.PublicKey, string, error) {
	evidenceKeyMu.Lock()
	defer evidenceKeyMu.Unlock()
	if len(evidencePrivKey) == ed25519.PrivateKeySize {
		return evidencePrivKey, evidencePubKey, evidenceKeyID, nil
	}

	candidates := []string{
		os.Getenv("MALARIA_EVIDENCE_KEY_PATH"),
		"/app/keys/evidence_ed25519.key",
		filepath.Join("data", "keys", "evidence_ed25519.key"),
	}
	var keyPath string
	for _, p := range candidates {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if raw, err := os.ReadFile(p); err == nil {
			dec, derr := hex.DecodeString(strings.TrimSpace(string(raw)))
			if derr == nil && len(dec) == ed25519.PrivateKeySize {
				evidencePrivKey = ed25519.PrivateKey(dec)
				evidencePubKey = evidencePrivKey.Public().(ed25519.PublicKey)
				sum := sha256.Sum256(evidencePubKey)
				evidenceKeyID = "malaria-ed25519-" + hex.EncodeToString(sum[:8])
				return evidencePrivKey, evidencePubKey, evidenceKeyID, nil
			}
		}
		if keyPath == "" {
			if err := os.MkdirAll(filepath.Dir(p), 0o700); err == nil {
				keyPath = p
			}
		}
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, "", err
	}
	if keyPath != "" {
		_ = os.WriteFile(keyPath, []byte(hex.EncodeToString(priv)+"\n"), 0o600)
	}
	evidencePrivKey = priv
	evidencePubKey = pub
	sum := sha256.Sum256(pub)
	evidenceKeyID = "malaria-ed25519-" + hex.EncodeToString(sum[:8])
	return evidencePrivKey, evidencePubKey, evidenceKeyID, nil
}

// dssePAE computes canonical DSSEv1 Pre-Authentication Encoding.
func dssePAE(payloadType string, payload []byte) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))
	b.Write(payload)
	return b.Bytes()
}

// SignDSSE wraps payload bytes into a signed Ed25519 DSSE envelope.
func SignDSSE(payloadType string, payload []byte) (DSSEEnvelope, string, error) {
	priv, pub, keyID, err := loadOrCreateEvidenceKey()
	if err != nil {
		return DSSEEnvelope{}, "", err
	}
	pae := dssePAE(payloadType, payload)
	sig := ed25519.Sign(priv, pae)
	env := DSSEEnvelope{
		PayloadType: payloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures: []DSSESignature{{
			KeyID: keyID,
			Sig:   base64.StdEncoding.EncodeToString(sig),
		}},
	}
	return env, hex.EncodeToString(pub), nil
}

// VerifyDSSE verifies a DSSE envelope signature against pubKeyHex (or the local server key when empty).
func VerifyDSSE(env DSSEEnvelope, pubKeyHex string) (bool, []byte, string) {
	payload, err := base64.StdEncoding.DecodeString(strings.TrimSpace(env.Payload))
	if err != nil {
		return false, nil, "invalid base64 payload"
	}
	if len(env.Signatures) == 0 {
		return false, payload, "envelope contains no signatures"
	}
	var pub ed25519.PublicKey
	if strings.TrimSpace(pubKeyHex) != "" {
		raw, err := hex.DecodeString(strings.TrimSpace(pubKeyHex))
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return false, payload, "invalid ed25519 pubkey_hex"
		}
		pub = ed25519.PublicKey(raw)
	} else {
		_, localPub, _, err := loadOrCreateEvidenceKey()
		if err != nil {
			return false, payload, "local key unavailable: " + err.Error()
		}
		pub = localPub
	}

	pae := dssePAE(env.PayloadType, payload)
	for _, s := range env.Signatures {
		sigBytes, serr := base64.StdEncoding.DecodeString(strings.TrimSpace(s.Sig))
		if serr != nil || len(sigBytes) != ed25519.SignatureSize {
			continue
		}
		if ed25519.Verify(pub, pae, sigBytes) {
			return true, payload, "verified"
		}
	}
	return false, payload, "signature verification failed"
}

// Minimal pure-Go RFC 3161 ASN.1 DER TimeStampReq (SHA-256 OID 2.16.840.1.101.3.4.2.1).
type rfc3161AlgID struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}
type rfc3161MessageImprint struct {
	HashAlgorithm rfc3161AlgID
	HashedMessage []byte
}
type rfc3161TimeStampReq struct {
	Version        int
	MessageImprint rfc3161MessageImprint
	Nonce          *big.Int `asn1:"optional"`
	CertReq        bool     `asn1:"optional"`
}

func BuildRFC3161TimeStampReq(imprint [32]byte) ([]byte, error) {
	var nonceBytes [8]byte
	_, _ = rand.Read(nonceBytes[:])
	nonce := new(big.Int).SetBytes(nonceBytes[:])
	req := rfc3161TimeStampReq{
		Version: 1,
		MessageImprint: rfc3161MessageImprint{
			HashAlgorithm: rfc3161AlgID{
				Algorithm:  asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}, // id-sha256
				Parameters: asn1.RawValue{Tag: asn1.TagNull},
			},
			HashedMessage: imprint[:],
		},
		Nonce:   nonce,
		CertReq: true,
	}
	return asn1.Marshal(req)
}

// --- Audit Ledger Verification, Anchoring, Export & Retention Endpoints ---

// GET /api/enterprise/audit-ledger/verify
func (s *Server) enterpriseVerifyAuditLedger(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "audit:read") {
		return
	}
	res, err := s.m.pg.VerifyAuditChain()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	anchors, _ := s.m.pg.ListAnchorReceipts(10)
	entries, _ := s.m.pg.ListChainedLedger(30)
	_, pub, keyID, _ := loadOrCreateEvidenceKey()
	writeJSON(w, 200, map[string]any{
		"verification": res,
		"anchors":      anchors,
		"recent":       entries,
		"pubkey_hex":   hex.EncodeToString(pub),
		"key_id":       keyID,
	})
}

// POST /api/enterprise/audit-ledger/anchor
func (s *Server) enterpriseAnchorAuditLedger(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "config:write") {
		return
	}
	var req struct {
		TSAURL string `json:"tsa_url"`
	}
	_ = decode(r, &req)

	verifyRes, err := s.m.pg.VerifyAuditChain()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !verifyRes.Valid {
		writeErr(w, 409, "cannot anchor broken audit chain: "+verifyRes.BrokenReason)
		return
	}
	if verifyRes.HeadSeq == 0 {
		// Seed a genesis governance entry so anchor always covers a real chain head.
		ent, aerr := s.m.pg.AppendLedgerEntry("system", "system", "governance", "ledger.genesis", "success", r.RemoteAddr, "Initialized tamper-evident audit ledger chain", nil)
		if aerr == nil {
			verifyRes.HeadSeq = ent.SeqNo
			verifyRes.HeadHash = ent.EntryHash
		}
	}

	imprint := sha256.Sum256([]byte(fmt.Sprintf("malaria.audit.anchor.v1\nseq=%d\nhead=%s\n", verifyRes.HeadSeq, verifyRes.HeadHash)))
	tsqDER, err := BuildRFC3161TimeStampReq(imprint)
	if err != nil {
		writeErr(w, 500, "failed to construct RFC 3161 TimeStampReq: "+err.Error())
		return
	}

	priv, pub, _, err := loadOrCreateEvidenceKey()
	if err != nil {
		writeErr(w, 500, "evidence signing key error: "+err.Error())
		return
	}
	sig := ed25519.Sign(priv, imprint[:])

	rec := db.AuditAnchorReceipt{
		HeadSeq:    verifyRes.HeadSeq,
		HeadHash:   verifyRes.HeadHash,
		ImprintHex: hex.EncodeToString(imprint[:]),
		AnchorMode: "local_ed25519",
		TSAURL:     strings.TrimSpace(req.TSAURL),
		TSQBase64:  base64.StdEncoding.EncodeToString(tsqDER),
		Signature:  base64.StdEncoding.EncodeToString(sig),
		PubKeyHex:  hex.EncodeToString(pub),
	}

	tsaWarning := ""
	if rec.TSAURL != "" {
		if !strings.HasPrefix(strings.ToLower(rec.TSAURL), "https://") {
			tsaWarning = "tsa_url must use https://; fell back to local Ed25519 anchor receipt"
		} else {
			client := &http.Client{Timeout: 10 * time.Second}
			hreq, _ := http.NewRequestWithContext(r.Context(), http.MethodPost, rec.TSAURL, bytes.NewReader(tsqDER))
			hreq.Header.Set("Content-Type", "application/timestamp-query")
			if resp, herr := client.Do(hreq); herr == nil {
				defer resp.Body.Close()
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
				if resp.StatusCode == 200 && len(body) > 16 {
					rec.TSRBase64 = base64.StdEncoding.EncodeToString(body)
					rec.AnchorMode = "rfc3161_tsa"
				} else {
					tsaWarning = fmt.Sprintf("TSA HTTP %d; saved local Ed25519 receipt alongside TSQ", resp.StatusCode)
				}
			} else {
				tsaWarning = fmt.Sprintf("TSA unreachable (%v); saved local Ed25519 receipt alongside TSQ", herr)
			}
		}
	}

	saved, err := s.m.pg.InsertAnchorReceipt(rec)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	_, _ = s.m.pg.AppendLedgerEntry("operator", "user", "governance", "ledger.anchor", "success", r.RemoteAddr,
		fmt.Sprintf("Anchored audit ledger head seq=%d (%s)", saved.HeadSeq, saved.AnchorMode),
		map[string]any{"anchor_id": saved.ID, "mode": saved.AnchorMode, "imprint": saved.ImprintHex})

	writeJSON(w, 200, map[string]any{
		"ok":      true,
		"receipt": saved,
		"warning": tsaWarning,
	})
}

// GET /api/enterprise/audit-ledger/export?format=ndjson|cef|syslog&limit=500
func (s *Server) enterpriseExportAuditLedger(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "audit:read") {
		return
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "ndjson"
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 1000 {
		limit = 500
	}
	proof, err := s.m.pg.VerifyAuditChain()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	entries, err := s.m.pg.ListChainedLedger(limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	ct, body := db.FormatLedgerExport(entries, format, proof)
	ext := "ndjson"
	if format == "cef" {
		ext = "cef"
	} else if format == "syslog" {
		ext = "log"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="malaria_audit_ledger_%s.%s"`, time.Now().UTC().Format("20060102_150405"), ext))
	w.Header().Set("X-Malaria-Chain-Valid", strconv.FormatBool(proof.Valid))
	w.Header().Set("X-Malaria-Chain-Head", proof.HeadHash)
	w.WriteHeader(200)
	_, _ = w.Write([]byte(body))
}

// POST /api/enterprise/retention/apply
func (s *Server) enterpriseApplyRetention(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "config:write") {
		return
	}
	var req struct {
		AuditDays      int  `json:"audit_retention_days"`
		ServerLogDays  int  `json:"server_log_retention_days"`
		NoiseDays      int  `json:"noise_finding_retention_days"`
		DryRun         bool `json:"dry_run"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rep, err := s.m.pg.ApplyRetentionPolicy(req.AuditDays, req.ServerLogDays, req.NoiseDays, req.DryRun)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, rep)
}

// --- DSSE Evidence Bundle Signing & Verification ---

// POST /api/enterprise/tasks/{id}/evidence/sign
func (s *Server) enterpriseSignTaskEvidence(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "report:write") {
		return
	}
	tid := parsePathTaskID(r)
	if tid <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	findings, _, err := s.m.pg.ListFindingsPage(db.FindingFilter{TaskID: strconv.FormatInt(tid, 10)}, 1, 500)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	chainProof, _ := s.m.pg.VerifyAuditChain()

	type findingDigest struct {
		ID             int64  `json:"id"`
		Name           string `json:"name"`
		VulnClass      string `json:"vulnclass"`
		Severity       string `json:"severity"`
		Status         string `json:"status"`
		POELevel       int    `json:"poe_level"`
		EvidenceSHA256 string `json:"evidence_sha256"`
	}
	digests := make([]findingDigest, 0, len(findings))
	for _, f := range findings {
		sum := sha256.Sum256([]byte(f.Evidence))
		digests = append(digests, findingDigest{
			ID:             f.ID,
			Name:           f.Name,
			VulnClass:      f.VulnClass,
			Severity:       f.Severity,
			Status:         f.Status,
			POELevel:       f.PoELevel,
			EvidenceSHA256: hex.EncodeToString(sum[:]),
		})
	}

	statement := map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"predicateType": "https://malaria.ncsa.local/attestation/assessment-evidence/v1",
		"subject": map[string]any{
			"task_id":       tid,
			"finding_count": len(digests),
			"generated_at":  time.Now().UTC().Format(time.RFC3339),
		},
		"predicate": map[string]any{
			"findings":    digests,
			"chain_proof": chainProof,
		},
	}
	rawPayload, _ := json.Marshal(statement)
	env, pubHex, err := SignDSSE("application/vnd.in-toto+json", rawPayload)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	_, _ = s.m.pg.AppendLedgerEntry("operator", "user", "assurance", "evidence.sign_dsse", "success", r.RemoteAddr,
		fmt.Sprintf("Signed DSSE Ed25519 evidence bundle for task #%d (%d findings)", tid, len(digests)),
		map[string]any{"task_id": tid, "findings": len(digests), "key_id": env.Signatures[0].KeyID})

	writeJSON(w, 200, map[string]any{
		"ok":         true,
		"task_id":    tid,
		"pubkey_hex": pubHex,
		"envelope":   env,
		"statement":  statement,
	})
}

// POST /api/enterprise/evidence/verify
func (s *Server) enterpriseVerifyDSSE(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "audit:read") {
		return
	}
	var req struct {
		Envelope  DSSEEnvelope `json:"envelope"`
		PubKeyHex string       `json:"pubkey_hex"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	ok, payload, msg := VerifyDSSE(req.Envelope, req.PubKeyHex)
	var decoded any
	_ = json.Unmarshal(payload, &decoded)
	writeJSON(w, 200, map[string]any{
		"valid":   ok,
		"message": msg,
		"payload": decoded,
	})
}

// --- Pillar 5: SIEM Config & Push, SARIF 2.1.0, CycloneDX 1.5 SBOM, Signed Compliance Packs ---

type SIEMConfig struct {
	Enabled   bool   `json:"enabled"`
	Provider  string `json:"provider"` // splunk_hec | elastic | sentinel | webhook
	URL       string `json:"url"`
	Token     string `json:"token,omitempty"`
	Index     string `json:"index,omitempty"`
	VerifyTLS bool   `json:"verify_tls"`
}

const siemSettingKey = "enterprise_siem_config_v1"

// GET /api/enterprise/siem/config
func (s *Server) enterpriseGetSIEMConfig(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "config:read") {
		return
	}
	var cfg SIEMConfig
	if raw, ok, _ := s.m.pg.GetSetting(siemSettingKey); ok && raw != "" {
		_ = json.Unmarshal([]byte(raw), &cfg)
	}
	masked := cfg
	hasToken := strings.TrimSpace(cfg.Token) != ""
	if hasToken {
		masked.Token = "********"
	}
	writeJSON(w, 200, map[string]any{
		"config":    masked,
		"has_token": hasToken,
	})
}

// POST /api/enterprise/siem/config
func (s *Server) enterpriseSaveSIEMConfig(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "config:write") {
		return
	}
	var req SIEMConfig
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// Preserve existing token when UI submits masked placeholder
	if req.Token == "********" || strings.TrimSpace(req.Token) == "" {
		if raw, ok, _ := s.m.pg.GetSetting(siemSettingKey); ok && raw != "" {
			var prev SIEMConfig
			if json.Unmarshal([]byte(raw), &prev) == nil && req.Token == "********" {
				req.Token = prev.Token
			}
		}
	}
	if req.Provider == "" {
		req.Provider = "webhook"
	}
	raw, _ := json.Marshal(req)
	if err := s.m.pg.SetSetting(siemSettingKey, string(raw)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	_, _ = s.m.pg.AppendLedgerEntry("operator", "user", "governance", "siem.config.save", "success", r.RemoteAddr,
		fmt.Sprintf("Saved SIEM push sink config (provider=%s enabled=%v)", req.Provider, req.Enabled),
		map[string]any{"provider": req.Provider, "enabled": req.Enabled, "url": req.URL})
	writeJSON(w, 200, map[string]any{"ok": true, "provider": req.Provider, "enabled": req.Enabled})
}

// POST /api/enterprise/siem/push
func (s *Server) enterprisePushSIEM(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "config:write") {
		return
	}
	var req struct {
		Limit  int  `json:"limit"`
		DryRun bool `json:"dry_run"`
	}
	_ = decode(r, &req)
	if req.Limit <= 0 || req.Limit > 200 {
		req.Limit = 50
	}

	var cfg SIEMConfig
	if raw, ok, _ := s.m.pg.GetSetting(siemSettingKey); ok && raw != "" {
		_ = json.Unmarshal([]byte(raw), &cfg)
	}
	proof, _ := s.m.pg.VerifyAuditChain()
	entries, _ := s.m.pg.ListChainedLedger(req.Limit)

	var payloadBytes []byte
	contentType := "application/json"
	switch strings.ToLower(cfg.Provider) {
	case "splunk_hec":
		var buf bytes.Buffer
		for _, e := range entries {
			ev, _ := json.Marshal(map[string]any{
				"time":       e.CreatedAt.Unix(),
				"sourcetype": "malaria:audit",
				"index":      cfg.Index,
				"event":      e,
			})
			buf.Write(ev)
			buf.WriteByte('\n')
		}
		payloadBytes = buf.Bytes()
	case "elastic":
		var buf bytes.Buffer
		idxName := cfg.Index
		if idxName == "" {
			idxName = "malaria-audit"
		}
		for _, e := range entries {
			meta, _ := json.Marshal(map[string]any{"index": map[string]any{"_index": idxName}})
			doc, _ := json.Marshal(e)
			buf.Write(meta)
			buf.WriteByte('\n')
			buf.Write(doc)
			buf.WriteByte('\n')
		}
		payloadBytes = buf.Bytes()
		contentType = "application/x-ndjson"
	default:
		payloadBytes, _ = json.Marshal(map[string]any{
			"source":      "project-malaria",
			"chain_proof": proof,
			"events":      entries,
		})
	}

	if req.DryRun || !cfg.Enabled || strings.TrimSpace(cfg.URL) == "" {
		writeJSON(w, 200, map[string]any{
			"ok":           true,
			"dry_run":      true,
			"provider":     cfg.Provider,
			"event_count":  len(entries),
			"bytes":        len(payloadBytes),
			"chain_valid":  proof.Valid,
			"chain_head":   proof.HeadHash,
			"note":         "Configure & enable a SIEM URL to perform live HTTP delivery.",
		})
		return
	}

	hreq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, cfg.URL, bytes.NewReader(payloadBytes))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	hreq.Header.Set("Content-Type", contentType)
	hreq.Header.Set("X-Malaria-Chain-Valid", strconv.FormatBool(proof.Valid))
	hreq.Header.Set("X-Malaria-Chain-Head", proof.HeadHash)
	if strings.TrimSpace(cfg.Token) != "" {
		switch strings.ToLower(cfg.Provider) {
		case "splunk_hec":
			hreq.Header.Set("Authorization", "Splunk "+cfg.Token)
		case "elastic":
			hreq.Header.Set("Authorization", "ApiKey "+cfg.Token)
		default:
			hreq.Header.Set("Authorization", "Bearer "+cfg.Token)
		}
	}
	client := &http.Client{Timeout: 12 * time.Second}
	resp, err := client.Do(hreq)
	if err != nil {
		_, _ = s.m.pg.AppendLedgerEntry("operator", "user", "governance", "siem.push", "error", r.RemoteAddr, "SIEM push failed: "+err.Error(), map[string]any{"provider": cfg.Provider})
		writeErr(w, 502, "SIEM delivery failed: "+err.Error())
		return
	}
	defer resp.Body.Close()
	respSnippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	resStr := "success"
	if resp.StatusCode >= 300 {
		resStr = "error"
	}
	_, _ = s.m.pg.AppendLedgerEntry("operator", "user", "governance", "siem.push", resStr, r.RemoteAddr,
		fmt.Sprintf("Pushed %d audit events to SIEM (%s, HTTP %d)", len(entries), cfg.Provider, resp.StatusCode),
		map[string]any{"provider": cfg.Provider, "http_status": resp.StatusCode, "events": len(entries)})

	writeJSON(w, 200, map[string]any{
		"ok":          resp.StatusCode < 300,
		"http_status": resp.StatusCode,
		"provider":    cfg.Provider,
		"event_count": len(entries),
		"chain_head":  proof.HeadHash,
		"response":    strings.TrimSpace(string(respSnippet)),
	})
}

// GET /api/enterprise/tasks/{id}/export/sarif
func (s *Server) enterpriseExportTaskSARIF(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "report:read") {
		return
	}
	tid := parsePathTaskID(r)
	if tid <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	findings, _, err := s.m.pg.ListFindingsPage(db.FindingFilter{TaskID: strconv.FormatInt(tid, 10)}, 1, 500)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	proof, _ := s.m.pg.VerifyAuditChain()

	rulesSeen := map[string]bool{}
	rules := []map[string]any{}
	results := []map[string]any{}

	for _, f := range findings {
		if f.Status == db.FindingFalsePositive || f.Status == db.FindingIgnored {
			continue
		}
		ruleID := strings.TrimSpace(f.VulnClass)
		if ruleID == "" {
			ruleID = fmt.Sprintf("MALARIA-%d", f.ID)
		}
		if !rulesSeen[ruleID] {
			rulesSeen[ruleID] = true
			rules = append(rules, map[string]any{
				"id":               ruleID,
				"name":             f.Name,
				"shortDescription": map[string]any{"text": f.Name},
				"fullDescription":  map[string]any{"text": f.Summary},
				"properties":       map[string]any{"security-severity": sarifScoreForSeverity(f.Severity)},
			})
		}
		level := "warning"
		switch strings.ToLower(f.Severity) {
		case "critical", "high":
			level = "error"
		case "low", "info":
			level = "note"
		}
		locURI := extractLocationFromEvidence(f.Evidence)
		results = append(results, map[string]any{
			"ruleId":  ruleID,
			"level":   level,
			"message": map[string]any{"text": fmt.Sprintf("%s — %s", f.Name, f.Summary)},
			"locations": []map[string]any{{
				"physicalLocation": map[string]any{
					"artifactLocation": map[string]any{"uri": locURI},
				},
			}},
			"partialFingerprints": map[string]any{
				"malariaFindingId": strconv.FormatInt(f.ID, 10),
			},
			"properties": map[string]any{
				"severity":            f.Severity,
				"status":              f.Status,
				"poe_level":           f.PoELevel,
				"verification_status": f.VerificationStatus,
				"worker":              f.Worker,
			},
		})
	}

	sarif := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{{
			"tool": map[string]any{
				"driver": map[string]any{
					"name":           "Project Malaria Security Platform",
					"version":        "2.0.0",
					"informationUri": "https://github.com/Autumn-27/artex",
					"rules":          rules,
				},
			},
			"results": results,
			"properties": map[string]any{
				"task_id":     tid,
				"chain_head":  proof.HeadHash,
				"chain_valid": proof.Valid,
				"exported_at": time.Now().UTC().Format(time.RFC3339),
			},
		}},
	}

	w.Header().Set("Content-Type", "application/sarif+json; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="malaria_task_%d.sarif.json"`, tid))
	w.WriteHeader(200)
	_ = json.NewEncoder(w).Encode(sarif)
}

func sarifScoreForSeverity(sev string) string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return "9.5"
	case "high":
		return "7.8"
	case "medium":
		return "5.5"
	default:
		return "2.5"
	}
}

func extractLocationFromEvidence(ev string) string {
	if idx := strings.Index(ev, "file="); idx >= 0 {
		rest := ev[idx+5:]
		if sp := strings.IndexAny(rest, " \t\n|"); sp > 0 {
			return rest[:sp]
		}
		return rest
	}
	if idx := strings.Index(ev, "http"); idx >= 0 {
		rest := ev[idx:]
		if sp := strings.IndexAny(rest, " \t\n|)\"'"); sp > 0 {
			return rest[:sp]
		}
		return rest
	}
	return "target://assessment"
}

// GET /api/enterprise/tasks/{id}/export/sbom?source_path=...
func (s *Server) enterpriseExportTaskSBOM(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "report:read") {
		return
	}
	tid := parsePathTaskID(r)
	if tid <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	sourcePath := strings.TrimSpace(r.URL.Query().Get("source_path"))
	if sourcePath != "" {
		confined, cerr := confineEnterprisePath(sourcePath)
		if cerr != nil {
			writeErr(w, 403, cerr.Error())
			return
		}
		sourcePath = confined
	}
	findings, _, err := s.m.pg.ListFindingsPage(db.FindingFilter{TaskID: strconv.FormatInt(tid, 10)}, 1, 500)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	components := []map[string]any{}
	if sourcePath != "" {
		if fi, serr := os.Stat(sourcePath); serr == nil && fi.IsDir() {
			var manifests []string
			_ = filepath.WalkDir(sourcePath, func(p string, d fs.DirEntry, werr error) error {
				if werr != nil {
					return nil
				}
				if d.IsDir() && p != sourcePath && quickscan.IsExcludedSASTDir(d.Name()) {
					return filepath.SkipDir
				}
				if !d.IsDir() {
					if rel, rerr := filepath.Rel(sourcePath, p); rerr == nil && quickscan.IsBuildManifest(rel) {
						manifests = append(manifests, rel)
					}
				}
				return nil
			})
			deps, _ := quickscan.AuditProjectDependencies(sourcePath, manifests)
			for _, dep := range deps {
				components = append(components, map[string]any{
					"type":    "library",
					"bom-ref": fmt.Sprintf("pkg:%s/%s@%s", dep.Ecosystem, dep.Name, dep.Version),
					"name":    dep.Name,
					"version": dep.Version,
					"purl":    fmt.Sprintf("pkg:%s/%s@%s", dep.Ecosystem, dep.Name, dep.Version),
					"properties": []map[string]string{
						{"name": "malaria:manifest", "value": dep.Manifest},
					},
				})
			}
		}
	}

	vulns := []map[string]any{}
	for _, f := range findings {
		if f.Status == db.FindingFalsePositive || f.Status == db.FindingIgnored {
			continue
		}
		vulns = append(vulns, map[string]any{
			"id":          fmt.Sprintf("MALARIA-TASK-%d-F%d", tid, f.ID),
			"description": f.Summary,
			"ratings": []map[string]any{{
				"severity": strings.ToLower(f.Severity),
				"method":   "other",
			}},
			"properties": []map[string]string{
				{"name": "malaria:vulnclass", "value": f.VulnClass},
				{"name": "malaria:status", "value": f.Status},
			},
		})
	}

	bom := map[string]any{
		"bomFormat":    "CycloneDX",
		"specVersion":  "1.5",
		"serialNumber": fmt.Sprintf("urn:uuid:malaria-task-%d-%d", tid, time.Now().UTC().Unix()),
		"version":      1,
		"metadata": map[string]any{
			"timestamp": time.Now().UTC().Format(time.RFC3339),
			"tools": []map[string]any{{
				"vendor":  "Project Malaria",
				"name":    "ARTEX Security Platform",
				"version": "2.0.0",
			}},
			"component": map[string]any{
				"type": "application",
				"name": fmt.Sprintf("assessment-task-%d", tid),
			},
		},
		"components":      components,
		"vulnerabilities": vulns,
	}

	w.Header().Set("Content-Type", "application/vnd.cyclonedx+json; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="malaria_task_%d.cdx.json"`, tid))
	w.WriteHeader(200)
	_ = json.NewEncoder(w).Encode(bom)
}

// GET /api/enterprise/framework-packs
func (s *Server) enterpriseListFrameworkPacks(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "report:read") {
		return
	}
	packs, err := s.m.pg.ListFrameworkPacks()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if len(packs) == 0 {
		s.seedBuiltinFrameworkPacks()
		packs, _ = s.m.pg.ListFrameworkPacks()
	}
	writeJSON(w, 200, map[string]any{"packs": packs, "total": len(packs)})
}

func (s *Server) seedBuiltinFrameworkPacks() {
	builtins := []db.CustomFrameworkPack{
		{
			PackID:       "th-ncsa-gov-baseline-v1",
			Name:         "Thai NCSA Cybersecurity Baseline (สกมช.)",
			Version:      "1.0",
			Jurisdiction: "TH-GOV",
			Description:  "พระราชบัญญัติการรักษาความมั่นคงปลอดภัยไซเบอร์ & มาตรฐานพื้นฐาน สกมช. สำหรับหน่วยงานภาครัฐและ CII",
			BuiltIn:      true,
			Controls: []db.FrameworkControl{
				{ControlID: "NCSA-AC-01", Title: "Access Control & Authentication Hygiene", Description: "Enforce strong auth, session flags, and least privilege.", CWEs: []string{"CWE-287", "CWE-639", "CWE-384"}, SeverityMin: "medium"},
				{ControlID: "NCSA-INP-02", Title: "Injection & Input Validation Protection", Description: "Prevent SQLi, Command Injection, XSS, SSTI, SSRF.", CWEs: []string{"CWE-89", "CWE-78", "CWE-79", "CWE-918", "CWE-1336"}, SeverityMin: "high"},
				{ControlID: "NCSA-SC-03", Title: "AI/Model & Software Supply-Chain Integrity", Description: "Verify SBOM, dependencies, MCP configs, and model artifacts.", CWEs: []string{"CWE-502", "CWE-798", "CWE-1395"}, SeverityMin: "medium"},
			},
		},
		{
			PackID:       "iso-27001-2022-annex-a",
			Name:         "ISO/IEC 27001:2022 Annex A Security Controls",
			Version:      "2022",
			Jurisdiction: "INTL",
			Description:  "Application security, secure coding, cryptography, and vulnerability management controls.",
			BuiltIn:      true,
			Controls: []db.FrameworkControl{
				{ControlID: "A.8.24", Title: "Use of Cryptography", Description: "Enforce TLS 1.2+, HSTS, strong ciphers, and protected private keys.", CWEs: []string{"CWE-319", "CWE-295", "CWE-321"}, SeverityMin: "medium"},
				{ControlID: "A.8.28", Title: "Secure Coding", Description: "Prevent injection, deserialization, and unsafe binary builds.", CWEs: []string{"CWE-89", "CWE-78", "CWE-502", "CWE-120"}, SeverityMin: "medium"},
			},
		},
		{
			PackID:       "owasp-asvs-4.0",
			Name:         "OWASP ASVS v4.0 + LLM Top 10",
			Version:      "4.0.3",
			Jurisdiction: "INTL",
			Description:  "Web, API, and AI/Agent application verification standard.",
			BuiltIn:      true,
			Controls: []db.FrameworkControl{
				{ControlID: "ASVS-V5", Title: "Validation, Sanitization & Encoding", Description: "All untrusted input validated before sinks.", CWEs: []string{"CWE-89", "CWE-79", "CWE-22"}, SeverityMin: "medium"},
				{ControlID: "LLM01-LLM05", Title: "Prompt Injection & Supply-Chain Safety", Description: "Detect malicious GGUF/Pickle models and poisoned MCP/Agent rules.", CWEs: []string{"CWE-77", "CWE-502", "CWE-1336"}, SeverityMin: "high"},
			},
		},
	}
	for _, p := range builtins {
		raw, _ := json.Marshal(p)
		if env, _, err := SignDSSE("application/vnd.malaria.framework-pack+json", raw); err == nil {
			var envMap map[string]any
			b, _ := json.Marshal(env)
			_ = json.Unmarshal(b, &envMap)
			p.DSSEEnvelope = envMap
			if len(env.Signatures) > 0 {
				p.SignedBy = env.Signatures[0].KeyID
			}
		}
		_, _ = s.m.pg.UpsertFrameworkPack(p)
	}
}

// POST /api/enterprise/framework-packs
func (s *Server) enterpriseSaveFrameworkPack(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "config:write") {
		return
	}
	var req db.CustomFrameworkPack
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	req.PackID = strings.TrimSpace(req.PackID)
	req.Name = strings.TrimSpace(req.Name)
	if req.PackID == "" || req.Name == "" {
		writeErr(w, 400, "pack_id and name are required")
		return
	}
	if req.Version == "" {
		req.Version = "1.0"
	}
	if req.Jurisdiction == "" {
		req.Jurisdiction = "CUSTOM"
	}
	req.BuiltIn = false

	raw, _ := json.Marshal(req)
	env, pubHex, err := SignDSSE("application/vnd.malaria.framework-pack+json", raw)
	if err != nil {
		writeErr(w, 500, "failed to sign framework pack: "+err.Error())
		return
	}
	var envMap map[string]any
	eb, _ := json.Marshal(env)
	_ = json.Unmarshal(eb, &envMap)
	req.DSSEEnvelope = envMap
	if len(env.Signatures) > 0 {
		req.SignedBy = env.Signatures[0].KeyID
	}

	saved, err := s.m.pg.UpsertFrameworkPack(req)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	_, _ = s.m.pg.AppendLedgerEntry("operator", "user", "governance", "framework_pack.save", "success", r.RemoteAddr,
		fmt.Sprintf("Saved & DSSE-signed compliance framework pack %s (%d controls)", saved.PackID, len(saved.Controls)),
		map[string]any{"pack_id": saved.PackID, "signed_by": saved.SignedBy})

	writeJSON(w, 200, map[string]any{
		"ok":         true,
		"pack":       saved,
		"pubkey_hex": pubHex,
	})
}

// --- Direct Endpoints for Pillars 1, 2, 3 & 6 ---

// POST /api/enterprise/tasks/{id}/code-index
func (s *Server) enterpriseRunCodeIndex(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "task:write") {
		return
	}
	tid := parsePathTaskID(r)
	if tid <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	var req struct {
		SourcePath      string `json:"source_path"`
		CallersOf       string `json:"callers_of"`
		CalleesOf       string `json:"callees_of"`
		SinkFilter      string `json:"sink_filter"`
		PersistFindings bool   `json:"persist_findings"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	src, cerr := confineEnterprisePath(req.SourcePath)
	if cerr != nil {
		writeErr(w, 403, cerr.Error())
		return
	}
	idx := quickscan.BuildCodeIndex(src, nil)
	persisted := 0
	if req.PersistFindings && idx != nil {
		persisted = s.persistCandidateFindings(tid, idx.ToCandidateFindings(), "code-index-taint")
	}
	resp := map[string]any{
		"ok":                true,
		"files_indexed":     idx.FilesIndexed,
		"symbols_count":     len(idx.Symbols),
		"routes_count":      len(idx.Routes),
		"routes":            idx.Routes,
		"traces":            idx.Traces,
		"variants":          idx.FindVariants(req.SinkFilter, 40),
		"findings_recorded": persisted,
	}
	if req.CallersOf != "" {
		resp["callers_of"] = idx.CallersOf(req.CallersOf)
	}
	if req.CalleesOf != "" {
		resp["callees_of"] = idx.CalleesOf(req.CalleesOf)
	}
	_, _ = s.m.pg.AppendLedgerEntry("operator", "user", "sast", "code_index.run", "success", r.RemoteAddr,
		fmt.Sprintf("Code-Index & variant hunt on %s (files=%d traces=%d variants=%d)", src, idx.FilesIndexed, len(idx.Traces), len(idx.Variants)),
		map[string]any{"task_id": tid, "files": idx.FilesIndexed, "traces": len(idx.Traces)})
	writeJSON(w, 200, resp)
}

// POST /api/enterprise/tasks/{id}/modelscan
func (s *Server) enterpriseRunModelScan(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "task:write") {
		return
	}
	tid := parsePathTaskID(r)
	if tid <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	var req struct {
		TargetPath      string `json:"target_path"`
		PersistFindings bool   `json:"persist_findings"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	target, cerr := confineEnterprisePath(req.TargetPath)
	if cerr != nil {
		writeErr(w, 403, cerr.Error())
		return
	}
	rep := quickscan.ScanAIModelAndAgentSupplyChain(target)
	persisted := 0
	if req.PersistFindings {
		persisted = s.persistCandidateFindings(tid, rep.Findings, "ai-modelscan")
	}
	_, _ = s.m.pg.AppendLedgerEntry("operator", "user", "supply-chain", "modelscan.run", "success", r.RemoteAddr,
		fmt.Sprintf("AI Model & MCP Scan on %s (models=%d agents=%d findings=%d)", target, rep.ModelFiles, rep.AgentConfigs, len(rep.Findings)),
		map[string]any{"task_id": tid, "models": rep.ModelFiles, "agents": rep.AgentConfigs, "findings": len(rep.Findings)})
	writeJSON(w, 200, map[string]any{
		"ok":                true,
		"report":            rep,
		"findings_recorded": persisted,
	})
}

// POST /api/enterprise/tasks/{id}/binary-audit
func (s *Server) enterpriseRunBinaryAudit(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "task:write") {
		return
	}
	tid := parsePathTaskID(r)
	if tid <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	var req struct {
		TargetPath      string `json:"target_path"`
		PersistFindings bool   `json:"persist_findings"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	target, cerr := confineEnterprisePath(req.TargetPath)
	if cerr != nil {
		writeErr(w, 403, cerr.Error())
		return
	}
	rep := quickscan.AuditBinaryOrFirmware(target)
	persisted := 0
	if req.PersistFindings {
		persisted = s.persistCandidateFindings(tid, rep.Findings, "binary-hardening-audit")
	}
	_, _ = s.m.pg.AppendLedgerEntry("operator", "user", "binary-audit", "binary_audit.run", "success", r.RemoteAddr,
		fmt.Sprintf("Binary & Firmware hardening audit on %s (binaries=%d findings=%d)", target, len(rep.Binaries), len(rep.Findings)),
		map[string]any{"task_id": tid, "binaries": len(rep.Binaries), "findings": len(rep.Findings)})
	writeJSON(w, 200, map[string]any{
		"ok":                true,
		"report":            rep,
		"findings_recorded": persisted,
	})
}

func (s *Server) persistCandidateFindings(tid int64, cands []quickscan.CandidateFinding, tier string) int {
	recorded := 0
	for _, raw := range cands {
		cf, err := quickscan.ValidateAndNormalizeFinding(raw)
		if err != nil {
			continue
		}
		var nodeID int64
		if t, ok := s.m.Task(strconv.FormatInt(tid, 10)); ok && t != nil && t.Store != nil {
			nodeID, _ = t.Store.AddNode(db.KindFinding, map[string]any{
				"vulnclass":       cf.VulnClass,
				"name":            cf.Name,
				"severity":        cf.Severity,
				"summary":         cf.Summary,
				"evidence":        cf.Evidence,
				"cwe":             cf.CWE,
				"owasp":           cf.OWASP,
				"iso27001":        cf.ISO27001,
				"nist":            cf.NIST,
				"ncsa_control":    cf.NCSAControl,
				"poe_level":       cf.POELevel,
				"confidence":      cf.Confidence,
				"evidence_sha256": cf.EvidenceSHA256,
				"source_tool":     cf.SourceTool,
				"execution_tier":  tier,
			}, 0, "confirmed", tier, nil)
		}
		if _, aerr := s.m.pg.AddFinding(tid, nodeID, cf.VulnClass, cf.Name, cf.Severity, cf.Summary, cf.Evidence, cf.SourceTool, nil); aerr == nil {
			recorded++
		}
	}
	if recorded > 0 {
		_, _ = s.m.pg.CorrelateTaskFindings(tid)
	}
	return recorded
}

// --- Pillar 6: Safe Sandbox Fix Verification Runner ---

var (
	reRedactOutputSecrets = regexp.MustCompile(`(?is)(?:-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----|Bearer\s+[A-Za-z0-9._-]{16,}|sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{30,}|AKIA[0-9A-Z]{16}|(?:password|secret|token|api_key)\s*[:=]\s*["']?[^\s"']{6,}|[0-9a-f]{64,128})`)
)

// POST /api/enterprise/tasks/{id}/verify-fix
// Copies confined source_path into an isolated temp sandbox (never mutating the original workspace),
// optionally applies patch_diff, and runs ONLY a strictly validated test subcommand (no python3 -c/eval).
func (s *Server) enterpriseVerifyFixInSandbox(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "sandbox:exec") {
		return
	}
	tid := parsePathTaskID(r)
	if tid <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	var req struct {
		SourcePath  string   `json:"source_path"`
		PatchDiff   string   `json:"patch_diff"`
		TestCommand []string `json:"test_command"` // e.g. ["go", "test", "./..."]
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	src, cerr := confineEnterprisePath(req.SourcePath)
	if cerr != nil {
		writeErr(w, 403, cerr.Error())
		return
	}
	info, err := os.Stat(src)
	if err != nil || !info.IsDir() {
		writeErr(w, 400, "source_path must be an existing readable directory")
		return
	}

	sandboxDir, err := os.MkdirTemp("", "malaria-fixverify-*")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer func() { _ = os.RemoveAll(sandboxDir) }()

	if err := copyWorkspaceBounded(src, sandboxDir, 2000, 128*1024*1024); err != nil {
		writeErr(w, 400, "failed to stage isolated sandbox copy: "+err.Error())
		return
	}

	beforeIdx := quickscan.BuildCodeIndex(sandboxDir, nil)
	beforeTraces := 0
	if beforeIdx != nil {
		beforeTraces = len(beforeIdx.Traces)
	}

	patchApplied := false
	patchMsg := "no patch_diff supplied (baseline verification only)"
	if strings.TrimSpace(req.PatchDiff) != "" {
		patchFile := filepath.Join(sandboxDir, ".malaria_candidate.patch")
		if werr := os.WriteFile(patchFile, []byte(req.PatchDiff), 0o600); werr != nil {
			writeErr(w, 500, werr.Error())
			return
		}
		defer func() { _ = os.Remove(patchFile) }()

		pctx, pcancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer pcancel()
		var pcmd *exec.Cmd
		if gitBin, gerr := exec.LookPath("git"); gerr == nil {
			pcmd = exec.CommandContext(pctx, gitBin, "apply", "--whitespace=nowarn", patchFile)
		} else if patchBin, perr := exec.LookPath("patch"); perr == nil {
			pcmd = exec.CommandContext(pctx, patchBin, "-p1", "-i", patchFile)
		} else {
			writeErr(w, 500, "neither git nor patch is available to apply candidate diff")
			return
		}
		pcmd.Dir = sandboxDir
		out, perr := pcmd.CombinedOutput()
		if perr != nil {
			writeJSON(w, 200, map[string]any{
				"ok":            false,
				"patch_applied": false,
				"patch_output":  redactFixOutput(string(out)),
				"verdict":       "patch_failed",
				"sandbox_only":  true,
			})
			return
		}
		patchApplied = true
		patchMsg = "candidate patch applied cleanly inside isolated sandbox"
	}

	afterIdx := quickscan.BuildCodeIndex(sandboxDir, nil)
	afterTraces := 0
	if afterIdx != nil {
		afterTraces = len(afterIdx.Traces)
	}

	testPassed := true
	testRan := false
	testOutput := ""
	testExit := 0
	if len(req.TestCommand) > 0 {
		binName, safeArgs, verr := validateSafeVerifyCommand(req.TestCommand)
		if verr != nil {
			writeErr(w, 400, verr.Error())
			return
		}
		tctx, tcancel := context.WithTimeout(r.Context(), 60*time.Second)
		defer tcancel()
		tcmd := exec.CommandContext(tctx, binName, safeArgs...)
		tcmd.Dir = sandboxDir
		// Scrubbed minimal environment so container secrets/DB creds cannot leak into tests.
		tcmd.Env = []string{
			"PATH=" + os.Getenv("PATH"),
			"HOME=" + sandboxDir,
			"TMPDIR=" + sandboxDir,
			"CI=true",
		}
		out, terr := tcmd.CombinedOutput()
		testRan = true
		testOutput = redactFixOutput(string(out))
		if len(testOutput) > 8000 {
			testOutput = testOutput[:8000] + "\n...[truncated]"
		}
		if terr != nil {
			testPassed = false
			testExit = 1
			var ee *exec.ExitError
			if errors.As(terr, &ee) {
				testExit = ee.ExitCode()
			}
		}
	}

	verdict := "verified"
	if !testPassed {
		verdict = "tests_failed"
	} else if patchApplied && afterTraces > beforeTraces {
		verdict = "regression_detected"
	}

	_, _ = s.m.pg.AppendLedgerEntry("operator", "user", "verification", "fix_verify.sandbox", verdict, r.RemoteAddr,
		fmt.Sprintf("Sandbox fix verification on %s: verdict=%s traces=%d->%d test_ran=%v test_passed=%v", src, verdict, beforeTraces, afterTraces, testRan, testPassed),
		map[string]any{"task_id": tid, "patch_applied": patchApplied, "before_traces": beforeTraces, "after_traces": afterTraces, "test_passed": testPassed})

	writeJSON(w, 200, map[string]any{
		"ok":            testPassed,
		"verdict":       verdict,
		"sandbox_only":  true,
		"patch_applied": patchApplied,
		"patch_message": patchMsg,
		"before_traces": beforeTraces,
		"after_traces":  afterTraces,
		"test_ran":      testRan,
		"test_passed":   testPassed,
		"test_exit":     testExit,
		"test_output":   testOutput,
	})
}

func redactFixOutput(s string) string {
	return reRedactOutputSecrets.ReplaceAllString(s, "[REDACTED]")
}

func copyWorkspaceBounded(srcRoot, dstRoot string, maxFiles int, maxBytes int64) error {
	var filesCopied int
	var bytesCopied int64
	return filepath.WalkDir(srcRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, rerr := filepath.Rel(srcRoot, p)
		if rerr != nil {
			return nil
		}
		if rel == "." {
			return nil
		}
		if d.IsDir() {
			name := strings.ToLower(d.Name())
			if name == ".git" || name == "node_modules" || name == "vendor" || name == ".venv" || name == "dist" || name == "build" {
				return filepath.SkipDir
			}
			return os.MkdirAll(filepath.Join(dstRoot, rel), 0o700)
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		filesCopied++
		if filesCopied > maxFiles {
			return filepath.SkipAll
		}
		info, serr := d.Info()
		if serr != nil || info.Size() > 10*1024*1024 {
			return nil
		}
		bytesCopied += info.Size()
		if bytesCopied > maxBytes {
			return filepath.SkipAll
		}
		data, rferr := os.ReadFile(p)
		if rferr != nil {
			return nil
		}
		return os.WriteFile(filepath.Join(dstRoot, rel), data, 0o600)
	})
}
