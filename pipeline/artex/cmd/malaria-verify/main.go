package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/quickscan"
)

// malaria-verify is a standalone offline verification & local CI security CLI for Project Malaria:
//   malaria-verify ledger <audit_ledger.ndjson>
//   malaria-verify dsse   [--pubkey <64-hex>] <attestation.json>
//   malaria-verify anchor <receipt.json>
//   malaria-verify scan   [--fail-on critical|high|medium|low|none] <dir-or-file>
func main() {
	if len(os.Args) < 3 {
		usage()
		os.Exit(2)
	}
	sub := strings.ToLower(strings.TrimSpace(os.Args[1]))
	switch sub {
	case "ledger":
		verifyLedgerFile(os.Args[2])
	case "dsse":
		fs := flag.NewFlagSet("dsse", flag.ExitOnError)
		pubFlag := fs.String("pubkey", "", "Ed25519 public key hex (optional if embedded in bundle)")
		_ = fs.Parse(os.Args[2:])
		if fs.NArg() < 1 {
			usage()
			os.Exit(2)
		}
		verifyDSSEFile(fs.Arg(0), *pubFlag)
	case "anchor":
		verifyAnchorFile(os.Args[2])
	case "scan":
		fs := flag.NewFlagSet("scan", flag.ExitOnError)
		failOn := fs.String("fail-on", "high", "Fail with exit code 1 on findings >= severity (critical|high|medium|low|none)")
		_ = fs.Parse(os.Args[2:])
		if fs.NArg() < 1 {
			usage()
			os.Exit(2)
		}
		runLocalScan(fs.Arg(0), *failOn)
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `Project Malaria Offline Verifier & Local Security Scanner CLI (malaria-verify)
Usage:
  malaria-verify ledger <audit_ledger.ndjson>
  malaria-verify dsse   [--pubkey <hex>] <dsse_bundle.json>
  malaria-verify anchor <anchor_receipt.json>
  malaria-verify scan   [--fail-on critical|high|medium|low|none] <target-dir>`)
}

func sevRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func runLocalScan(target, failOn string) {
	idx := quickscan.BuildCodeIndex(target, nil)
	ms := quickscan.ScanAIModelAndAgentSupplyChain(target)
	ba := quickscan.AuditBinaryOrFirmware(target)

	var all []quickscan.CandidateFinding
	if idx != nil {
		all = append(all, idx.ToCandidateFindings()...)
	}
	all = append(all, ms.Findings...)
	all = append(all, ba.Findings...)

	threshold := sevRank(failOn)
	blocking := 0
	for _, f := range all {
		if threshold > 0 && sevRank(f.Severity) >= threshold {
			blocking++
		}
		fmt.Printf("[%s] %s (%s)\n", strings.ToUpper(f.Severity), f.Name, f.FilePath)
	}
	fmt.Printf("SUMMARY: files_indexed=%d model_files=%d agent_configs=%d binaries=%d total_findings=%d blocking(>=%s)=%d\n",
		idx.FilesIndexed, ms.ModelFiles, ms.AgentConfigs, len(ba.Binaries), len(all), failOn, blocking)
	if blocking > 0 {
		os.Exit(1)
	}
}

func verifyLedgerFile(path string) {
	f, err := os.Open(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: cannot open %s: %v\n", path, err)
		os.Exit(1)
	}
	defer f.Close()

	var entries []db.LedgerEntry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if strings.Contains(line, `"malaria_ledger_proof"`) {
			continue
		}
		var e db.LedgerEntry
		if err := json.Unmarshal([]byte(line), &e); err == nil && e.SeqNo > 0 {
			entries = append(entries, e)
		}
	}
	if len(entries) == 0 {
		fmt.Fprintln(os.Stderr, "FAIL: no chained ledger entries found in NDJSON")
		os.Exit(1)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].SeqNo < entries[j].SeqNo })

	for i, e := range entries {
		expected := db.ComputeLedgerEntryHash(e.SeqNo, e.PrevHash, e.Actor, e.ActorType, e.Category, e.Action, e.Result, e.IP, e.Message, e.PayloadSHA256)
		if expected != e.EntryHash {
			fmt.Fprintf(os.Stderr, "FAIL: hash mismatch at seq=%d (tampered entry)\n", e.SeqNo)
			os.Exit(1)
		}
		if i > 0 {
			prev := entries[i-1]
			if e.SeqNo != prev.SeqNo+1 || e.PrevHash != prev.EntryHash {
				fmt.Fprintf(os.Stderr, "FAIL: broken chain link between seq=%d and seq=%d\n", prev.SeqNo, e.SeqNo)
				os.Exit(1)
			}
		}
	}
	last := entries[len(entries)-1]
	fmt.Printf("PASS: verified %d chained ledger entries (seq %d..%d, head=%s)\n", len(entries), entries[0].SeqNo, last.SeqNo, last.EntryHash)
}

func verifyDSSEFile(path, pubHex string) {
	raw, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: cannot read %s: %v\n", path, err)
		os.Exit(1)
	}
	var wrapper struct {
		PubKeyHex string `json:"pubkey_hex"`
		Envelope  struct {
			PayloadType string `json:"payloadType"`
			Payload     string `json:"payload"`
			Signatures  []struct {
				KeyID string `json:"keyid"`
				Sig   string `json:"sig"`
			} `json:"signatures"`
		} `json:"envelope"`
		PayloadType string `json:"payloadType"`
		Payload     string `json:"payload"`
		Signatures  []struct {
			KeyID string `json:"keyid"`
			Sig   string `json:"sig"`
		} `json:"signatures"`
	}
	if err := json.Unmarshal(raw, &wrapper); err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: invalid JSON: %v\n", err)
		os.Exit(1)
	}
	pType := wrapper.Envelope.PayloadType
	pB64 := wrapper.Envelope.Payload
	sigs := wrapper.Envelope.Signatures
	if pType == "" {
		pType = wrapper.PayloadType
		pB64 = wrapper.Payload
		sigs = wrapper.Signatures
	}
	if strings.TrimSpace(pubHex) == "" {
		pubHex = wrapper.PubKeyHex
	}
	pubBytes, err := hex.DecodeString(strings.TrimSpace(pubHex))
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		fmt.Fprintln(os.Stderr, "FAIL: missing or invalid Ed25519 public key (pass --pubkey <64-hex>)")
		os.Exit(1)
	}
	payload, err := base64.StdEncoding.DecodeString(strings.TrimSpace(pB64))
	if err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: invalid base64 payload: %v\n", err)
		os.Exit(1)
	}
	var pae bytes.Buffer
	fmt.Fprintf(&pae, "DSSEv1 %d %s %d ", len(pType), pType, len(payload))
	pae.Write(payload)

	for _, s := range sigs {
		sb, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s.Sig))
		if err == nil && len(sb) == ed25519.SignatureSize && ed25519.Verify(ed25519.PublicKey(pubBytes), pae.Bytes(), sb) {
			fmt.Printf("PASS: valid Ed25519 DSSE signature (keyid=%s, payloadType=%s, bytes=%d)\n", s.KeyID, pType, len(payload))
			return
		}
	}
	fmt.Fprintln(os.Stderr, "FAIL: Ed25519 DSSE signature verification failed")
	os.Exit(1)
}

func verifyAnchorFile(path string) {
	raw, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: cannot read %s: %v\n", path, err)
		os.Exit(1)
	}
	var wrapper struct {
		Receipt db.AuditAnchorReceipt `json:"receipt"`
		db.AuditAnchorReceipt
	}
	if err := json.Unmarshal(raw, &wrapper); err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: invalid JSON: %v\n", err)
		os.Exit(1)
	}
	rec := wrapper.Receipt
	if rec.HeadHash == "" {
		rec = wrapper.AuditAnchorReceipt
	}
	expectedImprint := sha256.Sum256([]byte(fmt.Sprintf("malaria.audit.anchor.v1\nseq=%d\nhead=%s\n", rec.HeadSeq, rec.HeadHash)))
	if hex.EncodeToString(expectedImprint[:]) != rec.ImprintHex {
		fmt.Fprintln(os.Stderr, "FAIL: anchor imprint_hex does not match head_seq/head_hash")
		os.Exit(1)
	}
	pub, err := hex.DecodeString(strings.TrimSpace(rec.PubKeyHex))
	sig, serr := base64.StdEncoding.DecodeString(strings.TrimSpace(rec.Signature))
	if err != nil || serr != nil || len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		fmt.Fprintln(os.Stderr, "FAIL: malformed pubkey_hex or signature")
		os.Exit(1)
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), expectedImprint[:], sig) {
		fmt.Fprintln(os.Stderr, "FAIL: Ed25519 anchor receipt signature invalid")
		os.Exit(1)
	}
	fmt.Printf("PASS: valid anchor receipt (mode=%s, head_seq=%d, imprint=%s, has_rfc3161_tsr=%v)\n",
		rec.AnchorMode, rec.HeadSeq, rec.ImprintHex, rec.TSRBase64 != "")
}
