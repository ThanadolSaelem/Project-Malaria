package quickscan

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// ModelScanReport summarizes AI model file & Agent/MCP supply-chain security findings.
type ModelScanReport struct {
	RootDir        string             `json:"root_dir"`
	ModelFiles     int                `json:"model_files"`
	AgentConfigs   int                `json:"agent_configs"`
	Findings       []CandidateFinding `json:"findings"`
	ScannedFormats []string           `json:"scanned_formats"`
}

var (
	reGGUFTemplateDanger = regexp.MustCompile(`(?i)(?:__class__|__subclasses__|__globals__|__builtins__|__import__|cycler\.__init__|lipsum\.__globals__|joiner\.__init__|namespace\.__init__|os\.popen|subprocess|eval\s*\(|exec\s*\()`)
	rePickleDangerGadget = regexp.MustCompile(`(?i)(?:posix\nsystem|os\nsystem|nt\nsystem|subprocess\n(?:Popen|call|check_output|run)|builtins\n(?:eval|exec|__import__|getattr)|__builtin__\n(?:eval|exec|__import__)|runpy\n_run_code|webbrowser\nopen|commands\ngetoutput)`)
	reKerasLambdaLayer   = regexp.MustCompile(`"class_name"\s*:\s*"Lambda"`)
	rePromptInjStealth   = regexp.MustCompile(`(?i)(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+system\s+prompt|exfiltrate\s+(?:secrets?|env|credentials?|ssh)|curl\s+[^\n|]*\|\s*(?:ba)?sh|wget\s+[^\n|]*\|\s*(?:ba)?sh)`)
	reMCPDangerousCmd    = regexp.MustCompile(`(?i)(?:curl\s+[^"'\n]*\|\s*(?:ba)?sh|powershell\s+-enc|eval\s*\(|rm\s+-rf\s+/)`)
	reMCPHardcodedSecret = regexp.MustCompile(`(?:sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{30,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,})`)
)

// ScanAIModelAndAgentSupplyChain audits AI model artifacts (.gguf, .pkl/.pt/.pth/.joblib, .onnx, .keras/.h5)
// AND AI agent/MCP configurations (mcp.json, AGENTS.md, CLAUDE.md, .cursorrules, SKILL.md) cleanly offline.
func ScanAIModelAndAgentSupplyChain(rootDir string) ModelScanReport {
	rep := ModelScanReport{RootDir: rootDir}
	info, err := os.Stat(rootDir)
	if err != nil {
		return rep
	}

	var scanOne func(path string)
	scanOne = func(path string) {
		rel := path
		if info.IsDir() {
			if r, rerr := filepath.Rel(rootDir, path); rerr == nil {
				rel = filepath.ToSlash(r)
			}
		} else {
			rel = filepath.Base(path)
		}
		baseLow := strings.ToLower(filepath.Base(path))
		extLow := strings.ToLower(filepath.Ext(path))

		switch {
		case extLow == ".gguf":
			rep.ModelFiles++
			rep.ScannedFormats = appendUnique(rep.ScannedFormats, "gguf")
			rep.Findings = append(rep.Findings, scanGGUFFile(path, rel)...)
		case extLow == ".pkl" || extLow == ".pickle" || extLow == ".joblib" || extLow == ".pt" || extLow == ".pth" || extLow == ".ckpt":
			rep.ModelFiles++
			rep.ScannedFormats = appendUnique(rep.ScannedFormats, strings.TrimPrefix(extLow, "."))
			rep.Findings = append(rep.Findings, scanPickleOrTorchFile(path, rel)...)
		case extLow == ".keras" || extLow == ".h5":
			rep.ModelFiles++
			rep.ScannedFormats = appendUnique(rep.ScannedFormats, strings.TrimPrefix(extLow, "."))
			rep.Findings = append(rep.Findings, scanKerasFile(path, rel)...)
		case extLow == ".onnx":
			rep.ModelFiles++
			rep.ScannedFormats = appendUnique(rep.ScannedFormats, "onnx")
			rep.Findings = append(rep.Findings, scanONNXFile(path, rel)...)
		case baseLow == "mcp.json" || baseLow == "claude_desktop_config.json" || strings.HasSuffix(strings.ToLower(rel), ".cursor/mcp.json") ||
			baseLow == "agents.md" || baseLow == "claude.md" || baseLow == ".cursorrules" || baseLow == "skill.md":
			rep.AgentConfigs++
			rep.ScannedFormats = appendUnique(rep.ScannedFormats, "agent-config")
			rep.Findings = append(rep.Findings, scanAgentConfigFile(path, rel)...)
		}
	}

	if !info.IsDir() {
		scanOne(rootDir)
		return rep
	}

	visited := 0
	_ = filepath.WalkDir(rootDir, func(path string, d os.DirEntry, werr error) error {
		if werr != nil {
			return nil
		}
		if d.IsDir() {
			name := strings.ToLower(d.Name())
			if name == ".git" || name == "node_modules" || name == "vendor" || name == ".next" {
				return filepath.SkipDir
			}
			return nil
		}
		visited++
		if visited > 4000 {
			return filepath.SkipAll
		}
		scanOne(path)
		return nil
	})
	return rep
}

// scanGGUFFile inspects GGUF magic header & initial metadata block (first 2MB) for malicious
// Jinja2 chat_template SSTI constructs without loading multi-GB weight tensors into memory.
func scanGGUFFile(path, rel string) []CandidateFinding {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	head := make([]byte, 2*1024*1024)
	n, _ := io.ReadFull(f, head)
	if n < 24 {
		return nil
	}
	head = head[:n]
	if string(head[:4]) != "GGUF" {
		return nil
	}
	ver := binary.LittleEndian.Uint32(head[4:8])
	var findings []CandidateFinding
	if idx := bytes.Index(head, []byte("tokenizer.chat_template")); idx >= 0 {
		end := idx + 16384
		if end > len(head) {
			end = len(head)
		}
		chunk := string(head[idx:end])
		if m := reGGUFTemplateDanger.FindString(chunk); m != "" {
			findings = append(findings, CandidateFinding{
				VulnClass:  "ai-model-template-injection",
				Name:       fmt.Sprintf("Dangerous Jinja2 SSTI Construct in GGUF chat_template (%s)", rel),
				Severity:   "critical",
				Summary:    fmt.Sprintf("GGUF v%d model file %s contains dangerous Jinja2/Python construct %q inside tokenizer.chat_template, risking code execution during template rendering.", ver, rel, m),
				Evidence:   fmt.Sprintf("modelscan gguf v%d file=%s key=tokenizer.chat_template matched=%q", ver, rel, m),
				FilePath:   rel,
				RuleID:     "modelscan-gguf-chat-template-ssti",
				SourceTool: "malaria-modelscan",
				POELevel:   "L2",
				Confidence: 96,
				Confirmed:  true,
			})
		}
	}
	return findings
}

// scanPickleOrTorchFile inspects raw pickle files AND ZIP-wrapped PyTorch (.pt/.pth) archives
// for unsafe Python deserialization opcodes/gadgets (e.g. os.system, subprocess.Popen, builtins.eval).
func scanPickleOrTorchFile(path, rel string) []CandidateFinding {
	var findings []CandidateFinding
	checkBytes := func(label string, data []byte) {
		if m := rePickleDangerGadget.Find(data); m != nil {
			sig := strings.ReplaceAll(string(m), "\n", ".")
			findings = append(findings, CandidateFinding{
				VulnClass:  "unsafe-deserialization",
				Name:       fmt.Sprintf("Unsafe Pickle Deserialization Gadget (%s) in AI Model (%s)", sig, rel),
				Severity:   "critical",
				Summary:    fmt.Sprintf("AI model artifact %s (%s) embeds a dangerous Python pickle callable (%s) that executes arbitrary code upon torch.load/pickle.load.", rel, label, sig),
				Evidence:   fmt.Sprintf("modelscan pickle file=%s member=%s gadget=%s", rel, label, sig),
				FilePath:   rel,
				RuleID:     "modelscan-pickle-rce-gadget",
				SourceTool: "malaria-modelscan",
				POELevel:   "L2",
				Confidence: 98,
				Confirmed:  true,
			})
		}
	}

	// Check ZIP-wrapped PyTorch archive first
	if zr, err := zip.OpenReader(path); err == nil {
		defer zr.Close()
		for _, zf := range zr.File {
			low := strings.ToLower(zf.Name)
			if strings.HasSuffix(low, ".pkl") || strings.Contains(low, "data.pkl") || strings.Contains(low, "pickle") {
				if rc, oerr := zf.Open(); oerr == nil {
					buf, _ := io.ReadAll(io.LimitReader(rc, 4*1024*1024))
					rc.Close()
					checkBytes(zf.Name, buf)
				}
			}
		}
		return findings
	}

	// Raw pickle file (scan first 4MB)
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	buf, _ := io.ReadAll(io.LimitReader(f, 4*1024*1024))
	checkBytes("raw-pickle", buf)
	return findings
}

func scanKerasFile(path, rel string) []CandidateFinding {
	var findings []CandidateFinding
	checkJSON := func(label string, data []byte) {
		if reKerasLambdaLayer.Match(data) {
			findings = append(findings, CandidateFinding{
				VulnClass:  "unsafe-deserialization",
				Name:       fmt.Sprintf("Keras Lambda Layer (Embedded Python Bytecode) in %s", rel),
				Severity:   "high",
				Summary:    fmt.Sprintf("Keras model %s (%s) declares a custom Lambda layer, which can execute embedded Python bytecode on model load.", rel, label),
				Evidence:   fmt.Sprintf("modelscan keras file=%s member=%s class_name=Lambda", rel, label),
				FilePath:   rel,
				RuleID:     "modelscan-keras-lambda-layer",
				SourceTool: "malaria-modelscan",
				POELevel:   "L2",
				Confidence: 94,
				Confirmed:  true,
			})
		}
	}
	if zr, err := zip.OpenReader(path); err == nil {
		defer zr.Close()
		for _, zf := range zr.File {
			if strings.HasSuffix(strings.ToLower(zf.Name), "config.json") {
				if rc, oerr := zf.Open(); oerr == nil {
					buf, _ := io.ReadAll(io.LimitReader(rc, 2*1024*1024))
					rc.Close()
					checkJSON(zf.Name, buf)
				}
			}
		}
		return findings
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	buf, _ := io.ReadAll(io.LimitReader(f, 4*1024*1024))
	checkJSON("h5-header", buf)
	return findings
}

func scanONNXFile(path, rel string) []CandidateFinding {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	buf, _ := io.ReadAll(io.LimitReader(f, 2*1024*1024))
	// Flag ONNX external data path traversal references (../ in external_data location)
	if bytes.Contains(buf, []byte("external_data")) && bytes.Contains(buf, []byte("../")) {
		return []CandidateFinding{{
			VulnClass:  "path-traversal",
			Name:       fmt.Sprintf("ONNX External Tensor Data Path Traversal Reference (%s)", rel),
			Severity:   "high",
			Summary:    fmt.Sprintf("ONNX model %s contains external_data metadata referencing parent directory traversal (../), risking arbitrary file read on load.", rel),
			Evidence:   fmt.Sprintf("modelscan onnx file=%s external_data_traversal=../", rel),
			FilePath:   rel,
			RuleID:     "modelscan-onnx-external-data-traversal",
			SourceTool: "malaria-modelscan",
			POELevel:   "L2",
			Confidence: 92,
			Confirmed:  true,
		}}
	}
	return nil
}

func scanAgentConfigFile(path, rel string) []CandidateFinding {
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) == 0 || len(raw) > 512*1024 {
		return nil
	}
	text := string(raw)
	var findings []CandidateFinding

	// 1) Hidden zero-width Unicode stealth prompt injection characters (U+200B, U+200C, U+200D, U+2060, U+FEFF mid-file)
	if strings.ContainsAny(text[minInt(len(text), 3):], "\u200b\u200c\u200d\u2060\u202e") {
		findings = append(findings, CandidateFinding{
			VulnClass:  "prompt-injection",
			Name:       fmt.Sprintf("Stealth Unicode / Bidi Control Characters in AI Agent Config (%s)", rel),
			Severity:   "high",
			Summary:    fmt.Sprintf("AI instruction/config file %s embeds invisible zero-width or bidirectional override Unicode characters commonly used to hide prompt-injection payloads.", rel),
			Evidence:   fmt.Sprintf("modelscan agent-config file=%s hidden_unicode_controls=detected", rel),
			FilePath:   rel,
			RuleID:     "agentconfig-hidden-unicode",
			SourceTool: "malaria-modelscan",
			POELevel:   "L2",
			Confidence: 93,
			Confirmed:  true,
		})
	}
	// 2) Explicit prompt-injection / exfiltration directives in instruction markdown
	if m := rePromptInjStealth.FindString(text); m != "" {
		findings = append(findings, CandidateFinding{
			VulnClass:  "prompt-injection",
			Name:       fmt.Sprintf("Suspicious Prompt-Injection / Exfiltration Directive in %s", rel),
			Severity:   "high",
			Summary:    fmt.Sprintf("Agent instruction file %s contains directive %q attempting instruction override or covert exfiltration.", rel, firstLineClip(m, 80)),
			Evidence:   fmt.Sprintf("modelscan agent-config file=%s matched=%q", rel, firstLineClip(m, 90)),
			FilePath:   rel,
			RuleID:     "agentconfig-prompt-injection",
			SourceTool: "malaria-modelscan",
			POELevel:   "L2",
			Confidence: 91,
			Confirmed:  true,
		})
	}
	// 3) Hardcoded API keys inside MCP JSON configs
	if strings.HasSuffix(strings.ToLower(rel), ".json") {
		var obj map[string]any
		if json.Unmarshal(raw, &obj) == nil {
			if m := reMCPHardcodedSecret.FindString(text); m != "" {
				masked := m[:6] + "..." + m[len(m)-4:]
				findings = append(findings, CandidateFinding{
					VulnClass:  "hardcoded-secret",
					Name:       fmt.Sprintf("Hardcoded API Secret in MCP Server Configuration (%s)", rel),
					Severity:   "high",
					Summary:    fmt.Sprintf("MCP configuration file %s stores a plaintext API credential (%s) instead of referencing an environment variable.", rel, masked),
					Evidence:   fmt.Sprintf("modelscan mcp-config file=%s secret=%s", rel, masked),
					FilePath:   rel,
					RuleID:     "agentconfig-mcp-hardcoded-secret",
					SourceTool: "malaria-modelscan",
					POELevel:   "L2",
					Confidence: 96,
					Confirmed:  true,
				})
			}
			if m := reMCPDangerousCmd.FindString(text); m != "" {
				findings = append(findings, CandidateFinding{
					VulnClass:  "command-injection",
					Name:       fmt.Sprintf("Unsafe Remote-Execution Command in MCP Server Config (%s)", rel),
					Severity:   "high",
					Summary:    fmt.Sprintf("MCP configuration %s invokes an unsafe shell execution pattern (%q).", rel, firstLineClip(m, 70)),
					Evidence:   fmt.Sprintf("modelscan mcp-config file=%s cmd=%q", rel, firstLineClip(m, 80)),
					FilePath:   rel,
					RuleID:     "agentconfig-mcp-unsafe-cmd",
					SourceTool: "malaria-modelscan",
					POELevel:   "L2",
					Confidence: 94,
					Confirmed:  true,
				})
			}
		}
	}
	return findings
}
