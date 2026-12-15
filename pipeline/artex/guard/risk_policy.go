package guard

import (
	"fmt"
	"os"
	"regexp"
	"strings"
)

// RiskLevel ranks the operational impact of a shell command from passive
// read-only reconnaissance up to destructive/high-impact exploitation.
type RiskLevel int

const (
	RiskLow      RiskLevel = 1 // passive recon / read-only inspection
	RiskMedium   RiskLevel = 2 // unknown / state-changing local or ambiguous network ops
	RiskHigh     RiskLevel = 3 // active scanning, fuzzing, brute-forcing, exploit tools
	RiskCritical RiskLevel = 4 // destructive host ops, persistence, reverse shells, data wipe
)

func (r RiskLevel) String() string {
	switch r {
	case RiskLow:
		return "low"
	case RiskMedium:
		return "medium"
	case RiskHigh:
		return "high"
	case RiskCritical:
		return "critical"
	default:
		return "medium"
	}
}

func ParseRiskLevel(s string) RiskLevel {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "low", "passive":
		return RiskLow
	case "medium", "unknown":
		return RiskMedium
	case "high", "active":
		return RiskHigh
	case "critical", "dangerous":
		return RiskCritical
	default:
		return RiskMedium
	}
}

// HITLMode selects how the guard enforces command risk tiers.
//   - "off"    (default): no risk-tier gating beyond explicit DB intercept rules.
//   - "active": blocks/requires approval for RiskCritical (or >= Threshold).
//   - "safe":   passive-only autonomous execution; anything >= RiskMedium requires approval/is blocked.
type RiskPolicy struct {
	Mode      string    // "off" | "active" | "safe"
	Threshold RiskLevel // commands with Risk >= Threshold trigger policy
}

// RiskPolicyFromEnv constructs a RiskPolicy from ARTEX_HITL_MODE and ARTEX_HITL_THRESHOLD.
func RiskPolicyFromEnv() RiskPolicy {
	mode := strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_HITL_MODE")))
	if mode == "" {
		mode = "off"
	}
	var thr RiskLevel
	if raw := strings.TrimSpace(os.Getenv("ARTEX_HITL_THRESHOLD")); raw != "" {
		thr = ParseRiskLevel(raw)
	} else {
		switch mode {
		case "safe":
			thr = RiskMedium
		case "active":
			thr = RiskCritical
		default:
			thr = RiskCritical
		}
	}
	return RiskPolicy{Mode: mode, Threshold: thr}
}

// Enabled reports whether risk-tier enforcement is active.
func (p RiskPolicy) Enabled() bool {
	return p.Mode == "safe" || p.Mode == "active"
}

// RiskAssessment is the output of ClassifyCommand.
type RiskAssessment struct {
	Level  RiskLevel
	Reason string
}

var (
	reShellSep = regexp.MustCompile(`\s*(?:&&|\|\||;|\|)\s*`)

	reCriticalCmd = regexp.MustCompile(`(?i)(?:` +
		`\brm\s+-[a-zA-Z]*r[a-zA-Z]*f|\brm\s+-rf\b|` +
		`\bmkfs(?:\.[a-z0-9]+)?\b|\bdd\s+if=|>\s*/dev/(?:sd|nvme|vd|hd)|` +
		`\b(?:shutdown|reboot|poweroff|halt|init\s+[06])\b|` +
		`\bchmod\s+(?:-R\s+)?777\s+/|\bchown\s+-R\s+.*\s+/|` +
		`\b(?:useradd|adduser|usermod|passwd|visudo)\b|` +
		`\biptables\s+-F\b|\bufw\s+disable\b|` +
		`/dev/tcp/|/dev/udp/|\b(?:nc|ncat|netcat)\s+.*-[a-zA-Z]*e\b|\bbash\s+-i\s+>&|` +
		`\b(?:DROP\s+TABLE|DROP\s+DATABASE|TRUNCATE\s+TABLE|DELETE\s+FROM\s+\w+\s*;)\b` +
		`)`)

	reHighCmd = regexp.MustCompile(`(?i)(?:` +
		`^\s*(?:sudo\s+)?(?:nmap|masscan|rustscan|zmap|sqlmap|ffuf|gobuster|dirb|dirsearch|feroxbuster|wfuzz|hydra|medusa|ncrack|patator|nuclei|nikto|wpscan|commix|dalfox|xsstrike|msfconsole|msfvenom|metasploit|impacket-\w+|netexec|nxc|crackmapexec|evil-winrm|responder|mitm6|ettercap|bettercap|arpspoof|hping3|slowloris|wrk|ab|vegeta)\b|` +
		`\bcurl\b[^\n]*(?:-X\s*(?:POST|PUT|DELETE|PATCH)\b|--data(?:-raw|-binary|-urlencode)?\b|-d\s|-F\s|--upload-file\b)|` +
		`\bwget\b[^\n]*(?:--post-data|--post-file|--method=(?:POST|PUT|DELETE|PATCH))` +
		`)`)

	reLowCmd = regexp.MustCompile(`(?i)^\s*(?:` +
		`dig|whois|nslookup|host|ping\s+-c\s+[1-5]\b|traceroute|mtr|` +
		`ls|ll|pwd|whoami|id|uname|date|env|printenv|cat|head|tail|less|wc|sort|uniq|cut|tr|awk|sed\s+-n|grep|egrep|fgrep|rg|jq|yq|file|stat|sha256sum|md5sum|base64|strings|xxd|hexdump|` +
		`openssl\s+(?:s_client|x509|asn1parse|dgst)|` +
		`subfinder|amass\s+enum\s+-passive|assetfinder|waybackurls|gau|crt\.sh|httpx|whatweb|wafw00f|` +
		`curl\s+(?:-[sSLIikv]+|--head|--silent|--include|--location|--max-time\s+\d+|--connect-timeout\s+\d+|-m\s+\d+|-H\s+['"][^'"]+['"]|\s)*https?://\S+\s*$|` +
		`git\s+(?:status|log|diff|branch|show)|python3?\s+-c\s+['"][^'"]*(?:json|base64|urllib\.parse|hashlib)` +
		`)\b`)
)

// ClassifyCommand scores a shell command into RiskLow / RiskMedium / RiskHigh / RiskCritical.
// Compound shell pipelines and chained statements inherit the highest risk segment.
func ClassifyCommand(cmd string) RiskAssessment {
	trimmed := strings.TrimSpace(cmd)
	if trimmed == "" {
		return RiskAssessment{Level: RiskLow, Reason: "empty command"}
	}
	// Check critical patterns across the whole command first (catches obfuscated pipes & redirects).
	if m := reCriticalCmd.FindString(trimmed); m != "" {
		return RiskAssessment{
			Level:  RiskCritical,
			Reason: fmt.Sprintf("critical destructive/exfil/shell pattern (%s)", strings.TrimSpace(m)),
		}
	}

	segments := reShellSep.Split(trimmed, -1)
	maxLevel := RiskLow
	maxReason := "passive/read-only inspection"

	for _, seg := range segments {
		s := strings.TrimSpace(seg)
		if s == "" {
			continue
		}
		var lvl RiskLevel
		var reason string
		switch {
		case reCriticalCmd.MatchString(s):
			lvl = RiskCritical
			reason = "critical command segment"
		case reHighCmd.MatchString(s):
			lvl = RiskHigh
			reason = "active scan/exploit/mutating HTTP command"
		case reLowCmd.MatchString(s):
			lvl = RiskLow
			reason = "passive/read-only command"
		default:
			lvl = RiskMedium
			reason = "unclassified/custom command"
		}
		if lvl > maxLevel {
			maxLevel = lvl
			maxReason = reason
		}
	}
	return RiskAssessment{Level: maxLevel, Reason: maxReason}
}

// Evaluate returns (blocked, reason) according to the configured HITL policy.
func (p RiskPolicy) Evaluate(cmd string) (bool, string) {
	if !p.Enabled() {
		return false, ""
	}
	assess := ClassifyCommand(cmd)
	if assess.Level >= p.Threshold {
		return true, fmt.Sprintf("HITL %s mode blocked %s-risk command (%s; threshold=%s)",
			p.Mode, assess.Level.String(), assess.Reason, p.Threshold.String())
	}
	return false, ""
}
