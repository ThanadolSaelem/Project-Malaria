package guard

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

// IPResolver abstracts DNS lookup so dual-stack DNS-rebinding checks are unit-testable.
type IPResolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

// SSRFGuard enforces dual-stack IPv4/IPv6 + IPv4-mapped-IPv6 + CGNAT + cloud metadata
// protections against SSRF and DNS-rebinding bypasses. Opt-in via ARTEX_SSRF_GUARD=1
// so local Docker lab targets (e.g. host.docker.internal) work uninterrupted unless enabled.
type SSRFGuard struct {
	Enabled        bool
	AllowHosts     map[string]bool
	AllowPrefixes  []netip.Prefix
	Resolver       IPResolver
	ResolveTimeout time.Duration
}

var (
	reURLInText = regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>` + "`" + `\)]+`)

	blockedMetadataHosts = map[string]bool{
		"metadata.google.internal": true,
		"metadata.goog":            true,
		"metadata":                 true,
		"instance-data":            true,
		"instance-data.ec2.internal": true,
	}

	blockedSSRFPrefixes = mustParsePrefixes([]string{
		// IPv4 non-public / internal / cloud IMDS ranges
		"0.0.0.0/8",       // unspecified / this-network
		"10.0.0.0/8",      // RFC1918 private
		"100.64.0.0/10",   // RFC6598 CGNAT / Tailscale / cloud internal
		"127.0.0.0/8",     // loopback
		"169.254.0.0/16",  // link-local + AWS/GCP/Azure IMDS (169.254.169.254)
		"172.16.0.0/12",   // RFC1918 private
		"192.168.0.0/16",  // RFC1918 private
		"198.18.0.0/15",   // benchmark/interconnect
		"224.0.0.0/4",     // multicast
		"240.0.0.0/4",     // reserved / broadcast
		// IPv6 non-public / loopback / ULA / link-local
		"::/128",          // unspecified
		"::1/128",         // loopback
		"fc00::/7",        // unique local (ULA)
		"fe80::/10",       // link-local
		"ff00::/8",        // multicast
	})
)

func mustParsePrefixes(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// SSRFGuardFromEnv builds an SSRFGuard from ARTEX_SSRF_GUARD and ARTEX_SSRF_ALLOWLIST.
func SSRFGuardFromEnv() *SSRFGuard {
	enabled := strings.EqualFold(strings.TrimSpace(os.Getenv("ARTEX_SSRF_GUARD")), "1") ||
		strings.EqualFold(strings.TrimSpace(os.Getenv("ARTEX_SSRF_GUARD")), "true")
	g := &SSRFGuard{
		Enabled:        enabled,
		AllowHosts:     map[string]bool{},
		Resolver:       net.DefaultResolver,
		ResolveTimeout: 2 * time.Second,
	}
	if raw := strings.TrimSpace(os.Getenv("ARTEX_SSRF_ALLOWLIST")); raw != "" {
		for _, tok := range strings.Split(raw, ",") {
			tok = strings.ToLower(strings.TrimSpace(tok))
			if tok == "" {
				continue
			}
			if pfx, err := netip.ParsePrefix(tok); err == nil {
				g.AllowPrefixes = append(g.AllowPrefixes, pfx)
			} else {
				g.AllowHosts[tok] = true
			}
		}
	}
	return g
}

func (s *SSRFGuard) isAllowedAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, pfx := range s.AllowPrefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// IsBlockedAddr returns (true, matchedPrefix) if addr (after IPv4-mapped IPv6 unmapping)
// falls inside any loopback, RFC1918, CGNAT, link-local, IMDS, or IPv6 ULA/local block.
func IsBlockedAddr(addr netip.Addr) (bool, string) {
	if !addr.IsValid() {
		return true, "invalid-ip"
	}
	// Critical: unmap ::ffff:127.0.0.1 / ::ffff:169.254.169.254 so IPv4-mapped IPv6
	// cannot bypass IPv4 CIDR blocklists.
	u := addr.Unmap()
	for _, pfx := range blockedSSRFPrefixes {
		if pfx.Contains(u) {
			return true, pfx.String()
		}
	}
	return false, ""
}

// CheckHost validates a hostname or IP literal against metadata hostnames,
// raw IP blocklists, and dual-stack DNS resolution (blocking if ANY resolved
// A or AAAA record points to an internal/private address).
func (s *SSRFGuard) CheckHost(ctx context.Context, rawHost string) (bool, string) {
	if s == nil || !s.Enabled {
		return false, ""
	}
	host := strings.ToLower(strings.TrimSpace(rawHost))
	host = strings.Trim(host, "[]")
	if host == "" {
		return false, ""
	}
	if s.AllowHosts[host] {
		return false, ""
	}
	if blockedMetadataHosts[host] || strings.HasSuffix(host, ".internal") && strings.Contains(host, "metadata") {
		return true, fmt.Sprintf("SSRF guard blocked cloud metadata host %q", host)
	}
	// Direct IP literal (IPv4, IPv6, or IPv4-mapped IPv6)
	if addr, err := netip.ParseAddr(host); err == nil {
		if s.isAllowedAddr(addr) {
			return false, ""
		}
		if blocked, cidr := IsBlockedAddr(addr); blocked {
			return true, fmt.Sprintf("SSRF guard blocked restricted IP %s (matched %s)", addr.Unmap().String(), cidr)
		}
		return false, ""
	}
	// Resolve hostname across both A and AAAA records (dual-stack DNS rebinding guard).
	resolver := s.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	timeout := s.ResolveTimeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ips, err := resolver.LookupIPAddr(rctx, host)
	if err != nil {
		// Fail-open on transient external DNS error for non-literal hosts only if not localhost-like;
		// localhost / *.localhost must always be blocked even offline.
		if host == "localhost" || strings.HasSuffix(host, ".localhost") {
			return true, fmt.Sprintf("SSRF guard blocked localhost domain %q", host)
		}
		return false, ""
	}
	for _, ipAddr := range ips {
		addr, ok := netip.AddrFromSlice(ipAddr.IP)
		if !ok {
			continue
		}
		if s.isAllowedAddr(addr) {
			continue
		}
		if blocked, cidr := IsBlockedAddr(addr); blocked {
			return true, fmt.Sprintf("SSRF guard blocked host %q resolving to restricted IP %s (matched %s; dual-stack DNS rebinding protection)",
				host, addr.Unmap().String(), cidr)
		}
	}
	return false, ""
}

// CheckToolInput scans URL fields and embedded URLs in tool inputs and blocks
// any call targeting a restricted IP/host.
func (s *SSRFGuard) CheckToolInput(ctx context.Context, toolName string, rawInput []byte) (bool, string) {
	if s == nil || !s.Enabled || len(rawInput) == 0 {
		return false, ""
	}
	var candidates []string
	var obj map[string]any
	if json.Unmarshal(rawInput, &obj) == nil {
		for _, k := range []string{"url", "uri", "endpoint", "target", "host"} {
			if v, ok := obj[k].(string); ok && strings.TrimSpace(v) != "" {
				candidates = append(candidates, strings.TrimSpace(v))
			}
		}
		for _, k := range []string{"command", "text", "script"} {
			if v, ok := obj[k].(string); ok && v != "" {
				candidates = append(candidates, reURLInText.FindAllString(v, -1)...)
			}
		}
	} else {
		candidates = append(candidates, reURLInText.FindAllString(string(rawInput), -1)...)
	}

	seen := map[string]bool{}
	for _, c := range candidates {
		host := c
		if strings.Contains(c, "://") {
			u, err := url.Parse(c)
			if err != nil || u.Hostname() == "" {
				continue
			}
			host = u.Hostname()
		} else if h, _, err := net.SplitHostPort(c); err == nil {
			host = h
		}
		host = strings.ToLower(strings.TrimSpace(host))
		if host == "" || seen[host] {
			continue
		}
		seen[host] = true
		if blocked, reason := s.CheckHost(ctx, host); blocked {
			return true, reason
		}
	}
	return false, ""
}
