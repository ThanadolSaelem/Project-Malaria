package db

import (
	"strings"
	"testing"
)

func TestComputeFixGroupOwnershipAndNegativeCVE(t *testing.T) {
	t.Run("external_attacker_infra_never_generates_patch_cve", func(t *testing.T) {
		key, groupType, subject := ComputeFixGroup(
			"Infrastructure Attribution (Unverified)",
			"Suspected Attacker C2 Infrastructure (38.60.233.19)",
			"External third-party cloud/VPS host observed in suspected attacker campaign associated with CVE-2026-142748.",
			"Host runs Ubuntu Linux OpenSSH 9.6p1; not a target-owned asset. hosting=true.",
		)
		if groupType != "ExternalThreatInfra" {
			t.Fatalf("expected ExternalThreatInfra, got %q (key=%q subject=%q)", groupType, key, subject)
		}
		if strings.Contains(subject, "Upgrade / Patch") {
			t.Fatalf("external infra subject must not recommend patching attacker VPS: %q", subject)
		}
		if !strings.HasPrefix(key, "ext:") {
			t.Fatalf("expected ext: key prefix, got %q", key)
		}
	})

	t.Run("negative_cve_context_filtered_out", func(t *testing.T) {
		key, groupType, subject := ComputeFixGroup(
			"SSH Configuration Review",
			"OpenSSH 9.6p1 Ubuntu 3ubuntu13.15 banner observed",
			"Banner check confirmed Ubuntu USN-8928-1 already fixed CVE-2026-106552 and CVE-2026-106585; target is not vulnerable.",
			"OpenSSH_9.6p1 Ubuntu-3ubuntu13.15 already carries backported patch for CVE-2026-106552; precondition is not met.",
		)
		if groupType == "OpenSourceLib" {
			t.Fatalf("disproven/fixed CVE must not create OpenSourceLib fix group: key=%q subject=%q", key, subject)
		}
		if strings.Contains(subject, "CVE-2026-106552") || strings.Contains(subject, "CVE-2026-106585") {
			t.Fatalf("disproven CVE leaked into subject: %q", subject)
		}
	})

	t.Run("real_webapp_cve_keeps_opensourcelib", func(t *testing.T) {
		key, groupType, subject := ComputeFixGroup(
			"Remote Code Execution",
			"Apache Log4j JNDI Injection",
			"Confirmed exploitation of CVE-2021-44228 via X-Api-Version header on internal web application.",
			"DNS callback received from target server running log4j-core 2.14.1.",
		)
		if groupType != "OpenSourceLib" {
			t.Fatalf("expected OpenSourceLib for real own-asset CVE, got %q (key=%q subject=%q)", groupType, key, subject)
		}
		if key != "lib:cve-2021-44228" {
			t.Fatalf("expected lib:cve-2021-44228, got %q", key)
		}
		if !strings.Contains(subject, "Upgrade / Patch CVE-2021-44228") {
			t.Fatalf("unexpected subject: %q", subject)
		}
	})

	t.Run("build_fix_group_hint_external_owner", func(t *testing.T) {
		hint := buildFixGroupHint("ExternalThreatInfra", "Defender Containment & Threat Hunt")
		if strings.Contains(strings.ToLower(hint), "upgrade") || strings.Contains(strings.ToLower(hint), "patch") {
			// ExternalThreatInfra hint explicitly says "Do NOT attempt to patch external attacker-owned hosts" — verify defender-focused wording
			if !strings.Contains(hint, "Do NOT attempt to patch") {
				t.Fatalf("unexpected external hint: %q", hint)
			}
		}
		if !strings.Contains(hint, "SIEM/EDR") && !strings.Contains(hint, "IOC") {
			t.Fatalf("expected defender IOC/SIEM guidance in external hint, got: %q", hint)
		}
	})
}
