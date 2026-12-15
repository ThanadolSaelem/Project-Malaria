package quickscan

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// BinaryHardeningSummary records defensive binary hardening posture for one ELF/PE/Mach-O artifact.
type BinaryHardeningSummary struct {
	File        string   `json:"file"`
	Format      string   `json:"format"` // ELF | PE | Mach-O
	Arch        string   `json:"arch"`
	NXEnabled   bool     `json:"nx_enabled"`
	PIEEnabled  bool     `json:"pie_enabled"`
	FullRELRO   bool     `json:"full_relro,omitempty"`
	StackCanary bool     `json:"stack_canary,omitempty"`
	UnsafeAPIs  []string `json:"unsafe_apis,omitempty"`
}

// BinaryAuditReport aggregates static hardening & firmware inspection results.
type BinaryAuditReport struct {
	TargetPath string                   `json:"target_path"`
	Binaries   []BinaryHardeningSummary `json:"binaries"`
	Findings   []CandidateFinding       `json:"findings"`
}

var unsafeCSymbols = map[string]string{
	"gets":     "unbounded stack buffer read (CWE-120)",
	"strcpy":   "unbounded string copy (CWE-120)",
	"strcat":   "unbounded string concatenation (CWE-120)",
	"sprintf":  "unbounded formatted write (CWE-120)",
	"vsprintf": "unbounded formatted write (CWE-120)",
	"system":   "OS command execution sink (CWE-78)",
	"popen":    "OS command pipe sink (CWE-78)",
}

// AuditBinaryOrFirmware performs clean-room defensive static hardening inspection on ELF, PE,
// Mach-O binaries and firmware archives (.zip, .tar, .tar.gz, .tgz) or directories.
func AuditBinaryOrFirmware(targetPath string) BinaryAuditReport {
	rep := BinaryAuditReport{TargetPath: targetPath}
	info, err := os.Stat(targetPath)
	if err != nil {
		return rep
	}

	inspectFile := func(path, rel string) {
		ext := strings.ToLower(filepath.Ext(path))
		if ext == ".zip" || ext == ".jar" || ext == ".apk" {
			inspectFirmwareZip(path, rel, &rep)
			return
		}
		if ext == ".tgz" || strings.HasSuffix(strings.ToLower(path), ".tar.gz") || ext == ".tar" {
			inspectFirmwareTar(path, rel, &rep)
			return
		}
		f, oerr := os.Open(path)
		if oerr != nil {
			return
		}
		defer f.Close()
		magic := make([]byte, 4)
		if _, rerr := io.ReadFull(f, magic); rerr != nil {
			return
		}
		switch {
		case bytes.Equal(magic, []byte{0x7f, 'E', 'L', 'F'}):
			auditELFFile(path, rel, &rep)
		case magic[0] == 'M' && magic[1] == 'Z':
			auditPEFile(path, rel, &rep)
		case bytes.Equal(magic, []byte{0xfe, 0xed, 0xfa, 0xce}) ||
			bytes.Equal(magic, []byte{0xce, 0xfa, 0xed, 0xfe}) ||
			bytes.Equal(magic, []byte{0xfe, 0xed, 0xfa, 0xcf}) ||
			bytes.Equal(magic, []byte{0xcf, 0xfa, 0xed, 0xfe}):
			auditMachOFile(path, rel, &rep)
		}
	}

	if !info.IsDir() {
		inspectFile(targetPath, filepath.Base(targetPath))
		return rep
	}
	count := 0
	_ = filepath.WalkDir(targetPath, func(path string, d os.DirEntry, werr error) error {
		if werr != nil {
			return nil
		}
		if d.IsDir() {
			name := strings.ToLower(d.Name())
			if name == ".git" || name == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		count++
		if count > 1500 || len(rep.Binaries) >= 40 {
			return filepath.SkipAll
		}
		rel := path
		if r, rerr := filepath.Rel(targetPath, path); rerr == nil {
			rel = filepath.ToSlash(r)
		}
		inspectFile(path, rel)
		return nil
	})
	return rep
}

func auditELFFile(path, rel string, rep *BinaryAuditReport) {
	ef, err := elf.Open(path)
	if err != nil {
		return
	}
	defer ef.Close()

	sum := BinaryHardeningSummary{
		File:       rel,
		Format:     "ELF",
		Arch:       ef.Machine.String(),
		NXEnabled:  true,
		PIEEnabled: ef.Type == elf.ET_DYN,
	}

	hasRELRO := false
	hasBindNow := false
	hasRPath := ""
	for _, p := range ef.Progs {
		if p.Type == elf.PT_GNU_STACK && (p.Flags&elf.PF_X) != 0 {
			sum.NXEnabled = false
		}
		if p.Type == elf.PT_GNU_RELRO {
			hasRELRO = true
		}
	}
	if dynFlags, derr := ef.DynValue(elf.DT_FLAGS); derr == nil {
		for _, v := range dynFlags {
			if (v & uint64(elf.DF_BIND_NOW)) != 0 {
				hasBindNow = true
			}
		}
	}
	if dynFlags1, derr := ef.DynValue(elf.DT_FLAGS_1); derr == nil {
		for _, v := range dynFlags1 {
			if (v & 0x1) != 0 { // DF_1_NOW
				hasBindNow = true
			}
		}
	}
	if rpaths, rerr := ef.DynString(elf.DT_RPATH); rerr == nil && len(rpaths) > 0 {
		hasRPath = strings.Join(rpaths, ":")
	}
	sum.FullRELRO = hasRELRO && hasBindNow

	syms, _ := ef.DynamicSymbols()
	staticSyms, _ := ef.Symbols()
	allSyms := append(syms, staticSyms...)
	for _, s := range allSyms {
		n := strings.TrimSpace(s.Name)
		if n == "__stack_chk_fail" || n == "__stack_chk_guard" {
			sum.StackCanary = true
		}
		if _, risky := unsafeCSymbols[n]; risky {
			sum.UnsafeAPIs = appendUnique(sum.UnsafeAPIs, n)
		}
	}
	rep.Binaries = append(rep.Binaries, sum)

	var missing []string
	if !sum.NXEnabled {
		missing = append(missing, "Executable Stack (NX disabled)")
	}
	if !sum.PIEEnabled && ef.Type == elf.ET_EXEC {
		missing = append(missing, "No PIE/ASLR (ET_EXEC)")
	}
	if !sum.FullRELRO {
		missing = append(missing, "Missing Full RELRO")
	}
	if !sum.StackCanary && len(allSyms) > 0 {
		missing = append(missing, "Missing Stack Canary")
	}
	if len(missing) > 0 {
		sev := "low"
		if !sum.NXEnabled {
			sev = "high"
		} else if len(missing) >= 2 {
			sev = "medium"
		}
		rep.Findings = append(rep.Findings, CandidateFinding{
			VulnClass:  "binary-hardening-gap",
			Name:       fmt.Sprintf("ELF Binary Missing Memory Hardening Mitigations (%s)", rel),
			Severity:   sev,
			Summary:    fmt.Sprintf("ELF binary %s (%s) lacks compiler hardening controls: %s.", rel, sum.Arch, strings.Join(missing, ", ")),
			Evidence:   fmt.Sprintf("binary-audit ELF %s (%s) | missing: %s", rel, sum.Arch, strings.Join(missing, "; ")),
			FilePath:   rel,
			RuleID:     "binary-elf-hardening",
			SourceTool: "malaria-binary-audit",
			POELevel:   "L2",
			Confidence: 96,
			Confirmed:  true,
		})
	}
	if hasRPath != "" && (strings.Contains(hasRPath, ".") || strings.Contains(hasRPath, "/tmp") || strings.Contains(hasRPath, "$ORIGIN")) {
		rep.Findings = append(rep.Findings, CandidateFinding{
			VulnClass:  "binary-rpath-hijack",
			Name:       fmt.Sprintf("Insecure ELF DT_RPATH Library Search Path (%s)", rel),
			Severity:   "medium",
			Summary:    fmt.Sprintf("ELF binary %s sets writable/relative DT_RPATH (%s), risking shared-library hijacking.", rel, hasRPath),
			Evidence:   fmt.Sprintf("binary-audit ELF %s DT_RPATH=%s", rel, hasRPath),
			FilePath:   rel,
			RuleID:     "binary-elf-rpath",
			SourceTool: "malaria-binary-audit",
			POELevel:   "L2",
			Confidence: 94,
			Confirmed:  true,
		})
	}
	if len(sum.UnsafeAPIs) > 0 {
		sev := "low"
		for _, u := range sum.UnsafeAPIs {
			if u == "gets" || u == "system" {
				sev = "medium"
			}
		}
		rep.Findings = append(rep.Findings, CandidateFinding{
			VulnClass:  "unsafe-native-api",
			Name:       fmt.Sprintf("ELF Binary Imports Unsafe Native C Functions (%s)", rel),
			Severity:   sev,
			Summary:    fmt.Sprintf("ELF binary %s references potentially memory-unsafe or command-execution C symbols: %s.", rel, strings.Join(sum.UnsafeAPIs, ", ")),
			Evidence:   fmt.Sprintf("binary-audit ELF %s symbols=%s", rel, strings.Join(sum.UnsafeAPIs, ",")),
			FilePath:   rel,
			RuleID:     "binary-unsafe-c-apis",
			SourceTool: "malaria-binary-audit",
			POELevel:   "L1",
			Confidence: 88,
			Confirmed:  true,
		})
	}
}

func auditPEFile(path, rel string, rep *BinaryAuditReport) {
	pf, err := pe.Open(path)
	if err != nil {
		return
	}
	defer pf.Close()

	var dllChars uint16
	arch := "x86"
	switch oh := pf.OptionalHeader.(type) {
	case *pe.OptionalHeader64:
		dllChars = oh.DllCharacteristics
		arch = "x86_64"
	case *pe.OptionalHeader32:
		dllChars = oh.DllCharacteristics
	}
	const (
		imgDynamicBase = 0x0040
		imgNXCompat    = 0x0100
		imgGuardCF     = 0x4000
	)
	sum := BinaryHardeningSummary{
		File:       rel,
		Format:     "PE",
		Arch:       arch,
		NXEnabled:  (dllChars & imgNXCompat) != 0,
		PIEEnabled: (dllChars & imgDynamicBase) != 0,
		FullRELRO:  (dllChars & imgGuardCF) != 0,
	}
	rep.Binaries = append(rep.Binaries, sum)

	var missing []string
	if !sum.NXEnabled {
		missing = append(missing, "DEP/NX_COMPAT disabled")
	}
	if !sum.PIEEnabled {
		missing = append(missing, "ASLR/DYNAMIC_BASE disabled")
	}
	if len(missing) > 0 {
		rep.Findings = append(rep.Findings, CandidateFinding{
			VulnClass:  "binary-hardening-gap",
			Name:       fmt.Sprintf("Windows PE Binary Missing DEP/ASLR Mitigations (%s)", rel),
			Severity:   "medium",
			Summary:    fmt.Sprintf("PE binary %s (%s) lacks standard exploit mitigations: %s (DllCharacteristics=0x%04x).", rel, arch, strings.Join(missing, ", "), dllChars),
			Evidence:   fmt.Sprintf("binary-audit PE %s (%s) DllCharacteristics=0x%04x missing=%s", rel, arch, dllChars, strings.Join(missing, "; ")),
			FilePath:   rel,
			RuleID:     "binary-pe-hardening",
			SourceTool: "malaria-binary-audit",
			POELevel:   "L2",
			Confidence: 96,
			Confirmed:  true,
		})
	}
}

func auditMachOFile(path, rel string, rep *BinaryAuditReport) {
	mf, err := macho.Open(path)
	if err != nil {
		return
	}
	defer mf.Close()

	const (
		mhAllowStackExec = 0x20000
		mhPIE            = 0x200000
	)
	sum := BinaryHardeningSummary{
		File:       rel,
		Format:     "Mach-O",
		Arch:       mf.Cpu.String(),
		NXEnabled:  (mf.Flags & mhAllowStackExec) == 0,
		PIEEnabled: (mf.Flags & mhPIE) != 0,
	}
	rep.Binaries = append(rep.Binaries, sum)
	if !sum.NXEnabled || (!sum.PIEEnabled && mf.Type == macho.TypeExec) {
		rep.Findings = append(rep.Findings, CandidateFinding{
			VulnClass:  "binary-hardening-gap",
			Name:       fmt.Sprintf("Mach-O Binary Missing PIE/NX Hardening (%s)", rel),
			Severity:   "medium",
			Summary:    fmt.Sprintf("Mach-O binary %s (%s) has NX=%v, PIE=%v (flags=0x%x).", rel, sum.Arch, sum.NXEnabled, sum.PIEEnabled, mf.Flags),
			Evidence:   fmt.Sprintf("binary-audit Mach-O %s flags=0x%x NX=%v PIE=%v", rel, mf.Flags, sum.NXEnabled, sum.PIEEnabled),
			FilePath:   rel,
			RuleID:     "binary-macho-hardening",
			SourceTool: "malaria-binary-audit",
			POELevel:   "L2",
			Confidence: 95,
			Confirmed:  true,
		})
	}
}

func inspectFirmwareZip(path, rel string, rep *BinaryAuditReport) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return
	}
	defer zr.Close()
	for _, zf := range zr.File {
		if zf.FileInfo().IsDir() || zf.UncompressedSize64 > 2*1024*1024 {
			continue
		}
		inspectFirmwareMember(rel+":"+zf.Name, func() ([]byte, error) {
			rc, oerr := zf.Open()
			if oerr != nil {
				return nil, oerr
			}
			defer rc.Close()
			return io.ReadAll(io.LimitReader(rc, 512*1024))
		}, rep)
	}
}

func inspectFirmwareTar(path, rel string, rep *BinaryAuditReport) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(strings.ToLower(path), ".gz") || strings.HasSuffix(strings.ToLower(path), ".tgz") {
		gz, gerr := gzip.NewReader(f)
		if gerr != nil {
			return
		}
		defer gz.Close()
		r = gz
	}
	tr := tar.NewReader(r)
	for count := 0; count < 500; count++ {
		hdr, terr := tr.Next()
		if terr != nil {
			break
		}
		if hdr.Typeflag != tar.TypeReg || hdr.Size > 2*1024*1024 {
			continue
		}
		data, _ := io.ReadAll(io.LimitReader(tr, 512*1024))
		inspectFirmwareMember(rel+":"+hdr.Name, func() ([]byte, error) { return data, nil }, rep)
	}
}

func inspectFirmwareMember(memberLabel string, load func() ([]byte, error), rep *BinaryAuditReport) {
	low := strings.ToLower(memberLabel)
	if strings.HasSuffix(low, ".key") || strings.HasSuffix(low, ".pem") || strings.Contains(low, "etc/shadow") || strings.HasSuffix(low, ".env") {
		data, err := load()
		if err != nil || len(data) == 0 {
			return
		}
		body := string(data)
		if strings.Contains(body, "-----BEGIN") && strings.Contains(body, "PRIVATE KEY-----") {
			rep.Findings = append(rep.Findings, CandidateFinding{
				VulnClass:  "hardcoded-secret",
				Name:       fmt.Sprintf("Embedded Private Key in Firmware Archive (%s)", memberLabel),
				Severity:   "critical",
				Summary:    fmt.Sprintf("Firmware image/archive member %s contains a hardcoded cryptographic private key.", memberLabel),
				Evidence:   fmt.Sprintf("firmware-audit member=%s signature=BEGIN_PRIVATE_KEY", memberLabel),
				FilePath:   memberLabel,
				RuleID:     "firmware-embedded-private-key",
				SourceTool: "malaria-binary-audit",
				POELevel:   "L2",
				Confidence: 98,
				Confirmed:  true,
			})
		} else if strings.Contains(low, "etc/shadow") && strings.Contains(body, "root:$") {
			rep.Findings = append(rep.Findings, CandidateFinding{
				VulnClass:  "hardcoded-secret",
				Name:       fmt.Sprintf("Embedded Root Password Hash in Firmware (%s)", memberLabel),
				Severity:   "high",
				Summary:    fmt.Sprintf("Firmware archive %s contains an /etc/shadow entry with a hardcoded root password hash.", memberLabel),
				Evidence:   fmt.Sprintf("firmware-audit member=%s contains=root:$<redacted>", memberLabel),
				FilePath:   memberLabel,
				RuleID:     "firmware-hardcoded-shadow",
				SourceTool: "malaria-binary-audit",
				POELevel:   "L2",
				Confidence: 96,
				Confirmed:  true,
			})
		}
	}
}
