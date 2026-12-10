use aho_corasick::{AhoCorasickBuilder, MatchKind};
use clap::{Parser, Subcommand};
use rayon::prelude::*;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::{self, Read};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use walkdir::WalkDir;

#[derive(Parser)]
#[command(
    name = "malaria-forensics",
    about = "High-speed Rust static code forensics & Aho-Corasick credential redactor for Project Malaria"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Batch-redact a list of texts or a single text using Aho-Corasick leftmost-longest matching.
    /// Reads JSON from stdin: {"mode": "partial"|"full"|"none", "secrets": [...], "texts": [...]}
    /// Outputs JSON: {"texts": [...], "replacements": N}
    Redact,

    /// Parallel static scan of a workspace directory for secrets, IPs, URLs, emails, paths, and APIs.
    ScanDir {
        /// Directory or single file to scan
        path: PathBuf,
        /// Redaction mode for output snippets: partial | full | none
        #[arg(long, default_value = "partial")]
        mode: String,
        /// Max files to scan
        #[arg(long, default_value_t = 300)]
        max_files: usize,
        /// Max file size in bytes
        #[arg(long, default_value_t = 524288)]
        max_bytes: usize,
    },
}

#[derive(Deserialize)]
struct RedactRequest {
    #[serde(default = "default_mode")]
    mode: String,
    #[serde(default)]
    secrets: Vec<String>,
    #[serde(default)]
    texts: Vec<String>,
}

fn default_mode() -> String {
    "partial".to_string()
}

#[derive(Serialize)]
struct RedactResponse {
    texts: Vec<String>,
    replacements: usize,
}

#[derive(Serialize)]
struct FileScanSummary {
    path: String,
    name: String,
    lines: usize,
    size_bytes: usize,
    sha256_prefix: String,
    ips: Vec<String>,
    secrets_found: usize,
}

#[derive(Serialize)]
struct CredentialReuseItem {
    masked: String,
    file_count: usize,
    files: Vec<String>,
}

#[derive(Serialize)]
struct ScanDirResponse {
    file_count: usize,
    total_lines: usize,
    corpus_secrets: Vec<String>,
    credential_reuse: Vec<CredentialReuseItem>,
    private_ips: BTreeMap<String, Vec<String>>,
    public_ips: BTreeMap<String, Vec<String>>,
    urls: Vec<String>,
    accounts: Vec<String>,
    sensitive_paths: Vec<String>,
    markers: Vec<String>,
    apis: Vec<String>,
    files: Vec<FileScanSummary>,
}

pub fn mask_secret_token(sec: &str, mode: &str) -> String {
    let m = mode.trim().to_ascii_lowercase();
    if m == "none" {
        return sec.to_string();
    }
    if m == "full" {
        if sec.starts_with("glpat-") {
            return "glpat-********".to_string();
        }
        if sec.starts_with("ghp_") || sec.starts_with("github_pat_") {
            let prefix: String = sec.chars().take(4).collect();
            return format!("{prefix}********");
        }
        if sec.starts_with("AKIA") {
            return "AKIA************".to_string();
        }
        if sec.starts_with("AIza") {
            return "AIza****************".to_string();
        }
        if sec.starts_with("sk-") || sec.starts_with("sk_live_") || sec.starts_with("xox") {
            let prefix: String = sec.chars().take(6).collect();
            return format!("{prefix}********");
        }
        return "********".to_string();
    }

    // Default: partial redaction (mirrors code_forensics._mask_secret_token exactly)
    let chars: Vec<char> = sec.chars().collect();
    let len = chars.len();
    if sec.starts_with("glpat-") && len >= 12 {
        let body: Vec<char> = chars[6..].to_vec();
        let head: String = body.iter().take(2).collect();
        let tail: String = body[body.len().saturating_sub(2)..].iter().collect();
        return format!("glpat-{head}****{tail}");
    }
    if (sec.starts_with("ghp_")
        || sec.starts_with("github_pat_")
        || sec.starts_with("AKIA")
        || sec.starts_with("AIza")
        || sec.starts_with("sk-")
        || sec.starts_with("sk_live_")
        || sec.starts_with("xox"))
        && len >= 10
    {
        let head: String = chars.iter().take(6).collect();
        let tail: String = chars[len.saturating_sub(3)..].iter().collect();
        return format!("{head}****{tail}");
    }
    if len <= 4 {
        return "****".to_string();
    }
    if len <= 7 {
        return format!("{}****{}", chars[0], chars[len - 1]);
    }
    let head: String = chars.iter().take(2).collect();
    let tail: String = chars[len - 2..].iter().collect();
    format!("{head}****{tail}")
}

fn redact_batch(req: RedactRequest) -> RedactResponse {
    let mode = req.mode.trim().to_ascii_lowercase();
    if mode == "none" || req.secrets.is_empty() {
        return RedactResponse {
            texts: req.texts,
            replacements: 0,
        };
    }

    // Deduplicate & sort longest-first so Aho-Corasick LeftmostLongest prefers exact longest secret
    let mut unique: Vec<String> = req
        .secrets
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| s.len() >= 3)
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    unique.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));

    if unique.is_empty() {
        return RedactResponse {
            texts: req.texts,
            replacements: 0,
        };
    }

    let replacements_table: Vec<String> = unique
        .iter()
        .map(|s| mask_secret_token(s, &mode))
        .collect();

    let ac = match AhoCorasickBuilder::new()
        .match_kind(MatchKind::LeftmostLongest)
        .build(&unique)
    {
        Ok(a) => a,
        Err(_) => {
            return RedactResponse {
                texts: req.texts,
                replacements: 0,
            }
        }
    };

    let results: Vec<(String, usize)> = req
        .texts
        .into_par_iter()
        .map(|text| {
            if text.is_empty() {
                return (text, 0);
            }
            let mut count = 0usize;
            let mut out = String::with_capacity(text.len());
            let mut last = 0usize;
            for mat in ac.find_iter(&text) {
                out.push_str(&text[last..mat.start()]);
                out.push_str(&replacements_table[mat.pattern().as_usize()]);
                last = mat.end();
                count += 1;
            }
            if count == 0 {
                (text, 0)
            } else {
                out.push_str(&text[last..]);
                (out, count)
            }
        })
        .collect();

    let mut total_repl = 0usize;
    let mut out_texts = Vec::with_capacity(results.len());
    for (t, c) in results {
        total_repl += c;
        out_texts.push(t);
    }
    RedactResponse {
        texts: out_texts,
        replacements: total_repl,
    }
}

struct ForensicsPatterns {
    assign_secret: Regex,
    ipv4: Regex,
    url: Regex,
    email: Regex,
    user_assign: Regex,
    sensitive_path: Regex,
    marker: Regex,
    api_tech: Regex,
}

fn patterns() -> &'static ForensicsPatterns {
    static PATS: OnceLock<ForensicsPatterns> = OnceLock::new();
    PATS.get_or_init(|| ForensicsPatterns {
        assign_secret: Regex::new(
            r#"(?i)(?:\b(?:pw|pwd|pass|passwd|password|j_password|db_pass|smtp_pass|vc_pass|vcpass|secret|secret_key|jwt_secret|api[_-]?key|access[_-]?key|token|auth_token|bot_token|pat)\b\s*[:=]\s*['"]([^'"\r\n]{5,140})['"]|<password>([^<\r\n]{4,120})</password>|b64encode\s*\(\s*b?['"][A-Za-z0-9._\-@\\]{2,64}:([^'"\r\n]{5,120})['"]|\bPRIVATE-TOKEN:\s*(glpat-[A-Za-z0-9_\-]{6,})|\b(glpat-[A-Za-z0-9_\-]{8,})|\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})|\b(AKIA[0-9A-Z]{16})\b|\b(AIza[0-9A-Za-z_\-]{30,})\b|\b(sk-[A-Za-z0-9_\-]{20,}|sk_live_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9\-]{16,})\b|echo\s+['"]?([A-Za-z0-9!@#$%^&*._\-]{6,40})['"]?\s*\|\s*sudo\b)"#,
        )
        .unwrap(),
        ipv4: Regex::new(
            r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:/\d{1,2})?\b",
        )
        .unwrap(),
        url: Regex::new(r#"(?i)https?://[^\s'"<>`)\]}]{4,140}"#).unwrap(),
        email: Regex::new(r"(?i)\b[A-Za-z0-9._\-]{2,48}@(?:[A-Za-z0-9\-]+\.)+[A-Za-z]{2,24}\b")
            .unwrap(),
        user_assign: Regex::new(
            r#"(?i)(?:['"]?(?:user|username|j_username|bind_dn|login_user|admin_user)['"]?\s*[:=]\s*['"]([A-Za-z0-9._@\\\-]{2,64})['"]|userName\s*=\s*['"]?([A-Za-z0-9._@\\\-]{3,64})['"]?|<userName>([^<\r\n]{2,64})</userName>)"#,
        )
        .unwrap(),
        sensitive_path: Regex::new(
            r"(?:/dev/shm/[A-Za-z0-9._\-*]+|/tmp/\.[A-Za-z0-9._\-/]+|/var/lib/kubelet/kubeconfig|/var/run/docker\.sock|/root/[A-Za-z0-9._/\-@*]+|/etc/(?:shadow|passwd|hosts)|/proc/[0-9a-z]+/(?:environ|cmdline|maps))",
        )
        .unwrap(),
        marker: Regex::new(r"===[A-Z0-9_]{2,24}===").unwrap(),
        api_tech: Regex::new(
            r"(?i)(?:StartProgramInGuest|InitiateFileTransferFromGuest|ValidateCredentialsInGuest|ListProcessesInGuest|/rest/com/vmware/cis/session|/rest/vcenter/[A-Za-z0-9_/\-\{\}]+|/j_spring_security_check|/crumbIssuer/api/json|/scriptText|/api/v[1-4]/[A-Za-z0-9_/\-*%\x7b\x7d]+|api\.telegram\.org/bot|discord(?:app)?\.com/api/webhooks/|Invoke-Expression|FromBase64String|EncodedCommand|DownloadString|Mimikatz|AccessibilityService|DexClassLoader)",
        )
        .unwrap(),
    })
}

fn is_code_ext(path: &Path) -> bool {
    const CODE_EXTS: &[&str] = &[
        "py", "sh", "bash", "zsh", "js", "jsx", "ts", "tsx", "mjs", "cjs", "ps1", "psm1", "bat",
        "cmd", "vbs", "go", "php", "rb", "pl", "java", "kt", "swift", "cs", "c", "cpp", "h", "rs",
        "sql", "yaml", "yml", "json", "xml", "toml", "ini", "conf", "env", "tf",
    ];
    path.extension()
        .and_then(|e| e.to_str())
        .map(|ext| CODE_EXTS.contains(&ext.to_ascii_lowercase().as_str()))
        .unwrap_or(false)
}

fn is_safe_non_secret(s: &str) -> bool {
    const SAFE: &[&str] = &[
        "password",
        "passwd",
        "secret",
        "token",
        "none",
        "null",
        "true",
        "false",
        "********",
        "changeme",
        "your_api_key",
        "replace_me",
        "example",
        "placeholder",
        "bearer",
        "basic",
        "application/json",
        "utf-8",
        "undefined",
    ];
    let low = s.trim().to_ascii_lowercase();
    SAFE.contains(&low.as_str()) || low.contains("****") || low.starts_with("${")
}

fn is_private_ip(raw: &str) -> bool {
    let base = raw.split('/').next().unwrap_or(raw);
    match base.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
        Ok(IpAddr::V6(v6)) => v6.is_loopback(),
        Err(_) => false,
    }
}

struct PerFileResult {
    rel: String,
    name: String,
    lines: usize,
    size_bytes: usize,
    sha256_prefix: String,
    secrets: HashSet<String>,
    ips: BTreeSet<String>,
    urls: BTreeSet<String>,
    accounts: BTreeSet<String>,
    paths: BTreeSet<String>,
    markers: BTreeSet<String>,
    apis: BTreeSet<String>,
}

fn scan_directory(root: &Path, mode: &str, max_files: usize, max_bytes: usize) -> ScanDirResponse {
    let base = if root.is_file() {
        root.parent().unwrap_or(root)
    } else {
        root
    };

    let mut targets: Vec<PathBuf> = if root.is_file() {
        if is_code_ext(root) {
            vec![root.to_path_buf()]
        } else {
            vec![]
        }
    } else {
        WalkDir::new(root)
            .into_iter()
            .filter_entry(|e| {
                if e.depth() == 0 {
                    return true;
                }
                let name = e.file_name().to_string_lossy();
                if name.starts_with('.') {
                    return false;
                }
                !matches!(
                    name.as_ref(),
                    "node_modules" | "__pycache__" | "venv" | ".git" | "dist" | "build" | "target"
                )
            })
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_file() && is_code_ext(e.path()))
            .map(|e| e.into_path())
            .collect()
    };

    targets.sort();
    targets.truncate(max_files);

    let pats = patterns();
    let per_file: Vec<PerFileResult> = targets
        .par_iter()
        .filter_map(|path| {
            let meta = fs::metadata(path).ok()?;
            if meta.len() as usize > max_bytes {
                return None;
            }
            let bytes = fs::read(path).ok()?;
            let text = String::from_utf8_lossy(&bytes);
            let rel = path
                .strip_prefix(base)
                .unwrap_or(path)
                .to_string_lossy()
                .to_string();
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| rel.clone());

            let mut hasher = Sha256::new();
            hasher.update(&bytes);
            let sha256_prefix = hex::encode(hasher.finalize())[..16].to_string();

            let mut secrets = HashSet::new();
            for cap in pats.assign_secret.captures_iter(&text) {
                for idx in 1..cap.len() {
                    if let Some(m) = cap.get(idx) {
                        let v = m.as_str().trim();
                        if v.len() >= 4 && !is_safe_non_secret(v) {
                            secrets.insert(v.to_string());
                        }
                    }
                }
            }

            let mut ips = BTreeSet::new();
            for m in pats.ipv4.find_iter(&text) {
                let s = m.as_str();
                if s != "0.0.0.0" && s != "255.255.255.255" {
                    ips.insert(s.to_string());
                }
            }

            let mut urls = BTreeSet::new();
            for m in pats.url.find_iter(&text) {
                let clean = m.as_str().trim_end_matches(&['.', ',', ';', ')'][..]);
                if !clean.contains("schemas.xmlsoap.org")
                    && !clean.contains("w3.org/2001/XMLSchema")
                    && !clean.contains("schemas.openxmlformats.org")
                {
                    urls.insert(clean.to_string());
                }
            }

            let mut accounts = BTreeSet::new();
            for m in pats.email.find_iter(&text) {
                let s = m.as_str();
                let low = s.to_ascii_lowercase();
                if !low.ends_with(".png")
                    && !low.ends_with(".jpg")
                    && !low.ends_with(".py")
                    && !low.ends_with(".js")
                {
                    accounts.insert(s.to_string());
                }
            }
            for cap in pats.user_assign.captures_iter(&text) {
                for idx in 1..cap.len() {
                    if let Some(m) = cap.get(idx) {
                        let v = m.as_str().trim();
                        let low = v.to_ascii_lowercase();
                        if v.len() >= 2
                            && !matches!(low.as_str(), "true" | "false" | "none" | "utf-8")
                        {
                            accounts.insert(v.to_string());
                        }
                    }
                }
            }

            let paths = pats
                .sensitive_path
                .find_iter(&text)
                .map(|m| m.as_str().to_string())
                .collect();
            let markers = pats
                .marker
                .find_iter(&text)
                .map(|m| m.as_str().to_string())
                .collect();
            let apis = pats
                .api_tech
                .find_iter(&text)
                .map(|m| m.as_str().trim().to_string())
                .collect();

            Some(PerFileResult {
                rel,
                name,
                lines: text.lines().count(),
                size_bytes: bytes.len(),
                sha256_prefix,
                secrets,
                ips,
                urls,
                accounts,
                paths,
                markers,
                apis,
            })
        })
        .collect();

    let mut secret_to_files: HashMap<String, BTreeSet<String>> = HashMap::new();
    let mut private_ips_map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut public_ips_map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut all_urls = BTreeSet::new();
    let mut all_accounts = BTreeSet::new();
    let mut all_paths = BTreeSet::new();
    let mut all_markers = BTreeSet::new();
    let mut all_apis = BTreeSet::new();
    let mut total_lines = 0usize;
    let mut files_out = Vec::with_capacity(per_file.len());

    for pf in per_file {
        total_lines += pf.lines;
        for s in &pf.secrets {
            secret_to_files
                .entry(s.clone())
                .or_default()
                .insert(pf.name.clone());
        }
        for ip in &pf.ips {
            if is_private_ip(ip) {
                private_ips_map
                    .entry(ip.clone())
                    .or_default()
                    .insert(pf.name.clone());
            } else {
                public_ips_map
                    .entry(ip.clone())
                    .or_default()
                    .insert(pf.name.clone());
            }
        }
        all_urls.extend(pf.urls);
        all_accounts.extend(pf.accounts);
        all_paths.extend(pf.paths);
        all_markers.extend(pf.markers);
        all_apis.extend(pf.apis);
        files_out.push(FileScanSummary {
            path: pf.rel,
            name: pf.name,
            lines: pf.lines,
            size_bytes: pf.size_bytes,
            sha256_prefix: pf.sha256_prefix,
            ips: pf.ips.into_iter().take(8).collect(),
            secrets_found: pf.secrets.len(),
        });
    }

    let mut corpus_secrets: Vec<String> = secret_to_files.keys().cloned().collect();
    corpus_secrets.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));

    let mut credential_reuse: Vec<CredentialReuseItem> = secret_to_files
        .into_iter()
        .map(|(sec, fset)| CredentialReuseItem {
            masked: mask_secret_token(&sec, mode),
            file_count: fset.len(),
            files: fset.into_iter().collect(),
        })
        .collect();
    credential_reuse.sort_by(|a, b| {
        b.file_count
            .cmp(&a.file_count)
            .then_with(|| a.masked.cmp(&b.masked))
    });

    // Redact discovered secrets out of extracted URLs and API strings
    let urls_vec: Vec<String> = all_urls.into_iter().collect();
    let apis_vec: Vec<String> = all_apis.into_iter().collect();
    let redacted_urls = redact_batch(RedactRequest {
        mode: mode.to_string(),
        secrets: corpus_secrets.clone(),
        texts: urls_vec,
    })
    .texts;
    let redacted_apis = redact_batch(RedactRequest {
        mode: mode.to_string(),
        secrets: corpus_secrets.clone(),
        texts: apis_vec,
    })
    .texts;

    ScanDirResponse {
        file_count: files_out.len(),
        total_lines,
        corpus_secrets,
        credential_reuse,
        private_ips: private_ips_map
            .into_iter()
            .map(|(k, v)| (k, v.into_iter().collect()))
            .collect(),
        public_ips: public_ips_map
            .into_iter()
            .map(|(k, v)| (k, v.into_iter().collect()))
            .collect(),
        urls: redacted_urls,
        accounts: all_accounts.into_iter().collect(),
        sensitive_paths: all_paths.into_iter().collect(),
        markers: all_markers.into_iter().collect(),
        apis: redacted_apis,
        files: files_out,
    }
}

fn main() {
    let cli = Cli::parse();
    match cli.command {
        Commands::Redact => {
            let mut buf = String::new();
            if let Err(e) = io::stdin().read_to_string(&mut buf) {
                eprintln!("failed to read stdin: {e}");
                std::process::exit(1);
            }
            let req: RedactRequest = match serde_json::from_str(&buf) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("invalid JSON input: {e}");
                    std::process::exit(1);
                }
            };
            let resp = redact_batch(req);
            println!("{}", serde_json::to_string(&resp).unwrap());
        }
        Commands::ScanDir {
            path,
            mode,
            max_files,
            max_bytes,
        } => {
            let resp = scan_directory(&path, &mode, max_files, max_bytes);
            println!("{}", serde_json::to_string(&resp).unwrap());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mask_secret_modes() {
        assert_eq!(mask_secret_token("Aeon*123", "partial"), "Ae****23");
        assert_eq!(mask_secret_token("Aeon*123", "full"), "********");
        assert_eq!(mask_secret_token("Aeon*123", "none"), "Aeon*123");
        assert_eq!(mask_secret_token("wisp12", "partial"), "w****2");
        assert_eq!(
            mask_secret_token("glpat-abcdef1234", "partial"),
            "glpat-ab****34"
        );
        assert_eq!(
            mask_secret_token("glpat-abcdef1234", "full"),
            "glpat-********"
        );
    }

    #[test]
    fn test_aho_corasick_leftmost_longest_redaction() {
        let resp = redact_batch(RedactRequest {
            mode: "partial".to_string(),
            secrets: vec!["agent123".into(), "agent123456".into(), "Aeon*123".into()],
            texts: vec![
                "login user=nsa pass=Aeon*123 backup=agent123456".into(),
                "clean line with no secrets".into(),
            ],
        });
        assert_eq!(resp.replacements, 2);
        assert_eq!(
            resp.texts[0],
            "login user=nsa pass=Ae****23 backup=ag****56"
        );
        assert_eq!(resp.texts[1], "clean line with no secrets");
    }

    #[test]
    fn test_none_mode_preserves_plaintext() {
        let resp = redact_batch(RedactRequest {
            mode: "none".to_string(),
            secrets: vec!["Aeon*123".into()],
            texts: vec!["pass=Aeon*123".into()],
        });
        assert_eq!(resp.replacements, 0);
        assert_eq!(resp.texts[0], "pass=Aeon*123");
    }

    #[test]
    fn test_scan_dir_patterns_compile_and_extract() {
        let dir = std::env::temp_dir().join("malaria_forensics_unit_scan");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("probe.py"),
            "password = \"Aeon*123\"\nurl = \"http://10.10.20.5:8080/scriptText\"\nuser = \"admin@corp.local\"\n",
        )
        .unwrap();
        let res = scan_directory(&dir, "partial", 50, 524288);
        assert_eq!(res.file_count, 1);
        assert!(res.corpus_secrets.contains(&"Aeon*123".to_string()));
        assert!(res.private_ips.contains_key("10.10.20.5"));
        assert!(res.accounts.contains(&"admin@corp.local".to_string()));
        let _ = fs::remove_dir_all(&dir);
    }
}
