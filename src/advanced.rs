//! Tier 3 (Advanced): thorough, not quick. Watch/canary/ransomware/beacon,
//! bounded archive recursion, capa-lite capability naming.
//!
//! Entry points return the shared `Verdict` type from the crate root; the
//! CLI (`virust watch`, `virust canary`, `virust beacon`, `virust daemon`,
//! archive members during `virust scan`) renders them through the same
//! text/JSON path as the other tiers, and the daemon additionally raises
//! the dock attention signal. Report-only throughout: watched or archived
//! content is read and scored, never executed, deleted, or quarantined.
//! YARA-X is opt-in behind the `yara` feature (not in `advanced` preset;
//! size measured in README). NOT here (honest absence, not stubs):
//! eBPF/fanotify (root + nightly/bpf-linker), ML scorer
//! (needs labelled data + runtime). See README.

use crate::{Category, Finding, Verdict};
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Ransomware pattern over a window of file events (pure, testable).
#[derive(Clone, Debug)]
pub struct FileEvent {
    pub path: String,
    pub renamed_to: Option<String>,
}
/// Score a window of file events for ransomware shape (mass
/// rename/extension change); pure and testable, backs `virust watch` and
/// the daemon.
pub fn ransomware_verdict(events: &[FileEvent], window: Duration) -> Verdict {
    let mut v = Verdict {
        path: "ransomware-watch".into(),
        format: "behavior".into(),
        ..Default::default()
    };
    let renames: Vec<&FileEvent> = events.iter().filter(|e| e.renamed_to.is_some()).collect();
    let folders: HashSet<&str> = renames
        .iter()
        .map(|e| e.path.rsplit_once('/').map(|(d, _)| d).unwrap_or(""))
        .collect();
    let old_ext: HashSet<String> = renames.iter().map(|e| ext(&e.path)).collect();
    let new_ext: HashSet<String> = renames
        .iter()
        .filter_map(|e| e.renamed_to.as_ref().map(|t| ext(t)))
        .collect();
    if renames.len() >= 200 && window <= Duration::from_secs(300) {
        v.findings.push(Finding::new(
            "behavior.mass-rename",
            Category::Behavior,
            25,
            format!(
                "{} renames in {:?} across {} folders",
                renames.len(),
                window,
                folders.len()
            ),
        ));
    }
    if renames.len() >= 50
        && window <= Duration::from_secs(60)
        && old_ext != new_ext
        && !new_ext.is_empty()
    {
        v.findings.push(Finding::new(
            "behavior.rename-burst",
            Category::Behavior,
            20,
            format!(
                "{} renames with extension change in {:?}",
                renames.len(),
                window
            ),
        ));
    }
    if folders.len() >= 10 && renames.len() >= 50 {
        v.findings.push(Finding::new(
            "behavior.rename-many-folders",
            Category::Behavior,
            15,
            format!("renames across {} folders", folders.len()),
        ));
    }
    if old_ext.len() >= 3 && new_ext.len() <= 2 && renames.len() >= 50 {
        v.findings.push(Finding::new(
            "behavior.extension-collapse",
            Category::Behavior,
            20,
            format!(
                "{} old extensions -> {} new {:?}",
                old_ext.len(),
                new_ext.len(),
                new_ext
            ),
        ));
    }
    v
}
/// Lowercased extension of a path or archive-member name, or empty when
/// there is none.
fn ext(p: &str) -> String {
    Path::new(p)
        .extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default()
}

/// Beaconing: coefficient of variation of inter-arrival times.
/// CV < 0.4 with n > 20 is beacon-shaped; legit HTTP usually CV > 1.5.
pub fn beacon_verdict(label: &str, timestamps_secs: &[f64]) -> Verdict {
    let mut v = Verdict {
        path: label.into(),
        format: "beacon".into(),
        ..Default::default()
    };
    if timestamps_secs.len() < 21 {
        v.errors.push(format!(
            "only {} samples; need >20 intervals for beacon stats",
            timestamps_secs.len()
        ));
        return v;
    }
    let mut ts = timestamps_secs.to_vec();
    ts.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let gaps: Vec<f64> = ts.windows(2).map(|w| w[1] - w[0]).collect();
    let mean = gaps.iter().sum::<f64>() / gaps.len() as f64;
    if mean <= 0.0 {
        return v;
    }
    let var = gaps.iter().map(|g| (g - mean).powi(2)).sum::<f64>() / gaps.len() as f64;
    let cv = var.sqrt() / mean;
    if cv < 0.4 {
        v.findings.push(Finding::new("behavior.beaconing", Category::Behavior, 20,
            format!("{} connections, mean interval {:.1}s, CV {:.3} (<0.4 beacon-shaped; whitelist NTP/health-checks)",
                ts.len(), mean, cv)));
    } else {
        v.errors.push(format!(
            "CV {:.3} over {} connections: not beacon-shaped",
            cv,
            ts.len()
        ));
    }
    v
}

/// Canary: plant files, check later whether they were modified/renamed.
/// Cheapest high-confidence ransomware signal. Caller owns the directory.
pub fn plant_canaries(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    std::fs::create_dir_all(dir)?;
    let mut out = Vec::new();
    for name in [
        "canary-aaa-do-not-touch.txt",
        "canary-mmm-do-not-touch.docx",
        "canary-zzz-do-not-touch.pdf",
    ] {
        let p = dir.join(name);
        std::fs::write(
            &p,
            b"virust canary: modification means something rewrote files here\n",
        )?;
        out.push(p);
    }
    Ok(out)
}
/// Re-check planted canary files and report any that were modified,
/// renamed, or removed; backs `virust canary check`.
pub fn check_canaries(paths: &[PathBuf]) -> Verdict {
    let mut v = Verdict {
        path: "canary".into(),
        format: "behavior".into(),
        ..Default::default()
    };
    for p in paths {
        match std::fs::read(p) {
            Ok(d) if d.starts_with(b"virust canary") => {}
            Ok(_) => v.findings.push(Finding::new(
                "behavior.canary-modified",
                Category::Behavior,
                30,
                format!("canary modified: {}", p.display()),
            )),
            Err(_) => v.findings.push(Finding::new(
                "behavior.canary-missing",
                Category::Behavior,
                30,
                format!("canary missing/renamed: {}", p.display()),
            )),
        }
    }
    v
}

/// Watch a directory for `dur`, collecting rename/create events via notify,
/// then judge ransomware shape. Daemon-shaped only here, opt-in, bounded.
pub fn watch_dir(dir: &Path, dur: Duration) -> Verdict {
    use notify::{RecursiveMode, Watcher};
    let (tx, rx) = std::sync::mpsc::channel();
    let mut watcher = match notify::recommended_watcher(move |res| {
        let _ = tx.send(res);
    }) {
        Ok(w) => w,
        Err(e) => {
            let mut v = Verdict {
                path: dir.to_string_lossy().into(),
                format: "watch".into(),
                ..Default::default()
            };
            v.errors.push(format!("watcher failed: {}", e));
            return v;
        }
    };
    if let Err(e) = watcher.watch(dir, RecursiveMode::Recursive) {
        let mut v = Verdict {
            path: dir.to_string_lossy().into(),
            format: "watch".into(),
            ..Default::default()
        };
        v.errors.push(format!("watch failed: {}", e));
        return v;
    }
    /// Record the current file set under a directory for watch diffing.
    fn snapshot(dir: &Path, out: &mut HashSet<String>) {
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    snapshot(&p, out);
                } else {
                    out.insert(p.to_string_lossy().into_owned());
                }
            }
        }
    }
    let mut before = HashSet::new();
    snapshot(dir, &mut before);
    let start = Instant::now();
    let mut events: Vec<FileEvent> = Vec::new();
    let mut modified: HashMap<String, usize> = HashMap::new();
    while start.elapsed() < dur {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(Ok(ev)) => {
                use notify::event::{EventKind, ModifyKind, RenameMode};
                for p in &ev.paths {
                    *modified
                        .entry(p.to_string_lossy().into_owned())
                        .or_default() += 1;
                }
                if matches!(
                    ev.kind,
                    EventKind::Modify(ModifyKind::Name(RenameMode::Both))
                ) && ev.paths.len() == 2
                {
                    events.push(FileEvent {
                        path: ev.paths[0].to_string_lossy().into_owned(),
                        renamed_to: Some(ev.paths[1].to_string_lossy().into_owned()),
                    });
                } else if matches!(ev.kind, EventKind::Modify(ModifyKind::Name(_))) {
                    for p in &ev.paths {
                        events.push(FileEvent {
                            path: p.to_string_lossy().into_owned(),
                            renamed_to: Some(String::new()),
                        });
                    }
                }
            }
            Ok(Err(e)) => {
                let mut v = ransomware_verdict(&events, dur);
                v.errors.push(format!(
                    "watch error (events may be dropped under load): {}",
                    e
                ));
                return v;
            }
            Err(_) => {}
        }
    }
    // Snapshot diff: disappeared vs appeared = renames, platform-independent.
    let mut after = HashSet::new();
    snapshot(dir, &mut after);
    let gone: Vec<&String> = before.difference(&after).collect();
    let appeared: Vec<&String> = after.difference(&before).collect();
    if gone.len() >= 10 && appeared.len() >= 10 {
        let synth: Vec<FileEvent> = gone
            .iter()
            .zip(appeared.iter())
            .map(|(g, a)| FileEvent {
                path: (*g).clone(),
                renamed_to: Some((*a).clone()),
            })
            .collect();
        events = synth;
    }
    let mut v = ransomware_verdict(&events, dur);
    v.path = dir.to_string_lossy().into_owned();
    v.errors.push(format!(
        "watched {:?}: {} rename events, {} paths touched",
        dur,
        events.len(),
        modified.len()
    ));
    v
}

/// Opt-in daemon watch (Advanced only): loop bounded watch windows +
/// canary check, print verdicts locally. Report-only, no network, no
/// stored telemetry history. `iterations` None = until killed (systemd
/// unit shipped in packaging/, not installed). Idle cost is the notify
/// watcher + one snapshot diff per window; measured in README.
pub fn daemon_watch<F: FnMut(&Verdict)>(
    dir: &Path,
    window: Duration,
    iterations: Option<u64>,
    mut emit: F,
) {
    let canaries: Vec<PathBuf> = [
        "canary-aaa-do-not-touch.txt",
        "canary-mmm-do-not-touch.docx",
        "canary-zzz-do-not-touch.pdf",
    ]
    .iter()
    .map(|n| dir.join(n))
    .filter(|p| p.exists())
    .collect();
    let mut n = 0u64;
    loop {
        let v = watch_dir(dir, window);
        emit(&v);
        if !canaries.is_empty() {
            let c = check_canaries(&canaries);
            if !c.findings.is_empty() {
                emit(&c);
            }
        }
        n += 1;
        if iterations.map(|max| n >= max).unwrap_or(false) {
            break;
        }
    }
}

/// CRC-32 (IEEE, as zip stores it) for member tamper/corruption checks.
fn crc32(data: &[u8]) -> u32 {
    static TABLE: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();
    let table = TABLE.get_or_init(|| {
        let mut t = [0u32; 256];
        for (i, e) in t.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    0xEDB8_8320 ^ (c >> 1)
                } else {
                    c >> 1
                };
            }
            *e = c;
        }
        t
    });
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc = table[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}

enum ArchiveKind {
    Zip,
    Gzip,
    Tar,
    Ar,
    Unsupported(&'static str),
}

/// Container by content, not name: renamed zip/jar/apk/docx, .tgz,
/// SFX/polyglot zip appended after a stub (EOCD at tail), old v7 tar
/// (no ustar magic; header checksum must validate), ar (.a/.deb).
/// bzip2/xz/zstd/7z/rar are named so they score as unscanned, not clean.
fn archive_kind(data: &[u8]) -> Option<ArchiveKind> {
    if data.starts_with(&[0x1f, 0x8b]) {
        Some(ArchiveKind::Gzip)
    } else if data.starts_with(b"PK\x03\x04")
        || data.starts_with(b"PK\x05\x06")
        || data.starts_with(b"PK\x07\x08")
        || zip_eocd(data).is_some()
    {
        Some(ArchiveKind::Zip)
    } else if data.starts_with(b"!<arch>\n") {
        Some(ArchiveKind::Ar)
    } else if data.len() >= 512 && (&data[257..262] == b"ustar" || tar_header_ok(&data[..512])) {
        Some(ArchiveKind::Tar)
    } else if data.len() > 4 && &data[0..3] == b"BZh" && (b'1'..=b'9').contains(&data[3]) {
        Some(ArchiveKind::Unsupported("bzip2"))
    } else if data.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0]) {
        Some(ArchiveKind::Unsupported("xz"))
    } else if data.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        Some(ArchiveKind::Unsupported("zstd"))
    } else if data.starts_with(&[0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]) {
        Some(ArchiveKind::Unsupported("7z"))
    } else if data.starts_with(b"Rar!\x1a\x07") {
        Some(ArchiveKind::Unsupported("rar"))
    } else {
        None
    }
}

/// Should Advanced recurse into this file? Format-by-magic first, then
/// container extensions (case-insensitive, incl. zip-family office/apk/
/// jar and .deb), then a tail EOCD sniff so a zip appended to an exe
/// (SFX/polyglot, format=pe) is not skipped for wearing an exe name.
pub fn archive_candidate(path: &Path, format: &str) -> bool {
    if matches!(
        format,
        "zip" | "tar" | "gzip" | "archive" | "bzip2" | "xz" | "zstd" | "7z" | "rar"
    ) {
        return true;
    }
    if [
        "zip", "jar", "war", "ear", "apk", "ipa", "docx", "xlsx", "pptx", "epub", "odt", "ods",
        "odp", "tar", "gz", "tgz", "bz2", "tbz2", "xz", "txz", "zst", "7z", "rar", "deb", "a",
    ]
    .contains(&ext(&path.to_string_lossy()).as_str())
    {
        return true;
    }
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    let Ok(len) = f.metadata().map(|m| m.len()) else {
        return false;
    };
    let tail = len.min(22 + 65_535);
    if tail < 22 || f.seek(SeekFrom::End(-(tail as i64))).is_err() {
        return false;
    }
    let mut buf = vec![0u8; tail as usize];
    f.read_exact(&mut buf).is_ok() && zip_eocd(&buf).is_some()
}

/// Bounded archive recursion: zip (stored+deflate, central directory),
/// tar (ustar/GNU longname/pax), gzip (multi-member), ar (.a/.deb),
/// depth/size/ratio capped. Members scanned with the same core;
/// verdicts prefixed archive!member. Unscannable shapes (encrypted,
/// unsupported method/container, corrupt, truncated, CRC/size mismatch)
/// are low-scored findings, never silent skips.
pub fn scan_archive(path: &Path, data: &[u8], depth: usize) -> Vec<Verdict> {
    let mut out = Vec::new();
    if depth > 3 {
        return out;
    }
    match archive_kind(data) {
        Some(ArchiveKind::Gzip) => {
            // Multi-member: concatenated gzip members are one stream to
            // tar/gunzip; a single-member decoder would stop at member 1.
            let mut d = flate2::read::MultiGzDecoder::new(data);
            let mut buf = Vec::new();
            match d.by_ref().take((64 << 20) + 1).read_to_end(&mut buf) {
                Ok(_) => {
                    if buf.len() > 64 << 20 {
                        out.push(archive_finding(
                            path,
                            "gzip-member",
                            "archive.member-too-large",
                            8,
                            "gzip member expands past 64 MiB cap; scanned first 64 MiB".into(),
                        ));
                        buf.truncate(64 << 20);
                    }
                    if !buf.is_empty() {
                        member_verdict(path, "gzip-member", &buf, depth, &mut out);
                    }
                }
                Err(e) => out.push(archive_finding(
                    path,
                    "gzip-member",
                    "archive.corrupt-member",
                    8,
                    format!("gzip stream corrupt/truncated; contents not scanned: {}", e),
                )),
            }
        }
        Some(ArchiveKind::Zip) => out.extend(scan_zip(path, data, depth)),
        Some(ArchiveKind::Tar) => out.extend(scan_tar(path, data, depth)),
        Some(ArchiveKind::Ar) => out.extend(scan_ar(path, data, depth)),
        Some(ArchiveKind::Unsupported(name)) => out.push(archive_finding(
            path,
            "",
            "archive.unsupported-container",
            6,
            format!(
                "{} container; contents not scanned (no decoder in this tier)",
                name
            ),
        )),
        None => {}
    }
    out
}

/// Windows-normalised component class: Win32 strips trailing
/// spaces and dots per component, so `.. `, `...` and `.. .`
/// all resolve as `..` on extraction there while a lexical
/// POSIX check sees an ordinary name (probe-confirmed miss:
/// `.. /evil.exe` scored clean). All-dots (len >= 2) after
/// trimming trailing spaces/dots-mix counts as parent; a single
/// dot / empty is current-dir.
fn comp_is_parent(comp: &str) -> bool {
    // `..`, `.. `, `...`, `.. .`: starts with a dot, then only
    // dots/spaces, at least two dots total. `foo..`/`..foo`/
    // ` ..` (leading space is literal) stay ordinary names.
    comp.starts_with('.')
        && comp.chars().all(|c| c == '.' || c == ' ')
        && comp.matches('.').count() >= 2
}

/// Absolute under either OS: `/...`, UNC (covered by `/`), or a
/// Windows drive prefix — including drive-*relative* `C:evil.exe`,
/// which resolves against that drive's cwd, not the extraction
/// dir (probe-confirmed miss).
fn is_absolute(n: &str) -> bool {
    n.starts_with('/')
        || (n.len() > 1
            && n.as_bytes()[0].is_ascii_alphabetic()
            && n.as_bytes()[1] == b':')
}

/// Lexical extraction-escape check: absolute (incl. Windows drive) or
/// `..` climbing above the extraction root. `a/../b` and `foo..bar`
/// stay inside and score nothing.
fn name_escapes(name: &str) -> bool {
    let n = name.replace('\\', "/");
    if is_absolute(&n) {
        return true;
    }
    let mut depth = 0i64;
    for comp in n.split('/') {
        match comp {
            "" | "." => {}
            c if comp_is_parent(c) => {
                depth -= 1;
                if depth < 0 {
                    return true;
                }
            }
            _ => depth += 1,
        }
    }
    false
}

/// Link target escape, resolved against the member's own directory:
/// `lib/libfoo.so -> ../libfoo.so.1` is ordinary and clean; a root
/// symlink to `../../etc/passwd` or any absolute target escapes.
fn link_escapes(member: &str, link: &str) -> bool {
    let l = link.replace('\\', "/");
    if is_absolute(&l) {
        return true;
    }
    let parent = member.replace('\\', "/");
    let mut depth = parent
        .rsplit_once('/')
        .map(|(dir, _)| {
            dir.split('/')
                .filter(|c| !c.is_empty() && *c != ".")
                .count() as i64
        })
        .unwrap_or(0);
    for comp in l.split('/') {
        match comp {
            "" | "." => {}
            c if comp_is_parent(c) => {
                depth -= 1;
                if depth < 0 {
                    return true;
                }
            }
            _ => depth += 1,
        }
    }
    false
}

/// Scan one archive member's bytes and append its verdict, recursing into
/// nested archives within the depth bound.
fn member_verdict(path: &Path, name: &str, bytes: &[u8], depth: usize, out: &mut Vec<Verdict>) {
    let label = format!("{}!{}", path.display(), name);
    // Zip-slip / absolute member names are themselves a finding.
    if name_escapes(name) {
        let mut v = Verdict {
            path: label.clone(),
            format: "archive-member".into(),
            ..Default::default()
        };
        v.findings.push(Finding::new(
            "archive.path-traversal-name",
            Category::Archive,
            20,
            format!("member name escapes extraction dir: {}", name),
        ));
        out.push(v);
    }
    let v = crate::scan_bytes(&label, bytes);
    if !v.findings.is_empty() {
        out.push(v);
    }
    if depth < 3 && archive_kind(bytes).is_some() {
        out.extend(scan_archive(Path::new(&label), bytes, depth + 1));
    }
}

/// Build a verdict carrying a single archive-structure finding (escape,
/// duplicate, tampering, unsupported member).
fn archive_finding(
    path: &Path,
    name: &str,
    id: &'static str,
    points: u32,
    evidence: String,
) -> Verdict {
    let mut v = Verdict {
        path: format!("{}!{}", path.display(), name),
        format: "archive-member".into(),
        ..Default::default()
    };
    v.findings
        .push(Finding::new(id, Category::Archive, points, evidence));
    v
}

/// Decompress (stored/deflate) and scan one zip member. Returns false
/// when the 256 MiB total-expansion cap stops the whole archive.
struct ZipMember<'a> {
    name: &'a str,
    method: u16,
    flags: u16,
    comp: &'a [u8],
    crc: Option<u32>,
    uncomp_size: Option<u64>,
    /// Unix mode from central-directory external attributes (only when
    /// version-made-by says Unix); local headers carry no mode.
    unix_mode: Option<u32>,
}

/// Extract and scan one ZIP member under the size/depth bounds, flagging
/// encrypted or unsupported members instead of treating them as clean.
fn zip_member(
    path: &Path,
    m: ZipMember,
    depth: usize,
    total_out: &mut u64,
    out: &mut Vec<Verdict>,
) -> bool {
    let (name, method, flags, comp) = (m.name, m.method, m.flags, m.comp);
    if flags & 0x1 != 0 {
        out.push(archive_finding(
            path,
            name,
            "archive.encrypted-member",
            8,
            format!("member {} is encrypted; contents not scanned", name),
        ));
        return true;
    }
    let decoded: Result<Vec<u8>, String> = match method {
        0 => Ok(comp.to_vec()),
        8 => {
            let mut d = flate2::read::DeflateDecoder::new(comp);
            let mut buf = Vec::new();
            // Cap decompressed member at 64 MiB, total 256 MiB (zip-bomb guard).
            d.by_ref()
                .take((64 << 20) + 1)
                .read_to_end(&mut buf)
                .map(|_| buf)
                .map_err(|e| e.to_string())
        }
        _ => {
            out.push(archive_finding(
                path,
                name,
                "archive.unsupported-method",
                6,
                format!(
                    "member {} uses compression method {}; contents not scanned",
                    name, method
                ),
            ));
            return true;
        }
    };
    let mut bytes = match decoded {
        Ok(b) => b,
        Err(e) => {
            out.push(archive_finding(
                path,
                name,
                "archive.corrupt-member",
                8,
                format!(
                    "member {} deflate stream corrupt/truncated; contents not scanned: {}",
                    name, e
                ),
            ));
            return true;
        }
    };
    let capped = bytes.len() > 64 << 20;
    if capped {
        out.push(archive_finding(
            path,
            name,
            "archive.member-too-large",
            8,
            format!(
                "member {} expands past 64 MiB cap; scanned first 64 MiB",
                name
            ),
        ));
        bytes.truncate(64 << 20);
    }
    *total_out += bytes.len() as u64;
    if *total_out > 256 << 20 {
        let mut v = Verdict {
            path: path.to_string_lossy().into(),
            format: "archive".into(),
            ..Default::default()
        };
        v.findings.push(Finding::new(
            "archive.expansion-cap",
            Category::Archive,
            15,
            "archive expansion exceeded 256 MiB cap; stopped (zip-bomb shape)",
        ));
        out.push(v);
        return false;
    }
    if !comp.is_empty() && bytes.len() / comp.len() > 100 && bytes.len() > 1 << 20 {
        out.push(archive_finding(
            path,
            name,
            "archive.high-ratio",
            12,
            format!(
                "member expands {}x ({} -> {} bytes)",
                bytes.len() / comp.len(),
                comp.len(),
                bytes.len()
            ),
        ));
    }
    // Directory-vs-content disagreement is a tamper/anti-analysis shape:
    // listing tools trust the directory, extractors hit the bytes.
    if !capped {
        if let Some(want) = m.uncomp_size {
            if bytes.len() as u64 != want {
                out.push(archive_finding(
                    path,
                    name,
                    "archive.size-mismatch",
                    10,
                    format!(
                        "member {} directory claims {} uncompressed bytes, decoded {}",
                        name,
                        want,
                        bytes.len()
                    ),
                ));
            }
        }
        if let Some(want) = m.crc {
            let got = crc32(&bytes);
            if got != want {
                out.push(archive_finding(
                    path,
                    name,
                    "archive.crc-mismatch",
                    10,
                    format!(
                        "member {} CRC mismatch: directory {:08x}, content {:08x}",
                        name, want, got
                    ),
                ));
            }
        }
    }
    // Unix symlink member: content is the link target, not a file.
    // Extraction creates the link, and a later member can write through
    // it — the classic zip-slip-by-symlink. Same check/scores as tar.
    if let Some(mode) = m.unix_mode {
        if mode & 0o170000 == 0o120000 {
            let target = String::from_utf8_lossy(&bytes)
                .trim_end_matches('\0')
                .to_string();
            if name_escapes(name) {
                out.push(archive_finding(
                    path,
                    name,
                    "archive.path-traversal-name",
                    20,
                    format!("member name escapes extraction dir: {}", name),
                ));
            }
            if link_escapes(name, &target) {
                out.push(archive_finding(
                    path,
                    name,
                    "archive.link-traversal",
                    15,
                    format!(
                        "symlink member {} links outside extraction dir: {}",
                        name, target
                    ),
                ));
            }
            return true;
        }
        // Setuid/setgid regular member: extraction (as root, preserving
        // modes) plants a privileged binary. Distro tarballs do this
        // legitimately, so low score, evidence only.
        if mode & 0o6000 != 0 && matches!(mode & 0o170000, 0 | 0o100000) {
            out.push(archive_finding(
                path,
                name,
                "archive.setuid-member",
                10,
                format!("member {} has setuid/setgid mode {:o}", name, mode),
            ));
        }
    }
    member_verdict(path, name, &bytes, depth, out);
    true
}

struct CentralEntry {
    name: String,
    method: u16,
    flags: u16,
    comp_size: u64,
    uncomp_size: u64,
    crc: u32,
    local_offset: u64,
    unix_mode: Option<u32>,
}

struct CentralDir {
    entries: Vec<CentralEntry>,
    declared: u64,
    /// Absolute offset where the central directory starts in this file.
    cd_start: usize,
    /// Bytes prepended before the zip proper (SFX stub/polyglot);
    /// directory offsets are relative to the zip start, not file start.
    shift: u64,
}

/// Read a little-endian u16 at a byte offset; callers bounds-check first.
fn u16le(d: &[u8], i: usize) -> u16 {
    u16::from_le_bytes([d[i], d[i + 1]])
}
/// Read a little-endian u32 at a byte offset; callers bounds-check first.
fn u32le(d: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([d[i], d[i + 1], d[i + 2], d[i + 3]])
}
/// Read a little-endian u64 at a byte offset; callers bounds-check first.
fn u64le(d: &[u8], i: usize) -> u64 {
    u64::from_le_bytes([
        d[i],
        d[i + 1],
        d[i + 2],
        d[i + 3],
        d[i + 4],
        d[i + 5],
        d[i + 6],
        d[i + 7],
    ])
}

/// End Of Central Directory position: scan the tail window backwards
/// for the signature whose comment length lands exactly on EOF.
fn zip_eocd(data: &[u8]) -> Option<usize> {
    if data.len() < 22 {
        return None;
    }
    let window = data.len().min(22 + 65_535);
    let start = data.len() - window;
    (start..=data.len() - 22).rev().find(|&i| {
        &data[i..i + 4] == b"PK\x05\x06" && i + 22 + u16le(data, i + 20) as usize == data.len()
    })
}

/// Parse the central directory via the EOCD (ZIP64 locator/record
/// honoured, prepended-stub shift applied). This is what makes
/// data-descriptor members scannable: their local headers carry
/// comp_size 0, the real sizes live only here. None = no usable
/// directory; caller falls back to the local-header walk.
/// All offsets/sizes bounds-checked.
fn zip_central_directory(data: &[u8]) -> Option<CentralDir> {
    let eocd = zip_eocd(data)?;
    let mut total = u16le(data, eocd + 10) as u64;
    let mut cd_size = u32le(data, eocd + 12) as u64;
    let mut cd_offset = u32le(data, eocd + 16) as u64;
    // Where the central directory actually ends in this file.
    let mut cd_end_actual = eocd as i128;
    if total == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF {
        // ZIP64: locator (20 bytes) sits right before the EOCD, record
        // before that. Stored record offset is zip-relative, so with a
        // prepended stub it misses; the record's fixed 56-byte form
        // right before the locator is the other candidate.
        if eocd < 20 || &data[eocd - 20..eocd - 16] != b"PK\x06\x07" {
            return None;
        }
        let stored = usize::try_from(u64le(data, eocd - 12)).unwrap_or(usize::MAX);
        let rec = [stored, eocd.saturating_sub(76)]
            .into_iter()
            .find(|&r| r + 56 <= eocd - 20 && &data[r..r + 4] == b"PK\x06\x06")?;
        total = u64le(data, rec + 32);
        cd_size = u64le(data, rec + 40);
        cd_offset = u64le(data, rec + 48);
        cd_end_actual = rec as i128;
    }
    let shift = cd_end_actual - cd_size as i128 - cd_offset as i128;
    if shift < 0 {
        return None;
    }
    let shift = shift as u64;
    let mut i = usize::try_from(cd_offset.checked_add(shift)?).ok()?;
    let cd_end = i
        .checked_add(usize::try_from(cd_size).ok()?)?
        .min(data.len());
    let cd_start = i;
    let mut entries = Vec::new();
    while (entries.len() as u64) < total && i + 46 <= cd_end && &data[i..i + 4] == b"PK\x01\x02" {
        let flags = u16le(data, i + 8);
        let method = u16le(data, i + 10);
        let crc = u32le(data, i + 16);
        let mut comp_size = u32le(data, i + 20) as u64;
        let mut uncomp_size = u32le(data, i + 24) as u64;
        let name_len = u16le(data, i + 28) as usize;
        let extra_len = u16le(data, i + 30) as usize;
        let comment_len = u16le(data, i + 32) as usize;
        let mut local_offset = u32le(data, i + 42) as u64;
        let name_start = i + 46;
        let extra_start = name_start.checked_add(name_len)?;
        let next = extra_start
            .checked_add(extra_len)?
            .checked_add(comment_len)?;
        if next > cd_end {
            break;
        }
        let name = String::from_utf8_lossy(&data[name_start..extra_start]).into_owned();
        // ZIP64 extra field (0x0001): values present, in order, only for
        // fields saturated at 0xFFFFFFFF in the fixed part.
        if comp_size == 0xFFFF_FFFF || uncomp_size == 0xFFFF_FFFF || local_offset == 0xFFFF_FFFF {
            let mut j = extra_start;
            while j + 4 <= extra_start + extra_len {
                let tag = u16le(data, j);
                let len = u16le(data, j + 2) as usize;
                let body = j + 4;
                if body + len > extra_start + extra_len {
                    break;
                }
                if tag == 0x0001 {
                    let mut k = body;
                    for slot in [&mut uncomp_size, &mut comp_size, &mut local_offset] {
                        if *slot == 0xFFFF_FFFF && k + 8 <= body + len {
                            *slot = u64le(data, k);
                            k += 8;
                        }
                    }
                }
                j = body + len;
            }
        }
        // External attributes hold a Unix mode in the high 16 bits,
        // but only when version-made-by's OS byte says Unix (3);
        // DOS/FAT attributes in the same field mean something else.
        let unix_mode = if u16le(data, i + 4) >> 8 == 3 {
            Some(u32le(data, i + 38) >> 16)
        } else {
            None
        };
        entries.push(CentralEntry {
            name,
            method,
            flags,
            comp_size,
            uncomp_size,
            crc,
            local_offset: local_offset.saturating_add(shift),
            unix_mode,
        });
        i = next;
    }
    if entries.is_empty() {
        None
    } else {
        Some(CentralDir {
            entries,
            declared: total,
            cd_start,
            shift,
        })
    }
}

/// Parse the ZIP central directory (with local-header cross-checks) and
/// scan each member; structural tampering becomes findings, not clean
/// results.
fn scan_zip(path: &Path, data: &[u8], depth: usize) -> Vec<Verdict> {
    let mut out = Vec::new();
    let mut total_out: u64 = 0;
    const MAX_MEMBERS: usize = 10_000;
    if let Some(cd) = zip_central_directory(data) {
        if cd.shift > 0 {
            out.push(archive_finding(path, "", "archive.appended-zip", 6,
                format!("zip starts {} bytes into the file (SFX stub/polyglot shape); members scanned at shifted offsets", cd.shift)));
        }
        if (cd.entries.len() as u64) < cd.declared {
            out.push(archive_finding(
                path,
                "",
                "archive.central-directory-truncated",
                10,
                format!(
                    "central directory declares {} members, only {} parseable",
                    cd.declared,
                    cd.entries.len()
                ),
            ));
        }
        if cd.entries.len() > MAX_MEMBERS {
            out.push(archive_finding(
                path,
                "",
                "archive.too-many-members",
                10,
                format!(
                    "{} members; only first {} scanned",
                    cd.entries.len(),
                    MAX_MEMBERS
                ),
            ));
        }
        let mut seen: HashSet<&str> = HashSet::new();
        // Byte ranges [local_offset, comp_end) already claimed, for
        // overlap/alias detection below.
        let mut ranges: Vec<(usize, usize)> = Vec::new();
        let mut stopped = false;
        for e in cd.entries.iter().take(MAX_MEMBERS) {
            if !seen.insert(e.name.as_str()) {
                out.push(archive_finding(
                    path,
                    &e.name,
                    "archive.duplicate-member",
                    6,
                    format!(
                        "member name {} appears more than once; extraction overwrites",
                        e.name
                    ),
                ));
            }
            let lo = match usize::try_from(e.local_offset) {
                Ok(v) if v + 30 <= data.len() && &data[v..v + 4] == b"PK\x03\x04" => v,
                _ => {
                    out.push(archive_finding(
                        path,
                        &e.name,
                        "archive.truncated-member",
                        10,
                        format!(
                            "member {} local header at {} missing/out of bounds",
                            e.name, e.local_offset
                        ),
                    ));
                    continue;
                }
            };
            let lname_len = u16le(data, lo + 26) as usize;
            let lextra_len = u16le(data, lo + 28) as usize;
            let data_start = lo + 30 + lname_len + lextra_len;
            if data_start > data.len() {
                out.push(archive_finding(
                    path,
                    &e.name,
                    "archive.truncated-member",
                    10,
                    format!("member {} local header overruns file", e.name),
                ));
                continue;
            }
            // Central vs local name disagreement is an anti-analysis shape:
            // tools listing one name extract another.
            let local_name =
                String::from_utf8_lossy(&data[lo + 30..lo + 30 + lname_len]).into_owned();
            if local_name != e.name {
                out.push(archive_finding(
                    path,
                    &e.name,
                    "archive.name-mismatch",
                    10,
                    format!("central name {:?} != local name {:?}", e.name, local_name),
                ));
            }
            let comp_end = match usize::try_from(e.comp_size)
                .ok()
                .and_then(|s| data_start.checked_add(s))
            {
                Some(end) if end <= data.len() => end,
                _ => {
                    out.push(archive_finding(
                        path,
                        &e.name,
                        "archive.truncated-member",
                        10,
                        format!(
                            "member {} claims {} compressed bytes past end of file",
                            e.name, e.comp_size
                        ),
                    ));
                    continue;
                }
            };
            // Overlapping/aliased member ranges (incl. data running
            // into the central directory) are a parser-differential
            // shape: different readers extract different bytes. Some
            // dedup writers alias identical members legitimately, so
            // low score. Still scanned either way.
            if comp_end > cd.cd_start || ranges.iter().any(|&(s, en)| lo < en && s < comp_end) {
                out.push(archive_finding(
                    path,
                    &e.name,
                    "archive.overlapping-member",
                    8,
                    format!(
                        "member {} byte range {}..{} overlaps another member or the central directory",
                        e.name, lo, comp_end
                    ),
                ));
            }
            ranges.push((lo, comp_end));
            if !zip_member(
                path,
                ZipMember {
                    name: &e.name,
                    method: e.method,
                    flags: e.flags,
                    comp: &data[data_start..comp_end],
                    crc: Some(e.crc),
                    uncomp_size: Some(e.uncomp_size),
                    unix_mode: e.unix_mode,
                },
                depth,
                &mut total_out,
                &mut out,
            ) {
                stopped = true;
                break;
            }
        }
        // Hidden local members: walk the local headers sequentially
        // from the zip start; a header whose offset no central entry
        // claims is invisible to directory-listing tools but visible
        // to local-walk extractors. Flag it and scan its contents.
        // Any non-local-header bytes (signing block, extra-data
        // record, descriptor misalignment) stop the walk silently —
        // no finding, rather than guessing at gaps.
        if !stopped {
            let known: HashMap<u64, &CentralEntry> =
                cd.entries.iter().map(|e| (e.local_offset, e)).collect();
            // Data-descriptor length after a member with flag bit 3:
            // optional signature + crc/comp/uncomp (8-byte sizes in
            // ZIP64). Wrong guesses just stop the walk (see above).
            let descriptor_len = |at: usize, flags: u16, zip64: bool| -> usize {
                if flags & 0x8 == 0 {
                    0
                } else {
                    let sig =
                        usize::from(at + 4 <= data.len() && &data[at..at + 4] == b"PK\x07\x08") * 4;
                    sig + if zip64 { 20 } else { 12 }
                }
            };
            let mut pos = usize::try_from(cd.shift).unwrap_or(usize::MAX);
            while pos + 30 <= cd.cd_start && &data[pos..pos + 4] == b"PK\x03\x04" {
                let lname_len = u16le(data, pos + 26) as usize;
                let lextra_len = u16le(data, pos + 28) as usize;
                let data_start = pos + 30 + lname_len + lextra_len;
                if data_start > cd.cd_start {
                    break;
                }
                if let Some(e) = known.get(&(pos as u64)) {
                    let comp_end = match usize::try_from(e.comp_size)
                        .ok()
                        .and_then(|s| data_start.checked_add(s))
                    {
                        Some(end) if end <= cd.cd_start => end,
                        _ => break,
                    };
                    let zip64 = e.comp_size > 0xFFFF_FFFF || e.uncomp_size > 0xFFFF_FFFF;
                    pos = comp_end + descriptor_len(comp_end, e.flags, zip64);
                    continue;
                }
                let name =
                    String::from_utf8_lossy(&data[pos + 30..pos + 30 + lname_len]).into_owned();
                let flags = u16le(data, pos + 6);
                let method = u16le(data, pos + 8);
                let comp_size = u32le(data, pos + 18) as usize;
                out.push(archive_finding(
                    path,
                    &name,
                    "archive.hidden-local-member",
                    12,
                    format!(
                        "local member {} at offset {} has no central-directory entry; directory listings hide it",
                        name, pos
                    ),
                ));
                if comp_size == 0 && flags & 0x8 != 0 {
                    break; // size lives in a descriptor; cannot walk on
                }
                let comp_end = data_start.saturating_add(comp_size).min(data.len());
                let (crc, uncomp) = if flags & 0x8 != 0 {
                    (None, None)
                } else {
                    (
                        Some(u32le(data, pos + 14)),
                        Some(u32le(data, pos + 22) as u64),
                    )
                };
                if !zip_member(
                    path,
                    ZipMember {
                        name: &name,
                        method,
                        flags,
                        comp: &data[data_start..comp_end],
                        crc,
                        uncomp_size: uncomp,
                        unix_mode: None,
                    },
                    depth,
                    &mut total_out,
                    &mut out,
                ) {
                    break;
                }
                pos = comp_end + descriptor_len(comp_end, flags, false);
            }
        }
        return out;
    }
    // Fallback: local-header walk (no usable central directory).
    let mut i = 0usize;
    let mut seen: HashSet<String> = HashSet::new();
    while i + 30 <= data.len() && &data[i..i + 4] == b"PK\x03\x04" {
        let flags = u16le(data, i + 6);
        let method = u16le(data, i + 8);
        let comp_size = u32le(data, i + 18) as usize;
        let name_len = u16le(data, i + 26) as usize;
        let extra_len = u16le(data, i + 28) as usize;
        let name_start = i + 30;
        let data_start = name_start + name_len + extra_len;
        if data_start > data.len() {
            break;
        }
        let name = String::from_utf8_lossy(&data[name_start..name_start + name_len]).into_owned();
        // Data-descriptor member (flag bit 3) with no central directory:
        // size unknown here, cannot walk further. Say so; a plain
        // comp_size 0 is just an empty member, keep walking past it.
        if comp_size == 0 && flags & 0x8 != 0 {
            out.push(archive_finding(path, &name, "archive.data-descriptor-no-directory", 8,
                format!("member {} uses a data descriptor and no central directory is usable; it and any following members not scanned", name)));
            break;
        }
        if !seen.insert(name.clone()) {
            out.push(archive_finding(
                path,
                &name,
                "archive.duplicate-member",
                6,
                format!(
                    "member name {} appears more than once; extraction overwrites",
                    name
                ),
            ));
        }
        let comp_end = (data_start + comp_size).min(data.len());
        // Local CRC/sizes are real only without a data descriptor.
        let (crc, uncomp) = if flags & 0x8 != 0 {
            (None, None)
        } else {
            (Some(u32le(data, i + 14)), Some(u32le(data, i + 22) as u64))
        };
        if !zip_member(
            path,
            ZipMember {
                name: &name,
                method,
                flags,
                comp: &data[data_start..comp_end],
                crc,
                uncomp_size: uncomp,
                unix_mode: None,
            },
            depth,
            &mut total_out,
            &mut out,
        ) {
            break;
        }
        i = comp_end;
    }
    out
}

/// Parse a tar header octal numeric field, tolerating spaces and NUL
/// termination.
fn tar_octal(field: &[u8]) -> Option<u64> {
    let s = String::from_utf8_lossy(field);
    let s = s.trim_matches(|c| c == '\0' || c == ' ');
    if s.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(s, 8).ok()
}

/// Header sanity: printable name, octal size, checksum (unsigned or
/// signed sum, checksum field counted as spaces) matches. This is also
/// the v7-tar detector, so keep it strict enough for random data.
fn tar_header_ok(hdr: &[u8]) -> bool {
    if hdr.len() < 512 {
        return false;
    }
    let name_end = hdr[..100].iter().position(|&b| b == 0).unwrap_or(100);
    if name_end == 0 || !hdr[..name_end].iter().all(|&b| (0x20..0x7f).contains(&b)) {
        return false;
    }
    if tar_octal(&hdr[124..136]).is_none() && hdr[124] & 0x80 == 0 {
        return false;
    }
    let Some(stored) = tar_octal(&hdr[148..156]) else {
        return false;
    };
    let unsigned: u64 = hdr
        .iter()
        .enumerate()
        .map(|(i, &b)| {
            if (148..156).contains(&i) {
                b' ' as u64
            } else {
                b as u64
            }
        })
        .sum();
    let signed: i64 = hdr
        .iter()
        .enumerate()
        .map(|(i, &b)| {
            if (148..156).contains(&i) {
                b' ' as i64
            } else {
                b as i8 as i64
            }
        })
        .sum();
    stored == unsigned || stored == signed as u64
}

/// Member size from a tar header, including base-256 encoding.
fn tar_size(hdr: &[u8]) -> u64 {
    // GNU base-256: high bit set, big-endian magnitude in the rest.
    if hdr[124] & 0x80 != 0 {
        let mut v: u64 = (hdr[124] & 0x7f) as u64;
        for &b in &hdr[125..136] {
            v = v.saturating_mul(256).saturating_add(b as u64);
        }
        v
    } else {
        tar_octal(&hdr[124..136]).unwrap_or(0)
    }
}

/// Decode a NUL-terminated tar header string field lossily.
fn tar_str(field: &[u8]) -> String {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).into_owned()
}

/// pax extended header records: "<len> <key>=<value>\n" repeated.
fn pax_overrides(
    content: &[u8],
    name: &mut Option<String>,
    link: &mut Option<String>,
    size: &mut Option<u64>,
) {
    let text = String::from_utf8_lossy(content);
    let mut rest = text.as_ref();
    while !rest.is_empty() {
        let Some(sp) = rest.find(' ') else { break };
        let Ok(len) = rest[..sp].parse::<usize>() else {
            break;
        };
        if len <= sp + 1 || len > rest.len() {
            break;
        }
        let rec = rest[sp + 1..len].trim_end_matches('\n');
        if let Some((k, v)) = rec.split_once('=') {
            match k {
                "path" => *name = Some(v.to_string()),
                "linkpath" => *link = Some(v.to_string()),
                "size" => *size = v.parse().ok(),
                _ => {}
            }
        }
        rest = &rest[len..];
    }
}

/// Walk tar members (ustar/GNU longname/pax overrides) and scan each,
/// flagging link escapes, setuid members, and duplicates.
fn scan_tar(path: &Path, data: &[u8], depth: usize) -> Vec<Verdict> {
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut members = 0usize;
    let mut seen_names: HashSet<String> = HashSet::new();
    let mut total_scanned: u64 = 0;
    // GNU longname/longlink ('L'/'K') and pax ('x') describe the NEXT entry.
    let (mut pend_name, mut pend_link, mut pend_size) =
        (None::<String>, None::<String>, None::<u64>);
    while i + 512 <= data.len() {
        let hdr = &data[i..i + 512];
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        if !tar_header_ok(hdr) {
            out.push(archive_finding(
                path,
                "",
                "archive.tar-header-invalid",
                8,
                format!(
                    "tar header at offset {} fails checksum/format; remaining members not scanned",
                    i
                ),
            ));
            return out;
        }
        let typeflag = hdr[156];
        let size = pend_size.take().unwrap_or_else(|| tar_size(hdr));
        let start = i + 512;
        let avail = data.len().saturating_sub(start) as u64;
        let truncated = size > avail;
        let content = &data[start..start + size.min(avail) as usize];
        members += 1;
        if members > 10_000 {
            out.push(archive_finding(
                path,
                "",
                "archive.too-many-members",
                10,
                "more than 10000 tar members; stopped".into(),
            ));
            return out;
        }
        match typeflag {
            b'L' => pend_name = Some(tar_str(content)),
            b'K' => pend_link = Some(tar_str(content)),
            b'x' => pax_overrides(content, &mut pend_name, &mut pend_link, &mut pend_size),
            b'g' => {} // global pax: no per-member name/size override
            _ => {
                let name = pend_name.take().unwrap_or_else(|| {
                    let base = tar_str(&hdr[0..100]);
                    let prefix = tar_str(&hdr[345..500]);
                    if prefix.is_empty() {
                        base
                    } else {
                        format!("{}/{}", prefix, base)
                    }
                });
                let link = pend_link.take().unwrap_or_else(|| tar_str(&hdr[157..257]));
                match typeflag {
                    b'1' | b'2' => {
                        if link_escapes(&name, &link) {
                            out.push(archive_finding(
                                path,
                                &name,
                                "archive.link-traversal",
                                15,
                                format!(
                                    "{} member {} links outside extraction dir: {}",
                                    if typeflag == b'1' {
                                        "hardlink"
                                    } else {
                                        "symlink"
                                    },
                                    name,
                                    link
                                ),
                            ));
                        }
                        if name_escapes(&name) {
                            out.push(archive_finding(
                                path,
                                &name,
                                "archive.path-traversal-name",
                                20,
                                format!("member name escapes extraction dir: {}", name),
                            ));
                        }
                    }
                    b'3' | b'4' | b'6' => out.push(archive_finding(
                        path,
                        &name,
                        "archive.device-member",
                        8,
                        format!(
                            "member {} is a device/fifo node (typeflag {})",
                            name, typeflag as char
                        ),
                    )),
                    b'5' => {
                        if name_escapes(&name) {
                            out.push(archive_finding(
                                path,
                                &name,
                                "archive.path-traversal-name",
                                20,
                                format!("member name escapes extraction dir: {}", name),
                            ));
                        }
                    }
                    _ => {
                        // Duplicate regular member: extraction overwrites
                        // the first copy with the second. Appended tars
                        // do this legitimately, so low score (as zip).
                        if matches!(typeflag, 0 | b'0' | b'7') && !seen_names.insert(name.clone()) {
                            out.push(archive_finding(
                                path,
                                &name,
                                "archive.duplicate-member",
                                6,
                                format!(
                                    "member name {} appears more than once; extraction overwrites",
                                    name
                                ),
                            ));
                        }
                        // Setuid/setgid regular member (mode field):
                        // mode-preserving extraction as root plants a
                        // privileged binary. Legit in distro tarballs,
                        // so low score, evidence only.
                        let mode = tar_octal(&hdr[100..108]).unwrap_or(0);
                        if matches!(typeflag, 0 | b'0' | b'7') && mode & 0o6000 != 0 {
                            out.push(archive_finding(
                                path,
                                &name,
                                "archive.setuid-member",
                                10,
                                format!("member {} has setuid/setgid mode {:o}", name, mode),
                            ));
                        }
                        let scan_len = content.len().min(64 << 20);
                        if content.len() > 64 << 20 {
                            out.push(archive_finding(
                                path,
                                &name,
                                "archive.member-too-large",
                                8,
                                format!(
                                    "member {} is {} bytes; scanned first 64 MiB",
                                    name,
                                    content.len()
                                ),
                            ));
                        }
                        total_scanned += scan_len as u64;
                        if total_scanned > 256 << 20 {
                            out.push(archive_finding(
                                path,
                                "",
                                "archive.expansion-cap",
                                15,
                                "tar members scanned exceeded 256 MiB cap; stopped".into(),
                            ));
                            return out;
                        }
                        member_verdict(path, &name, &content[..scan_len], depth, &mut out);
                    }
                }
                if truncated {
                    out.push(archive_finding(
                        path,
                        &name,
                        "archive.truncated-member",
                        10,
                        format!(
                            "member {} claims {} bytes, only {} present",
                            name, size, avail
                        ),
                    ));
                    return out;
                }
            }
        }
        if truncated {
            out.push(archive_finding(
                path,
                "",
                "archive.truncated-member",
                10,
                format!(
                    "tar metadata entry at offset {} claims {} bytes past end of file",
                    i, size
                ),
            ));
            return out;
        }
        i = start + (size as usize).div_ceil(512) * 512;
    }
    if i < data.len() && data[i..].iter().any(|&b| b != 0) && i + 512 > data.len() {
        out.push(archive_finding(
            path,
            "",
            "archive.truncated-member",
            10,
            format!(
                "{} trailing bytes too short for a tar header",
                data.len() - i
            ),
        ));
    }
    out
}

/// ar archive: static libraries and .deb packages (whose members are
/// control.tar.*/data.tar.*, recursed by member_verdict).
fn scan_ar(path: &Path, data: &[u8], depth: usize) -> Vec<Verdict> {
    let mut out = Vec::new();
    let mut i = 8usize;
    let mut string_table: Vec<u8> = Vec::new();
    let mut members = 0usize;
    while i + 60 <= data.len() {
        let hdr = &data[i..i + 60];
        if &hdr[58..60] != b"`\n" {
            out.push(archive_finding(
                path,
                "",
                "archive.ar-header-invalid",
                8,
                format!(
                    "ar header at offset {} malformed; remaining members not scanned",
                    i
                ),
            ));
            return out;
        }
        let raw_name = String::from_utf8_lossy(&hdr[0..16]).trim().to_string();
        let size: usize = String::from_utf8_lossy(&hdr[48..58])
            .trim()
            .parse()
            .unwrap_or(0);
        let start = i + 60;
        let avail = data.len().saturating_sub(start);
        let truncated = size > avail;
        let content = &data[start..start + size.min(avail)];
        members += 1;
        if members > 10_000 {
            out.push(archive_finding(
                path,
                "",
                "archive.too-many-members",
                10,
                "more than 10000 ar members; stopped".into(),
            ));
            return out;
        }
        if raw_name == "//" {
            string_table = content.to_vec();
        } else if raw_name != "/" && raw_name != "/SYM64/" {
            // BSD "#1/<len>": name is the first len content bytes.
            // GNU "/<offset>": name lives in the "//" string table.
            let (name, body): (String, &[u8]) = if let Some(n) = raw_name
                .strip_prefix("#1/")
                .and_then(|s| s.parse::<usize>().ok())
            {
                let n = n.min(content.len());
                (
                    String::from_utf8_lossy(&content[..n]).into_owned(),
                    &content[n..],
                )
            } else if let Some(off) = raw_name
                .strip_prefix('/')
                .and_then(|s| s.parse::<usize>().ok())
            {
                let tail = string_table.get(off..).unwrap_or(&[]);
                let end = tail.iter().position(|&b| b == b'\n').unwrap_or(tail.len());
                (
                    String::from_utf8_lossy(&tail[..end])
                        .trim_end_matches('/')
                        .to_string(),
                    content,
                )
            } else {
                (raw_name.trim_end_matches('/').to_string(), content)
            };
            let scan_len = body.len().min(64 << 20);
            if body.len() > 64 << 20 {
                out.push(archive_finding(
                    path,
                    &name,
                    "archive.member-too-large",
                    8,
                    format!(
                        "member {} is {} bytes; scanned first 64 MiB",
                        name,
                        body.len()
                    ),
                ));
            }
            member_verdict(path, &name, &body[..scan_len], depth, &mut out);
        }
        if truncated {
            out.push(archive_finding(
                path,
                &raw_name,
                "archive.truncated-member",
                10,
                format!(
                    "ar member {} claims {} bytes, only {} present",
                    raw_name, size, avail
                ),
            ));
            return out;
        }
        i = start + size + (size % 2);
    }
    out
}

/// capa-lite: name capabilities from findings already produced (file scope
/// only; no disassembly). ATT&CK tags are labels, not detection by themselves.
pub fn capa_lite(v: &mut Verdict) {
    let ids: Vec<&str> = v.findings.iter().map(|f| f.id).collect();
    let add = |v: &mut Verdict, id: &'static str, why: &str| {
        v.findings
            .push(Finding::new(id, Category::Capability, 5, why.to_string()));
    };
    if ids.contains(&"imports.injection-kit") {
        add(
            v,
            "capability.inject-remote-process",
            "capability: inject into remote process [T1055]",
        );
    }
    if ids.contains(&"imports.hollowing-kit") {
        add(
            v,
            "capability.process-hollowing",
            "capability: process hollowing [T1055.012]",
        );
    }
    if ids.contains(&"imports.crypto-enumerate") {
        add(
            v,
            "capability.impact-encryption",
            "capability: data encrypted for impact [T1486]",
        );
    }
    if ids.iter().any(|i| i.starts_with("persistence.")) {
        add(
            v,
            "capability.persistence",
            "capability: persistence mechanism present [TA0003]",
        );
    }
    if ids.contains(&"imports.keylog-kit") {
        add(
            v,
            "capability.input-capture",
            "capability: input capture [T1056]",
        );
    }
}

/// YARA-X (opt-in `yara` feature, not in advanced preset): compile
/// user-supplied rules, scan bytes, each matching rule is a finding.
/// Rules are data the user chose; engine never fetches rules itself.
#[cfg(feature = "yara")]
pub fn yara_scan(rules_text: &str, path: &str, data: &[u8]) -> Result<Verdict, String> {
    let rules = yara_x::compile(rules_text).map_err(|e| e.to_string())?;
    let mut scanner = yara_x::Scanner::new(&rules);
    let results = scanner.scan(data).map_err(|e| e.to_string())?;
    let mut v = Verdict {
        path: path.into(),
        size: data.len() as u64,
        format: "yara".into(),
        ..Default::default()
    };
    for rule in results.matching_rules() {
        // Rule identifiers are user data; leak bounded by rule count.
        let id: &'static str = Box::leak(format!("yara.{}", rule.identifier()).into_boxed_str());
        v.findings.push(Finding::new(
            id,
            Category::External,
            20,
            format!("YARA rule {} matched", rule.identifier()),
        ));
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn beacon_regular() {
        let ts: Vec<f64> = (0..30).map(|i| i as f64 * 60.0).collect();
        assert!(beacon_verdict("x", &ts).score() >= 20);
    }
    #[test]
    fn beacon_irregular() {
        let mut t = 0.0;
        let mut ts = Vec::new();
        for i in 0..30 {
            t += ((i * 37) % 90 + 5) as f64;
            ts.push(t);
        }
        assert_eq!(beacon_verdict("x", &ts).score(), 0);
    }
    #[test]
    fn ransomware_shape() {
        let events: Vec<FileEvent> = (0..250)
            .map(|i| FileEvent {
                path: format!(
                    "/home/u/dir{}/file{}.{}",
                    i % 20,
                    i,
                    ["doc", "jpg", "pdf", "txt"][i % 4]
                ),
                renamed_to: Some(format!("/home/u/dir{}/file{}.locked", i % 20, i)),
            })
            .collect();
        let v = ransomware_verdict(&events, Duration::from_secs(120));
        assert!(v.score() >= 45, "{}", v.to_json());
    }
    #[test]
    fn benign_renames_low() {
        let events: Vec<FileEvent> = (0..5)
            .map(|i| FileEvent {
                path: format!("/home/u/a{}.txt", i),
                renamed_to: Some(format!("/home/u/b{}.txt", i)),
            })
            .collect();
        assert_eq!(
            ransomware_verdict(&events, Duration::from_secs(60)).score(),
            0
        );
    }
    #[test]
    fn canary_roundtrip() {
        let dir = std::env::temp_dir().join(format!("virust-canary-test-{}", std::process::id()));
        let paths = plant_canaries(&dir).unwrap();
        assert_eq!(check_canaries(&paths).score(), 0);
        std::fs::write(&paths[0], b"encrypted!").unwrap();
        assert!(check_canaries(&paths).score() >= 30);
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn daemon_bounded_iterations() {
        let dir = std::env::temp_dir().join(format!("virust-daemon-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut seen = 0;
        daemon_watch(&dir, Duration::from_millis(50), Some(2), |_| seen += 1);
        assert_eq!(seen, 2);
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[cfg(feature = "yara")]
    #[test]
    fn yara_rule_matches() {
        let v = yara_scan(
            "rule t { strings: $a = \"evil-marker\" condition: $a }",
            "x.bin",
            b"xx evil-marker yy",
        )
        .unwrap();
        assert!(v.score() >= 20, "{}", v.to_json());
        let clean = yara_scan(
            "rule t { strings: $a = \"evil-marker\" condition: $a }",
            "x.bin",
            b"clean",
        )
        .unwrap();
        assert_eq!(clean.score(), 0);
    }
    #[test]
    fn zip_stored_eicar_member() {
        // Hand-build a stored zip containing EICAR.
        let payload = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        let name = b"evil.txt";
        let mut z = Vec::new();
        z.extend_from_slice(b"PK\x03\x04");
        z.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0]); // ver,flags,method,time,date
        z.extend_from_slice(&[0, 0, 0, 0]); // crc (unchecked by our reader)
        z.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        z.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        z.extend_from_slice(&(name.len() as u16).to_le_bytes());
        z.extend_from_slice(&[0, 0]);
        z.extend_from_slice(name);
        z.extend_from_slice(payload);
        let vs = scan_archive(Path::new("test.zip"), &z, 0);
        assert!(
            vs.iter().any(|v| v.score() >= 70),
            "{:?}",
            vs.iter().map(|v| v.to_json()).collect::<Vec<_>>()
        );
    }

    const EICAR: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    /// Synthetic stored-zip builder: (central_name, local_name, flags,
    /// method, payload, claimed_comp_size). Flag bit 3 = data descriptor
    /// (local sizes zeroed, descriptor after payload). Real CRC written
    /// (reader checks it). No real samples, fixtures only.
    type ZipFixture<'a> = (&'a str, &'a str, u16, u16, &'a [u8], Option<u32>);
    fn build_zip(entries: &[ZipFixture]) -> Vec<u8> {
        build_zip_modes(entries, &[])
    }
    /// modes[i] != 0: central entry i claims Unix made-by + that mode
    /// in external attributes (symlink/setuid fixtures).
    fn build_zip_modes(entries: &[ZipFixture], modes: &[u32]) -> Vec<u8> {
        let mut z = Vec::new();
        let mut central = Vec::new();
        for (idx, (cname, lname, flags, method, payload, claimed)) in entries.iter().enumerate() {
            let mode = modes.get(idx).copied().unwrap_or(0);
            let local_offset = z.len() as u32;
            let comp = claimed.unwrap_or(payload.len() as u32);
            let descriptor = flags & 0x8 != 0;
            z.extend_from_slice(b"PK\x03\x04");
            z.extend_from_slice(&20u16.to_le_bytes());
            z.extend_from_slice(&flags.to_le_bytes());
            z.extend_from_slice(&method.to_le_bytes());
            z.extend_from_slice(&[0, 0, 0, 0]); // time, date
            z.extend_from_slice(&crc32(payload).to_le_bytes());
            if descriptor {
                z.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
            } else {
                z.extend_from_slice(&comp.to_le_bytes());
                z.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            }
            z.extend_from_slice(&(lname.len() as u16).to_le_bytes());
            z.extend_from_slice(&0u16.to_le_bytes());
            z.extend_from_slice(lname.as_bytes());
            z.extend_from_slice(payload);
            if descriptor {
                z.extend_from_slice(b"PK\x07\x08");
                z.extend_from_slice(&crc32(payload).to_le_bytes());
                z.extend_from_slice(&comp.to_le_bytes());
                z.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            }
            central.extend_from_slice(b"PK\x01\x02");
            // made-by (OS byte 3 = Unix when a mode is given), needed
            central.extend_from_slice(&[20, if mode != 0 { 3 } else { 0 }, 20, 0]);
            central.extend_from_slice(&flags.to_le_bytes());
            central.extend_from_slice(&method.to_le_bytes());
            central.extend_from_slice(&[0, 0, 0, 0]); // time, date
            central.extend_from_slice(&crc32(payload).to_le_bytes());
            central.extend_from_slice(&comp.to_le_bytes());
            central.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            central.extend_from_slice(&(cname.len() as u16).to_le_bytes());
            central.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]); // extra, comment, disk, int-attrs
            central.extend_from_slice(&(mode << 16).to_le_bytes()); // ext-attrs
            central.extend_from_slice(&local_offset.to_le_bytes());
            central.extend_from_slice(cname.as_bytes());
        }
        let cd_offset = z.len() as u32;
        let cd_size = central.len() as u32;
        z.extend_from_slice(&central);
        z.extend_from_slice(b"PK\x05\x06");
        z.extend_from_slice(&[0, 0, 0, 0]); // disk numbers
        z.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        z.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        z.extend_from_slice(&cd_size.to_le_bytes());
        z.extend_from_slice(&cd_offset.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z
    }

    fn finding_ids(vs: &[Verdict]) -> Vec<&'static str> {
        vs.iter()
            .flat_map(|v| v.findings.iter().map(|f| f.id))
            .collect()
    }

    #[test]
    fn zip_data_descriptor_eicar_member() {
        // Local sizes zeroed (bit 3); only the central directory knows
        // the size. Previously the scan stopped at this member.
        let z = build_zip(&[("evil.txt", "evil.txt", 0x8, 0, EICAR, None)]);
        let vs = scan_archive(Path::new("dd.zip"), &z, 0);
        assert!(
            vs.iter().any(|v| v.score() >= 70),
            "{:?}",
            vs.iter().map(|v| v.to_json()).collect::<Vec<_>>()
        );
    }
    #[test]
    fn zip_benign_central_directory_clean() {
        let z = build_zip(&[
            (
                "readme.txt",
                "readme.txt",
                0,
                0,
                b"hello world, plain notes\n",
                None,
            ),
            ("empty.txt", "empty.txt", 0, 0, b"", None),
            (
                "notes.txt",
                "notes.txt",
                0x8,
                0,
                b"more plain notes here\n",
                None,
            ),
        ]);
        let vs = scan_archive(Path::new("benign.zip"), &z, 0);
        assert!(
            vs.iter().all(|v| v.score() == 0),
            "{:?}",
            vs.iter().map(|v| v.to_json()).collect::<Vec<_>>()
        );
    }
    #[test]
    fn zip_encrypted_member_flagged_not_scanned() {
        let z = build_zip(&[("secret.txt", "secret.txt", 0x1, 0, EICAR, None)]);
        let vs = scan_archive(Path::new("enc.zip"), &z, 0);
        assert_eq!(finding_ids(&vs), ["archive.encrypted-member"]);
        assert_eq!(vs[0].score(), 8); // unscannable noted, below suspicious 20
    }
    #[test]
    fn zip_unsupported_method_flagged() {
        let z = build_zip(&[("data.bin", "data.bin", 0, 12, b"not really bzip2", None)]);
        let vs = scan_archive(Path::new("bz.zip"), &z, 0);
        assert_eq!(finding_ids(&vs), ["archive.unsupported-method"]);
        assert_eq!(vs[0].score(), 6);
    }
    #[test]
    fn zip_central_local_name_mismatch() {
        let z = build_zip(&[("readme.txt", "evil.txt", 0, 0, b"plain contents\n", None)]);
        let vs = scan_archive(Path::new("mm.zip"), &z, 0);
        assert_eq!(finding_ids(&vs), ["archive.name-mismatch"]);
        assert_eq!(vs[0].score(), 10);
    }
    #[test]
    fn zip_truncated_member_no_panic() {
        let z = build_zip(&[("big.bin", "big.bin", 0, 0, b"tiny", Some(1_000_000))]);
        let vs = scan_archive(Path::new("trunc.zip"), &z, 0);
        assert_eq!(finding_ids(&vs), ["archive.truncated-member"]);
        assert_eq!(vs[0].score(), 10);
    }
    #[test]
    fn zip_local_walk_empty_member_then_eicar() {
        // No central directory: empty stored member must not stop the
        // local walk before the EICAR member behind it.
        let mut z = Vec::new();
        for (name, payload) in [("empty.txt", &b""[..]), ("evil.txt", EICAR)] {
            z.extend_from_slice(b"PK\x03\x04");
            z.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            z.extend_from_slice(&[0, 0, 0, 0]);
            z.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            z.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            z.extend_from_slice(&(name.len() as u16).to_le_bytes());
            z.extend_from_slice(&[0, 0]);
            z.extend_from_slice(name.as_bytes());
            z.extend_from_slice(payload);
        }
        let vs = scan_archive(Path::new("local.zip"), &z, 0);
        assert!(
            vs.iter().any(|v| v.score() >= 70),
            "{:?}",
            vs.iter().map(|v| v.to_json()).collect::<Vec<_>>()
        );
    }
    #[test]
    fn zip_prepended_stub_eicar_member() {
        // SFX/polyglot: directory offsets are zip-relative; the shift
        // must be applied or every member reads as truncated.
        let mut z = b"MZ".to_vec();
        z.extend_from_slice(&[0u8; 98]);
        z.extend_from_slice(&build_zip(&[("evil.txt", "evil.txt", 0x8, 0, EICAR, None)]));
        let vs = scan_archive(Path::new("setup.exe"), &z, 0);
        assert!(
            finding_ids(&vs).contains(&"archive.appended-zip"),
            "{:?}",
            vs.iter().map(|v| v.to_json()).collect::<Vec<_>>()
        );
        assert!(
            vs.iter().any(|v| v.score() >= 70),
            "{:?}",
            vs.iter().map(|v| v.to_json()).collect::<Vec<_>>()
        );
    }
    #[test]
    fn zip_crc_mismatch_tampered_member() {
        let mut z = build_zip(&[(
            "readme.txt",
            "readme.txt",
            0,
            0,
            b"plain contents here\n",
            None,
        )]);
        let at = z.windows(5).position(|w| w == b"plain").unwrap();
        z[at] ^= 0xFF;
        let vs = scan_archive(Path::new("tampered.zip"), &z, 0);
        assert_eq!(finding_ids(&vs), ["archive.crc-mismatch"]);
        assert_eq!(vs[0].score(), 10);
    }
    #[test]
    fn zip_corrupt_deflate_member_flagged() {
        // 0xFF = reserved deflate block type; previously a silent skip.
        let z = build_zip(&[("data.bin", "data.bin", 0, 8, &[0xFF; 16], None)]);
        let vs = scan_archive(Path::new("corrupt.zip"), &z, 0);
        assert_eq!(finding_ids(&vs), ["archive.corrupt-member"]);
        assert_eq!(vs[0].score(), 8);
    }
    #[test]
    fn zip_duplicate_member_flagged() {
        let z = build_zip(&[
            ("same.txt", "same.txt", 0, 0, b"one\n", None),
            ("same.txt", "same.txt", 0, 0, b"two\n", None),
        ]);
        let vs = scan_archive(Path::new("dup.zip"), &z, 0);
        assert_eq!(finding_ids(&vs), ["archive.duplicate-member"]);
    }
    #[test]
    fn zip_symlink_escape_flagged_benign_clean() {
        // Unix symlink member: payload is the target. Escaping target
        // is zip-slip-by-symlink; ordinary library link is clean.
        let z = build_zip_modes(
            &[("link", "link", 0, 0, b"../../etc/cron.d/evil", None)],
            &[0o120777],
        );
        let vs = scan_archive(Path::new("link.zip"), &z, 0);
        assert_eq!(finding_ids(&vs), ["archive.link-traversal"]);
        assert_eq!(vs[0].score(), 15);
        let z = build_zip_modes(
            &[(
                "lib/libfoo.so",
                "lib/libfoo.so",
                0,
                0,
                b"../libfoo.so.1",
                None,
            )],
            &[0o120777],
        );
        let vs = scan_archive(Path::new("benign-link.zip"), &z, 0);
        assert!(
            vs.iter().all(|v| v.score() == 0),
            "{:?}",
            vs.iter().map(|v| v.to_json()).collect::<Vec<_>>()
        );
    }
    #[test]
    fn zip_setuid_member_flagged_plain_exec_clean() {
        let z = build_zip_modes(
            &[("helper", "helper", 0, 0, b"plain bytes\n", None)],
            &[0o104755],
        );
        let vs = scan_archive(Path::new("suid.zip"), &z, 0);
        assert_eq!(finding_ids(&vs), ["archive.setuid-member"]);
        assert_eq!(vs[0].score(), 10);
        let z = build_zip_modes(
            &[("helper", "helper", 0, 0, b"plain bytes\n", None)],
            &[0o100755],
        );
        let vs = scan_archive(Path::new("exec.zip"), &z, 0);
        assert!(vs.iter().all(|v| v.score() == 0));
    }
    #[test]
    fn zip_hidden_local_member_flagged_and_scanned() {
        // Benign central directory, plus a local member inserted
        // before it that no central entry claims (EOCD cd_offset
        // patched for the insertion). Directory listings hide it;
        // the hidden EICAR payload must still be scanned.
        let mut z = build_zip(&[("readme.txt", "readme.txt", 0, 0, b"notes\n", None)]);
        let cd_at = z.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        let name = b"hidden.txt";
        let mut local = Vec::new();
        local.extend_from_slice(b"PK\x03\x04");
        local.extend_from_slice(&20u16.to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes()); // flags
        local.extend_from_slice(&0u16.to_le_bytes()); // method: stored
        local.extend_from_slice(&[0, 0, 0, 0]);
        local.extend_from_slice(&crc32(EICAR).to_le_bytes());
        local.extend_from_slice(&(EICAR.len() as u32).to_le_bytes());
        local.extend_from_slice(&(EICAR.len() as u32).to_le_bytes());
        local.extend_from_slice(&(name.len() as u16).to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(name);
        local.extend_from_slice(EICAR);
        let shift = local.len() as u32;
        z.splice(cd_at..cd_at, local);
        let eocd = z.len() - 22;
        let cd_off = u32le(&z, eocd + 16) + shift;
        z[eocd + 16..eocd + 20].copy_from_slice(&cd_off.to_le_bytes());
        let vs = scan_archive(Path::new("hidden.zip"), &z, 0);
        assert!(
            finding_ids(&vs).contains(&"archive.hidden-local-member"),
            "{:?}",
            finding_ids(&vs)
        );
        assert!(
            vs.iter().any(|v| v.score() >= 70),
            "{:?}",
            vs.iter().map(|v| v.to_json()).collect::<Vec<_>>()
        );
    }
    #[test]
    fn zip_aliased_member_range_flagged() {
        // Second central entry repointed at the first member's local
        // header: ranges alias, readers disagree on the bytes.
        let mut z = build_zip(&[
            ("a.txt", "a.txt", 0, 0, b"one\n", None),
            ("b.txt", "b.txt", 0, 0, b"two\n", None),
        ]);
        let first = z.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        let second = z[first + 4..]
            .windows(4)
            .position(|w| w == b"PK\x01\x02")
            .unwrap()
            + first
            + 4;
        z[second + 42..second + 46].copy_from_slice(&0u32.to_le_bytes());
        let vs = scan_archive(Path::new("alias.zip"), &z, 0);
        assert!(
            finding_ids(&vs).contains(&"archive.overlapping-member"),
            "{:?}",
            finding_ids(&vs)
        );
    }
    fn gzip_member(payload: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        e.write_all(payload).unwrap();
        e.finish().unwrap()
    }
    #[test]
    fn gzip_multi_member_second_scanned() {
        let mut z = gzip_member(b"plain first member\n");
        z.extend_from_slice(&gzip_member(EICAR));
        let vs = scan_archive(Path::new("bundle.gz"), &z, 0);
        assert!(
            vs.iter().any(|v| v.score() >= 70),
            "{:?}",
            vs.iter().map(|v| v.to_json()).collect::<Vec<_>>()
        );
    }
    #[test]
    fn gzip_corrupt_flagged_not_clean() {
        let vs = scan_archive(Path::new("bad.gz"), &[0x1f, 0x8b, 8, 0, 1, 2, 3], 0);
        assert_eq!(finding_ids(&vs), ["archive.corrupt-member"]);
    }
    /// Synthetic tar builder: (name, typeflag, linkname, payload).
    fn build_tar(entries: &[(&str, u8, &str, &[u8])]) -> Vec<u8> {
        let mut t = Vec::new();
        for (name, typeflag, link, payload) in entries {
            let mut hdr = [0u8; 512];
            hdr[..name.len()].copy_from_slice(name.as_bytes());
            hdr[100..108].copy_from_slice(b"0000644\0");
            hdr[108..116].copy_from_slice(b"0000000\0");
            hdr[116..124].copy_from_slice(b"0000000\0");
            hdr[124..136].copy_from_slice(format!("{:011o} ", payload.len()).as_bytes());
            hdr[136..148].copy_from_slice(b"00000000000 ");
            hdr[148..156].copy_from_slice(b"        ");
            hdr[156] = *typeflag;
            hdr[157..157 + link.len()].copy_from_slice(link.as_bytes());
            hdr[257..263].copy_from_slice(b"ustar\0");
            hdr[263..265].copy_from_slice(b"00");
            let sum: u64 = hdr.iter().map(|&b| b as u64).sum();
            hdr[148..156].copy_from_slice(format!("{:06o}\0 ", sum).as_bytes());
            t.extend_from_slice(&hdr);
            t.extend_from_slice(payload);
            t.resize(t.len() + (512 - payload.len() % 512) % 512, 0);
        }
        t.extend_from_slice(&[0u8; 1024]);
        t
    }
    #[test]
    fn tar_gnu_longname_eicar_member() {
        let long = "deep/nested/path/that/keeps/going/evil-payload.txt";
        let t = build_tar(&[
            ("././@LongLink", b'L', "", long.as_bytes()),
            ("evil-payload.txt", b'0', "", EICAR),
        ]);
        let vs = scan_archive(Path::new("bundle.tar"), &t, 0);
        assert!(
            vs.iter().any(|v| v.score() >= 70 && v.path.contains(long)),
            "{:?}",
            vs.iter().map(|v| v.to_json()).collect::<Vec<_>>()
        );
    }
    #[test]
    fn tar_pax_path_traversal() {
        let body = " path=../../evil.txt\n";
        let mut len = body.len() + 2;
        while format!("{}{}", len, body).len() != len {
            len += 1;
        }
        let pax = format!("{}{}", len, body);
        let t = build_tar(&[
            ("PaxHeaders/evil.txt", b'x', "", pax.as_bytes()),
            ("evil.txt", b'0', "", b"plain contents\n"),
        ]);
        let vs = scan_archive(Path::new("pax.tar"), &t, 0);
        assert_eq!(finding_ids(&vs), ["archive.path-traversal-name"]);
        assert_eq!(vs[0].score(), 20);
    }
    #[test]
    fn windows_normalised_traversal_names() {
        // Probe-confirmed misses: drive-relative and Win32
        // trailing-dot/space `..` scored clean before.
        for name in ["C:evil.exe", "c:..\\evil.exe", ".. /evil.exe",
                     ".../evil.exe", ".. ./evil.exe", "a/../../evil.exe"] {
            assert!(name_escapes(name), "{name}");
        }
        for name in ["a/../b.txt", "foo..bar.txt", "..foo/bar.txt",
                     "dir.../file.txt", "a/..hidden/file.txt",
                     "readme.txt", "./x.txt"] {
            assert!(!name_escapes(name), "{name}");
        }
        // Same normalisation on link targets.
        assert!(link_escapes("link", ".. /etc/passwd"));
        assert!(link_escapes("link", "C:evil"));
        assert!(!link_escapes("lib/libfoo.so", "../libfoo.so.1"));
        // End-to-end through a zip member verdict.
        let z = build_zip(&[(".. /evil.txt", ".. /evil.txt", 0, 0,
                             b"plain contents\n", None)]);
        let vs = scan_archive(Path::new("win.zip"), &z, 0);
        assert_eq!(finding_ids(&vs), ["archive.path-traversal-name"]);
        assert_eq!(vs[0].score(), 20);
    }
    #[test]
    fn tar_link_traversal_and_benign_links() {
        let t = build_tar(&[("link", b'2', "../../etc/passwd", b"")]);
        let vs = scan_archive(Path::new("link.tar"), &t, 0);
        assert_eq!(finding_ids(&vs), ["archive.link-traversal"]);
        assert_eq!(vs[0].score(), 15);
        // Ordinary library symlink + dir + plain file: clean.
        let t = build_tar(&[
            ("lib/", b'5', "", b""),
            ("lib/libfoo.so", b'2', "../libfoo.so.1", b""),
            ("readme.txt", b'0', "", b"hello world, plain notes\n"),
            (
                "foo..bar.txt",
                b'0',
                "",
                b"dots in a name are not traversal\n",
            ),
        ]);
        let vs = scan_archive(Path::new("benign.tar"), &t, 0);
        assert!(
            vs.iter().all(|v| v.score() == 0),
            "{:?}",
            vs.iter().map(|v| v.to_json()).collect::<Vec<_>>()
        );
    }
    #[test]
    fn tar_setuid_and_duplicate_member_flagged() {
        // Patch mode field to 4755 and fix the header checksum.
        let mut t = build_tar(&[("helper", b'0', "", b"plain bytes\n")]);
        t[100..108].copy_from_slice(b"0004755\0");
        t[148..156].copy_from_slice(b"        ");
        let sum: u64 = t[..512].iter().map(|&b| b as u64).sum();
        t[148..156].copy_from_slice(format!("{:06o}\0 ", sum).as_bytes());
        let vs = scan_archive(Path::new("suid.tar"), &t, 0);
        assert_eq!(finding_ids(&vs), ["archive.setuid-member"]);
        assert_eq!(vs[0].score(), 10);
        // Duplicate regular member overwrites on extraction (low);
        // distinct names stay clean.
        let t = build_tar(&[
            ("same.txt", b'0', "", b"one\n"),
            ("same.txt", b'0', "", b"two\n"),
        ]);
        let vs = scan_archive(Path::new("dup.tar"), &t, 0);
        assert_eq!(finding_ids(&vs), ["archive.duplicate-member"]);
        assert_eq!(vs[0].score(), 6);
    }
    #[test]
    fn ar_deb_shape_recurses_to_tar_gz() {
        // .deb shape: ar containing data.tar.gz containing EICAR.
        let inner = gzip_member(&build_tar(&[("evil.txt", b'0', "", EICAR)]));
        let mut a = b"!<arch>\n".to_vec();
        for (name, payload) in [
            ("debian-binary", &b"2.0\n"[..]),
            ("data.tar.gz", &inner[..]),
        ] {
            a.extend_from_slice(
                format!(
                    "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                    format!("{}/", name),
                    0,
                    0,
                    0,
                    "100644",
                    payload.len()
                )
                .as_bytes(),
            );
            a.extend_from_slice(payload);
            if payload.len() % 2 == 1 {
                a.push(b'\n');
            }
        }
        let vs = scan_archive(Path::new("pkg.deb"), &a, 0);
        assert!(
            vs.iter()
                .any(|v| v.score() >= 70 && v.path.contains("data.tar.gz!gzip-member!evil.txt")),
            "{:?}",
            vs.iter().map(|v| v.to_json()).collect::<Vec<_>>()
        );
    }
    #[test]
    fn unsupported_container_flagged_not_clean() {
        for (data, _name) in [
            (&[0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c, 0, 0][..], "7z"),
            (&b"BZh9rest-of-stream"[..], "bzip2"),
            (&[0xfd, b'7', b'z', b'X', b'Z', 0, 0, 0][..], "xz"),
        ] {
            let vs = scan_archive(Path::new("blob.bin"), data, 0);
            assert_eq!(finding_ids(&vs), ["archive.unsupported-container"]);
            assert_eq!(vs[0].score(), 6);
        }
    }
    #[test]
    fn archive_candidate_by_content_not_name() {
        let dir = std::env::temp_dir().join(format!("virust-cand-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let zip = build_zip(&[("evil.txt", "evil.txt", 0, 0, EICAR, None)]);
        // Renamed zip, format unknown: tail EOCD sniff catches it.
        let renamed = dir.join("blob.bin");
        std::fs::write(&renamed, &zip).unwrap();
        assert!(archive_candidate(&renamed, "data"));
        // SFX exe shape: stub + zip, format pe.
        let mut sfx = b"MZ".to_vec();
        sfx.extend_from_slice(&[0u8; 200]);
        sfx.extend_from_slice(&zip);
        let exe = dir.join("setup.exe");
        std::fs::write(&exe, &sfx).unwrap();
        assert!(archive_candidate(&exe, "pe"));
        // Plain text and a bare exe stub: no recursion.
        let txt = dir.join("notes.txt");
        std::fs::write(&txt, b"plain notes, no archive here\n").unwrap();
        assert!(!archive_candidate(&txt, "data"));
        let bare = dir.join("bare.exe");
        std::fs::write(&bare, b"MZ plain stub, nothing appended").unwrap();
        assert!(!archive_candidate(&bare, "pe"));
        // Uppercase container extension still counts.
        assert!(archive_candidate(&dir.join("BACKUP.ZIP"), "data"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
