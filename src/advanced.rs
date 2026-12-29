//! Tier 3 (Advanced): thorough, not quick. Watch/canary/ransomware/beacon,
//! bounded archive recursion, capa-lite capability naming.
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
pub fn ransomware_verdict(events: &[FileEvent], window: Duration) -> Verdict {
    let mut v = Verdict { path: "ransomware-watch".into(), format: "behavior".into(), ..Default::default() };
    let renames: Vec<&FileEvent> = events.iter().filter(|e| e.renamed_to.is_some()).collect();
    let folders: HashSet<&str> = renames.iter()
        .map(|e| e.path.rsplit_once('/').map(|(d, _)| d).unwrap_or("")).collect();
    let old_ext: HashSet<String> = renames.iter().map(|e| ext(&e.path)).collect();
    let new_ext: HashSet<String> = renames.iter()
        .filter_map(|e| e.renamed_to.as_ref().map(|t| ext(t))).collect();
    if renames.len() >= 200 && window <= Duration::from_secs(300) {
        v.findings.push(Finding::new("behavior.mass-rename", Category::Behavior, 25,
            format!("{} renames in {:?} across {} folders", renames.len(), window, folders.len())));
    }
    if renames.len() >= 50 && window <= Duration::from_secs(60)
        && old_ext != new_ext && !new_ext.is_empty() {
        v.findings.push(Finding::new("behavior.rename-burst", Category::Behavior, 20,
            format!("{} renames with extension change in {:?}", renames.len(), window)));
    }
    if folders.len() >= 10 && renames.len() >= 50 {
        v.findings.push(Finding::new("behavior.rename-many-folders", Category::Behavior, 15,
            format!("renames across {} folders", folders.len())));
    }
    if old_ext.len() >= 3 && new_ext.len() <= 2 && renames.len() >= 50 {
        v.findings.push(Finding::new("behavior.extension-collapse", Category::Behavior, 20,
            format!("{} old extensions -> {} new {:?}", old_ext.len(), new_ext.len(), new_ext)));
    }
    v
}
fn ext(p: &str) -> String {
    Path::new(p).extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default()
}

/// Beaconing: coefficient of variation of inter-arrival times.
/// CV < 0.4 with n > 20 is beacon-shaped; legit HTTP usually CV > 1.5.
pub fn beacon_verdict(label: &str, timestamps_secs: &[f64]) -> Verdict {
    let mut v = Verdict { path: label.into(), format: "beacon".into(), ..Default::default() };
    if timestamps_secs.len() < 21 {
        v.errors.push(format!("only {} samples; need >20 intervals for beacon stats",
            timestamps_secs.len()));
        return v;
    }
    let mut ts = timestamps_secs.to_vec();
    ts.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let gaps: Vec<f64> = ts.windows(2).map(|w| w[1] - w[0]).collect();
    let mean = gaps.iter().sum::<f64>() / gaps.len() as f64;
    if mean <= 0.0 { return v; }
    let var = gaps.iter().map(|g| (g - mean).powi(2)).sum::<f64>() / gaps.len() as f64;
    let cv = var.sqrt() / mean;
    if cv < 0.4 {
        v.findings.push(Finding::new("behavior.beaconing", Category::Behavior, 20,
            format!("{} connections, mean interval {:.1}s, CV {:.3} (<0.4 beacon-shaped; whitelist NTP/health-checks)",
                ts.len(), mean, cv)));
    } else {
        v.errors.push(format!("CV {:.3} over {} connections: not beacon-shaped", cv, ts.len()));
    }
    v
}

/// Canary: plant files, check later whether they were modified/renamed.
/// Cheapest high-confidence ransomware signal. Caller owns the directory.
pub fn plant_canaries(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    std::fs::create_dir_all(dir)?;
    let mut out = Vec::new();
    for name in ["canary-aaa-do-not-touch.txt", "canary-mmm-do-not-touch.docx",
                 "canary-zzz-do-not-touch.pdf"] {
        let p = dir.join(name);
        std::fs::write(&p, b"virust canary: modification means something rewrote files here\n")?;
        out.push(p);
    }
    Ok(out)
}
pub fn check_canaries(paths: &[PathBuf]) -> Verdict {
    let mut v = Verdict { path: "canary".into(), format: "behavior".into(), ..Default::default() };
    for p in paths {
        match std::fs::read(p) {
            Ok(d) if d.starts_with(b"virust canary") => {}
            Ok(_) => v.findings.push(Finding::new("behavior.canary-modified", Category::Behavior, 30,
                format!("canary modified: {}", p.display()))),
            Err(_) => v.findings.push(Finding::new("behavior.canary-missing", Category::Behavior, 30,
                format!("canary missing/renamed: {}", p.display()))),
        }
    }
    v
}

/// Watch a directory for `dur`, collecting rename/create events via notify,
/// then judge ransomware shape. Daemon-shaped only here, opt-in, bounded.
pub fn watch_dir(dir: &Path, dur: Duration) -> Verdict {
    use notify::{RecursiveMode, Watcher};
    let (tx, rx) = std::sync::mpsc::channel();
    let mut watcher = match notify::recommended_watcher(move |res| { let _ = tx.send(res); }) {
        Ok(w) => w,
        Err(e) => {
            let mut v = Verdict { path: dir.to_string_lossy().into(), format: "watch".into(), ..Default::default() };
            v.errors.push(format!("watcher failed: {}", e));
            return v;
        }
    };
    if let Err(e) = watcher.watch(dir, RecursiveMode::Recursive) {
        let mut v = Verdict { path: dir.to_string_lossy().into(), format: "watch".into(), ..Default::default() };
        v.errors.push(format!("watch failed: {}", e));
        return v;
    }
    fn snapshot(dir: &Path, out: &mut HashSet<String>) {
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() { snapshot(&p, out); }
                else { out.insert(p.to_string_lossy().into_owned()); }
            }
        }
    }
    let mut before = HashSet::new(); snapshot(dir, &mut before);
    let start = Instant::now();
    let mut events: Vec<FileEvent> = Vec::new();
    let mut modified: HashMap<String, usize> = HashMap::new();
    while start.elapsed() < dur {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(Ok(ev)) => {
                use notify::event::{EventKind, ModifyKind, RenameMode};
                for p in &ev.paths {
                    *modified.entry(p.to_string_lossy().into_owned()).or_default() += 1;
                }
                if matches!(ev.kind, EventKind::Modify(ModifyKind::Name(RenameMode::Both)))
                    && ev.paths.len() == 2 {
                    events.push(FileEvent { path: ev.paths[0].to_string_lossy().into_owned(),
                        renamed_to: Some(ev.paths[1].to_string_lossy().into_owned()) });
                } else if matches!(ev.kind, EventKind::Modify(ModifyKind::Name(_))) {
                    for p in &ev.paths {
                        events.push(FileEvent { path: p.to_string_lossy().into_owned(),
                            renamed_to: Some(String::new()) });
                    }
                }
            }
            Ok(Err(e)) => {
                let mut v = ransomware_verdict(&events, dur);
                v.errors.push(format!("watch error (events may be dropped under load): {}", e));
                return v;
            }
            Err(_) => {}
        }
    }
    // Snapshot diff: disappeared vs appeared = renames, platform-independent.
    let mut after = HashSet::new(); snapshot(dir, &mut after);
    let gone: Vec<&String> = before.difference(&after).collect();
    let appeared: Vec<&String> = after.difference(&before).collect();
    if gone.len() >= 10 && appeared.len() >= 10 {
        let synth: Vec<FileEvent> = gone.iter().zip(appeared.iter()).map(|(g, a)| FileEvent {
            path: (*g).clone(), renamed_to: Some((*a).clone()),
        }).collect();
        events = synth;
    }
    let mut v = ransomware_verdict(&events, dur);
    v.path = dir.to_string_lossy().into_owned();
    v.errors.push(format!("watched {:?}: {} rename events, {} paths touched",
        dur, events.len(), modified.len()));
    v
}


/// Opt-in daemon watch (Advanced only): loop bounded watch windows +
/// canary check, print verdicts locally. Report-only, no network, no
/// stored telemetry history. `iterations` None = until killed (systemd
/// unit shipped in packaging/, not installed). Idle cost is the notify
/// watcher + one snapshot diff per window; measured in README.
pub fn daemon_watch<F: FnMut(&Verdict)>(dir: &Path, window: Duration,
                                        iterations: Option<u64>, mut emit: F) {
    let canaries: Vec<PathBuf> = ["canary-aaa-do-not-touch.txt",
        "canary-mmm-do-not-touch.docx", "canary-zzz-do-not-touch.pdf"]
        .iter().map(|n| dir.join(n)).filter(|p| p.exists()).collect();
    let mut n = 0u64;
    loop {
        let v = watch_dir(dir, window);
        emit(&v);
        if !canaries.is_empty() {
            let c = check_canaries(&canaries);
            if !c.findings.is_empty() { emit(&c); }
        }
        n += 1;
        if iterations.map(|max| n >= max).unwrap_or(false) { break; }
    }
}

/// Bounded archive recursion: zip (stored+deflate) and tar, depth/size/ratio
/// capped. Members scanned with the same core; verdicts prefixed archive!member.
pub fn scan_archive(path: &Path, data: &[u8], depth: usize) -> Vec<Verdict> {
    let mut out = Vec::new();
    if depth > 3 { return out; }
    if data.starts_with(&[0x1f, 0x8b]) {
        let mut d = flate2::read::GzDecoder::new(data);
        let mut buf = Vec::new();
        if d.by_ref().take(64 << 20).read_to_end(&mut buf).is_ok() && !buf.is_empty() {
            member_verdict(path, "gzip-member", &buf, depth, &mut out);
        }
    } else if data.starts_with(b"PK\x03\x04") {
        out.extend(scan_zip(path, data, depth));
    } else if data.len() > 512 && &data[257..262] == b"ustar" {
        out.extend(scan_tar(path, data, depth));
    }
    out
}

fn member_verdict(path: &Path, name: &str, bytes: &[u8], depth: usize, out: &mut Vec<Verdict>) {
    let label = format!("{}!{}", path.display(), name);
    // Zip-slip / absolute member names are themselves a finding.
    if name.contains("..") || name.starts_with('/') {
        let mut v = Verdict { path: label.clone(), format: "archive-member".into(), ..Default::default() };
        v.findings.push(Finding::new("archive.path-traversal-name", Category::Archive, 20,
            format!("member name escapes extraction dir: {}", name)));
        out.push(v);
    }
    let v = crate::scan_bytes(&label, bytes);
    if !v.findings.is_empty() { out.push(v); }
    if depth < 3 && (bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(&[0x1f, 0x8b])
        || (bytes.len() > 512 && &bytes[257..262] == b"ustar")) {
        out.extend(scan_archive(Path::new(&label), bytes, depth + 1));
    }
}

fn zip_finding(path: &Path, name: &str, id: &'static str, points: u32, evidence: String) -> Verdict {
    let mut v = Verdict { path: format!("{}!{}", path.display(), name),
        format: "archive-member".into(), ..Default::default() };
    v.findings.push(Finding::new(id, Category::Archive, points, evidence));
    v
}

/// Decompress (stored/deflate) and scan one member. Returns false when the
/// 256 MiB total-expansion cap stops the whole archive. Unscannable members
/// (encrypted, unsupported method, truncated) are findings, not silent skips:
/// "could not look" is evidence, scored low and archive-capped (20).
struct ZipMember<'a> {
    name: &'a str,
    method: u16,
    flags: u16,
    comp: &'a [u8],
}

fn zip_member(path: &Path, m: ZipMember, depth: usize,
              total_out: &mut u64, out: &mut Vec<Verdict>) -> bool {
    let (name, method, flags, comp) = (m.name, m.method, m.flags, m.comp);
    if flags & 0x1 != 0 {
        out.push(zip_finding(path, name, "archive.encrypted-member", 8,
            format!("member {} is encrypted; contents not scanned", name)));
        return true;
    }
    let bytes: Option<Vec<u8>> = match method {
        0 => Some(comp.to_vec()),
        8 => {
            let mut d = flate2::read::DeflateDecoder::new(comp);
            let mut buf = Vec::new();
            // Cap decompressed member at 64 MiB, total 256 MiB (zip-bomb guard).
            match d.by_ref().take(64 << 20).read_to_end(&mut buf) {
                Ok(_) => Some(buf),
                Err(_) => None,
            }
        }
        _ => {
            out.push(zip_finding(path, name, "archive.unsupported-method", 6,
                format!("member {} uses compression method {}; contents not scanned", name, method)));
            return true;
        }
    };
    if let Some(bytes) = bytes {
        *total_out += bytes.len() as u64;
        if *total_out > 256 << 20 {
            let mut v = Verdict { path: path.to_string_lossy().into(), format: "archive".into(), ..Default::default() };
            v.findings.push(Finding::new("archive.expansion-cap", Category::Archive, 15,
                "archive expansion exceeded 256 MiB cap; stopped (zip-bomb shape)"));
            out.push(v);
            return false;
        }
        if !comp.is_empty() && bytes.len() / comp.len() > 100 && bytes.len() > 1 << 20 {
            out.push(zip_finding(path, name, "archive.high-ratio", 12,
                format!("member expands {}x ({} -> {} bytes)",
                    bytes.len() / comp.len(), comp.len(), bytes.len())));
        }
        member_verdict(path, name, &bytes, depth, out);
    }
    true
}

struct CentralEntry {
    name: String,
    method: u16,
    flags: u16,
    comp_size: u64,
    local_offset: u64,
}

fn u16le(d: &[u8], i: usize) -> u16 { u16::from_le_bytes([d[i], d[i + 1]]) }
fn u32le(d: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([d[i], d[i + 1], d[i + 2], d[i + 3]])
}
fn u64le(d: &[u8], i: usize) -> u64 {
    u64::from_le_bytes([d[i], d[i + 1], d[i + 2], d[i + 3],
                        d[i + 4], d[i + 5], d[i + 6], d[i + 7]])
}

/// Parse the central directory via the End Of Central Directory record
/// (ZIP64 locator/record honoured). This is what makes data-descriptor
/// members scannable: their local headers carry comp_size 0, the real
/// sizes live only here. None = no usable directory; caller falls back
/// to the local-header walk. All offsets/sizes bounds-checked.
fn zip_central_directory(data: &[u8]) -> Option<Vec<CentralEntry>> {
    if data.len() < 22 { return None; }
    let window = data.len().min(22 + 65_535);
    let start = data.len() - window;
    let mut eocd = None;
    for i in (start..=data.len() - 22).rev() {
        if &data[i..i + 4] == b"PK\x05\x06"
            && i + 22 + u16le(data, i + 20) as usize == data.len() {
            eocd = Some(i);
            break;
        }
    }
    let eocd = eocd?;
    let mut total = u16le(data, eocd + 10) as u64;
    let mut cd_size = u32le(data, eocd + 12) as u64;
    let mut cd_offset = u32le(data, eocd + 16) as u64;
    if total == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF {
        // ZIP64: locator (20 bytes) sits right before the EOCD.
        if eocd < 20 || &data[eocd - 20..eocd - 16] != b"PK\x06\x07" { return None; }
        let rec = usize::try_from(u64le(data, eocd - 20 + 8)).ok()?;
        if rec + 56 > data.len() || &data[rec..rec + 4] != b"PK\x06\x06" { return None; }
        total = u64le(data, rec + 32);
        cd_size = u64le(data, rec + 40);
        cd_offset = u64le(data, rec + 48);
    }
    let mut i = usize::try_from(cd_offset).ok()?;
    let cd_end = i.checked_add(usize::try_from(cd_size).ok()?)?.min(data.len());
    let mut entries = Vec::new();
    while (entries.len() as u64) < total && i + 46 <= cd_end
        && &data[i..i + 4] == b"PK\x01\x02" {
        let flags = u16le(data, i + 8);
        let method = u16le(data, i + 10);
        let mut comp_size = u32le(data, i + 20) as u64;
        let mut uncomp_size = u32le(data, i + 24) as u64;
        let name_len = u16le(data, i + 28) as usize;
        let extra_len = u16le(data, i + 30) as usize;
        let comment_len = u16le(data, i + 32) as usize;
        let mut local_offset = u32le(data, i + 42) as u64;
        let name_start = i + 46;
        let extra_start = name_start.checked_add(name_len)?;
        let next = extra_start.checked_add(extra_len)?.checked_add(comment_len)?;
        if next > cd_end { break; }
        let name = String::from_utf8_lossy(&data[name_start..extra_start]).into_owned();
        // ZIP64 extra field (0x0001): values present, in order, only for
        // fields saturated at 0xFFFFFFFF in the fixed part.
        if comp_size == 0xFFFF_FFFF || uncomp_size == 0xFFFF_FFFF
            || local_offset == 0xFFFF_FFFF {
            let mut j = extra_start;
            while j + 4 <= extra_start + extra_len {
                let tag = u16le(data, j);
                let len = u16le(data, j + 2) as usize;
                let body = j + 4;
                if body + len > extra_start + extra_len { break; }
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
        entries.push(CentralEntry { name, method, flags, comp_size, local_offset });
        i = next;
    }
    if entries.is_empty() { None } else { Some(entries) }
}

fn scan_zip(path: &Path, data: &[u8], depth: usize) -> Vec<Verdict> {
    let mut out = Vec::new();
    let mut total_out: u64 = 0;
    if let Some(entries) = zip_central_directory(data) {
        const MAX_MEMBERS: usize = 10_000;
        if entries.len() > MAX_MEMBERS {
            out.push(zip_finding(path, "", "archive.too-many-members", 10,
                format!("{} members; only first {} scanned", entries.len(), MAX_MEMBERS)));
        }
        for e in entries.iter().take(MAX_MEMBERS) {
            let lo = match usize::try_from(e.local_offset) {
                Ok(v) if v + 30 <= data.len() && &data[v..v + 4] == b"PK\x03\x04" => v,
                _ => {
                    out.push(zip_finding(path, &e.name, "archive.truncated-member", 10,
                        format!("member {} local header at {} missing/out of bounds",
                            e.name, e.local_offset)));
                    continue;
                }
            };
            let lname_len = u16le(data, lo + 26) as usize;
            let lextra_len = u16le(data, lo + 28) as usize;
            let data_start = lo + 30 + lname_len + lextra_len;
            if data_start > data.len() {
                out.push(zip_finding(path, &e.name, "archive.truncated-member", 10,
                    format!("member {} local header overruns file", e.name)));
                continue;
            }
            // Central vs local name disagreement is an anti-analysis shape:
            // tools listing one name extract another.
            let local_name = String::from_utf8_lossy(
                &data[lo + 30..lo + 30 + lname_len]).into_owned();
            if local_name != e.name {
                out.push(zip_finding(path, &e.name, "archive.name-mismatch", 10,
                    format!("central name {:?} != local name {:?}", e.name, local_name)));
            }
            let comp_end = match usize::try_from(e.comp_size).ok()
                .and_then(|s| data_start.checked_add(s)) {
                Some(end) if end <= data.len() => end,
                _ => {
                    out.push(zip_finding(path, &e.name, "archive.truncated-member", 10,
                        format!("member {} claims {} compressed bytes past end of file",
                            e.name, e.comp_size)));
                    continue;
                }
            };
            if !zip_member(path, ZipMember { name: &e.name, method: e.method,
                           flags: e.flags, comp: &data[data_start..comp_end] },
                           depth, &mut total_out, &mut out) {
                break;
            }
        }
        return out;
    }
    // Fallback: local-header walk (no usable central directory).
    let mut i = 0usize;
    while i + 30 <= data.len() && &data[i..i + 4] == b"PK\x03\x04" {
        let flags = u16le(data, i + 6);
        let method = u16le(data, i + 8);
        let comp_size = u32le(data, i + 18) as usize;
        let name_len = u16le(data, i + 26) as usize;
        let extra_len = u16le(data, i + 28) as usize;
        let name_start = i + 30;
        let data_start = name_start + name_len + extra_len;
        if data_start > data.len() { break; }
        let name = String::from_utf8_lossy(&data[name_start..name_start + name_len]).into_owned();
        // Data-descriptor member (flag bit 3) with no central directory:
        // size unknown here, cannot walk further. A plain comp_size 0 is
        // just an empty member; keep walking past it.
        if comp_size == 0 && flags & 0x8 != 0 { break; }
        let comp_end = (data_start + comp_size).min(data.len());
        if !zip_member(path, ZipMember { name: &name, method, flags,
                       comp: &data[data_start..comp_end] },
                       depth, &mut total_out, &mut out) {
            break;
        }
        i = comp_end;
    }
    out
}

fn scan_tar(path: &Path, data: &[u8], depth: usize) -> Vec<Verdict> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 512 <= data.len() {
        let hdr = &data[i..i + 512];
        if hdr.iter().all(|&b| b == 0) { break; }
        let name = String::from_utf8_lossy(&hdr[0..100])
            .trim_end_matches('\0').to_string();
        let size_str = String::from_utf8_lossy(&hdr[124..136]);
        let size = usize::from_str_radix(size_str.trim().trim_end_matches('\0').trim(), 8)
            .unwrap_or(0);
        let start = i + 512;
        let end = (start + size).min(data.len());
        if size > 0 && start < end {
            member_verdict(path, &name, &data[start..end], depth, &mut out);
        }
        i = start + size.div_ceil(512) * 512;
    }
    out
}

/// capa-lite: name capabilities from findings already produced (file scope
/// only; no disassembly). ATT&CK tags are labels, not detection by themselves.
pub fn capa_lite(v: &mut Verdict) {
    let ids: Vec<&str> = v.findings.iter().map(|f| f.id).collect();
    let add = |v: &mut Verdict, id: &'static str, why: &str| {
        v.findings.push(Finding::new(id, Category::Capability, 5, why.to_string()));
    };
    if ids.contains(&"imports.injection-kit") {
        add(v, "capability.inject-remote-process", "capability: inject into remote process [T1055]");
    }
    if ids.contains(&"imports.hollowing-kit") {
        add(v, "capability.process-hollowing", "capability: process hollowing [T1055.012]");
    }
    if ids.contains(&"imports.crypto-enumerate") {
        add(v, "capability.impact-encryption", "capability: data encrypted for impact [T1486]");
    }
    if ids.iter().any(|i| i.starts_with("persistence.")) {
        add(v, "capability.persistence", "capability: persistence mechanism present [TA0003]");
    }
    if ids.contains(&"imports.keylog-kit") {
        add(v, "capability.input-capture", "capability: input capture [T1056]");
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
    let mut v = Verdict { path: path.into(), size: data.len() as u64,
        format: "yara".into(), ..Default::default() };
    for rule in results.matching_rules() {
        // Rule identifiers are user data; leak bounded by rule count.
        let id: &'static str = Box::leak(format!("yara.{}", rule.identifier()).into_boxed_str());
        v.findings.push(Finding::new(id, Category::External, 20,
            format!("YARA rule {} matched", rule.identifier())));
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn beacon_regular() {
        let ts: Vec<f64> = (0..30).map(|i| i as f64 * 60.0).collect();
        assert!(beacon_verdict("x", &ts).score() >= 20);
    }
    #[test] fn beacon_irregular() {
        let mut t = 0.0; let mut ts = Vec::new();
        for i in 0..30 { t += ((i * 37) % 90 + 5) as f64; ts.push(t); }
        assert_eq!(beacon_verdict("x", &ts).score(), 0);
    }
    #[test] fn ransomware_shape() {
        let events: Vec<FileEvent> = (0..250).map(|i| FileEvent {
            path: format!("/home/u/dir{}/file{}.{}", i % 20, i, ["doc","jpg","pdf","txt"][i % 4]),
            renamed_to: Some(format!("/home/u/dir{}/file{}.locked", i % 20, i)),
        }).collect();
        let v = ransomware_verdict(&events, Duration::from_secs(120));
        assert!(v.score() >= 45, "{}", v.to_json());
    }
    #[test] fn benign_renames_low() {
        let events: Vec<FileEvent> = (0..5).map(|i| FileEvent {
            path: format!("/home/u/a{}.txt", i),
            renamed_to: Some(format!("/home/u/b{}.txt", i)),
        }).collect();
        assert_eq!(ransomware_verdict(&events, Duration::from_secs(60)).score(), 0);
    }
    #[test] fn canary_roundtrip() {
        let dir = std::env::temp_dir().join(format!("virust-canary-test-{}", std::process::id()));
        let paths = plant_canaries(&dir).unwrap();
        assert_eq!(check_canaries(&paths).score(), 0);
        std::fs::write(&paths[0], b"encrypted!").unwrap();
        assert!(check_canaries(&paths).score() >= 30);
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test] fn daemon_bounded_iterations() {
        let dir = std::env::temp_dir().join(format!("virust-daemon-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut seen = 0;
        daemon_watch(&dir, Duration::from_millis(50), Some(2), |_| seen += 1);
        assert_eq!(seen, 2);
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[cfg(feature = "yara")]
    #[test] fn yara_rule_matches() {
        let v = yara_scan("rule t { strings: $a = \"evil-marker\" condition: $a }",
            "x.bin", b"xx evil-marker yy").unwrap();
        assert!(v.score() >= 20, "{}", v.to_json());
        let clean = yara_scan("rule t { strings: $a = \"evil-marker\" condition: $a }",
            "x.bin", b"clean").unwrap();
        assert_eq!(clean.score(), 0);
    }
    #[test] fn zip_stored_eicar_member() {
        // Hand-build a stored zip containing EICAR.
        let payload = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        let name = b"evil.txt";
        let mut z = Vec::new();
        z.extend_from_slice(b"PK\x03\x04");
        z.extend_from_slice(&[20,0, 0,0, 0,0, 0,0, 0,0]); // ver,flags,method,time,date
        z.extend_from_slice(&[0,0,0,0]); // crc (unchecked by our reader)
        z.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        z.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        z.extend_from_slice(&(name.len() as u16).to_le_bytes());
        z.extend_from_slice(&[0,0]);
        z.extend_from_slice(name);
        z.extend_from_slice(payload);
        let vs = scan_archive(Path::new("test.zip"), &z, 0);
        assert!(vs.iter().any(|v| v.score() >= 70), "{:?}", vs.iter().map(|v| v.to_json()).collect::<Vec<_>>());
    }

    const EICAR: &[u8] =
        b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    /// Synthetic stored-zip builder: (central_name, local_name, flags,
    /// method, payload, claimed_comp_size). Flag bit 3 = data descriptor
    /// (local sizes zeroed, descriptor after payload). CRC left 0;
    /// our reader does not check it. No real samples, fixtures only.
    type ZipFixture<'a> = (&'a str, &'a str, u16, u16, &'a [u8], Option<u32>);
    fn build_zip(entries: &[ZipFixture]) -> Vec<u8> {
        let mut z = Vec::new();
        let mut central = Vec::new();
        for (cname, lname, flags, method, payload, claimed) in entries {
            let local_offset = z.len() as u32;
            let comp = claimed.unwrap_or(payload.len() as u32);
            let descriptor = flags & 0x8 != 0;
            z.extend_from_slice(b"PK\x03\x04");
            z.extend_from_slice(&20u16.to_le_bytes());
            z.extend_from_slice(&flags.to_le_bytes());
            z.extend_from_slice(&method.to_le_bytes());
            z.extend_from_slice(&[0, 0, 0, 0]); // time, date
            z.extend_from_slice(&[0, 0, 0, 0]); // crc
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
                z.extend_from_slice(&[0, 0, 0, 0]);
                z.extend_from_slice(&comp.to_le_bytes());
                z.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            }
            central.extend_from_slice(b"PK\x01\x02");
            central.extend_from_slice(&[20, 0, 20, 0]); // made-by, needed
            central.extend_from_slice(&flags.to_le_bytes());
            central.extend_from_slice(&method.to_le_bytes());
            central.extend_from_slice(&[0, 0, 0, 0]); // time, date
            central.extend_from_slice(&[0, 0, 0, 0]); // crc
            central.extend_from_slice(&comp.to_le_bytes());
            central.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            central.extend_from_slice(&(cname.len() as u16).to_le_bytes());
            central.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]); // extra, comment, disk, int-attrs
            central.extend_from_slice(&[0, 0, 0, 0]); // ext-attrs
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
        vs.iter().flat_map(|v| v.findings.iter().map(|f| f.id)).collect()
    }

    #[test] fn zip_data_descriptor_eicar_member() {
        // Local sizes zeroed (bit 3); only the central directory knows
        // the size. Previously the scan stopped at this member.
        let z = build_zip(&[("evil.txt", "evil.txt", 0x8, 0, EICAR, None)]);
        let vs = scan_archive(Path::new("dd.zip"), &z, 0);
        assert!(vs.iter().any(|v| v.score() >= 70),
            "{:?}", vs.iter().map(|v| v.to_json()).collect::<Vec<_>>());
    }
    #[test] fn zip_benign_central_directory_clean() {
        let z = build_zip(&[
            ("readme.txt", "readme.txt", 0, 0, b"hello world, plain notes\n", None),
            ("empty.txt", "empty.txt", 0, 0, b"", None),
            ("notes.txt", "notes.txt", 0x8, 0, b"more plain notes here\n", None),
        ]);
        let vs = scan_archive(Path::new("benign.zip"), &z, 0);
        assert!(vs.iter().all(|v| v.score() == 0),
            "{:?}", vs.iter().map(|v| v.to_json()).collect::<Vec<_>>());
    }
    #[test] fn zip_encrypted_member_flagged_not_scanned() {
        let z = build_zip(&[("secret.txt", "secret.txt", 0x1, 0, EICAR, None)]);
        let vs = scan_archive(Path::new("enc.zip"), &z, 0);
        assert_eq!(finding_ids(&vs), ["archive.encrypted-member"]);
        assert_eq!(vs[0].score(), 8); // unscannable noted, below suspicious 20
    }
    #[test] fn zip_unsupported_method_flagged() {
        let z = build_zip(&[("data.bin", "data.bin", 0, 12, b"not really bzip2", None)]);
        let vs = scan_archive(Path::new("bz.zip"), &z, 0);
        assert_eq!(finding_ids(&vs), ["archive.unsupported-method"]);
        assert_eq!(vs[0].score(), 6);
    }
    #[test] fn zip_central_local_name_mismatch() {
        let z = build_zip(&[("readme.txt", "evil.txt", 0, 0, b"plain contents\n", None)]);
        let vs = scan_archive(Path::new("mm.zip"), &z, 0);
        assert_eq!(finding_ids(&vs), ["archive.name-mismatch"]);
        assert_eq!(vs[0].score(), 10);
    }
    #[test] fn zip_truncated_member_no_panic() {
        let z = build_zip(&[("big.bin", "big.bin", 0, 0, b"tiny", Some(1_000_000))]);
        let vs = scan_archive(Path::new("trunc.zip"), &z, 0);
        assert_eq!(finding_ids(&vs), ["archive.truncated-member"]);
        assert_eq!(vs[0].score(), 10);
    }
    #[test] fn zip_local_walk_empty_member_then_eicar() {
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
        assert!(vs.iter().any(|v| v.score() >= 70),
            "{:?}", vs.iter().map(|v| v.to_json()).collect::<Vec<_>>());
    }
}
