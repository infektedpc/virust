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

fn scan_zip(path: &Path, data: &[u8], depth: usize) -> Vec<Verdict> {
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut total_out: u64 = 0;
    while i + 30 <= data.len() && &data[i..i + 4] == b"PK\x03\x04" {
        let method = u16::from_le_bytes([data[i + 8], data[i + 9]]);
        let comp_size = u32::from_le_bytes([data[i + 18], data[i + 19], data[i + 20], data[i + 21]]) as usize;
        let name_len = u16::from_le_bytes([data[i + 26], data[i + 27]]) as usize;
        let extra_len = u16::from_le_bytes([data[i + 28], data[i + 29]]) as usize;
        let name_start = i + 30;
        let data_start = name_start + name_len + extra_len;
        if data_start > data.len() { break; }
        let name = String::from_utf8_lossy(&data[name_start..name_start + name_len]).into_owned();
        // Data-descriptor zips have comp_size 0 in local header; stop (honest limit).
        if comp_size == 0 { break; }
        let comp_end = (data_start + comp_size).min(data.len());
        let comp = &data[data_start..comp_end];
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
            _ => None,
        };
        if let Some(bytes) = bytes {
            total_out += bytes.len() as u64;
            if total_out > 256 << 20 {
                let mut v = Verdict { path: path.to_string_lossy().into(), format: "archive".into(), ..Default::default() };
                v.findings.push(Finding::new("archive.expansion-cap", Category::Archive, 15,
                    "archive expansion exceeded 256 MiB cap; stopped (zip-bomb shape)"));
                out.push(v);
                break;
            }
            if comp_size > 0 && bytes.len() / comp_size.max(1) > 100 && bytes.len() > 1 << 20 {
                let mut v = Verdict { path: format!("{}!{}", path.display(), name),
                    format: "archive-member".into(), ..Default::default() };
                v.findings.push(Finding::new("archive.high-ratio", Category::Archive, 12,
                    format!("member expands {}x ({} -> {} bytes)",
                        bytes.len() / comp_size.max(1), comp_size, bytes.len())));
                out.push(v);
            }
            member_verdict(path, &name, &bytes, depth, &mut out);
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
}
