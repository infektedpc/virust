#![cfg_attr(not(feature = "advanced"), allow(unused_mut))]
#![cfg_attr(not(feature = "full"), allow(unused_variables))]
//! User interface: the `virust` command-line front end. This binary owns
//! argument parsing, text/JSON rendering of `Verdict`s, exit codes, and the
//! dock-signal commands; all scoring lives in the library tiers (`lib.rs`
//! Mini, `full.rs`, `advanced.rs`) and dock state in `dock_signal.rs`, so a
//! future GUI can reuse the same library and render the same verdicts.
use std::path::PathBuf;
use std::process::ExitCode;
#[cfg(not(feature = "full"))]
use virust::scan_file;
use virust::{ExtRule, Verdict};

/// Compiled-in feature tier name shown in the usage banner (mini / full /
/// advanced).
fn tier() -> &'static str {
    if cfg!(feature = "advanced") {
        "advanced"
    } else if cfg!(feature = "full") {
        "full"
    } else {
        "mini"
    }
}

/// Print command help, privacy note, and exit-code contract to stderr.
fn usage() {
    eprintln!(
        "virust {} ({}) — heuristic scanner, report-only, suspicious + evidence",
        env!("CARGO_PKG_VERSION"),
        tier()
    );
    eprintln!("usage:");
    eprintln!("  virust scan <path...> [--json] [--min-score N] [--jobs N] [--max-size-mb N] [--rules FILE]");
    #[cfg(feature = "full")]
    {
        eprintln!("  virust procs [--json]     /proc snapshot: deleted/memfd exe, RWX, masquerade, odd parentage");
        eprintln!("  virust audit [--json]     persistence audit + network snapshot");
    }
    #[cfg(feature = "advanced")]
    {
        eprintln!("  virust watch <dir> [--seconds N] [--json]   ransomware-shaped rename watch");
        eprintln!("  virust canary plant|check <dir> [--json]");
        eprintln!(
            "  virust beacon <file-of-timestamps> [--json]  one epoch-seconds value per line"
        );
        eprintln!("  virust daemon <dir> [--window-seconds N] [--iterations N] [--json]  opt-in watch loop, local report only");
    }
    #[cfg(feature = "yara")]
    eprintln!(
        "  virust yara <rules-file> <path...> [--json]  YARA-X rules you supply, scanned locally"
    );
    eprintln!("  virust dock-signal status|ack|clear [--json]  dock attention: jiggle + plain red dot, no count");
    eprintln!(
        "  scan --dock-signal       raise dock attention on suspicious+ (daemon always does)"
    );
    eprintln!("privacy: all telemetry is local /proc + local files, scored and printed locally; nothing leaves the box");
    eprintln!("exit: 0 clean-leaning, 1 suspicious, 2 likely-malicious+, 3 error");
}

/// Render verdicts as text or JSON at or above `min_score`; returns the
/// worst-band exit code for the process.
fn print_verdicts(vs: &[Verdict], json: bool, min_score: u32) -> u8 {
    let mut worst = 0u8;
    for v in vs {
        let s = v.score();
        if s >= 45 {
            worst = worst.max(2);
        } else if s >= 20 {
            worst = worst.max(1);
        }
        if s < min_score && v.errors.is_empty() {
            continue;
        }
        if json {
            println!("{}", v.to_json());
        } else if s >= min_score || !v.findings.is_empty() {
            println!("{} {} {} [{}]", s, v.band(), v.path, v.format);
            let mut fs: Vec<_> = v.findings.iter().collect();
            fs.sort_by_key(|f| std::cmp::Reverse(f.points));
            for f in fs {
                println!(
                    "  +{} {} ({}) {}",
                    f.points,
                    f.id,
                    f.category.name(),
                    f.evidence
                );
            }
            for e in &v.errors {
                println!("  note: {}", e);
            }
        }
    }
    worst
}

/// Best-effort dock attention raise; a missing state dir or IO
/// error never fails the scan itself.
fn raise_dock_signal(verdicts: &[Verdict]) {
    if let Some(path) = virust::dock_signal::default_signal_path() {
        if let Err(e) = virust::dock_signal::raise_for_verdicts(
            &path,
            verdicts,
            virust::dock_signal::now_unix(),
        ) {
            eprintln!("dock-signal: {}", e);
        }
    }
}

/// Parse arguments, dispatch the subcommand to the library tiers, render
/// verdicts, and return the exit code. Report-only: no subcommand deletes,
/// quarantines, executes, or uploads anything.
fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        usage();
        return ExitCode::from(if args.is_empty() { 3 } else { 0 });
    }
    if args[0] == "--version" {
        println!("virust {} {}", env!("CARGO_PKG_VERSION"), tier());
        return ExitCode::SUCCESS;
    }
    let json = args.iter().any(|a| a == "--json");
    let opt = |name: &str| -> Option<String> {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1).cloned())
    };
    match args[0].as_str() {
        "scan" => {
            let min_score: u32 = opt("--min-score").and_then(|s| s.parse().ok()).unwrap_or(0);
            let jobs: usize = opt("--jobs").and_then(|s| s.parse().ok()).unwrap_or(1);
            let max_size: u64 = opt("--max-size-mb")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(256)
                << 20;
            let mut rules: Vec<ExtRule> = Vec::new();
            if let Some(rf) = opt("--rules") {
                #[cfg(feature = "full")]
                {
                    match std::fs::read_to_string(&rf)
                        .map_err(|e| e.to_string())
                        .and_then(|t| virust::full::parse_rules(&t))
                    {
                        Ok(r) => rules = r,
                        Err(e) => {
                            eprintln!("rules: {}", e);
                            return ExitCode::from(3);
                        }
                    }
                }
                #[cfg(not(feature = "full"))]
                {
                    eprintln!("--rules needs full tier (this is {})", tier());
                    return ExitCode::from(3);
                }
            }
            let skip_next = ["--min-score", "--jobs", "--max-size-mb", "--rules"];
            let mut paths: Vec<PathBuf> = Vec::new();
            let mut i = 1;
            while i < args.len() {
                if skip_next.contains(&args[i].as_str()) {
                    i += 2;
                    continue;
                }
                if args[i] == "--json" || args[i] == "--dock-signal" {
                    i += 1;
                    continue;
                }
                paths.push(PathBuf::from(&args[i]));
                i += 1;
            }
            if paths.is_empty() {
                usage();
                return ExitCode::from(3);
            }
            #[cfg(feature = "full")]
            let mut verdicts = virust::full::scan_paths_parallel(&paths, jobs, max_size, &rules);
            #[cfg(not(feature = "full"))]
            let mut verdicts: Vec<Verdict> = {
                let mut files = Vec::new();
                for p in &paths {
                    collect(p, &mut files);
                }
                let _ = jobs;
                files
                    .iter()
                    .map(|f| scan_file(f, max_size, &rules))
                    .collect()
            };
            #[cfg(feature = "advanced")]
            {
                // Archive recursion + capa-lite on top of file verdicts.
                let mut extra = Vec::new();
                for v in verdicts.iter_mut() {
                    virust::advanced::capa_lite(v);
                    // Content-based candidate (magic/extension/appended-zip
                    // tail sniff), not extension alone: a renamed jar or
                    // SFX exe must not skip archive recursion.
                    let p = std::path::Path::new(&v.path);
                    if virust::advanced::archive_candidate(p, &v.format) {
                        match std::fs::metadata(p) {
                            Ok(m) if m.len() > max_size => v.errors.push(format!(
                                "archive recursion skipped: {} bytes > cap {}",
                                m.len(),
                                max_size
                            )),
                            Ok(_) => {
                                if let Ok(data) = std::fs::read(p) {
                                    extra.extend(virust::advanced::scan_archive(p, &data, 0));
                                }
                            }
                            Err(_) => {}
                        }
                    }
                }
                verdicts.extend(extra);
            }
            if args.iter().any(|a| a == "--dock-signal") {
                raise_dock_signal(&verdicts);
            }
            ExitCode::from(print_verdicts(&verdicts, json, min_score))
        }
        #[cfg(feature = "full")]
        "procs" => ExitCode::from(print_verdicts(&virust::full::scan_procs(), json, 0)),
        #[cfg(feature = "full")]
        "audit" => {
            let mut vs = virust::full::audit_persistence();
            vs.push(virust::full::net_snapshot());
            ExitCode::from(print_verdicts(&vs, json, 0))
        }
        #[cfg(feature = "advanced")]
        "watch" => {
            let Some(dir) = args.get(1) else {
                usage();
                return ExitCode::from(3);
            };
            let secs: u64 = opt("--seconds").and_then(|s| s.parse().ok()).unwrap_or(60);
            let v = virust::advanced::watch_dir(
                std::path::Path::new(dir),
                std::time::Duration::from_secs(secs),
            );
            ExitCode::from(print_verdicts(&[v], json, 0))
        }
        #[cfg(feature = "advanced")]
        "canary" => {
            let (Some(action), Some(dir)) = (args.get(1), args.get(2)) else {
                usage();
                return ExitCode::from(3);
            };
            let dir = std::path::Path::new(dir);
            match action.as_str() {
                "plant" => match virust::advanced::plant_canaries(dir) {
                    Ok(ps) => {
                        for p in ps {
                            println!("planted {}", p.display());
                        }
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("{}", e);
                        ExitCode::from(3)
                    }
                },
                "check" => {
                    let ps: Vec<PathBuf> = [
                        "canary-aaa-do-not-touch.txt",
                        "canary-mmm-do-not-touch.docx",
                        "canary-zzz-do-not-touch.pdf",
                    ]
                    .iter()
                    .map(|n| dir.join(n))
                    .collect();
                    ExitCode::from(print_verdicts(
                        &[virust::advanced::check_canaries(&ps)],
                        json,
                        0,
                    ))
                }
                _ => {
                    usage();
                    ExitCode::from(3)
                }
            }
        }
        #[cfg(feature = "advanced")]
        "beacon" => {
            let Some(file) = args.get(1) else {
                usage();
                return ExitCode::from(3);
            };
            match std::fs::read_to_string(file) {
                Ok(t) => {
                    let ts: Vec<f64> = t.lines().filter_map(|l| l.trim().parse().ok()).collect();
                    ExitCode::from(print_verdicts(
                        &[virust::advanced::beacon_verdict(file, &ts)],
                        json,
                        0,
                    ))
                }
                Err(e) => {
                    eprintln!("{}", e);
                    ExitCode::from(3)
                }
            }
        }
        #[cfg(feature = "advanced")]
        "daemon" => {
            let Some(dir) = args.get(1) else {
                usage();
                return ExitCode::from(3);
            };
            let window: u64 = opt("--window-seconds")
                .and_then(|s| s.parse().ok())
                .unwrap_or(60);
            let iterations: Option<u64> = opt("--iterations").and_then(|s| s.parse().ok());
            let mut worst = 0u8;
            virust::advanced::daemon_watch(
                std::path::Path::new(dir),
                std::time::Duration::from_secs(window),
                iterations,
                |v| {
                    raise_dock_signal(std::slice::from_ref(v));
                    worst = worst.max(print_verdicts(std::slice::from_ref(v), json, 0));
                },
            );
            ExitCode::from(worst)
        }
        #[cfg(feature = "yara")]
        "yara" => {
            let (Some(rules_file), true) = (args.get(1), args.len() > 2) else {
                usage();
                return ExitCode::from(3);
            };
            let rules = match std::fs::read_to_string(rules_file) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("{}", e);
                    return ExitCode::from(3);
                }
            };
            let mut vs = Vec::new();
            for path in &args[2..] {
                if path == "--json" {
                    continue;
                }
                match std::fs::read(path) {
                    Ok(data) => match virust::advanced::yara_scan(&rules, path, &data) {
                        Ok(v) => vs.push(v),
                        Err(e) => {
                            eprintln!("yara: {}", e);
                            return ExitCode::from(3);
                        }
                    },
                    Err(e) => {
                        eprintln!("{}: {}", path, e);
                        return ExitCode::from(3);
                    }
                }
            }
            ExitCode::from(print_verdicts(&vs, json, 0))
        }
        "dock-signal" => {
            let Some(path) = virust::dock_signal::default_signal_path() else {
                eprintln!("dock-signal: no state dir (set HOME, XDG_STATE_HOME, or VIRUST_DOCK_SIGNAL_FILE)");
                return ExitCode::from(3);
            };
            let now = virust::dock_signal::now_unix();
            let result = match args.get(1).map(String::as_str) {
                Some("ack") => virust::dock_signal::acknowledge(&path, now).map(|_| ()),
                Some("clear") => virust::dock_signal::clear(&path, now),
                Some("status") | None => Ok(()),
                _ => {
                    usage();
                    return ExitCode::from(3);
                }
            };
            if let Err(e) = result {
                eprintln!("dock-signal: {}", e);
                return ExitCode::from(3);
            }
            let signal = virust::dock_signal::read_signal(&path).unwrap_or_default();
            if json {
                println!("{}", signal.to_json());
            } else {
                println!(
                    "dock attention: {}{}",
                    signal.state.as_str(),
                    if signal.summary.is_empty() {
                        String::new()
                    } else {
                        format!(" — {}", signal.summary)
                    }
                );
            }
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("unknown command {:?} (tier {})", other, tier());
            usage();
            ExitCode::from(3)
        }
    }
}

#[cfg(not(feature = "full"))]
/// Recursively collect files under a path for `scan`; unreadable entries
/// are skipped here and reported by the scan itself when named directly.
fn collect(p: &std::path::Path, out: &mut Vec<PathBuf>) {
    let Ok(md) = std::fs::symlink_metadata(p) else {
        return;
    };
    if md.is_dir() {
        if let Ok(rd) = std::fs::read_dir(p) {
            for e in rd.flatten() {
                collect(&e.path(), out);
            }
        }
    } else if md.is_file() {
        out.push(p.to_path_buf());
    }
}
