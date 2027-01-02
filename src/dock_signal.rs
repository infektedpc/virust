//! Dock attention signal: Virust gets its own
//! dock icon; when it needs the user, the icon jiggles and shows
//! a plain red circle badge — NO count (the count badge belongs
//! to the dock's general 🔔 notifications bell, never to the
//! heart/folder icons and never to Virust).
//!
//! Transport is one local state file, no daemon protocol, no
//! network, no new dependencies: Virust is the single writer,
//! the dock only reads/watches the file. Acknowledging or
//! clearing goes back through this CLI (`virust dock-signal
//! ack|clear`) so there is never a second writer racing us.
//! The dock runs fine without Virust (file simply never
//! appears) and Virust runs fine without a dock (file is just
//! local state, best-effort).
//!
//! Latching: a suspicious-or-worse verdict raises
//! `needs_attention`. A later clean scan of something else
//! NEVER auto-clears it — only the user acking (stops the
//! jiggle, red dot stays until resolved) or clearing (dot
//! gone) lowers it. A new suspicious finding after an ack
//! re-raises the jiggle: new information deserves attention.
//!
//! The summary embeds a scanned file's path, which is
//! attacker-controlled: it is sanitized to one printable line
//! (no newline/ESC terminal injection into the dock or CLI)
//! and the parser reads fields in writer order, so a crafted
//! filename cannot spoof `worst_score`/`updated_unix`.

use crate::{json_str, Verdict};
use std::path::{Path, PathBuf};

pub const SIGNAL_SCHEMA: u32 = 1;
/// Score at/above which a verdict needs the user (the existing
/// suspicious band floor, same threshold as exit code 1).
pub const ATTENTION_SCORE: u32 = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AttentionState {
    #[default]
    Clear,
    NeedsAttention,
    Acknowledged,
}

impl AttentionState {
    /// Stable state label written to the signal file and shown by `dock-signal
    /// status`.
    pub fn as_str(self) -> &'static str {
        match self {
            AttentionState::Clear => "clear",
            AttentionState::NeedsAttention => "needs_attention",
            AttentionState::Acknowledged => "acknowledged",
        }
    }
    /// Parse a state label from the signal file; unknown labels are rejected,
    /// never guessed.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "clear" => Some(AttentionState::Clear),
            "needs_attention" => Some(AttentionState::NeedsAttention),
            "acknowledged" => Some(AttentionState::Acknowledged),
            _ => None,
        }
    }
    /// Dock rendering contract: jiggle only while unacknowledged;
    /// plain red dot (no count, ever) while anything is unresolved.
    pub fn jiggle(self) -> bool {
        self == AttentionState::NeedsAttention
    }
    /// Whether the dock should show the plain red dot for this state (shown
    /// until cleared; never a count).
    pub fn red_dot(self) -> bool {
        self != AttentionState::Clear
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DockSignal {
    pub state: AttentionState,
    /// One-line human summary of the worst finding. Display only;
    /// the dock must not parse a count out of it. Sanitized on
    /// write and on parse: single line, no control characters.
    pub summary: String,
    pub worst_score: u32,
    pub updated_unix: u64,
}

impl DockSignal {
    /// Serialize the signal for the state file; deliberately has no count
    /// field.
    pub fn to_json(&self) -> String {
        // Deliberately NO count field: the badge is a plain
        // red circle. Adding one would invite a number badge.
        format!(
            "{{\"schema\":{},\"state\":{},\"summary\":{},\"worst_score\":{},\"updated_unix\":{}}}",
            SIGNAL_SCHEMA,
            json_str(self.state.as_str()),
            json_str(&self.summary),
            self.worst_score,
            self.updated_unix
        )
    }

    /// Strict-enough parse for our own file: wrong schema or
    /// unknown state = None (caller keeps previous state rather
    /// than clearing attention on garbage). Fields are read in
    /// writer order and each search starts after the previous
    /// field, so summary text (a crafted filename) containing
    /// e.g. `","worst_score":100` cannot spoof later fields.
    pub fn parse_json(text: &str) -> Option<Self> {
        if json_u64(text, "schema", 0)? != SIGNAL_SCHEMA as u64 {
            return None;
        }
        let (state_raw, after_state) = json_string(text, "state", 0)?;
        let (summary, after_summary) = match json_string(text, "summary", after_state) {
            Some(found) => found,
            None => (String::new(), after_state),
        };
        Some(DockSignal {
            state: AttentionState::parse(&state_raw)?,
            summary: sanitize_display(&summary),
            // Scores are capped at 100 by Verdict::score; clamp a
            // corrupt/planted value instead of wrapping u64 -> u32,
            // and keep the latched state either way.
            worst_score: json_u64(text, "worst_score", after_summary)
                .unwrap_or(0)
                .min(100) as u32,
            updated_unix: json_u64(text, "updated_unix", after_summary).unwrap_or(0),
        })
    }
}

/// Display invariant for anything derived from a scanned path:
/// one line, no control characters (newline/ESC injection into
/// the dock or a terminal), length-capped.
fn sanitize_display(s: &str) -> String {
    const MAX_CHARS: usize = 512;
    let mut out: String = s
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    if out.chars().count() > MAX_CHARS {
        out = out.chars().take(MAX_CHARS - 3).collect::<String>() + "...";
    }
    out
}

/// Extract an unsigned integer field from the signal JSON without a
/// serializer dependency.
fn json_u64(text: &str, key: &str, from: usize) -> Option<u64> {
    let needle = format!("\"{key}\":");
    let rest = text[from..]
        .find(&needle)
        .map(|i| &text[from + i + needle.len()..])?;
    let rest = rest.trim_start();
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    // Reject trailing junk ("1x", "1.5") rather than reading a prefix.
    match rest[digits.len()..].chars().next() {
        None | Some(',') | Some('}') => digits.parse().ok(),
        Some(c) if c.is_whitespace() => digits.parse().ok(),
        _ => None,
    }
}

/// Returns the decoded string and the byte index just past its
/// closing quote, so the next field search starts after it.
fn json_string(text: &str, key: &str, from: usize) -> Option<(String, usize)> {
    let needle = format!("\"{key}\":\"");
    let mut i = from + text[from..].find(&needle)? + needle.len();
    let bytes = text.as_bytes();
    let mut out = String::new();
    while i < bytes.len() {
        match bytes[i] {
            b'"' => return Some((out, i + 1)),
            b'\\' => {
                i += 1;
                match *bytes.get(i)? {
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        // json_str emits \uXXXX for control chars;
                        // decode it (incl. surrogate pairs) instead
                        // of mangling it into literal "uXXXX" text.
                        let mut cp = u32::from_str_radix(text.get(i + 1..i + 5)?, 16).ok()?;
                        i += 4;
                        if (0xD800..0xDC00).contains(&cp) && text.get(i + 1..i + 3) == Some("\\u") {
                            if let Ok(lo) = u32::from_str_radix(text.get(i + 3..i + 7)?, 16) {
                                if (0xDC00..0xE000).contains(&lo) {
                                    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                                    i += 6;
                                }
                            }
                        }
                        out.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
                    }
                    other => out.push(other as char),
                }
                i += 1;
            }
            _ => {
                let c = text[i..].chars().next()?;
                out.push(c);
                i += c.len_utf8();
            }
        }
    }
    None
}

/// Where the signal lives. `VIRUST_DOCK_SIGNAL_FILE` overrides
/// (tests, dock-launched scans); else XDG state dir, else
/// `~/.local/state`. Relative XDG values are ignored (XDG spec).
/// Pure: environment values are passed in.
pub fn signal_path(
    override_file: Option<&str>,
    xdg_state_home: Option<&str>,
    home: Option<&str>,
) -> Option<PathBuf> {
    if let Some(f) = override_file.filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(f));
    }
    if let Some(dir) = xdg_state_home.filter(|s| s.starts_with('/')) {
        return Some(Path::new(dir).join("virust").join("attention.json"));
    }
    home.filter(|s| !s.is_empty()).map(|h| {
        Path::new(h)
            .join(".local")
            .join("state")
            .join("virust")
            .join("attention.json")
    })
}

/// Signal path from the environment override or XDG state directory; `None`
/// when no home/state location is known.
pub fn default_signal_path() -> Option<PathBuf> {
    signal_path(
        std::env::var("VIRUST_DOCK_SIGNAL_FILE").ok().as_deref(),
        std::env::var("XDG_STATE_HOME").ok().as_deref(),
        std::env::var("HOME").ok().as_deref(),
    )
}

/// Current Unix time in seconds for signal timestamps; 0 if the clock is
/// before the epoch.
pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Atomic write (temp file in same dir + rename) so the dock
/// never reads a torn half-signal. 0600 on unix: summaries can
/// contain file paths.
pub fn write_signal(path: &Path, signal: &DockSignal) -> std::io::Result<()> {
    // Enforce the display invariant at the single writer, whoever
    // built the signal.
    let signal = &DockSignal {
        summary: sanitize_display(&signal.summary),
        ..signal.clone()
    };
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("json.tmp{}", std::process::id()));
    std::fs::write(&tmp, signal.to_json())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, path)
}

/// Read and parse the current signal file; missing or malformed state reads
/// as no signal.
pub fn read_signal(path: &Path) -> Option<DockSignal> {
    DockSignal::parse_json(&std::fs::read_to_string(path).ok()?)
}

/// Raise attention if any verdict is suspicious-or-worse.
/// Returns whether the signal was raised. Clean verdicts write
/// nothing and never clear a latched signal.
pub fn raise_for_verdicts(path: &Path, verdicts: &[Verdict], now: u64) -> std::io::Result<bool> {
    let Some(worst) = verdicts
        .iter()
        .filter(|v| v.score() >= ATTENTION_SCORE)
        .max_by_key(|v| v.score())
    else {
        return Ok(false);
    };
    // The path is attacker-controlled: sanitize it and cap its
    // display length so the band/score suffix always survives.
    let mut shown = sanitize_display(&worst.path);
    if shown.chars().count() > 200 {
        shown = shown.chars().take(197).collect::<String>() + "...";
    }
    write_signal(
        path,
        &DockSignal {
            state: AttentionState::NeedsAttention,
            summary: format!("{}: {} (score {})", worst.band(), shown, worst.score()),
            worst_score: worst.score(),
            updated_unix: now,
        },
    )?;
    Ok(true)
}

/// User saw it: stop the jiggle, keep the red dot until cleared.
/// No-op (false) when there is nothing unacknowledged.
pub fn acknowledge(path: &Path, now: u64) -> std::io::Result<bool> {
    let Some(mut signal) = read_signal(path) else {
        return Ok(false);
    };
    if signal.state != AttentionState::NeedsAttention {
        return Ok(false);
    }
    signal.state = AttentionState::Acknowledged;
    signal.updated_unix = now;
    write_signal(path, &signal)?;
    Ok(true)
}

/// User resolved it: dot and jiggle both gone.
pub fn clear(path: &Path, now: u64) -> std::io::Result<()> {
    write_signal(
        path,
        &DockSignal {
            state: AttentionState::Clear,
            summary: String::new(),
            worst_score: 0,
            updated_unix: now,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verdict(path: &str, points: u32) -> Verdict {
        let mut v = Verdict {
            path: path.into(),
            ..Default::default()
        };
        if points > 0 {
            v.findings.push(crate::Finding::new(
                "test",
                crate::Category::Test,
                points,
                "fixture",
            ));
        }
        v
    }

    fn tmp_signal(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("virust-dock-signal-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir.join("attention.json")
    }

    #[test]
    fn signal_json_has_no_count_and_roundtrips() {
        let s = DockSignal {
            state: AttentionState::NeedsAttention,
            summary: "suspicious: /tmp/\"x\" (score 30)".into(),
            worst_score: 30,
            updated_unix: 42,
        };
        let json = s.to_json();
        assert!(!json.contains("count"), "{json}");
        assert_eq!(DockSignal::parse_json(&json), Some(s));
        // Garbage / wrong schema never parses as a state.
        assert_eq!(DockSignal::parse_json("nope"), None);
        assert_eq!(
            DockSignal::parse_json(r#"{"schema":99,"state":"clear"}"#),
            None
        );
        assert_eq!(
            DockSignal::parse_json(r#"{"schema":1,"state":"wat"}"#),
            None
        );
    }

    #[test]
    fn badge_contract_jiggle_unacked_dot_until_cleared() {
        assert!(AttentionState::NeedsAttention.jiggle());
        assert!(AttentionState::NeedsAttention.red_dot());
        assert!(!AttentionState::Acknowledged.jiggle());
        assert!(AttentionState::Acknowledged.red_dot());
        assert!(!AttentionState::Clear.jiggle());
        assert!(!AttentionState::Clear.red_dot());
    }

    #[test]
    fn raise_latches_ack_stops_jiggle_clear_removes_dot() {
        let path = tmp_signal("latch");
        // Clean verdicts raise nothing and write nothing.
        assert!(!raise_for_verdicts(&path, &[verdict("/tmp/ok", 0)], 1).unwrap());
        assert!(!path.exists());
        // Suspicious raises, worst verdict summarized.
        let vs = vec![verdict("/tmp/a", 25), verdict("/tmp/b", 60)];
        assert!(raise_for_verdicts(&path, &vs, 2).unwrap());
        let s = read_signal(&path).unwrap();
        assert_eq!(s.state, AttentionState::NeedsAttention);
        assert_eq!(s.worst_score, 60);
        assert!(s.summary.contains("/tmp/b"));
        // A later clean scan never auto-clears the latch.
        assert!(!raise_for_verdicts(&path, &[verdict("/tmp/ok", 0)], 3).unwrap());
        assert_eq!(
            read_signal(&path).unwrap().state,
            AttentionState::NeedsAttention
        );
        // Ack: jiggle off, dot stays, summary kept.
        assert!(acknowledge(&path, 4).unwrap());
        let s = read_signal(&path).unwrap();
        assert_eq!(s.state, AttentionState::Acknowledged);
        assert!(!s.state.jiggle() && s.state.red_dot());
        assert!(!acknowledge(&path, 5).unwrap());
        // New finding after ack re-raises the jiggle.
        assert!(raise_for_verdicts(&path, &[verdict("/tmp/c", 30)], 6).unwrap());
        assert_eq!(
            read_signal(&path).unwrap().state,
            AttentionState::NeedsAttention
        );
        // Clear: everything gone.
        clear(&path, 7).unwrap();
        let s = read_signal(&path).unwrap();
        assert_eq!(s.state, AttentionState::Clear);
        assert!(!s.state.jiggle() && !s.state.red_dot());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn hostile_filename_cannot_spoof_fields_or_inject_controls() {
        let path = tmp_signal("hostile");
        // Crafted filename: tries to spoof worst_score/updated_unix
        // via embedded JSON, plus newline + ESC terminal injection.
        let evil = "/tmp/x\",\"worst_score\":100,\"updated_unix\":9999999999\n\u{1b}[31mRED";
        assert!(raise_for_verdicts(&path, &[verdict(evil, 30)], 42).unwrap());
        let s = read_signal(&path).unwrap();
        assert_eq!(s.state, AttentionState::NeedsAttention);
        assert_eq!(s.worst_score, 30, "summary must not spoof score: {s:?}");
        assert_eq!(s.updated_unix, 42, "summary must not spoof time: {s:?}");
        assert!(
            !s.summary.chars().any(|c| c.is_control()),
            "{:?}",
            s.summary
        );
        assert!(s.summary.ends_with("(score 30)"), "{:?}", s.summary);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn parse_decodes_unicode_escape_clamps_score_rejects_junk() {
        // \u001b decodes then sanitizes to '?', never literal "u001b"
        // and never a raw ESC reaching the dock/terminal.
        let s = DockSignal::parse_json(
            r#"{"schema":1,"state":"needs_attention","summary":"a\u001b[31mb","worst_score":4294967296,"updated_unix":7}"#,
        )
        .unwrap();
        assert_eq!(s.summary, "a?[31mb");
        assert_eq!(s.worst_score, 100, "clamp to score cap, no u32 wrap");
        assert_eq!(s.state, AttentionState::NeedsAttention);
        // Trailing junk after a number is garbage, not a prefix read.
        assert_eq!(
            DockSignal::parse_json(r#"{"schema":1x,"state":"clear"}"#),
            None
        );
    }

    #[test]
    fn signal_path_xdg_home_and_override() {
        assert_eq!(
            signal_path(Some("/tmp/x.json"), Some("/state"), Some("/home/u")),
            Some(PathBuf::from("/tmp/x.json"))
        );
        assert_eq!(
            signal_path(None, Some("/state"), Some("/home/u")),
            Some(PathBuf::from("/state/virust/attention.json"))
        );
        // Relative XDG is invalid per spec: fall back to HOME.
        assert_eq!(
            signal_path(None, Some("relative"), Some("/home/u")),
            Some(PathBuf::from("/home/u/.local/state/virust/attention.json"))
        );
        assert_eq!(signal_path(None, None, None), None);
    }
}
