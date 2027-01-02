<img src="assets/icon/hicolor/scalable/apps/virust.svg" alt="Virust icon" width="64" align="left">

# Virust

Fast, light, explainable heuristic security engine.

Licence: [GPL-3.0-or-later](LICENSE)

## Overview

Virust is a report-only heuristic scanner for suspicious files,
processes, and behaviour, built as one modular Rust core with three
compile-time tiers (mini ⊂ full ⊂ advanced). Every point of a score
is a finding with evidence, and verdict wording is "suspicious +
evidence", never "virus found" on heuristics alone. It deliberately
never deletes, quarantines, executes samples, or contacts a network
service.

## Features

- **Mini**: PE/ELF/Mach-O headers, per-section entropy (≥7.0 flag,
  ≥7.2 strong), packer section names, W+X sections/segments, import
  capability combos (injection/hollowing/keylog/crypto-enumerate),
  string patterns (ascii+UTF16, one aho-corasick pass), magic vs
  extension mismatch, double extension, embedded PE/ELF, PE overlay,
  PE TLS callbacks, embedded PE/high entropy in .rsrc, Mach-O
  unsigned/ad-hoc/dangerous entitlements/writable rpath, fat-slice
  recursion, LOLBin sequences in scripts (download|sh, decode-exec,
  /dev/tcp, netcat-exec; same-line, ATT&CK-tagged), few-strings
  signal, trigger-hash+tmp-drop+exec pattern class (anacron-backdoor
  shape: 64-hex trigger + mkstemp-style tmp template + exec sink;
  each alone scores 0, combination 40 within 64KiB / 15 scattered,
  pairs 10-12 in proximity only; synthetic fixture only, no real
  sample), document active content gated on magic (PDF:
  auto-action+JavaScript 20, /Launch 15, embedded file 6, form-JS
  alone 6, `#XX` hex-escaped name objects decoded so
  `/Open#41ction` cannot evade; legacy OLE Office: VBA macro
  storage 10, + auto-exec trigger name AutoOpen/Document_Open/… 15,
  with case-insensitive matching gated on strong storage names;
  trigger words in body text and tokens in non-document files score
  0; pdf/ole wearing an image/text extension is a magic mismatch),
  EICAR test string.
- **Full**: Mini, plus /proc snapshot (deleted/memfd exe, exe in
  /tmp|/dev/shm, masquerade, odd parentage, RWX/anon-exec maps,
  LD_PRELOAD), telemetry sequence heuristics (LOLBin cmdlines,
  browser/office→shell→download chain, anti-forensics shape; local
  only, see Usage), persistence audit
  (cron/systemd/authorized_keys/profiles/ld.so.preload), network
  snapshot (listening/established, abused ports), external data-only
  rules, parallel scan.
- **Advanced**: Full, plus watch (notify + snapshot-diff rename
  analysis), opt-in daemon watch loop (systemd unit in packaging/,
  shipped not installed, canary check integrated), canary files,
  ransomware shape, beacon CV analysis, bounded archive recursion
  (depth 3, 64 MiB/member, 256 MiB total, ratio + zip-slip findings)
  chosen by content, not name: format-by-magic (renamed
  zip/jar/apk/docx, .tgz), container extensions case-insensitive,
  appended-zip tail sniff (SFX/polyglot exe still recursed, stub
  shift applied). Zip via central directory incl. data-descriptor +
  ZIP64 members, local-walk fallback, CRC + uncompressed-size
  verification, duplicate-member, hidden-local-member (local header
  no central entry claims: flagged and scanned),
  overlapping/aliased member ranges, Unix symlink
  extraction-escape (zip-slip-by-symlink) and setuid/setgid member
  findings; tar ustar prefix + GNU longname/longlink + pax
  path/link/size overrides + base-256 sizes + header checksum,
  symlink/hardlink extraction-escape, device-node, duplicate-member
  and setuid/setgid findings (ordinary ../ library symlinks clean);
  multi-member gzip; ar (.a/.deb, recursing into data.tar.gz).
  Encrypted/unsupported-method/corrupt/truncated/name-mismatch
  members and whole unsupported containers (bzip2/xz/zstd/7z/rar)
  are low scored findings, not silent skips. capa-lite capability
  naming with ATT&CK tags. Traversal names are Windows-normalised
  before the escape check: drive-relative `C:evil.exe` and Win32
  trailing-dot/space parent components (`.. /evil.exe`,
  `.../evil.exe`) flag `archive.path-traversal-name` (20) for
  members and link targets; benign dotted names (`foo..bar`,
  `dir.../file`) stay clean.
- **YARA (separate opt-in feature)**: YARA-X rules you supply,
  scanned locally. Not in the advanced preset; see Status for the
  measured size cost.

## Status

Measured 2026-12-29, sandbox x86_64, release strip+LTO+panic=abort,
opt-level=s:

| Tier | Binary bytes | /usr/bin corpus (1,016 files, 322 MB) |
|---|---|---|
| mini | 754,392 | corpus below |
| full | 825,736 | corpus below |
| advanced | 1,070,112 | — |
| yara (opt-in) | 10,206,888 | YARA-X engine weight, measured |

Mini and Full are under 1 MB. The opt-in `yara` feature adds
9,136,776 bytes over advanced (arithmetic on the measured sizes;
the yara binary was not rebuilt in that round) and about 9m10s of
release build time in the sandbox. That is the measured cost of a
real rule engine; the tiers stay lean by leaving it out unless
asked. YARA feature compile and CLI are proven (a rule match scores
20); its unit test exists behind the feature, but debug-building
the yara-x dependencies was not run.

Benign-corpus false-positive gate (`scripts/fp-gate.sh`, fails on
any file ≥45 or more than 10 files ≥20): 3,397 files (/usr/bin,
/usr/sbin, /bin, /usr/libexec, /usr/lib/x86_64-linux-gnu,
~/.cargo/bin), 0/3,397 ≥20 suspicious and 0/3,397 ≥45, 16.9 s with
--jobs 4, re-verified across the archive, document, and traversal
rounds through 2026-12-31 (Advanced tier, FP GATE PASS each time;
real LibreOffice zips and pip/setuptools wheels produced no
new-shape findings). Calibration that got there: pipe-sh family
counted once, weak vocabulary halved in large string-rich binaries,
ELF library exports not scored as imports, .gnu.hash entropy
excluded, LOLBin sequences same-line only, memsz-inflation
executable segments only, relocatable .o entropy halved.
EICAR still scores 100 and a synthetic curl|sh script 31.
Self-scan: mini/full 20, advanced 28 (detector vocabulary in
evidence strings; the pattern table itself is XOR-encoded).
Daemon idle (advanced, measured): 2,988 kB RSS, 0 CPU ticks in the
first second of a watch window.

Honest limits:

- No signatures beyond EICAR (plumbing test only), no cloud, daemon
  only as the explicit opt-in `daemon` command, no
  quarantine/delete/blocking.
- Userspace ceiling: the snapshot misses short-lived processes and
  cannot reliably catch injection into other processes or kernel
  rootkits. Root sees all processes; same-user otherwise.
- Zip reader: central directory (data-descriptor + ZIP64 honoured,
  prepended-stub shift applied), local-header walk fallback when no
  usable directory (a descriptor member there stops the walk and is
  flagged). Symlink/setuid checks need the central directory's Unix
  mode, so local-walk-only zips do not get them; the hidden-member
  walk stops silently at any non-local-header bytes (signing block,
  extra-data record) rather than guessing at gaps. No bzip2/lzma
  zip-member decoding and no bzip2/xz/zstd/7z/rar container
  recursion; unscannable shapes score low, see Features. Archive
  recursion reads the whole file up to --max-size-mb (default
  256 MiB) and is skipped, with a note, above it.
- Absent, not stubbed: eBPF/fanotify (root + nightly/bpf-linker),
  ML scorer (needs labelled data + runtime; Advanced-only capped
  contributor per design), emulation, DER-entitlement decoding
  beyond key-name scan, PE resource directory tree walk
  (section-level scan only), Authenticode chain validation
  (unsigned noted, not scored).
- Document scan is plain-token only: FlateDecode-compressed PDF
  object streams are not inflated in the mini tier, and VBA source
  is RLE-compressed in OLE streams (macro storage + trigger names
  are what is seen). No findings does not mean an inert document.
- Heuristics miss: entropy dilution, renamed packer sections,
  import-by-hash, encrypted strings, signed malware, slow
  ransomware, high-jitter beaconing, LOLBin args split across
  lines/processes.
- Scores are calibrated on one sandbox benign corpus (3,397 files,
  0 FP at ≥20). Recalibrate before trusting the bands elsewhere;
  run scripts/fp-gate.sh on your machine.

Queued next rounds: a maintainer-workstation corpus (toolchains,
installers, game assets) with the FP gate; bzip2/lzma zip members
and 7z members; DER entitlements and Authenticode chain; PE
resource tree walk; eBPF/fanotify/ML each behind a feature with
its own threat model.

## Installation

Build from source (choose one tier):

    cargo build --release --features mini      # or full / advanced

Dependencies: goblin (minimal features, PE/ELF/Mach-O), memchr,
aho-corasick; advanced adds notify + flate2; opt-in yara adds
yara-x (10.2 MB binary, see Status). The CLI, JSON, and rules
parsers are hand-rolled.

Optional per-user icon and desktop entry (no root):

    cp -r assets/icon/hicolor ~/.local/share/icons/
    cp packaging/virust.desktop ~/.local/share/applications/
    gtk-update-icon-cache ~/.local/share/icons/hicolor 2>/dev/null || true

The desktop entry runs the CLI backend (`virust scan %F`, terminal).
Virust has no GUI; the icon serves the dock/launcher/file-manager
association. The systemd unit in packaging/ is shipped, not
installed; install it only if you want the opt-in daemon.

## Usage

    virust scan <path...> [--json] [--min-score N] [--jobs N] [--rules FILE]
    virust procs        # full+: /proc snapshot
    virust audit        # full+: persistence + network snapshot
    virust watch <dir> --seconds N   # advanced: ransomware rename shape
    virust canary plant|check <dir>  # advanced
    virust beacon <timestamps-file>  # advanced: CV < 0.4, n > 20
    virust daemon <dir> [--window-seconds N] [--iterations N]  # advanced opt-in watch loop
    virust yara <rules-file> <path...>  # yara feature only
    virust dock-signal status|ack|clear [--json]  # dock attention state
    virust scan --dock-signal <path...>  # raise dock attention on suspicious+

Exit codes: 0 clean-leaning, 1 suspicious (≥20), 2
likely-malicious+ (≥45), 3 error. Every point is a finding
{id, category, points, evidence}; category caps stop one phenomenon
(for example packing) triple-counting itself.

Privacy: all telemetry is local /proc + local files, scored and
printed locally. Nothing leaves the machine, no history is stored,
and there are no network calls.

Dock integration is optional and no dock is required: the Virust
dock icon jiggles with a plain red-circle badge — no count — when
it needs attention. Virust writes one local state file
(`$XDG_STATE_HOME/virust/attention.json`, override
`VIRUST_DOCK_SIGNAL_FILE`); the dock reads it, and ack/clear come
back through `dock-signal`. The daemon always signals; manual scans
only with `--dock-signal`. Attention latches: a clean scan never
auto-clears it.

## Configuration

| Option | Default | Effect |
|---|---|---|
| `--json` | off | Emit verdicts as JSON instead of text |
| `--min-score N` | 0 | Only report verdicts scoring at least N |
| `--jobs N` | 1 | Parallel scan workers (full+) |
| `--max-size-mb N` | 256 | Read cap; larger files are head+tail sampled, archive recursion is skipped with a note |
| `--rules FILE` | none | External data-only rules file (full+) |
| `--dock-signal` | off | Raise dock attention on suspicious+ scan results |
| `VIRUST_DOCK_SIGNAL_FILE` | `$XDG_STATE_HOME/virust/attention.json` | Dock attention state file path |

External rules are data-only, in a TOML-like subset:

    [[rule]]
    id = "custom.evil"
    points = 20
    pattern = "evil-pattern-123"

## Architecture

One library, three compile-time tiers, one CLI front end:

- `src/lib.rs` — Mini tier and the shared types every tier returns
  (`Category`, `Finding`, `Verdict`): file, document, and
  executable heuristics, capped explainable scoring, JSON
  serialization.
- `src/full.rs` — Full tier: /proc snapshot, persistence audit,
  network snapshot, external rules, parallel directory scan.
- `src/advanced.rs` — Advanced tier: watch/canary/ransomware/
  beacon checks, bounded archive recursion, capa-lite capability
  naming, opt-in YARA-X.
- `src/dock_signal.rs` — dock attention state: one local file,
  Virust is the single writer, the dock only reads/watches it.
- `src/main.rs` — the user interface: argument parsing, text/JSON
  rendering of verdicts, exit codes, and the `dock-signal`
  commands. There is no GUI in this crate; a future GUI reuses the
  same library and renders the same verdicts, and the dock renders
  only the attention state (jiggle + plain red dot, no count).
- `packaging/` — desktop entry and the opt-in daemon systemd unit.
- `assets/icon/` — icon set; see assets/icon/README.md.
- `scripts/fp-gate.sh` — benign-corpus false-positive gate.

## Development

    cargo test --features mini       # 57 tests (29 unit + 28 integration)
    cargo test --features full       # 64 tests (36 unit + 28 integration)
    cargo test --features advanced   # 96 tests (68 unit + 28 integration)
    VIRUST_BIN=./target/debug/virust sh scripts/fp-gate.sh /usr/bin /usr/sbin /bin

Expected: all tests pass; the FP gate prints FP GATE: PASS with
0 files ≥45 and at most 10 files ≥20. Report-only is a hard rule
for every change: no deleting, quarantining, executing samples, or
network contact.

## Documentation

- [Style guide](docs/STYLE.md) — design, documentation, and coding
  style for this project family.
- [Icon assets](assets/icon/README.md) — icon variants and install
  paths.

## Licence

GPL-3.0-or-later. See [LICENSE](LICENSE).
