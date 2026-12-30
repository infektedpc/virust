# Virust — Rust heuristic security engine

Fast, light, explainable. One modular core, three compile-time tiers
(mini ⊂ full ⊂ advanced). Report-only: never deletes, quarantines,
executes, or phones home. Verdict wording is "suspicious + evidence",
never "virus found" on heuristics alone. GPL-3.0-or-later.

## Measured (2026-12-29, sandbox x86_64, release strip+LTO+panic=abort, opt-level=s)

| Tier | Binary bytes | /usr/bin corpus (1,016 files, 322 MB) |
|---|---|---|
| mini | 754,392 | corpus below |
| full | 825,736 | corpus below |
| advanced | 1,070,112 | — |
| yara (opt-in) | 10,206,888 | YARA-X engine weight, measured |

Mini and Full under 1 MB. YARA-X is an opt-in `yara` feature, NOT in
the advanced preset: +9,136,776 bytes over advanced (yara binary
not rebuilt this round; delta is arithmetic on the measured sizes) and ~9m10s release
build in sandbox. That is the measured cost of a real rule engine;
tiers stay lean by leaving it out unless asked.

Benign corpus FP gate (`scripts/fp-gate.sh`, fails on any ≥45 or
>10 files ≥20): 3,397 files (/usr/bin, /usr/sbin, /bin, /usr/libexec,
/usr/lib/x86_64-linux-gnu, ~/.cargo/bin), 0/3,397 ≥20 suspicious,
0/3,397 ≥45, 16.9 s with --jobs 4 (re-verified 2026-12-29 after the archive
round: still 0/3,397 ≥20 and 0/3,397 ≥45; Advanced tier over the
same corpus, archive recursion + appended-zip tail sniff included,
also 0 verdicts ≥20 in 15.9 s; re-verified again 2026-12-29 after
the zip symlink/hidden-local-member round, Advanced tier: still
0/3,397 ≥20 and 0/3,397 ≥45, FP GATE PASS; real LibreOffice zips +
pip/setuptools wheels also produced no new-shape findings;
re-verified 2026-12-30 after the document active-content round,
Advanced tier: still 0/3,397 ≥20 and 0/3,397 ≥45, FP GATE PASS,
self-scan unchanged at 28, advanced release binary 1,076,024 bytes).
Calibration that got there: pipe-sh
family counted once, weak vocabulary halved in large string-rich
binaries (gh 24→13, node 28→14), ELF library exports not scored as
imports (libc.so.6 32→clean), .gnu.hash entropy excluded, LOLBin
sequences same-line only (apt-key), memsz-inflation executable
segments only (cc1plus), relocatable .o entropy halved +
static-no-dynamic ET_EXEC/ET_DYN only (libcrypto.a AES/NIST table
objects scored 22 when ar recursion first scanned them, now clean). EICAR still 100, synthetic curl|sh script 31.
Self-scan: mini/full 20, advanced 28 (detector vocabulary in evidence
strings; pattern table itself is XOR-encoded).

Daemon idle (advanced, measured): 2,988 kB RSS, 0 CPU ticks in first
second of a watch window.

Tests: mini 22, full 29, advanced 60, clippy clean all tiers.
YARA feature compile+CLI proven (rule match scores 20); its unit test
exists behind the feature but debug-building yara-x deps was not run.

## Build

    cargo build --release --features mini      # or full / advanced

Deps: goblin (minimal features, PE/ELF/Mach-O), memchr, aho-corasick;
advanced adds notify + flate2; opt-in yara adds yara-x (10.2 MB binary,
see above). Hand-rolled CLI/JSON/rules parser.

Privacy: all telemetry is local /proc + local files, scored and printed
locally. Nothing leaves the box, no history stored, no network calls.

## Use

    virust scan <path...> [--json] [--min-score N] [--jobs N] [--rules FILE]
    virust procs        # full+: /proc snapshot
    virust audit        # full+: persistence + network snapshot
    virust watch <dir> --seconds N   # advanced: ransomware rename shape
    virust canary plant|check <dir>  # advanced
    virust beacon <timestamps-file>  # advanced: CV < 0.4, n > 20
    virust daemon <dir> [--window-seconds N] [--iterations N]  # advanced opt-in watch loop
    virust yara <rules-file> <path...>  # yara feature only

Exit: 0 clean-leaning, 1 suspicious (≥20), 2 likely-malicious+ (≥45), 3 error.
Every point is a finding {id, category, points, evidence}; category caps
stop one phenomenon (e.g. packing) triple-counting itself.

External rules (full+), data-only, TOML-like subset:

    [[rule]]
    id = "custom.evil"
    points = 20
    pattern = "evil-pattern-123"

## What's in each tier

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
  pairs 10-12 in proximity only — sudo/libsystemd scattered
  vocabulary calibrated out, FP gate back to 0/3,397 ≥20;
  synthetic fixture only, no real sample), document active
  content gated on magic (PDF: auto-action+JavaScript 20, /Launch
  15, embedded file 6, form-JS alone 6, `#XX` hex-escaped name
  objects decoded so `/Open#41ction` cannot evade; legacy OLE
  Office: VBA macro storage 10, + auto-exec trigger name
  AutoOpen/Document_Open/… 15; trigger words in body text and
  tokens in non-document files score 0; pdf/ole wearing an
  image/text extension is a magic mismatch), EICAR test string.
- **Full**: + /proc snapshot (deleted/memfd exe, exe in /tmp|/dev/shm,
  masquerade, odd parentage, RWX/anon-exec maps, LD_PRELOAD),
  telemetry sequence heuristics (LOLBin cmdlines, browser/office→shell→
  download chain, anti-forensics shape; local only, see Privacy),
  persistence audit (cron/systemd/authorized_keys/profiles/ld.so.preload),
  network snapshot (listening/established, abused ports), external
  rules, parallel scan.
- **Advanced**: + watch (notify + snapshot-diff rename analysis),
  opt-in daemon watch loop (systemd unit in packaging/, shipped not
  installed, canary check integrated), canary files, ransomware shape,
  beacon CV analysis, bounded archive recursion (depth 3,
  64 MiB/member, 256 MiB total, ratio + zip-slip findings) chosen by
  content, not name: format-by-magic (renamed zip/jar/apk/docx, .tgz),
  container extensions case-insensitive, appended-zip tail sniff
  (SFX/polyglot exe still recursed, stub shift applied). Zip via
  central directory incl. data-descriptor + ZIP64 members, local-walk
  fallback, CRC + uncompressed-size verification, duplicate-member,
  hidden-local-member (local header no central entry claims: flagged
  and scanned), overlapping/aliased member ranges, Unix symlink
  extraction-escape (zip-slip-by-symlink) and setuid/setgid member
  findings; tar ustar prefix + GNU longname/longlink + pax path/link/
  size overrides + base-256 sizes + header checksum, symlink/hardlink
  extraction-escape, device-node, duplicate-member and
  setuid/setgid findings (ordinary ../ library symlinks clean);
  multi-member gzip; ar (.a/.deb, recursing into
  data.tar.gz). Encrypted/unsupported-method/corrupt/truncated/
  name-mismatch members and whole unsupported containers (bzip2/xz/
  zstd/7z/rar) are low scored findings, not silent skips. capa-lite
  capability naming with ATT&CK tags. **Yara** (separate opt-in
  feature): YARA-X rules you supply, scanned locally.

## Honest limits

- No signatures beyond EICAR (plumbing test only), no cloud, daemon
  only as explicit opt-in `daemon` command, no quarantine/delete/blocking.
- Userspace ceiling: snapshot misses short-lived processes; cannot
  reliably catch injection into other processes or kernel rootkits.
  Root sees all processes; same-user otherwise.
- Zip reader: central directory (data-descriptor + ZIP64 honoured,
  prepended-stub shift applied), local-header walk fallback when no
  usable directory (a descriptor member there stops the walk and is
  flagged). Symlink/setuid checks need the central directory's Unix
  mode, so local-walk-only zips don't get them; the hidden-member
  walk stops silently at any non-local-header bytes (signing block,
  extra-data record) rather than guessing at gaps. No bzip2/lzma
  zip-member decoding, no bzip2/xz/zstd/7z/rar
  container recursion; unscannable shapes score low, see above.
  Archive recursion reads the whole file up to --max-size-mb (default
  256 MiB) and is skipped, with a note, above it.
- **Absent, not stubbed**: eBPF/fanotify (root + nightly/bpf-linker),
  ML scorer (needs labelled data + runtime; Advanced-only capped
  contributor per design), emulation, DER-entitlement decoding beyond
  key-name scan, PE resource directory tree walk (section-level scan
  only), Authenticode chain validation (unsigned noted, not scored).
- Document scan is plain-token only: FlateDecode-compressed PDF
  object streams are not inflated in the mini tier, and VBA source
  is RLE-compressed in OLE streams (macro storage + trigger names
  are what is seen). No findings ≠ inert document.
- Heuristics miss: entropy dilution, renamed packer sections,
  import-by-hash, encrypted strings, signed malware, slow ransomware,
  high-jitter beaconing, LOLBin args split across lines/processes.
- Scores calibrated on one sandbox benign corpus (3,397 files, 0 FP
  at ≥20). Recalibrate before trusting bands elsewhere; run
  scripts/fp-gate.sh on your box.

## Next rounds queued

1. Corpus on Joel's box (toolchains/installers/game assets) + FP gate there.
2. bzip2/lzma zip members; 7z members.
3. DER entitlements + Authenticode chain; PE resource tree walk.
4. eBPF/fanotify/ML each behind feature with own threat model.
5. Name/repo already Joel's: infektedpc/virust; pushes on his word only.
