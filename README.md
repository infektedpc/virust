# Virust — Rust heuristic security engine

Fast, light, explainable. One modular core, three compile-time tiers
(mini ⊂ full ⊂ advanced). Report-only: never deletes, quarantines,
executes, or phones home. Verdict wording is "suspicious + evidence",
never "virus found" on heuristics alone. GPL-3.0-or-later.

## Measured (2026-12-27, sandbox x86_64, release strip+LTO+panic=abort, opt-level=s)

| Tier | Binary bytes | /usr/bin corpus (1,016 files, 322 MB) |
|---|---|---|
| mini | 743,424 | 3.08 s single-thread (~104 MB/s) |
| full | 810,368 | 2.54 s with --jobs 4 |
| advanced | 1,018,144 | — |

Mini and Full under 1 MB; Advanced crossed 1 MB with gzip recursion. Mini opt-level comparison: `s` 743,424 B / 3.08 s,
`z` 753,064 B, `3` 841,944 B / 2.77 s. `s` shipped (smallest, near-fastest).

Benign corpus FP: /usr/bin scan, 2/1,016 files ≥20 suspicious
(gh 24, node 28 — string/import vocabulary), 0/1,016 ≥45.
Self-scan: mini 10, full/advanced 20 (detector vocabulary in evidence
strings; pattern table itself is XOR-encoded).

Tests: mini 10, full 15, advanced 21, clippy clean all tiers.

## Build

    cargo build --release --features mini      # or full / advanced

Deps: goblin (minimal features, PE/ELF/Mach-O), memchr, aho-corasick;
advanced adds notify + flate2. Hand-rolled CLI/JSON/rules parser.

## Use

    virust scan <path...> [--json] [--min-score N] [--jobs N] [--rules FILE]
    virust procs        # full+: /proc snapshot
    virust audit        # full+: persistence + network snapshot
    virust watch <dir> --seconds N   # advanced: ransomware rename shape
    virust canary plant|check <dir>  # advanced
    virust beacon <timestamps-file>  # advanced: CV < 0.4, n > 20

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
  few-strings signal, EICAR test string.
- **Full**: + /proc snapshot (deleted/memfd exe, exe in /tmp|/dev/shm,
  masquerade, odd parentage, RWX/anon-exec maps, LD_PRELOAD),
  persistence audit (cron/systemd/authorized_keys/profiles/ld.so.preload),
  network snapshot (listening/established, abused ports), external
  rules, parallel scan.
- **Advanced**: + watch (notify + snapshot-diff rename analysis),
  canary files, ransomware shape, beacon CV analysis, bounded zip/tar
  recursion (depth 3, 64 MiB/member, 256 MiB total, ratio + zip-slip
  findings), capa-lite capability naming with ATT&CK tags.

## Honest limits

- No signatures beyond EICAR (plumbing test only), no cloud, no daemon
  except bounded `watch`, no quarantine/delete/blocking.
- Userspace ceiling: snapshot misses short-lived processes; cannot
  reliably catch injection into other processes or kernel rootkits.
  Root sees all processes; same-user otherwise.
- Zip reader: local-header walk; data-descriptor zips (comp_size=0 in
  local header) stop early. No 7z/rar/gzip-archive recursion yet.
- **Absent, not stubbed**: YARA-X (crate not vendored in sandbox,
  size unmeasured), eBPF/fanotify (root + nightly/bpf-linker),
  ML scorer (needs labelled data + runtime; Advanced-only capped
  contributor per design), Mach-O entitlements/codesign parsing,
  PE resources/TLS callbacks, emulation.
- Heuristics miss: entropy dilution, renamed packer sections,
  import-by-hash, encrypted strings, LOLBins with malicious args,
  signed malware, slow ransomware, high-jitter beaconing.
- Scores are starting weights calibrated on one benign corpus
  (/usr/bin). Recalibrate before trusting bands elsewhere.

## Next rounds queued

1. YARA-X behind advanced feature + measure size (needs network/vendor).
2. Mach-O entitlements, PE TLS/resources, gzip/bzip2 archive members.
3. Larger benign corpus (toolchains, installers, game assets) + FP gate.
4. Daemon mode for advanced watch (opt-in) with canary integration.
5. eBPF/fanotify/ML each behind feature with own threat model.
