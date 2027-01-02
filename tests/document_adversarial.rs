//! Adversarial + false-positive-guard cases for the document
//! active-content detector (`scan_document` in src/lib.rs), exercised
//! only through the public `scan_bytes` API.
//!
//! Synthetic token fixtures only: no real samples, no script/macro
//! bodies. Several tests deliberately *pin* current limitations
//! (marked PIN) so a future fix has to update them consciously
//! rather than silently changing scores.

use virust::{scan_bytes, Verdict};

fn has(v: &Verdict, id: &str) -> bool {
    v.findings.iter().any(|f| f.id == id)
}
fn count(v: &Verdict, id: &str) -> usize {
    v.findings.iter().filter(|f| f.id == id).count()
}
fn points(v: &Verdict, id: &str) -> u32 {
    v.findings
        .iter()
        .filter(|f| f.id == id)
        .map(|f| f.points)
        .sum()
}
fn pdf(body: &[u8]) -> Verdict {
    let mut d = b"%PDF-1.7\n".to_vec();
    d.extend_from_slice(body);
    scan_bytes("doc.pdf", &d)
}
const OLE_MAGIC: [u8; 8] = [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];
fn utf16(s: &str) -> Vec<u8> {
    s.bytes().flat_map(|b| [b, 0]).collect()
}
fn ole(parts: &[&[u8]]) -> Verdict {
    let mut d = OLE_MAGIC.to_vec();
    for p in parts {
        d.extend_from_slice(p);
        d.extend_from_slice(&[0, 0]);
    }
    scan_bytes("doc.doc", &d)
}

// ---------- PDF: header placement ----------

#[test]
fn pdf_header_within_first_1024_bytes_still_detected() {
    // Reader spec allows leading junk before %PDF-.
    let mut d = vec![b'x'; 512];
    d.extend_from_slice(b"%PDF-1.7\n<</OpenAction 1 0 R/S/JavaScript>>\n");
    let v = scan_bytes("doc.pdf", &d);
    assert_eq!(v.format, "pdf");
    assert!(has(&v, "document.pdf-auto-js"), "{}", v.to_json());
}

#[test]
fn pdf_header_beyond_1024_bytes_not_pdf_pin() {
    // PIN: header search window is the first 1024 bytes; a header
    // buried deeper is not claimed as PDF and scores no document
    // findings (polyglot/appended PDFs are out of this tier).
    let mut d = vec![b'x'; 2048];
    d.extend_from_slice(b"%PDF-1.7\n<</OpenAction 1 0 R/S/JavaScript>>\n");
    let v = scan_bytes("doc.pdf", &d);
    assert_ne!(v.format, "pdf", "{}", v.to_json());
    assert!(!has(&v, "document.pdf-auto-js"), "{}", v.to_json());
}

// ---------- PDF: name-token boundaries (FP guards) ----------

#[test]
fn pdf_similar_names_do_not_match() {
    for body in [
        &b"<</JS-foo 1/JS_foo 2>>\n"[..],
        b"<</LaunchPad 1/EmbeddedFilesX 2>>\n",
        b"<</OpenAction2 1/JavaScripting 2>>\n",
        b"<</AAx 1/JSS 2>>\n",
    ] {
        let v = pdf(body);
        assert_eq!(
            v.score(),
            0,
            "{:?} -> {}",
            String::from_utf8_lossy(body),
            v.to_json()
        );
    }
}

#[test]
fn pdf_name_at_delimiters_and_eof_matches() {
    for body in [&b"<</S/JS(x)>>\n"[..], b"<</S/JS>>\n", b"<</S/JS"] {
        let v = pdf(body);
        assert!(
            has(&v, "document.pdf-js"),
            "{:?} -> {}",
            String::from_utf8_lossy(body),
            v.to_json()
        );
    }
}

#[test]
fn pdf_names_are_case_sensitive() {
    // PDF name objects are case-sensitive; lowercase lookalikes are
    // inert to a reader and must not score.
    let v = pdf(b"<</openaction 1 0 R/s/javascript/launch 2>>\n");
    assert_eq!(v.score(), 0, "{}", v.to_json());
}

#[test]
fn pdf_second_occurrence_after_similar_name_still_matches() {
    // A non-matching /JSON first must not mask a real /JS later.
    let v = pdf(b"<</JSON 1/S/JS(x)>>\n");
    assert!(has(&v, "document.pdf-js"), "{}", v.to_json());
}

// ---------- PDF: #XX hex-escape handling ----------

#[test]
fn pdf_hex_escaped_launch_and_aa_match() {
    let v = pdf(b"<</S/L#61unch>>\n"); // #61 = 'a'
    assert!(has(&v, "document.pdf-launch"), "{}", v.to_json());
    let v = pdf(b"<</#41#41<</S/JS(x)>>>>\n"); // /AA fully escaped
    assert!(has(&v, "document.pdf-auto-js"), "{}", v.to_json());
}

#[test]
fn pdf_hex_escape_lowercase_hex_and_escaped_delimiter() {
    let v = pdf(b"<</S/#4aavaScript>>\n"); // #4a = 'J', lowercase hex digit
    assert!(has(&v, "document.pdf-js"), "{}", v.to_json());
    // #20 decodes to a space, which terminates the name: still /JS.
    let v = pdf(b"<</S/JS#20(x)>>\n");
    assert!(has(&v, "document.pdf-js"), "{}", v.to_json());
}

#[test]
fn pdf_invalid_hex_escape_does_not_forge_name() {
    let v = pdf(b"<</Open#ZZction 1 0 R/S/Java#5Gcript>>\n");
    assert!(!has(&v, "document.pdf-auto-js"), "{}", v.to_json());
    assert_eq!(v.score(), 0, "{}", v.to_json());
}

#[test]
fn pdf_hash_outside_name_cannot_forge_name() {
    // No '/' before the '#': not a name token, must not decode into one.
    let v = pdf(b"(see notes #2fJavaScript and #2fOpenAction here)\n");
    assert_eq!(v.score(), 0, "{}", v.to_json());
}

// ---------- PDF: signal combinations / scoring pins ----------

#[test]
fn pdf_aa_plus_js_is_auto_js_aa_alone_is_weak() {
    let v = pdf(b"<</AA<</O<</S/JS(x)>>>>>>\n");
    assert!(has(&v, "document.pdf-auto-js"), "{}", v.to_json());
    assert_eq!(points(&v, "document.pdf-auto-js"), 20);
    assert!(v.score() >= 20, "{}", v.to_json());

    let v = pdf(b"<</AA<</O 1 0 R>>>>\n");
    assert!(has(&v, "document.pdf-open-action"), "{}", v.to_json());
    assert!(v.score() < 20, "{}", v.to_json());
}

#[test]
fn pdf_weak_signals_alone_stay_clean_leaning() {
    // Embedded attachment alone, /Launch alone: noted, not suspicious.
    let v = pdf(b"<</EmbeddedFiles<</Names[]>>>>\n");
    assert!(has(&v, "document.pdf-embedded-file"), "{}", v.to_json());
    assert!(v.score() < 20, "{}", v.to_json());

    let v = pdf(b"<</S/Launch/F(x)>>\n");
    assert_eq!(points(&v, "document.pdf-launch"), 15);
    assert!(v.score() < 20, "{}", v.to_json());
}

#[test]
fn pdf_rich_benign_form_stays_clean_leaning() {
    // FP guard: open-action (goto page) + attachment, no script.
    let v = pdf(b"<</OpenAction[1 0 R/Fit]/EmbeddedFiles<</Names[]>>/AcroForm<</Fields[]>>>>\n");
    assert!(v.score() < 20, "{}", v.to_json());
    assert_eq!(v.band(), "clean-leaning");
}

#[test]
fn pdf_auto_js_plus_launch_stacks() {
    let v = pdf(b"<</OpenAction 1 0 R/S/JavaScript/A<</S/Launch>>>>\n");
    assert!(
        has(&v, "document.pdf-auto-js") && has(&v, "document.pdf-launch"),
        "{}",
        v.to_json()
    );
    assert!(v.score() >= 35, "{}", v.to_json());
}

#[test]
fn pdf_repeated_tokens_do_not_stack() {
    // Token spam must not inflate the score: one finding per signal.
    let mut body = Vec::new();
    for _ in 0..50 {
        body.extend_from_slice(b"<</S/JavaScript/EmbeddedFiles<</Names[]>>>>\n");
    }
    let v = pdf(&body);
    assert_eq!(count(&v, "document.pdf-js"), 1, "{}", v.to_json());
    assert_eq!(
        count(&v, "document.pdf-embedded-file"),
        1,
        "{}",
        v.to_json()
    );
    assert!(v.score() < 20, "{}", v.to_json());
}

#[test]
fn pdf_tokens_deep_in_file_still_found() {
    let mut d = b"%PDF-1.7\n".to_vec();
    d.extend(std::iter::repeat(b' ').take(500_000));
    d.extend_from_slice(b"<</OpenAction 1 0 R/S/JavaScript>>\n");
    let v = scan_bytes("doc.pdf", &d);
    assert!(has(&v, "document.pdf-auto-js"), "{}", v.to_json());
}

// ---------- OLE: markers, triggers, encodings ----------

#[test]
fn ole_every_macro_marker_scores_macro() {
    for marker in ["_VBA_PROJECT", "Macros", "ThisDocument", "ThisWorkbook"] {
        let v = ole(&[&utf16(marker)]);
        assert_eq!(v.format, "ole");
        assert!(has(&v, "document.ole-macro"), "{marker} -> {}", v.to_json());
        // Macro storage alone is noted (10), not suspicious.
        assert!(v.score() < 20, "{marker} -> {}", v.to_json());
    }
}

#[test]
fn ole_every_trigger_with_macro_scores_autoexec() {
    for trigger in [
        "AutoOpen",
        "AutoExec",
        "AutoClose",
        "AutoNew",
        "Document_Open",
        "Document_Close",
        "Workbook_Open",
        "Workbook_Activate",
    ] {
        let v = ole(&[&utf16("_VBA_PROJECT"), &utf16(trigger)]);
        assert!(
            has(&v, "document.ole-macro-autoexec"),
            "{trigger} -> {}",
            v.to_json()
        );
        assert!(v.score() >= 20, "{trigger} -> {}", v.to_json());
    }
}

#[test]
fn ole_mixed_ascii_and_utf16_encodings_match() {
    // ASCII macro marker + UTF-16LE trigger, and vice versa.
    let v = ole(&[b"_VBA_PROJECT", &utf16("AutoOpen")]);
    assert!(has(&v, "document.ole-macro-autoexec"), "{}", v.to_json());
    let v = ole(&[&utf16("_VBA_PROJECT"), b"Workbook_Open"]);
    assert!(has(&v, "document.ole-macro-autoexec"), "{}", v.to_json());
}

#[test]
fn ole_trigger_without_macro_storage_scores_nothing() {
    for trigger in ["AutoOpen", "Document_Open", "Workbook_Open"] {
        let v = ole(&[format!("chapter about {trigger} behaviour").as_bytes()]);
        assert_eq!(v.score(), 0, "{trigger} -> {}", v.to_json());
    }
}

#[test]
fn ole_trigger_case_insensitive_with_strong_marker() {
    // VBA identifiers are case-insensitive: a lower/upper/mixed-case
    // stored trigger with real macro storage is the same auto-exec.
    for trigger in [
        "autoopen",
        "AUTOOPEN",
        "aUtOoPeN",
        "document_open",
        "WORKBOOK_ACTIVATE",
    ] {
        let v = ole(&[&utf16("_VBA_PROJECT"), &utf16(trigger)]);
        assert!(
            has(&v, "document.ole-macro-autoexec"),
            "{trigger} -> {}",
            v.to_json()
        );
        assert_eq!(
            count(&v, "document.ole-macro-autoexec"),
            1,
            "{trigger} -> {}",
            v.to_json()
        );
        assert_eq!(v.score(), 25, "{trigger} -> {}", v.to_json());
    }
    // ASCII form too, and a lowercased strong marker itself.
    let v = ole(&[b"_vba_project", b"autoexec"]);
    assert!(has(&v, "document.ole-macro"), "{}", v.to_json());
    assert!(has(&v, "document.ole-macro-autoexec"), "{}", v.to_json());
    let v = ole(&[&utf16("thisdocument"), &utf16("AutoClose")]);
    assert!(has(&v, "document.ole-macro-autoexec"), "{}", v.to_json());
}

#[test]
fn ole_case_insensitive_does_not_widen_prose_fp() {
    // FP guards: generic "Macros" is exact-case only, and a
    // lowercased trigger next to that generic word (a chapter
    // discussing macros) stays noted, not suspicious.
    let v = ole(&[b"macros are discussed, see autoopen in chapter 4"]);
    assert_eq!(v.score(), 0, "{}", v.to_json());
    let v = ole(&[b"Macros are discussed, see autoopen in chapter 4"]);
    assert!(has(&v, "document.ole-macro"), "{}", v.to_json());
    assert!(!has(&v, "document.ole-macro-autoexec"), "{}", v.to_json());
    assert!(v.score() < 20, "{}", v.to_json());
    // Lowercased trigger with no macro storage at all: still nothing.
    let v = ole(&[b"notes about autoopen behaviour"]);
    assert_eq!(v.score(), 0, "{}", v.to_json());
}

#[test]
fn ole_body_word_macros_alone_stays_clean_leaning() {
    // FP guard: the bare word "Macros" in body text earns the macro
    // note but must stay clean-leaning without a trigger.
    let v = ole(&[b"Macros are discussed in chapter 4"]);
    assert!(v.score() < 20, "{}", v.to_json());
    assert_eq!(v.band(), "clean-leaning");
}

#[test]
fn ole_repeated_macro_and_trigger_do_not_stack() {
    let mut parts: Vec<Vec<u8>> = Vec::new();
    for _ in 0..20 {
        parts.push(utf16("_VBA_PROJECT"));
        parts.push(utf16("AutoOpen"));
    }
    let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();
    let v = ole(&refs);
    assert_eq!(count(&v, "document.ole-macro"), 1, "{}", v.to_json());
    assert_eq!(
        count(&v, "document.ole-macro-autoexec"),
        1,
        "{}",
        v.to_json()
    );
    assert_eq!(v.score(), 25, "{}", v.to_json());
}

#[test]
fn ole_magic_not_at_offset_zero_not_ole_pin() {
    // PIN: OLE magic must be at offset 0 (CFB spec); embedded OLE
    // objects inside another container are out of this tier.
    let mut d = b"junk".to_vec();
    d.extend_from_slice(&OLE_MAGIC);
    d.extend_from_slice(&utf16("_VBA_PROJECT"));
    d.extend_from_slice(&utf16("AutoOpen"));
    let v = scan_bytes("doc.doc", &d);
    assert_ne!(v.format, "ole", "{}", v.to_json());
    assert!(!has(&v, "document.ole-macro"), "{}", v.to_json());
}

// ---------- Cross-format / robustness ----------

#[test]
fn truncated_and_empty_inputs_do_not_panic() {
    for d in [
        &b""[..],
        b"%",
        b"%PDF-",
        b"%PDF-1.7",
        &OLE_MAGIC[..4],
        &OLE_MAGIC[..],
    ] {
        let v = scan_bytes("doc.pdf", d);
        assert!(v.score() < 20, "{d:?} -> {}", v.to_json());
    }
}

#[test]
fn document_magic_mismatch_context() {
    // OLE wearing an image name flags mismatch; OLE named .pdf does
    // not (only image/text extensions are mismatch-listed) — PIN.
    let mut d = OLE_MAGIC.to_vec();
    d.extend_from_slice(&utf16("WordDocument"));
    let v = scan_bytes("photo.png", &d);
    assert_eq!(v.format, "ole");
    assert!(has(&v, "context.magic-mismatch"), "{}", v.to_json());

    let v = scan_bytes("doc.pdf", &d);
    assert_eq!(v.format, "ole");
    assert!(!has(&v, "context.magic-mismatch"), "{}", v.to_json());
}

#[test]
fn pdf_named_exe_flags_exe_not_pe() {
    let v = scan_bytes("setup.exe", b"%PDF-1.7\n<</Type/Catalog>>\n");
    assert_eq!(v.format, "pdf");
    assert!(has(&v, "context.exe-not-pe"), "{}", v.to_json());
}
