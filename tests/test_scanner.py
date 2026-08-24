import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from chd_sad_scanner.luhn import luhn_ok
from chd_sad_scanner.extractor import extract_strings
from chd_sad_scanner.classifier import load_rules, classify, dedupe, Finding
from chd_sad_scanner.masking import mask_pan, apply_policy
from chd_sad_scanner.findings_store import assign_ids, save, load, merge_preserving_review
from chd_sad_scanner.report_pdf import build_report
from chd_sad_scanner.known_value_search import search_known_pan, search_known_pan_in_strings
from chd_sad_scanner.iso8583 import describe_de, describe_mti


def test_luhn_known_valid():
    assert luhn_ok("4111111111111111")  # well-known Visa test PAN


def test_luhn_rejects_random():
    assert not luhn_ok("123456789012")


def test_mask_pan():
    assert mask_pan("4111111111111111") == "411111XXXXXX1111"


def test_extract_and_classify(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b'{"cardNumber":"4111111111111111","cvv":"123"} some noise here padding')
    strings = list(extract_strings(sample, min_len=6))
    assert any("cardNumber" in s.text for s in strings)

    rules = load_rules()
    findings = dedupe(classify(strings, rules, source_file="sample.bin"))
    cats = {f.category for f in findings}
    assert "Possible PAN" in cats


def test_sad_always_redacted_even_unmasked():
    out = apply_policy("SAD", "1234ABCD5678EF90", unmask=True)
    assert out.startswith("[REDACTED")


def test_findings_roundtrip_and_review_status(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b'{"cardNumber":"4111111111111111"} noise noise noise noise')
    strings = list(extract_strings(sample, min_len=6))
    findings = dedupe(classify(strings, source_file="sample.bin"))
    assign_ids(findings)
    assert all(f.status == "unreviewed" for f in findings)

    out = tmp_path / "findings.json"
    save(findings, out)
    reloaded = load(out)
    assert len(reloaded) == len(findings)
    assert reloaded[0].id == findings[0].id

    # simulate a review decision and confirm merge preserves it on rescan
    reloaded[0].status = "true_finding"
    save(reloaded, out)

    strings2 = list(extract_strings(sample, min_len=6))
    rescanned = dedupe(classify(strings2, source_file="sample.bin"))
    assign_ids(rescanned)
    merged = merge_preserving_review(rescanned, out)
    assert any(f.status == "true_finding" for f in merged)


def test_report_only_includes_true_findings(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b'{"cardNumber":"4111111111111111"} noise noise noise noise')
    strings = list(extract_strings(sample, min_len=6))
    findings = dedupe(classify(strings, source_file="sample.bin"))
    assign_ids(findings)
    for f in findings:
        f.status = "false_positive"
    if findings:
        findings[0].status = "true_finding"

    out_pdf = tmp_path / "report.pdf"
    build_report(out_pdf, findings, prepared_for="Test", prepared_by="Test")
    assert out_pdf.exists()
    assert out_pdf.stat().st_size > 0


def test_known_pan_search_finds_ascii_with_real_context(tmp_path):
    pan = "4111111111111111"
    sample = tmp_path / "sample.bin"
    payload = ("noise before " + pan + " noise after").encode("ascii")
    sample.write_bytes(payload)

    findings = search_known_pan(sample, pan, source_file="sample.bin")
    assert len(findings) == 1
    f = findings[0]
    assert f.extracted_value == pan
    assert f.severity == "CRITICAL"
    assert f.category == "Test PAN"
    assert "encoding" not in f.note  # reworded to avoid reading as "this value is encoded"
    # the surrounding context is guaranteed real text (comes straight from a
    # printable ASCII string run with real content around it), never binary
    assert len(f.matched_line) > len(pan)


def test_known_pan_search_ignores_utf16le(tmp_path):
    """UTF-16LE is intentionally excluded from the dedicated known-PAN
    search - every genuine finding seen from real dumps has been plain
    ASCII, and UTF-16LE matches were the source of large volumes of
    low-context 'hits' (a bare digit run is always technically printable,
    even with no real text around it) that inflated one real report to
    1,576 near-duplicate 'Test PAN' entries."""
    pan = "4111111111111111"
    sample = tmp_path / "sample.bin"
    payload = ("more noise around " + pan + " here too").encode("utf-16-le")
    sample.write_bytes(payload)
    findings = search_known_pan(sample, pan, source_file="sample.bin")
    assert findings == []


def test_known_pan_search_rejects_isolated_bare_digit_run(tmp_path):
    """A PAN sitting completely alone, with essentially nothing else in the
    same extracted string, isn't genuine 'clear text' evidence - it must
    not produce a finding, even in ASCII."""
    pan = "4111111111111111"
    sample = tmp_path / "sample.bin"
    # padded only with non-printable bytes on both sides, so the extracted
    # printable run IS just the bare PAN digits and nothing more
    noise = bytes([0x00, 0x01, 0x02, 0x03])
    sample.write_bytes(noise + pan.encode("ascii") + noise)
    findings = search_known_pan(sample, pan, source_file="sample.bin")
    assert findings == []


def test_known_pan_search_track2_fragment_bypasses_context_minimum(tmp_path):
    """The ';<PAN>=' track-2 fragment is itself a strong, distinctive
    context signal even though it only adds 2 characters - it should still
    count despite being shorter than the general MIN_CONTEXT_CHARS bar."""
    pan = "4111111111111111"
    sample = tmp_path / "sample.bin"
    noise = bytes([0x00, 0x01, 0x02, 0x03])
    sample.write_bytes(noise + f";{pan}=".encode("ascii") + noise)
    findings = search_known_pan(sample, pan, source_file="sample.bin")
    assert len(findings) == 1


def test_known_pan_search_ignores_non_ascii_encodings_in_binary_noise(tmp_path):
    """Earlier versions of this tool also searched raw EBCDIC and UTF-16BE
    byte patterns anywhere in the file - encodings this JVM/Windows/Linux
    stack never actually uses, so any 'hit' was pure coincidence inside
    binary/compressed noise (exactly the dot-matrix garbage findings this
    fix removes - see the real ~1,600-finding flood this reproduces). The
    current version never searches those encodings and only looks inside
    genuine printable ASCII string runs, so an EBCDIC-encoded byte pattern
    sitting in otherwise non-printable data must produce nothing."""
    pan = "4111111111111111"
    sample = tmp_path / "sample.bin"
    ebcdic_bytes = pan.encode("cp037")  # legacy mainframe encoding - never actually used here
    noise = bytes([0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07])
    sample.write_bytes(noise + ebcdic_bytes + noise)
    findings = search_known_pan(sample, pan, source_file="sample.bin")
    assert findings == []


def test_known_pan_search_finds_pan_with_enough_surrounding_text(tmp_path):
    """Unlike the isolated-bare-digit-run case above, a PAN with a
    reasonable amount of real surrounding text (even without a formal
    label) does count - the bar is 'some genuine context', not 'a
    recognised field label'."""
    pan = "4111111111111111"
    sample = tmp_path / "sample.bin"
    noise = bytes([0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07])
    sample.write_bytes(noise + (pan + " some more readable content here").encode("ascii") + noise)
    findings = search_known_pan(sample, pan, source_file="sample.bin")
    assert len(findings) == 1
    assert findings[0].category == "Test PAN"


def test_known_pan_search_rejects_bad_input(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"irrelevant")
    try:
        search_known_pan(sample, "not-a-pan", source_file="sample.bin")
        assert False, "expected ValueError"
    except ValueError:
        pass


def test_iso8583_de_lookup():
    assert "PIN Data" in describe_de(52)
    assert "Track 2" in describe_de(35)
    assert describe_mti("0200") == "Financial Transaction Request"


def test_bare_keyword_with_no_value_produces_no_finding(tmp_path):
    """This is the core precision fix: class/method names and field
    references with nothing next to them must NOT produce a finding -
    that's exactly the noise that made 20,000+ findings unreviewable."""
    sample = tmp_path / "sample.bin"
    sample.write_bytes(
        b"getCardNumber setCardNumber com/example/PinBlockTool "
        b"track1Data track2Data CertificatePinner$Pin generateCvvReq "
        b"padding padding padding padding padding padding"
    )
    strings = list(extract_strings(sample, min_len=6))
    findings = classify(strings, source_file="sample.bin")
    assert findings == []


def test_pin_block_requires_adjacent_label_not_coincidental_hex(tmp_path):
    """A random 16-hex-char string (a hash, GUID-without-dashes, checksum)
    that happens to contain the substring 'de52' must NOT be treated as a
    DE52/PIN-block hit - this was a real false-positive class found in
    production output (e.g. 'a84de52952d768c8' from unrelated noise)."""
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"klsc-a84de52952d768c8-BC722F6487C34874-unrelated-noise-padding")
    findings = classify(list(extract_strings(sample, min_len=6)), source_file="sample.bin")
    assert not any(f.category == "PIN Block" for f in findings)


def test_pin_block_matches_real_labeled_value(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b'{"pinBlock":"A1B2C3D4E5F6A7B8"} padding padding padding padding')
    findings = classify(list(extract_strings(sample, min_len=6)), source_file="sample.bin")
    hits = [f for f in findings if f.category == "PIN Block"]
    assert len(hits) == 1
    assert hits[0].extracted_value == "A1B2C3D4E5F6A7B8"


def test_track2_format_match(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"noise noise ;4111111111111111=25121015432100000? noise noise padding")
    findings = classify(list(extract_strings(sample, min_len=6)), source_file="sample.bin")
    hits = [f for f in findings if f.category == "Track 2 Data"]
    assert len(hits) == 1


# --- Regression tests reproducing real formats found in production dumps ---
# (micro-atm-day1.mem screenshots) that the label-word-only patterns missed:
# XML <field id="N" value="..."/>, JSON "N":"...", and bare log "N=..." -
# none contain the literal word "pinblock"/"track2"/"DE52" the older
# patterns required.

def test_xml_field_id_style_pan_and_track2(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(
        b'<field id="2" value="8000001104649364"/> padding padding padding padding\n'
        b'<field id="35" value="8000001104649364=28055201190010000000"/> padding padding'
    )
    findings = classify(list(extract_strings(sample, min_len=6)), source_file="sample.bin")
    cats = {f.category for f in findings}
    assert "Possible PAN" in cats
    assert "Track 2 Data" in cats


def test_json_quoted_key_style_pin_block_hex_and_base64(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(
        b'{"52":"8A1504A663D98C5E"} padding padding padding padding padding\n'
        b'{"35":"8000001104649364=28055201190010000000","52":"ihUEpmPZjF4="} padding'
    )
    findings = classify(list(extract_strings(sample, min_len=6)), source_file="sample.bin")
    hits = [f for f in findings if f.category == "PIN Block"]
    values = {f.extracted_value for f in hits}
    assert "8A1504A663D98C5E" in values
    assert "ihUEpmPZjF4=" in values


def test_bare_log_style_converted_iso8583(tmp_path):
    """Reproduces the exact 'converted iso8583 to json =>' bare key=value
    log line format from a real dump: comma-separated DE=value pairs with
    no quotes and no braces around individual pairs."""
    sample = tmp_path / "sample.bin"
    line = (
        b"converted iso8583 to json => {11=000144, 102=123412341234, "
        b"103=000001236544859, 121=000000000000000, 24=001, 25=00, "
        b"35=8000001104649364=28055201190010000000, 37=619850055, 39=0000, "
        b"41=07091990, 42=, 52=8A1504A663D98C5E, "
        b"54=1001356C000001000001002356C0000090000, 43=Baner Pune MHIN, 7=0717124609}"
    )
    sample.write_bytes(line)
    findings = classify(list(extract_strings(sample, min_len=6)), source_file="sample.bin")
    by_cat = {f.category: f.extracted_value for f in findings}
    assert by_cat.get("Track 2 Data") == "8000001104649364=28055201190010000000"
    assert by_cat.get("PIN Block") == "8A1504A663D98C5E"
    # DE102/103/121/24/25/37/39/41/54/7/43 must NOT be misread as PAN/track/pinblock
    assert "Possible PAN" not in by_cat


def test_expiry_cvv_categories_require_explicit_label(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b'{"expiryDate":"2805","cvv":"123"} padding padding padding padding')
    findings = classify(list(extract_strings(sample, min_len=6)), source_file="sample.bin")
    cats = {f.category: f.extracted_value for f in findings}
    assert cats.get("Expiry Date") == "2805"
    assert cats.get("CVV / CVC") == "123"


def test_mobile_number_requires_label_and_valid_shape(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(
        b'{"mobileNumber":"9876543210"} padding padding padding padding padding\n'
        b"unrelated 9876543210 bare number with no label at all padding padding\n"
        b"amount: 1234567890 reference: 123456789012 padding padding padding"
    )
    findings = classify(list(extract_strings(sample, min_len=6)), source_file="sample.bin")
    hits = [f for f in findings if f.category == "Mobile Number"]
    assert len(hits) == 1
    assert hits[0].extracted_value == "9876543210"


def test_masked_values_are_never_reported_as_findings(tmp_path):
    """A value that's already masked/redacted at the source (XXXX filler,
    our own [REDACTED-...] placeholder, or a masked-PAN shape) is evidence
    a masking control IS working - it must never be reported as an
    exposure finding."""
    sample = tmp_path / "sample.bin"
    sample.write_bytes(
        b'{"track1Data":"XXXXXXXXXXXXXXXXXXXX"} padding padding padding padding\n'
        b'PAN: 800000XXXXXX9364 padding padding padding padding padding padding\n'
        b'{"pinBlock":"****************"} padding padding padding padding'
    )
    findings = classify(list(extract_strings(sample, min_len=6)), source_file="sample.bin")
    assert findings == []


def test_classify_finds_multiple_occurrences_merged_in_one_string(tmp_path):
    """Adjacent log lines with no non-printable separator between them get
    merged into ONE extracted string by the extractor. classify() must
    still find every distinct occurrence inside it (using finditer, not
    just the first match per rule) - and dedupe() must not wrongly collapse
    them just because they share identical matched_line text."""
    sample = tmp_path / "sample.bin"
    sample.write_bytes(
        b'<field id="2" value="8000001104649364"/> padding padding padding padding'
        b'PAN: 8000001104649364 padding padding padding padding padding padding'
    )
    strings = list(extract_strings(sample, min_len=6))
    assert len(strings) == 1  # confirms the two lines really did merge into one string
    findings = dedupe(classify(strings, source_file="sample.bin"))
    hits = [f for f in findings if f.category == "Possible PAN"]
    assert len(hits) == 2
    assert hits[0].offset != hits[1].offset


def test_known_pan_search_finds_multiple_occurrences_merged_in_one_string(tmp_path):
    pan = "8000001104649364"
    sample = tmp_path / "sample.bin"
    sample.write_bytes(
        (f"PAN: {pan} some context here padding padding "
         f"other line PAN: {pan} more context padding padding").encode("ascii")
    )
    findings = search_known_pan(sample, pan, source_file="sample.bin")
    assert len(findings) == 2
    assert findings[0].offset != findings[1].offset


def test_dedupe_keeps_distinct_offsets_with_identical_matched_line(tmp_path):
    """The core fix for the ~1,600-finding-style bug's sibling issue: two
    real, distinct findings that happen to share identical matched_line
    text (because they live in the same merged extracted string) must both
    survive dedupe() - only genuine chunk-boundary truncation artifacts
    (a shorter text that's a strict, different-content substring of a
    longer one) should collapse."""
    from chd_sad_scanner.classifier import dedupe as _dedupe

    shared_text = 'PAN: 8000001104649364 ... PAN: 8000001104649364'
    f1 = Finding(category="Possible PAN", severity="CRITICAL", pci_class="CHD",
                 offset=100, matched_line=shared_text, extracted_value="8000001104649364",
                 source_file="s.bin")
    f2 = Finding(category="Possible PAN", severity="CRITICAL", pci_class="CHD",
                 offset=200, matched_line=shared_text, extracted_value="8000001104649364",
                 source_file="s.bin")
    result = _dedupe([f1, f2])
    assert len(result) == 2


def test_possible_pan_relabelled_to_test_pan(tmp_path):
    """A 'Possible PAN' hit whose value is exactly one of the known/supplied
    PANs should be relabelled to 'Test PAN' by the CLI layer, not left as
    merely 'possible' when it's actually confirmed. Exercised here at the
    classify()+relabel level."""
    from chd_sad_scanner.cli import _relabel_known_pans

    sample = tmp_path / "sample.bin"
    sample.write_bytes(b'PAN: 8000001104649364 padding padding padding padding padding padding')
    findings = classify(list(extract_strings(sample, min_len=6)), source_file="sample.bin")
    assert any(f.category == "Possible PAN" for f in findings)
    _relabel_known_pans(findings, {"8000001104649364"})
    assert all(f.category != "Possible PAN" for f in findings)
    assert any(f.category == "Test PAN" for f in findings)
