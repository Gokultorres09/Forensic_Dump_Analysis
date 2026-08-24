# System Design

## 1. Problem statement

Sarvatra's forensic review tracker (`Forensics memdumps - Moniesh.pdf`)
lists ~20 components across ATM, ACS, FRM, Recon, SaaS_CMS, Prepaid, Debit
and Credit that each need a heap/memory dump checked for exposed cardholder
data. Today that's done by hand: run `strings`, `grep` for a handful of
field names, screenshot the terminal, paste into a Pages document
(`Sarvatra Findings .pages`). That doesn't scale past a handful of files,
isn't repeatable analyst-to-analyst, and leaves no audit trail of exactly
what was searched for.

**Goal:** a small, auditable, version-controlled tool that any team member
can run against a dump (or a folder of dumps) and get back a PDF report in
the same structure as the existing Sarvatra report, without manual
screenshotting.

**Reframed goal (after feedback):** these dumps are taken from switching
and issuing applications (ACS, switch, card-service) *while a test
transaction is being processed* - the point of the exercise is a PCI
Software Security Framework (SSF) Control Objective 6 check: does
cardholder data outlive its processing lifetime because it ended up in an
immutable object (a Java `String`, for instance, which the JVM can never
actively zero out)? The most direct way to answer that is to know the
exact PAN used for the test transaction and search for it, literally, in
the post-transaction memory image - not just infer "this looks like it
might handle PAN data" from field names. `scan` now does both: a targeted
byte-level search for a known PAN (`known_value_search.py`) plus the
broader keyword/DE/logging grep (`classifier.py`).

## 2. What we learned studying the two input files

- **`Sarvatra Findings .pages`** (the target report format): each source
  dump gets a `Remediation_N:` heading, the filename as a sub-heading, then
  one sub-section per data category found (`Card Number (as name):`,
  `Pan Number (as name):`, etc.), each followed by a pasted screenshot of
  the raw grep/string output with the matched value visible in context.
- **`Forensics memdumps - Moniesh.pdf`** (the project tracker): confirms the
  scope is org-wide (ATM, ACS, FRM, Recon, SaaS_CMS, Prepaid, Debit, Credit)
  and that findings vary a lot by component — some dumps had full PAN in
  the clear, some had it masked/hashed, some had none at all. The tool
  needs to handle "nothing found" gracefully, not just the positive case.
- **`acs_heapdump_after.hprof`** (the sample dump provided): this is a
  Java heap dump (`JAVA PROFILE 1.0.2` header) of `com.yappay.acs` /
  `com.yappay.acsv2` — an **EMV 3-D Secure Access Control Server**, not an
  ISO 8583 switch. It exchanges `PAReq`/`PARes`/`VEReq`/`VERes` XML
  messages (EMVCo 3DS protocol), which carry PAN, expiry and cardholder
  name — not ISO 8583 MTI/bitmap messages. Other components in the tracker
  (`nioswitch-heap.hprof`, `ATM_heap_dump.hprof`) are more likely to
  contain real ISO 8583 traffic, so the tool supports both.
  The `_after` in the filename plus the presence of strings like
  `***Sensitive Data Redacted***` and `masked to prevent unsafe logging of
  potentially sensitive data` strongly suggest this dump was captured
  *after* a redaction fix was deployed — which matches what the scan
  found: extensive evidence that the code *handles* PAN/CVV/PIN/track data
  (class names, getters/setters, DTOs), but zero raw digit values sitting
  in memory as plain strings.

## 3. Architecture

Three CLI stages, each a separate command, each reading/writing a single
`findings.json` so you can stop and resume at any point:

```
STAGE 1: scan  (two passes per file)

  Pass A - known-value search (the direct SSF Control Objective 6 check)
                     ┌──────────────────────────┐
   known test    ───▶│  known_value_search.py     │  byte-level literal search,
   PAN (--known-pan   │  (ASCII/UTF16LE/UTF16BE/   │  ALL occurrences, full
    or prompted)      │   EBCDIC/track2 variants)  │  context block (not a
                      └───────────┬────────────────┘  short preview), auto-
                                  │                    confirmed true_finding
                                  ▼                    (exact match, not a guess)

  Pass B - keyword / DE / logging grep
                    ┌─────────────────────────┐
   .hprof / .bin /  │   extractor.py          │  streaming byte scan,
   .dmp / .log  ───▶│   (ASCII + UTF-16LE      │  64MB windows w/ overlap,
                     │    string extraction)    │  works on multi-GB files
                     └───────────┬──────────────┘
                                 │ ExtractedString(offset, text, encoding)
                                 ▼
                     ┌──────────────────────────┐
   config/           │   classifier.py           │  grep-equivalent regex
   patterns.json ───▶│   (category rules +        │  match against category
   + iso8583.py       │    Luhn validation +       │  rules, Luhn validation,
   (DE/MTI table)     │    DE/MTI note enrichment) │  false-positive exclusion
                      └───────────┬────────────────┘
                                  │ Finding(id, category, severity, value,
                                  │         status="unreviewed", ...)
                                  ▼
                     ┌──────────────────────────┐
                     │   findings_store.py        │  writes findings.json
                     └──────────────────────────┘  (every raw match, nothing
                                                      filtered or screenshotted)

STAGE 2: review  (interactive, resumable)
                     ┌──────────────────────────┐
   findings.json ───▶│   review.py                │  shows each unreviewed
                      │   (terminal triage loop)   │  finding's exact snippet,
                      └───────────┬────────────────┘  you answer y/n/s/q
                                  ▼
                     findings.json (status updated: true_finding /
                                     false_positive, in place)

STAGE 3: report
                     ┌──────────────────────────┐
   findings.json ───▶│   masking.py                │  PCI DSS 3.3 display
   (true_finding      │   (mask/redact policy)     │  policy: PAN maskable,
    only)             └───────────┬────────────────┘  SAD always redacted
                                  │
                                  ▼
                     ┌──────────────────────────┐
   your own          │   report_pdf.py             │  cover, exec summary,
   screenshots ─────▶│   (`attach` command or       │  per-source findings
   (optional)         │    --attach-interactively) │  (text snippet + optional
                      └──────────────────────────┘  image), methodology appx
                                  │
                                  ▼
                      output/report.pdf
```

### Why streaming byte-scan instead of a real HPROF object-graph parser?

A fully spec-compliant HPROF parser (walking `HEAP DUMP` records, resolving
object instances, class definitions and field layouts) would let us report
"this exact object, of this exact class, held this exact PAN" — more
precise, but a much bigger build (HPROF's binary record format has ~15
record types and heavy cross-referencing).

The byte-scan approach used here is what a manual `strings | grep`
investigation already does, just automated and made repeatable — and in
practice CHD/SAD leaks into heap dumps as plain Java `String`/`char[]`
content (serialized JSON request/response bodies, log lines, DTO
`toString()` output), which a byte scan finds just as well. It also works
unmodified on non-HPROF artefacts (raw `.bin` memory dumps, `.dmp` files,
plain logs), which several of the components in the tracker use.
Object-graph parsing is listed under Roadmap below if/when more precision
is needed (e.g. "which object retained this" for a specific remediation).

### Key design decisions

| Decision | Why |
|---|---|
| Rules live in `config/patterns.json`, not hardcoded | Non-developers can add a new field name or exclude a false positive without touching Python. |
| Luhn validation on PAN-shaped digit runs | Digit runs of 12-19 chars are extremely common (timestamps, GUIDs, amounts). Luhn cuts false positives by ~10x with negligible false-negative risk for real PANs. |
| SAD (CVV/PIN/track) is *always* redacted, no override | PCI DSS Req 3.2 is unconditional — unlike PAN, there is no "authorised business need" that justifies storing/showing CVV/PIN/full track data post-authorisation. Building an override would make it easy to accidentally violate this. |
| `scan` never filters or screenshots anything | You asked for exactly this: get every possible grep result first, decide true/false yourself, attach evidence only for what you keep. Auto-filtering at scan time would hide matches an analyst might want to see. |
| `review` is a separate, resumable stage over `findings.json` | Triage on a heap dump with hundreds of matches takes time; `findings.json` is the single source of truth so you can `scan`, walk away, and `review` later (or split the review across a team) without losing progress. |
| Evidence images are opt-in (`attach` / `--attach-interactively`), never auto-generated | The report shows the exact grep text for every confirmed finding either way. An image is only added if you deliberately attach one — no synthetic "evidence" gets created for you. |
| Report is PDF, not native `.pages` | Apple's `.pages` format is an undocumented, proprietary, Snappy-compressed-protobuf bundle with no public writer library. A generated PDF opens identically everywhere and Pages can import it (File > Open); this avoids shipping a fragile from-scratch `.pages` writer. |
| Findings grouped by `source_file` into `Remediation_N` sections | Mirrors the sample report's `Remediation_1`, `Remediation_2`, ... structure directly — scanning a folder of dumps (ATM, ACS, FRM, Recon, ...) produces one section per file, in first-seen order. |

## 4. Data flow for a single run

**`scan dumps/ --out findings.json`**
1. CLI walks the target (single file or folder) → list of files.
2. For each file: `extractor.extract_strings()` streams it and yields
   every printable string with its byte offset.
3. `classifier.classify()` matches each string against every category rule
   in `patterns.json`; PAN-category matches are Luhn-checked; excluded
   patterns (e.g. `image/x-bitmap`, OkHttp's `CertificatePinner`) are
   dropped.
4. `classifier.dedupe()` collapses identical repeated strings (very common
   — the same getter/setter name can appear hundreds of times in a class's
   constant pool).
5. `findings_store.assign_ids()` gives each finding a stable, content-derived
   ID; `findings_store.save()` writes everything to `findings.json` with
   `status="unreviewed"`. If a `findings.json` already exists, prior
   true/false-positive decisions are preserved for unchanged findings
   (`merge_preserving_review`), so re-scanning after a code fix doesn't
   throw away earlier triage work.

**`review findings.json`**
6. `review.run_interactive_review()` loops over every `unreviewed` finding,
   printing its source file, category, severity and grep snippet (masked
   per `masking.apply_policy()` unless `--unmask`), and records your y/n/s/q
   answer as `status`. Saved back to `findings.json` after every answer
   (and again on quit), so it's safe to interrupt.

**`report findings.json --out output/report.pdf`**
7. Loads `findings.json`, keeps only `status == "true_finding"`.
8. Optionally prompts for a screenshot per finding (`--attach-interactively`)
   or picks up images already set via the `attach` command.
9. `report_pdf.build_report()` assembles the PDF: cover → executive summary
   (counts by severity/category, confirmed findings only) → one
   `Remediation_N` section per source file, each finding shown as its exact
   grep snippet plus attached image if any → methodology appendix.

## 5. Severity / PCI classification model

| Category | Severity | PCI class |
|---|---|---|
| Test PAN (from your supplied known PAN) | CRITICAL | CHD |
| Possible PAN (general grep, Luhn-valid) | CRITICAL | CHD |
| PIN | CRITICAL | SAD |
| PIN Block | CRITICAL | SAD |
| Track 1 Data | CRITICAL | SAD |
| Track 2 Data | CRITICAL | SAD |
| Expiry Date | MEDIUM | CHD |
| CVV / CVC | CRITICAL | SAD |
| Mobile Number | MEDIUM | CHD |
| Redaction Evidence | INFO | CONTROL (positive signal) |

Category names are deliberately short and plain (no bracketed taxonomy or
objective references) - a "Possible PAN" finding whose value exactly
matches a PAN you supplied via `--known-pan` is automatically relabelled
"Test PAN" since it's confirmed, not merely possible. Values that are
already masked/redacted at the source (`XXXX...`, `****...`, or the tool's
own `[REDACTED-...]` placeholder) are never reported as findings - that's
evidence a masking control is working, not an exposure.

(Older category set - Service Code, Key Material/HSM, ISO 8583 generic
structure, EMV 3DS messages, CVV, logging templates, Expiry/cardholder
metadata - was removed from the default rules per the precision redesign
in section 5b. Add any of them back in `config/patterns.json` if a
specific review needs that scope again.)

`masking.apply_policy()` keys off `Finding.pci_class` (not the category
name), so PCI classification — not the display label — is what decides
whether a value is maskable (CHD) or always redacted (SAD). Category names
can be freely edited in `patterns.json` without affecting this.

CHD = Cardholder Data (PAN, expiry, cardholder name — may be stored if
protected per PCI DSS Req 3). SAD = Sensitive Authentication Data (full
track data, CVV/CVV2, PIN/PIN block — must never be stored after
authorisation, PCI DSS Req 3.2). This distinction is why SAD redaction is
hardcoded and PAN masking is a toggle.

## 5b. Precision redesign (v2 of the rules)

The first version of `config/patterns.json` matched on **keyword presence
anywhere in a string**, with the value regex (if any) searched
independently in the same string. Run against a real ~2GB ATM memory
dump (`micro-atm-day1.mem`), that produced **21,461 findings**. Auditing
them:

| Category | Total | Had an actual value next to the label |
|---|---|---|
| ISO 8583 Message Structure | 7,586 | 99 |
| Key Material / HSM | 5,347 | 0 |
| SAD - PIN / PIN Block | 2,716 | 7 (and those 7 were themselves false positives - see below) |
| SAD - Track Data | 1,895 | 0 |
| Expiry / Cardholder Metadata | 1,603 | 0 |
| Service Code | 958 | 1 |
| EMV 3-D Secure Messages | 429 | 0 |
| PAN / Cardholder Data (CHD) | 503 | 5 |
| Logging statements | 152 | 0 |
| CVV / CVV2 / CVC | 145 | 35 |

The PIN/PIN-block "7 with a value" were themselves noise: the rule matched
any 16-hex-character string that occurred near the word "pin" *anywhere*
in the extracted string, and separately matched "de52" as a bare substring
- so a Kaspersky antivirus lock-file path (`klsc-BC722F6487C34874`) and a
random hash containing the digits `de52` (`a84de52952d768c8`) both "hit".
Neither has anything to do with payment PINs.

**Fix:** collapse each category's "keyword regex" + "value regex" into a
**single regex with the label and value directly adjacent**
(`config/patterns.json`, each category's `patterns` list). A finding now
requires, in one regex: the field label (`pan`, `pinblock`, `track2`, ...)
or its ISO 8583 DE-number alias (`DE2`, `DE52`, `DE35`, `DE45`), followed
immediately by `[:=]` and the value itself - or, for track data, the
literal ISO/ABA track format (`%B...^...^...` / `;...=...`), which is
distinctive enough to stand on its own. `classify()` no longer creates a
Finding at all unless one of these combined patterns matches - a bare
`getCardNumber()` reference produces nothing.

Categories that are structurally "just metadata, never a value" in
practice (ISO 8583 generic structure, Key Material/HSM references, EMV 3DS
message classes, Expiry/cardholder metadata, Service Code, logging
templates) were dropped from the default rule set entirely - they were the
categories driving the vast majority of the noise, and weren't part of
what this tool is for (PAN/PIN/PIN-block/Track1/Track2 clear-text
exposure). They're easy to re-add in `config/patterns.json` (see its
`_comment`) if a future review needs them.

Result, reprocessing the same 21,461 raw matches through the new rules
(via `reclassify`, no re-scan needed): **7 findings**, all genuine -
repeated occurrences of the same risk-engine completion log block
(`BIN: 800000 / PAN: 8000001104649364 / EXP: 2805 / ...`) at different
memory offsets, plus a couple of standalone `PAN:`-labelled and
`cardNo = "..."`-assigned values elsewhere in the dump.

## 6. Extending the tool

- **New data type to detect:** add a category block to
  `config/patterns.json` — no code change needed. See the `_comment` field
  in that file.
- **New dump/file format:** none needed — `extractor.py` works on raw
  bytes, so any binary or text file works today.
- **Different report layout:** edit `report_pdf.py` (isolated from
  detection logic).

## 7. Roadmap

- [ ] Native HPROF object-graph walk (map a finding back to "retained by
      object X of class Y") for cases needing that precision.
- [ ] Support directly diffing a "before" and "after" dump pair (this repo
      already has `acs_heapdump_after.hprof` — a "before" comparison would
      make the remediation-effectiveness story in the report explicit).
- [ ] CI: run `pytest` on every push (GitHub Actions workflow stub in
      `.github/workflows/`, see SETUP_GUIDE.md).
- [ ] Optional JSON/CSV export of findings for ticketing-system import.
