# CHD/SAD Forensic Dump Scanner

A simple command-line tool for **PCI Software Security Framework (SSF)
memory analysis** — it checks whether cardholder data survives, in clear
text, in a switching/issuing/ACS application's memory after a transaction
has finished. It looks for exactly eight things: **PAN** (known or
unknown), **PIN**, **PIN block**, **Track 1 data**, **Track 2 data /
magnetic stripe data**, **expiry date**, **CVV/CVC**, and **mobile number
(only when it has an explicit mobile-number label - never a bare 10/12
digit match)** — the things PCI DSS/SSF says must be securely erased
post-transaction, nothing else. It then walks you through confirming which
hits are real, and builds a PDF findings report in the same layout as the
"Sarvatra Findings" report.

Every field is recognised across the three serialisation styles real dumps
actually use: XML (`<field id="52" value="..."/>`), JSON
(`"52":"..."`), and bare log/dict style (`52=...`), as well as its plain
text label (`PAN:`, `pinBlock:`, ...). A single string/log line can (and
often does) contain several of these at once - a decoded ISO 8583 message
with PAN, Track 2 and PIN block all in one blob - and every one of them is
reported as its own finding.

Built for PCI DSS Requirement 3 / PCI SSF Control Objective 6 style
memory-forensics reviews across a payment platform's components (ACS,
switch, recon, CMS, prepaid, debit, credit, etc).

## High precision, on purpose

Early versions of this tool grepped for *any* string containing a
CHD/SAD-related keyword - "cardNumber", "pinBlock", "track2", DE-numbers,
service codes, HSM key material, logging templates, EMV 3DS messages, and
so on - anywhere it appeared. On a real 2GB+ ATM memory dump that produced
**21,461 "findings"**, and reprocessing that exact output through this
version's rules found that **only 7 of them were real** - the other
99.97% were class names, method names (`getCardNumber`, `PinBlockTool`),
and coincidental substring matches (a file hash `a84de52952d768c8` "matched"
a PIN-block rule because it happens to contain the digits `de52`).

So the rules changed. Every category now requires the field's **label
directly next to its value** - `"pan":"4111...1111"`, `PAN: 8000...9364`,
`DE52` immediately followed by a 16-hex PIN block, the literal ISO/ABA
Track 1/Track 2 formats - not just the label existing somewhere in the same
string. A bare `getCardNumber()` method reference no longer counts. See
`config/patterns.json`'s top comment for the exact rules, and
`docs/SYSTEM_DESIGN.md` "Precision redesign" for the full before/after
numbers.

## How it works

1. **`scan`** — two passes over each dump, both restricted to genuine
   printable text (never raw binary/compressed regions):
   - **Known-PAN search** (the actual SSF Control Objective 6 check, now
     labelled **"Test PAN"** in the report): if you tell it the exact test
     PAN used to drive the transaction that produced the dump, it looks for
     that literal value inside every extracted printable ASCII/UTF-16LE
     string. Java `String` objects are immutable — once a PAN is boxed into
     one, the JVM can't actively wipe it, so finding the raw value in a
     post-transaction dump is direct proof it outlived its processing
     lifetime. Earlier versions of this tool also searched raw UTF-16BE and
     EBCDIC byte patterns anywhere in the file; those encodings are never
     actually used by this stack and only ever matched by coincidence
     inside binary/compressed noise (unreadable "findings" with garbled,
     dot-filled context). That search has been removed — a hit now only
     ever comes from real text.
   - **Label+value grep** (general PAN hits not tied to your known PAN are
     labelled **"Possible PAN"**): extracts every printable string (ASCII +
     UTF-16LE) and matches it against `config/patterns.json` - PAN, PIN,
     PIN block, Track 1, Track 2, each requiring the label/ISO-8583
     DE-number and the value to be directly adjacent, not just co-occurring
     somewhere in a large string. A value that's already masked/redacted at
     the source (`XXXX...`, `****...`, the tool's own `[REDACTED-...]`
     placeholder) is never turned into a finding — that's evidence a
     masking control is working, not an exposure. A "Possible PAN" whose
     value exactly matches a PAN you supplied is automatically relabelled
     "Test PAN" since it's confirmed, not merely possible.

   Everything from both passes is written to `findings.json` — nothing is
   filtered further or auto-screenshotted here, you get the raw results of
   the (now precise) rules.
2. **`review`** — an interactive terminal loop shows you each finding's
   full matched text block, one at a time, and you mark it a true finding
   or a false positive. (Known-PAN hits are auto-confirmed since they're
   exact matches of a value you supplied, not a heuristic guess.)
3. **`report`** — builds the PDF from only the findings you confirmed,
   each shown with its full context block. You can optionally attach your
   own screenshot to any finding before or during this step.

Already have a `findings.json` from an older, noisier run and don't want
to re-scan a multi-GB dump from scratch? `reclassify` re-runs the current
rules against its existing matched text in seconds:
```bash
python -m chd_sad_scanner reclassify old_findings.json --out findings.json --fresh
```

## Quick start

```bash
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
pip install -e .                 # makes `python -m chd_sad_scanner` work

# 1. grep the dump(s) for everything - you'll be asked for the test PAN
#    used in the transaction (or pass it directly with --known-pan)
python -m chd_sad_scanner scan path/to/dump_or_folder --out findings.json \
  --known-pan 4111111111111111

# 2. go through each hit and mark it true/false
python -m chd_sad_scanner review findings.json

# 3. build the PDF from what you confirmed
python -m chd_sad_scanner report findings.json \
  --out output/report.pdf \
  --prepared-for "Sarvatra" \
  --prepared-by "Your Name"
```

`--known-pan` is optional but strongly recommended — without it you only
get the general keyword grep, not the direct "is this specific value still
in memory" proof that Control Objective 6 review is meant to establish. If
you omit it and you're running interactively, the tool asks for it.

Add `--unmask` to `report` (or `review`) to show full PAN values (matches
the sample report's convention). **CVV/CVV2, PIN/PIN block and full track
data are always redacted, even with `--unmask`** — PCI DSS Requirement 3.2
prohibits storing/displaying that data after authorisation under any
circumstance, so the tool does not offer a way to turn that off.

To attach a screenshot to a specific finding at any point:
```bash
python -m chd_sad_scanner attach findings.json <finding-id> path/to/screenshot.png
```
or run `report --attach-interactively` to be prompted for one per confirmed
finding right before the PDF is built.

If you've never used a terminal before, see **[docs/SETUP_GUIDE.md](docs/SETUP_GUIDE.md)**
for a full click-by-click walkthrough (installing Python, running the tool,
setting up GitHub, everything).

For how the tool is built and why, see **[docs/SYSTEM_DESIGN.md](docs/SYSTEM_DESIGN.md)**.

## Project layout

```
Forensic_Dump_Analysis/
├── src/chd_sad_scanner/         # the tool
│   ├── extractor.py             # streams a file, pulls printable strings
│   ├── known_value_search.py    # byte-level known-PAN search (SSF Control Objective 6 check)
│   ├── iso8583.py                # ISO 8583 Data Element / MTI reference table
│   ├── classifier.py            # greps strings against config/patterns.json
│   ├── luhn.py                   # PAN checksum validation
│   ├── masking.py                # display-time masking / SAD redaction policy
│   ├── findings_store.py         # findings.json read/write, stable IDs
│   ├── review.py                 # interactive true/false-positive triage
│   ├── report_pdf.py             # builds the final PDF from confirmed findings
│   └── cli.py                     # `scan` / `review` / `attach` / `report`
├── config/patterns.json          # edit this to add/remove what the tool looks for
├── tests/                    # pytest unit tests
├── docs/
│   ├── SYSTEM_DESIGN.md
│   └── SETUP_GUIDE.md
├── dumps/           (gitignored) put heap dumps here to scan locally
├── findings.json    (gitignored) scan results + your true/false decisions
└── output/          (gitignored) generated PDF reports land here
```

## IMPORTANT: what never goes into this GitHub repo

`.gitignore` already excludes them, but as a hard rule: **never commit**
heap dumps, memory dumps, `findings.json`, generated reports, or evidence
screenshots to this (or any) repository. They can contain real cardholder
data. This repo is for the *tool*, not for findings. Findings stay on
local, access-controlled storage or your organisation's approved
evidence-handling system.

## Status

Early version — see `docs/SYSTEM_DESIGN.md` "Roadmap" for what's next
(native `.hprof` object-graph parsing, additional dump formats, CI).
