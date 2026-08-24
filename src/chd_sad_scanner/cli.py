"""
Command-line entry point. Three-stage workflow:

  1. scan    - (a) if you tell it the test PAN used to generate the dump,
               it first does a targeted byte-level search for that exact
               value across every encoding - the direct PCI SSF Control
               Objective 6 check (does this immutable object still hold the
               PAN after the transaction?). (b) it then greps every
               extracted string against PAN/CHD/SAD/service-code/ISO 8583/
               EMV/logging patterns. Every raw match (both kinds) is written
               to findings.json - nothing is filtered or screenshotted here.

  2. review  - walk each finding interactively, mark it true finding or
               false positive, based on its exact grep snippet.

  3. report  - build the final PDF from only the confirmed true findings.
               Attach your own screenshot per finding if you want one.

Examples
--------
    python -m chd_sad_scanner scan dumps/acs_heapdump_after.hprof --out findings.json \
        --known-pan 4111111111111111
    # multiple known PANs (e.g. an on-us and an off-us test card): repeat the
    # flag, or pass them comma-separated in one - both work the same way
    python -m chd_sad_scanner scan dumps/micro-atm-day1.mem --out findings.json \
        --known-pan 8000001104649364 --known-pan 6071321127754506
    python -m chd_sad_scanner scan dumps/micro-atm-day1.mem --out findings.json \
        --known-pan 8000001104649364,6071321127754506
    python -m chd_sad_scanner review findings.json
    python -m chd_sad_scanner report findings.json --out output/report.pdf --unmask \
        --prepared-for "Sarvatra" --prepared-by "Rishitha"
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .extractor import extract_strings, ExtractedString
from .classifier import load_rules, classify, dedupe
from .findings_store import assign_ids, save, load, merge_preserving_review
from .known_value_search import search_known_pan_in_strings, CATEGORY as KNOWN_PAN_CATEGORY
from .review import run_interactive_review
from .report_pdf import build_report


def _relabel_known_pans(findings: list, known_pans: set[str]) -> None:
    """A 'Possible PAN' finding whose value exactly matches one of the PANs
    you supplied isn't just "possible" - it's confirmed. Relabel it as the
    same 'Test PAN' category the dedicated known-value search uses, so the
    same value isn't shown as two different, contradictory findings."""
    if not known_pans:
        return
    for f in findings:
        if f.category == "Possible PAN" and f.extracted_value in known_pans:
            f.category = KNOWN_PAN_CATEGORY


def _iter_targets(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    return sorted(p for p in target.rglob("*") if p.is_file() and not p.name.startswith("."))


def _collect_known_pans(args: argparse.Namespace) -> list[str]:
    pans: list[str] = []
    for raw in args.known_pan or []:
        pans.extend(p.strip() for p in raw.split(",") if p.strip())

    if not pans and not args.no_prompt and sys.stdin.isatty():
        print(
            "\nThis tool works best when you tell it the exact test PAN used for the "
            "transaction that produced this dump - that lets it do a direct, unambiguous "
            "search for whether that value is still sitting in memory (PCI SSF Control "
            "Objective 6: Sensitive Data Retention / immutable object persistence)."
        )
        raw = input("Test PAN(s) used, comma-separated (Enter to skip): ").strip()
        pans = [p.strip() for p in raw.split(",") if p.strip()]

    valid, invalid = [], []
    for p in pans:
        if p.isdigit() and 12 <= len(p) <= 19:
            valid.append(p)
        else:
            invalid.append(p)
    if invalid:
        print(f"warning: ignoring values that don't look like a 12-19 digit PAN: {invalid}", file=sys.stderr)
    return valid


def cmd_scan(args: argparse.Namespace) -> int:
    target = Path(args.target)
    if not target.exists():
        print(f"error: {target} does not exist", file=sys.stderr)
        return 1

    files = _iter_targets(target)
    if not files:
        print(f"error: no files found under {target}", file=sys.stderr)
        return 1

    known_pans = _collect_known_pans(args)
    if known_pans:
        masked_list = ", ".join(f"{p[:6]}{'X'*(len(p)-10)}{p[-4:]}" for p in known_pans)
        print(f"Searching for {len(known_pans)} known PAN(s): {masked_list}", flush=True)
    rules = load_rules(args.patterns) if args.patterns else load_rules()
    out_path = Path(args.out)

    # Findings from earlier files scanned in this run, plus (unless --fresh)
    # anything already in findings.json from a previous run.
    all_findings: list = []
    if out_path.exists() and not args.fresh:
        all_findings = load(out_path)
        print(f"Found existing {out_path} ({len(all_findings)} finding(s)) - "
              f"new matches will be merged in, prior true/false-positive decisions kept.")

    for idx, f in enumerate(files, start=1):
        size_mb = f.stat().st_size / (1024 * 1024)
        print(f"[{idx}/{len(files)}] scanning {f} ({size_mb:.0f} MB) ... "
              f"this can take a while on large files, please wait", flush=True)

        file_findings: list = []

        # Extract printable strings ONCE and reuse for both the known-PAN
        # search and the keyword/pattern grep - avoids scanning a multi-GB
        # file twice, and guarantees known-PAN hits only ever come from
        # genuine printable text (never raw binary/compressed noise).
        print(f"    extracting printable strings ...", flush=True)
        strings = list(extract_strings(f, min_len=args.min_len))
        print(f"    {len(strings)} printable string(s) extracted", flush=True)

        for pan in known_pans:
            print(f"    searching for known test PAN {pan[:6]}{'X'*(len(pan)-10)}{pan[-4:]} "
                  f"in clear text ...", flush=True)
            # dedupe() collapses near-duplicate extractions of the SAME
            # occurrence (e.g. one extracted run's text fully contained in
            # another's, an artifact of how overlapping chunk/encoding scans
            # capture text) - without this, a single real occurrence can be
            # reported many times over on a large, repetitive dump.
            pan_findings = dedupe(search_known_pan_in_strings(strings, pan, source_file=f.name))
            for pf in pan_findings:
                pf.status = "true_finding"  # exact literal match of a value you supplied - not ambiguous
            print(f"    {len(pan_findings)} occurrence(s) of that PAN found in memory", flush=True)
            file_findings.extend(pan_findings)

        keyword_findings = dedupe(classify(strings, rules, source_file=f.name))
        _relabel_known_pans(keyword_findings, set(known_pans))
        print(f"    {len(keyword_findings)} raw keyword/pattern match(es) in {f.name}", flush=True)
        file_findings.extend(keyword_findings)

        # The known-PAN search and the label+value grep can independently
        # rediscover the SAME occurrence (e.g. a "PAN: <value>" line matches
        # the grep's PAN pattern, and also contains the bare value the
        # known-PAN search looks for directly) - one final combined dedupe
        # collapses those true duplicates. Known-PAN findings are added
        # first above, and dedupe() keeps the first occurrence it sees for
        # an exact (category, offset, value) key, so the auto-confirmed
        # true_finding status from the known-PAN search wins over the
        # unreviewed duplicate from the grep pass.
        file_findings = dedupe(file_findings)

        # Drop any previous findings for this exact file, replace with the
        # fresh scan of it, then re-save immediately - so findings.json is
        # never more than one file's worth of work away from up to date,
        # and you get a result on disk even if you stop partway through a
        # multi-file scan.
        all_findings = [x for x in all_findings if x.source_file != f.name] + file_findings
        assign_ids(all_findings)
        if out_path.exists():
            all_findings = merge_preserving_review(all_findings, out_path)
        save(all_findings, out_path)
        print(f"    findings so far saved to {out_path}", flush=True)

    n_true = sum(1 for f in all_findings if f.status == "true_finding")
    n_false = sum(1 for f in all_findings if f.status == "false_positive")
    n_unreviewed = sum(1 for f in all_findings if f.status == "unreviewed")
    print(f"\n{len(all_findings)} total match(es) written to {out_path}")
    print(f"  {n_unreviewed} unreviewed, {n_true} confirmed true, {n_false} marked false positive")
    if known_pans:
        print(f"  (known-PAN hits are auto-confirmed as true findings - they're exact matches, not heuristics)")
    print(f"\nNext: python -m chd_sad_scanner review {out_path}")
    return 0


def cmd_reclassify(args: argparse.Namespace) -> int:
    """Re-run the CURRENT config/patterns.json rules against an EXISTING
    findings.json's matched text, without re-reading the original dump.

    Useful after tightening patterns.json (e.g. requiring a value to be
    adjacent to its label instead of anywhere in the string) - lets you
    see the effect on a multi-GB dump's results in seconds instead of
    re-running a scan that might take many minutes."""
    in_path = Path(args.findings)
    if not in_path.exists():
        print(f"error: {in_path} does not exist", file=sys.stderr)
        return 1

    old_findings = load(in_path)
    print(f"Loaded {len(old_findings)} finding(s) from {in_path}")

    by_source: dict[str, list] = {}
    for f in old_findings:
        by_source.setdefault(f.source_file, []).append(f)

    rules = load_rules(args.patterns) if args.patterns else load_rules()
    all_new: list = []
    for source_file, group in by_source.items():
        strings = [ExtractedString(offset=f.offset, text=f.matched_line, encoding="ascii") for f in group]
        new_findings = dedupe(classify(strings, rules, source_file=source_file))
        print(f"  {source_file}: {len(group)} old match(es) -> {len(new_findings)} survive the current rules")
        all_new.extend(new_findings)

    assign_ids(all_new)
    out_path = Path(args.out)
    if out_path.exists() and not args.fresh:
        all_new = merge_preserving_review(all_new, out_path)
    save(all_new, out_path)
    print(f"\n{len(all_new)} finding(s) written to {out_path}")
    print(f"\nNext: python -m chd_sad_scanner review {out_path}")
    return 0


def cmd_review(args: argparse.Namespace) -> int:
    path = Path(args.findings)
    if not path.exists():
        print(f"error: {path} does not exist - run `scan` first", file=sys.stderr)
        return 1
    findings = load(path)
    reviewed = run_interactive_review(findings, only_unreviewed=not args.all, unmask=args.unmask)
    if reviewed:
        save(findings, path)
    return 0


def cmd_attach(args: argparse.Namespace) -> int:
    """Attach an evidence screenshot to a specific finding by ID."""
    path = Path(args.findings)
    findings = load(path)
    match = next((f for f in findings if f.id == args.id), None)
    if not match:
        print(f"error: no finding with id {args.id}", file=sys.stderr)
        return 1
    img = Path(args.image)
    if not img.exists():
        print(f"error: image {img} does not exist", file=sys.stderr)
        return 1
    match.evidence_image = str(img)
    save(findings, path)
    print(f"Attached {img} to finding {args.id} ({match.category})")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    path = Path(args.findings)
    if not path.exists():
        print(f"error: {path} does not exist - run `scan` and `review` first", file=sys.stderr)
        return 1
    findings = load(path)
    confirmed = [f for f in findings if f.status == "true_finding"]
    if not confirmed:
        print("warning: no findings are marked as true_finding yet - report will be empty. "
              "Run `review` first.", file=sys.stderr)

    if args.attach_interactively and confirmed:
        print(f"\n{len(confirmed)} confirmed finding(s). Attach a screenshot to each? "
              "Press Enter to skip a finding.\n")
        for f in confirmed:
            if f.evidence_image:
                continue
            print(f"  [{f.id}] {f.source_file} | {f.category} | {f.matched_line[:80]}")
            img = input("    image path (or Enter to skip): ").strip()
            if img:
                p = Path(img)
                if p.exists():
                    f.evidence_image = str(p)
                else:
                    print(f"    warning: {p} not found, skipping")
        save(findings, path)

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    build_report(
        out_path,
        findings,
        prepared_for=args.prepared_for,
        prepared_by=args.prepared_by,
        scope_note=args.scope,
        unmasked=args.unmask,
        engagement=args.engagement,
        test_performed=args.test_performed,
        evidence_file=args.evidence_file,
        team=args.team,
        pci_ssa=args.pci_ssa,
    )
    print(f"\nReport written to {out_path} ({len(confirmed)} confirmed finding(s))")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="chd_sad_scanner", description="CHD/SAD forensic memory dump scanner")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="grep a file or folder of dumps, write every match to findings.json")
    p_scan.add_argument("target", help="path to a single dump file or a folder of dumps")
    p_scan.add_argument("--out", default="findings.json", help="output findings JSON path")
    p_scan.add_argument("--patterns", default=None, help="path to a custom patterns.json")
    p_scan.add_argument("--min-len", type=int, default=6, help="minimum string length to extract")
    p_scan.add_argument("--fresh", action="store_true", help="ignore any existing findings.json instead of merging")
    p_scan.add_argument("--known-pan", action="append", default=[],
                         help="the exact test PAN used for the transaction that produced this dump "
                              "(comma-separated for multiple, or repeat this flag). Triggers a direct "
                              "byte-level search for that value - the PCI SSF Control Objective 6 check.")
    p_scan.add_argument("--no-prompt", action="store_true",
                         help="don't interactively ask for a known PAN if --known-pan wasn't given "
                              "(useful for scripted/automated runs)")
    p_scan.set_defaults(func=cmd_scan)

    p_reclassify = sub.add_parser("reclassify", help="re-run current patterns.json rules against an existing findings.json, without re-scanning the original dump")
    p_reclassify.add_argument("findings", help="path to an existing findings.json")
    p_reclassify.add_argument("--out", default="findings.json", help="output findings JSON path (can overwrite the input)")
    p_reclassify.add_argument("--patterns", default=None, help="path to a custom patterns.json")
    p_reclassify.add_argument("--fresh", action="store_true", help="ignore any existing --out file instead of merging review decisions")
    p_reclassify.set_defaults(func=cmd_reclassify)

    p_review = sub.add_parser("review", help="interactively mark each finding true finding / false positive")
    p_review.add_argument("findings", help="path to findings.json produced by `scan`")
    p_review.add_argument("--all", action="store_true", help="re-review every finding, not just unreviewed ones")
    p_review.add_argument("--unmask", action="store_true", help="show full PAN values while reviewing")
    p_review.set_defaults(func=cmd_review)

    p_attach = sub.add_parser("attach", help="attach an evidence screenshot to one finding by ID")
    p_attach.add_argument("findings", help="path to findings.json")
    p_attach.add_argument("id", help="finding ID (shown by `review` / `scan`)")
    p_attach.add_argument("image", help="path to a screenshot/image file")
    p_attach.set_defaults(func=cmd_attach)

    p_report = sub.add_parser("report", help="build the final PDF from confirmed true findings")
    p_report.add_argument("findings", help="path to findings.json")
    p_report.add_argument("--out", default="output/report.pdf", help="output PDF path")
    p_report.add_argument("--attach-interactively", action="store_true",
                           help="prompt for a screenshot path for each confirmed finding before building the PDF")
    p_report.add_argument("--unmask", action="store_true",
                           help="show full PAN values (SAD is ALWAYS redacted regardless of this flag)")
    p_report.add_argument("--prepared-for", default="")
    p_report.add_argument("--prepared-by", default="")
    p_report.add_argument("--scope", default="")
    p_report.add_argument("--engagement", default="", help="e.g. 'Sarvatra MicroATM Switch - PCI SSF Memory Analysis'")
    p_report.add_argument("--test-performed", default="", help="e.g. 'MATM Switch Memory Analysis'")
    p_report.add_argument("--evidence-file", default="", help="defaults to the scanned source file name(s) if omitted")
    p_report.add_argument("--team", action="append", default=[], help="analyst name/role, e.g. 'Rishitha, GRC Analyst' (repeat for each member)")
    p_report.add_argument("--pci-ssa", default="", help="PCI Software Security Assessor name")
    p_report.set_defaults(func=cmd_report)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
