"""Interactive terminal triage: walk every unreviewed finding and mark it
true_finding or false_positive, showing its grep snippet each time."""
from __future__ import annotations

from .classifier import Finding
from .masking import apply_policy

# How much of the matched string block to show. Findings already store the
# FULL printable-string run (or, for known-PAN hits, a full context window)
# with no truncation - this only caps what's printed in the terminal so a
# single 50KB serialized object doesn't flood the screen. The full text is
# always available in findings.json and in the PDF report.
MAX_DISPLAY_CHARS = 2000


def _display_snippet(f: Finding, unmask: bool) -> str:
    shown = apply_policy(f.pci_class, f.extracted_value, unmask)
    line = f.matched_line
    if f.extracted_value and shown:
        line = line.replace(f.extracted_value, shown)
    if len(line) > MAX_DISPLAY_CHARS:
        return line[:MAX_DISPLAY_CHARS] + f"\n  ... ({len(line) - MAX_DISPLAY_CHARS} more chars, see findings.json / the PDF report for the full block)"
    return line


def run_interactive_review(findings: list[Finding], only_unreviewed: bool = True, unmask: bool = False) -> int:
    """Returns the number of findings reviewed in this session."""
    todo = [f for f in findings if (f.status == "unreviewed" or not only_unreviewed)]
    total = len(todo)
    if total == 0:
        print("Nothing to review (all findings already have a status). "
              "Pass --all to re-review everything.")
        return 0

    print(f"\n{total} finding(s) to review. For each one: "
          "[y] true finding  [n] false positive  [s] skip for now  [q] quit & save\n")

    reviewed = 0
    for i, f in enumerate(todo, start=1):
        print("-" * 78)
        print(f"[{i}/{total}]  {f.source_file}  |  {f.category}  |  severity={f.severity}")
        if f.note:
            print(f"  note: {f.note}")
        print(f"  offset: {f.offset}")
        print(f"  snippet: {_display_snippet(f, unmask)}")

        while True:
            choice = input("  true finding / false positive / skip / quit? [y/n/s/q] ").strip().lower()
            if choice in ("y", "yes"):
                f.status = "true_finding"
                reviewed += 1
                break
            elif choice in ("n", "no"):
                f.status = "false_positive"
                reviewed += 1
                break
            elif choice in ("s", "skip", ""):
                break
            elif choice in ("q", "quit"):
                print(f"\nSaved decisions for {reviewed} finding(s). Resume any time with the same command.")
                return reviewed
            else:
                print("  please enter y, n, s or q")

    print(f"\nDone. Reviewed {reviewed}/{total} finding(s) this session.")
    return reviewed
