# Setup Guide (no coding experience required)

This walks through everything from "empty laptop" to "tool runs and pushes
to GitHub". Every command is copy-paste — you don't need to understand
Python or Git to follow it, just follow in order.

Repo used in this guide: **https://github.com/Gokultorres09/Forensic_Dump_Analysis**

---

## Part 1 — One-time computer setup

### 1.1 Install Python

1. Go to https://www.python.org/downloads/ and download the latest
   installer for your OS (Mac or Windows).
2. Run the installer. **On Windows, tick "Add python.exe to PATH"** at the
   first screen before clicking Install.
3. Check it worked — open a terminal (Mac: Terminal app; Windows: Command
   Prompt) and type:
   ```bash
   python3 --version
   ```
   You should see something like `Python 3.11.6`. If `python3` isn't
   found on Windows, try `python --version` instead.

### 1.2 Install Git

- **Mac:** open Terminal and type `git --version` — macOS will offer to
  install it for you the first time if it's missing. Accept.
- **Windows:** download and install from https://git-scm.com/download/win
  (default options are fine).

### 1.3 Create a free GitHub account (skip if you already have one)

Go to https://github.com/signup and follow the steps. You'll need this to
push code to `https://github.com/Gokultorres09/Forensic_Dump_Analysis`.

---

## Part 2 — Get the tool onto your computer

You already have the project folder (`Forensic_Dump_Analysis/`) delivered
to you. Move it wherever you keep code, e.g. your Desktop, then open a
terminal **inside that folder**:

- **Mac:** open Terminal, type `cd ` (with a trailing space), then drag the
  `Forensic_Dump_Analysis` folder into the Terminal window, then press
  Enter.
- **Windows:** open the folder in File Explorer, click the address bar,
  type `cmd`, press Enter.

Check you're in the right place:
```bash
ls        # Mac/Linux
dir       # Windows
```
You should see `README.md`, `src`, `config`, `docs`, etc.

---

## Part 3 — Install the tool's dependencies

Still in that terminal:

```bash
python3 -m venv .venv
```
This creates an isolated "sandbox" for the tool's dependencies so they
don't clash with anything else on your machine.

Activate it:
```bash
source .venv/bin/activate      # Mac/Linux
.venv\Scripts\activate         # Windows
```
Your terminal prompt should now start with `(.venv)`.

Install dependencies:
```bash
pip install -r requirements.txt
```

Install the tool itself (this is what makes the `python -m chd_sad_scanner`
commands below work — without it you'll get `No module named
chd_sad_scanner`, because the code lives in a `src/` subfolder):
```bash
pip install -e .
```
You only need to run this once per `.venv`. If you ever delete and recreate
the `.venv`, run it again.

---

## Part 4 — Run the tool

There are three steps: grep everything, review each hit, build the report.

### 4.1 Scan — search for your known test PAN, then grep everything else

Put the heap dump(s) you want to scan into the `dumps/` folder (create it
if it doesn't exist). You can scan a single file or a whole folder of
dumps in one go.

Before scanning, think about **what card number was actually used** for the
transaction that produced this dump. That's the single most useful thing
you can give the tool — it lets it search directly for that exact value
still sitting in memory, which is the real PCI SSF Control Objective 6
question ("does sensitive data survive in an immutable object after the
transaction finished?"), rather than just guessing from field names.

```bash
python -m chd_sad_scanner scan dumps/ --out findings.json --known-pan 4111111111111111
```

(Multiple PANs: repeat `--known-pan` or comma-separate them.) If you leave
`--known-pan` off, the tool asks you for it interactively before scanning —
press Enter to skip if you genuinely don't know it or don't have one.

This writes every match — both the known-PAN hits and the general keyword/
DE/logging grep — to `findings.json`. Nothing is filtered or screenshotted
yet; it's the equivalent of running `strings | grep` for every category in
`config/patterns.json`, plus a direct byte search for your known value,
and saving every hit.

### 4.2 Review — mark each hit true finding or false positive

```bash
python -m chd_sad_scanner review findings.json
```

The tool shows you one finding at a time — its source file, category,
severity and the exact grep snippet — and asks:

```
true finding / false positive / skip / quit? [y/n/s/q]
```

Answer `y` for a real finding, `n` for a false positive, `s` to leave it
for later, `q` to save and stop (you can resume any time — it remembers
what you've already reviewed). Add `--unmask` to see full PAN values while
reviewing.

Because `scan` only reports matches where a field label sits directly next
to its value (see README "High precision, on purpose"), most runs should
only need a handful of `y`/`n` answers, not hundreds.

**Already have a findings.json from an older run of this tool and don't
want to re-scan a multi-GB file?** Re-run just the current rules against
its existing text in seconds:
```bash
python -m chd_sad_scanner reclassify old_findings.json --out findings.json --fresh
```

### 4.3 Report — build the PDF from only what you confirmed

```bash
python -m chd_sad_scanner report findings.json \
  --out output/report.pdf \
  --prepared-for "Sarvatra" \
  --prepared-by "Your Name"
```

Add `--unmask` if you want full PAN values shown in the report (CVV/PIN/
track data is always hidden regardless — see README for why). Add
`--attach-interactively` if you want to be prompted for a screenshot path
for each confirmed finding before the PDF is built (see Part 7 below).

Open `output/report.pdf` — that's your findings report, same layout as the
sample `Sarvatra Findings .pages`, containing only the findings you
confirmed as true in step 4.2.

**Do not commit anything inside `dumps/`, `output/`, or `findings.json` to
GitHub** — `.gitignore` already blocks them, but don't override that. They
can contain real cardholder data and must stay local.

---

## Part 5 — Push the tool to GitHub

The *tool code* (not the dumps/reports) belongs on GitHub so changes are
tracked and the whole team can use it. Two situations:

### 5a. First time setting this repo up

```bash
git init
git add .
git commit -m "Initial commit: CHD/SAD forensic dump scanner"
git branch -M main
git remote add origin https://github.com/Gokultorres09/Forensic_Dump_Analysis.git
git push -u origin main
```

GitHub will ask you to sign in the first time — a browser window opens,
log in, approve, and the push continues automatically.

> If this project was delivered to you with git already initialised (check
> by running `git status` — if it says "not a git repository" it wasn't),
> skip `git init` and just run the `remote add` and `push` lines.

### 5b. Making a change later

```bash
git status                       # see what changed
git add .
git commit -m "Describe what you changed, e.g. 'Add track-data regex for AMEX'"
git push
```

### 5c. Getting someone else's changes

```bash
git pull
```
Run this before you start working each day, so you're not working on an
outdated copy.

---

## Part 6 — Editing what the tool looks for (no coding needed)

Open `config/patterns.json` in any text editor (Notepad, TextEdit, VS
Code). Each block looks like:

```json
"CVV / CVV2 / CVC": {
  "severity": "CRITICAL",
  "pci_class": "SAD",
  "keywords": ["\\bcvv1?\\b", "\\bcvv2\\b", "\\bcvc2?\\b"],
  ...
}
```

To add a new field name to search for, add it to the `keywords` list
(comma-separated, in quotes). To stop a false positive matching, add it to
that category's `exclude` list (or add an `"exclude": [...]` array if
there isn't one yet). Save the file, re-run the scan — no other changes
needed.

---

## Part 7 — Adding your own screenshots (optional)

The report doesn't require screenshots — every confirmed finding already
shows its exact grep text in the PDF. If you want to additionally embed a
real screenshot (e.g. a terminal window, a hex-editor view) for a specific
finding:

```bash
python -m chd_sad_scanner attach findings.json <finding-id> path/to/screenshot.png
```

Finding IDs are shown during `review` and printed by `scan`. Or, skip
typing IDs by hand and run:

```bash
python -m chd_sad_scanner report findings.json --out output/report.pdf --attach-interactively
```

which asks you, one by one, for a screenshot path for each confirmed
finding (press Enter to skip any of them) right before building the PDF.

---

## Troubleshooting

| Problem | Fix |
|---|---|
| `python3: command not found` | Reinstall Python, make sure "Add to PATH" was ticked (Windows) |
| `pip: command not found` | Make sure the `.venv` is activated (prompt shows `(.venv)`) |
| `No module named chd_sad_scanner` | You skipped `pip install -e .` (Part 3), or you're not inside the project folder / not in the `.venv` you installed it into. Re-run `pip install -e .` from the project's root folder (the one with `pyproject.toml` in it) with the `.venv` activated. |
| `git push` asks for a password and rejects it | GitHub no longer accepts account passwords for git over HTTPS — let the browser sign-in flow complete, or set up a Personal Access Token: https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens |
| Report says "No confirmed findings to report" | You haven't run `review` yet, or answered `n`/`s` to everything. Run `python -m chd_sad_scanner review findings.json` and mark at least one finding `y`. |
| `scan` finds 0 matches | That's a valid result — it means nothing in the file matched the current `patterns.json` rules. Worth double-checking the file isn't corrupted/truncated. |
