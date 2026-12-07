# Research Restore Check

A dependency-free, offline tool to answer a narrow question after a move or backup: **Did the local copy preserve the files I selected as evidence for this research result?**

A figure can look right while its environment notes are changed or an older revision is missing. Freeze a trusted baseline, restore into a separate directory, and compare SHA-256 fingerprints by evidence role. No provider account or API key, no directory-wide scan, no upstream project import, and no research code execution.

## Quick start

Python 3.10 or newer:

```sh
python demo.py
```

The fictional intact restore reports `FILES_MATCH`. The other copy has the exact same figure, but a changed environment record and a missing older figure: `HOLD`. Both say `replay: NOT_RUN`. The demo prints JSON and removes its temporary folders when done.

## Audit your evidence

1. Export what you are allowed to retain using the project's official controls. Keep exports and baselines private. Work on stable, trusted local folders only, not output being written during hashing. If you only have the destination, you cannot independently establish that the original was complete.
2. Make a plan like this outside the selected project folder. Paths are relative to both the original and restored folders.

```json
{
  "schema": 1,
  "project": "study-a",
  "files": [
    {"id": "fig", "role": "artifact", "path": "figure.svg"},
    {"id": "script", "role": "code", "path": "analysis.py"},
    {"id": "runtime", "role": "environment", "path": "environment.txt"},
    {"id": "observations", "role": "input", "path": "data/values.csv"},
    {"id": "lineage", "role": "provenance", "path": "lineage.txt"},
    {"id": "earlier", "role": "history", "path": "archive/figure-v1.svg"}
  ],
  "external": ["lab-compute"]
}
```

3. Capture and verify from your terminal. Pick a new output file so shell redirection cannot overwrite an existing baseline.

```sh
python restore_check.py capture plan.json original/ > baseline.json
python restore_check.py verify baseline.json restored/
```

Capture fails if a declared file cannot be read safely. During verification, any missing, changed or unreadable selected file holds; every declared external dependency holds because this tool does not connect to it. An empty external list means **you declared none**, not that the tool discovered none. Exit codes are 0 (capture succeeded, or selected files match), 2 (hold), and 1 (invalid input, inaccessible root or capture failure). Baselines hold file paths and hashes and are not automatically safe to share. Verification omits file paths and hashes by default; choose non-sensitive labels even in the report.

## Why this matters for Claude Science

The [official migration FAQ](https://claude.com/docs/claude-science/migration-faq) describes artifact ZIPs, separate chat exports and older-version downloads. A chat JSON does not include files; the project artifact ZIP contains the newest file versions rather than the full history. Remote compute and some settings need separate attention. Use the official process for migration. This project has no Claude-specific parser and does not access hidden app directories, guess a vendor export format or upload any data.

## Compared with alternatives

[BagIt](https://www.rfc-editor.org/rfc/rfc8493) and [bagit-python](https://github.com/LibraryOfCongress/bagit-python) provide established whole-package integrity checking. Use BagIt if you need a standard archive format. Here the policy is narrower: a chart-only selection is rejected at baseline capture, even if its bytes are unchanged, because code, environment, input and provenance roles must also be represented. A declared external dependency still holds even when every file matches. This is not a benchmark or a replacement for BagIt or workflow replay.

The checker ignores undeclared files, requires portable ASCII relative paths, refuses symlinks, reparse points and hard-linked files at the selected paths, and is not an isolation mechanism for adversarial or concurrently mutating folders. It does not certify scientific reproducibility, completeness beyond the plan, security or authenticity. Keep the baseline in a trusted separate location. Approve and execute any actual rerun separately.

MIT · walker512
