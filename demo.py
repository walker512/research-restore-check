#!/usr/bin/env python3
"""Run a small, fictional restore demonstration via the public API."""
import json
import shutil
from pathlib import Path
from tempfile import TemporaryDirectory

from restore_check import capture, verify


def main():
    files = {
        "figure.svg": ("artifact", '<svg xmlns="http://www.w3.org/2000/svg" width="90" height="40"><text x="5" y="23">mean = 4</text></svg>\n'),
        "analysis.py": ("code", "from statistics import mean\nprint(mean([2, 4, 6]))\n"),
        "environment.txt": ("environment", "Python 3, standard library only\n"),
        "values.csv": ("input", "value\n2\n4\n6\n"),
        "lineage.txt": ("provenance", "Synthetic sample mean from values.csv.\n"),
        "figure-v1.txt": ("history", "Earlier draft figure.\n"),
    }
    plan = {
        "schema": 1, "project": "demo-mean", "external": [],
        "files": [{"id": name, "role": role, "path": name} for name, (role, _) in files.items()],
    }
    with TemporaryDirectory(prefix="restore-demo-") as tmp:
        source, restored = (Path(tmp) / name for name in ("source", "restored"))
        source.mkdir()
        for name, (_, data) in files.items():
            (source / name).write_bytes(data.encode("utf-8"))
        baseline = capture(plan, source)
        shutil.copytree(source, restored)
        (restored / "figure-v1.txt").unlink()
        (restored / "environment.txt").write_text("Interpreter not recorded.\n", encoding="utf-8")
        print(json.dumps({"damaged": verify(baseline, restored), "intact": verify(baseline, source)}, indent=2))


if __name__ == "__main__":
    main()
