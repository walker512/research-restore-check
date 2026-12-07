#!/usr/bin/env python3
"""Audit an explicit set of evidence files without running research code."""
import argparse
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path

LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
DIGEST = re.compile(r"[0-9a-f]{64}\Z")
ROLES = {"artifact", "code", "environment", "input", "provenance", "history"}
CORE = {"artifact", "code", "environment", "input", "provenance"}
SEGMENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,89}\Z")
DEVICE = re.compile(r"(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])", re.I)
MAX_JSON = 1024 * 1024
MAX_FILES = 1000


def fail(message):
    raise ValueError(message)


def exact(obj, fields):
    if not isinstance(obj, dict) or set(obj) != set(fields):
        fail("Unexpected or missing JSON fields.")


def label(value):
    if not isinstance(value, str) or not LABEL.fullmatch(value):
        fail("Labels must be short ASCII identifiers.")
    return value


def relative(value):
    if not isinstance(value, str) or len(value) > 320:
        fail("Invalid relative path.")
    segments = value.split("/")
    if not all(SEGMENT.fullmatch(part) and not part.endswith(".") and
               not DEVICE.fullmatch(part.split(".")[0]) for part in segments):
        fail("Use portable relative paths with no hidden segments or device names.")
    return segments


def deduplicate(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            fail("Duplicate JSON key.")
        obj[key] = value
    return obj


def load(path):
    with Path(path).open("rb") as stream:
        raw = stream.read(MAX_JSON + 1)
    if len(raw) > MAX_JSON:
        fail("JSON input is larger than 1 MiB.")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=deduplicate)


def scope(manifest):
    if not isinstance(manifest, dict):
        fail("Expected a JSON object.")
    if type(manifest.get("schema")) is not int or manifest["schema"] != 1:
        fail("Expected schema version 1.")
    project = label(manifest.get("project"))
    seq = manifest.get("files")
    if not isinstance(seq, list) or not 1 <= len(seq) <= MAX_FILES:
        fail("Declare between 1 and 1000 files.")
    ids, paths = set(), set()
    for row in seq:
        if not isinstance(row, dict):
            fail("File entries must be objects.")
        i = label(row.get("id")).lower()
        relative(row.get("path"))
        p = row["path"].lower()
        if i in ids or p in paths:
            fail("Duplicate file ID or case-insensitive path.")
        ids.add(i)
        paths.add(p)
        if not isinstance(row.get("role"), str) or row["role"] not in ROLES:
            fail("Unrecognized evidence role.")
    if CORE - {row["role"] for row in seq}:
        fail("Declare an artifact, code, environment, input and provenance file.")
    deps = manifest.get("external")
    if not isinstance(deps, list) or len(deps) > 100:
        fail("External IDs must be a list of at most 100 identifiers.")
    if len({label(dep).lower() for dep in deps}) != len(deps):
        fail("Duplicate external ID.")
    return project, seq, sorted(deps)


def directory(root):
    root = Path(root)
    if root.is_symlink() or not root.is_dir():
        fail("Use an existing, non-symlink root directory.")
    return root.resolve(strict=True)


def fingerprint(root, name):
    parts = relative(name)
    path = root
    for n, part in enumerate(parts):
        path = path / part
        meta = path.lstat()
        if stat.S_ISLNK(meta.st_mode) or (
            getattr(meta, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 1024)
        ):
            fail("Symlink or reparse point in selected path.")
        if n < len(parts) - 1 and not stat.S_ISDIR(meta.st_mode):
            fail("Parent is not a directory.")
    if not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1:
        fail("Selected path is not a regular, single-link file.")
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        opened = stream.fileno()
        before = os.fstat(opened)
        if before != meta:
            # atime can differ; identity, size, and write times are what matter.
            if signature(before) != signature(meta):
                fail("File changed before reading.")
        count = 0
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
            count += len(chunk)
        if signature(os.fstat(opened)) != signature(before) or count != before.st_size:
            fail("File changed while reading.")
    return {"bytes": count, "sha256": digest.hexdigest()}


def signature(meta):
    return (meta.st_dev, meta.st_ino, meta.st_size, meta.st_mtime_ns, meta.st_ctime_ns)


def capture(plan, root):
    exact(plan, ["schema", "project", "files", "external"])
    project, entries, external = scope(plan)
    root = directory(root)
    records = []
    for row in sorted(entries, key=lambda row: row["id"]):
        exact(row, ["id", "role", "path"])
        try:
            observed = fingerprint(root, row["path"])
        except (OSError, ValueError):
            fail("Could not safely read baseline file: " + row["id"])
        records.append({**row, **observed})
    return {"schema": 1, "project": project, "files": records, "external": external}


def verify(baseline, root, include_paths=False):
    exact(baseline, ["schema", "project", "files", "external"])
    project, entries, external = scope(baseline)
    root = directory(root)
    statuses = []
    for row in sorted(entries, key=lambda row: row["id"]):
        exact(row, ["id", "role", "path", "bytes", "sha256"])
        byte_count = row["bytes"]
        if type(byte_count) is not int or byte_count < 0 or not isinstance(row["sha256"], str) or not DIGEST.fullmatch(row["sha256"]):
            fail("Invalid baseline fingerprint.")
        status = "MATCH"
        try:
            found = fingerprint(root, row["path"])
            if found != {"bytes": byte_count, "sha256": row["sha256"]}:
                status = "CHANGED"
        except FileNotFoundError:
            status = "MISSING"
        except (OSError, ValueError):
            status = "UNREADABLE_OR_UNSAFE"
        item = {"id": row["id"], "role": row["role"], "status": status}
        if include_paths:
            item["path"] = row["path"]
        statuses.append(item)
    return {
        "schema": 1, "project": project,
        "decision": "HOLD" if external or any(row["status"] != "MATCH" for row in statuses) else "FILES_MATCH",
        "scope": "declared-files-only", "replay": "NOT_RUN",
        "files": statuses, "external_not_verified": external,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("capture", "verify"):
        command = commands.add_parser(name)
        command.add_argument("manifest", type=Path, help="plan for capture; baseline for verify")
        command.add_argument("root", type=Path, help="explicit evidence directory")
        if name == "verify":
            command.add_argument("--include-paths", action="store_true")
    opts = parser.parse_args()
    try:
        manifest = load(opts.manifest)
        if opts.command == "capture":
            output = capture(manifest, opts.root)
        else:
            output = verify(manifest, opts.root, opts.include_paths)
        print(json.dumps(output, sort_keys=True, indent=2, ensure_ascii=True))
        return 2 if output.get("decision") == "HOLD" else 0
    except (ValueError, OSError, RecursionError) as error:
        if isinstance(error, OSError):
            error = "Could not read the manifest or root."
        print(f"Error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
