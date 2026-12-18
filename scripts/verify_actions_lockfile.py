#!/usr/bin/env python3
"""
Verify that every `uses:` reference in one or more local workflow/action
YAML files is pinned to a full commit SHA that matches an
`actions-lock.json` entry (as produced by `generate_actions_lockfile.py`).

This is the enforcement half of the "lockfile mandatory" policy: it is
meant to run as a CI step so a workflow that references an action not in
the lockfile, or pinned to a different SHA than the lockfile records,
fails the build. It makes NO network calls -- it only reads local files,
so it is safe to run inside a repo's own CI job without `gh` credentials.

A `uses:` value falls outside this check's scope (and is silently
skipped, not flagged) when it's a relative/self-repo path (`./...`,
`$/...`) or a direct `docker://...` reference -- neither has a lockfile
identity (see generate_actions_lockfile.py's docstring and
scan_sha_pinning.py's SKILL.md for why Docker refs are never pinned here).

Exit code: 0 if every in-scope `uses:` reference matches the lockfile,
1 otherwise (with each violation printed to stderr).

Usage:
    python -I verify_actions_lockfile.py --lockfile actions-lock.json \\
        --path .github/workflows/*.yml [--path more/*.yml ...]

Regression tests: tests/test_verify_actions_lockfile.py (stdlib unittest,
no network access -- this script makes none itself).
"""

import argparse
import glob
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import scan_sha_pinning as spin  # noqa: E402


def load_lockfile(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def build_lookup(lockfile):
    """Build a lookup keyed by (dependency_type, action_or_workflow_path)
    -- NOT by (dependency_type, normalized_uses) -- because a workflow
    file that is actually pinned (the whole point of this check) shows a
    SHA in its `uses:` line, while the lockfile's own identity key is the
    ORIGINAL tag/branch the pin was resolved from (e.g. "owner/repo@v4").
    Matching on the literal in-file ref would never succeed for a
    correctly-pinned reference.

    Returns a dict with:
      valid_pins: set of (dependency_type, action_or_workflow_path, pinned_sha)
                  -- exact pins the lockfile accepts.
      by_path: dict (dependency_type, action_or_workflow_path) -> sorted list
               of pinned_sha values on record for that path (lets a mismatch
               be reported as "wrong SHA" instead of "no entry at all").
      unresolved_paths: set of (dependency_type, action_or_workflow_path)
                        for which the lockfile has an entry but could not
                        resolve a pin -- reported distinctly so it's never
                        confused with "no entry in the lockfile"."""
    valid_pins = set()
    by_path = {}
    unresolved_paths = set()
    for entry in lockfile["actions"].values():
        key_path = (entry["dependency_type"], entry["action_or_workflow_path"])
        pinned_sha = entry.get("pinned_sha")
        if pinned_sha:
            valid_pins.add((entry["dependency_type"], entry["action_or_workflow_path"], pinned_sha))
            by_path.setdefault(key_path, []).append(pinned_sha)
        else:
            unresolved_paths.add(key_path)
    for key_path in by_path:
        by_path[key_path].sort()
    return {"valid_pins": valid_pins, "by_path": by_path, "unresolved_paths": unresolved_paths}


def verify_text(file_label, file_text, lookup):
    """Returns a list of violation dicts: {file, line, reason}."""
    entries, err = spin.extract_uses_entries(file_text)
    if err:
        return [{"file": file_label, "line": None, "reason": f"YAML parse error: {err}"}]

    violations = []
    for item in entries:
        uses_value = item["uses_value"]
        is_job_level = item["is_job_level"]

        if uses_value.startswith("./") or uses_value.startswith("$/"):
            continue
        if uses_value.startswith("docker://"):
            continue

        classification = spin.classify_uses(uses_value, is_job_level, pin_reusable_workflows=True)
        category = classification["category"]
        if category not in spin._CATALOG_CATEGORY_TO_DEP_TYPE:
            violations.append({
                "file": file_label, "line": item["line_no"],
                "reason": f"{uses_value!r} could not be classified ({category}) -- not lockfile-checkable",
            })
            continue

        dep_type = spin._CATALOG_CATEGORY_TO_DEP_TYPE[category]
        owner, repo, ref = spin.split_action_ref(uses_value)
        if owner is None:
            violations.append({
                "file": file_label, "line": item["line_no"],
                "reason": f"{uses_value!r} could not be parsed as owner/repo[/subpath]@ref",
            })
            continue

        if not spin.FULL_SHA_RE.match(ref or ""):
            violations.append({
                "file": file_label, "line": item["line_no"],
                "reason": f"{uses_value!r} is not pinned to a full 40-character commit SHA",
            })
            continue

        normalized = spin.normalize_github_uses(uses_value)
        action_or_workflow_path = normalized.rsplit("@", 1)[0]
        key_path = (dep_type, action_or_workflow_path)

        if (dep_type, action_or_workflow_path, ref) in lookup["valid_pins"]:
            continue
        if key_path in lookup["by_path"]:
            violations.append({
                "file": file_label, "line": item["line_no"],
                "reason": (f"{uses_value!r} SHA does not match any lockfile pin for "
                           f"{action_or_workflow_path} (lockfile has: {lookup['by_path'][key_path]})"),
            })
        elif key_path in lookup["unresolved_paths"]:
            violations.append({
                "file": file_label, "line": item["line_no"],
                "reason": f"{uses_value!r} is recorded as unresolved in the lockfile -- needs manual pinning",
            })
        else:
            violations.append({
                "file": file_label, "line": item["line_no"],
                "reason": f"{uses_value!r} has no entry in the lockfile",
            })

    return violations


def verify_path(path, lookup):
    text = Path(path).read_text(encoding="utf-8")
    return verify_text(path, text, lookup)


def expand_paths(path_args):
    paths = []
    for p in path_args:
        matched = sorted(glob.glob(p, recursive=True))
        paths.extend(matched if matched else [p])
    return paths


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--lockfile", required=True)
    ap.add_argument("--path", action="append", required=True, dest="paths",
                     help="Workflow/action YAML file or glob (repeatable)")
    args = ap.parse_args()

    lockfile = load_lockfile(args.lockfile)
    lookup = build_lookup(lockfile)

    paths = expand_paths(args.paths)
    if not paths:
        print("No files matched --path", file=sys.stderr)
        sys.exit(1)

    all_violations = []
    for p in paths:
        all_violations.extend(verify_path(p, lookup))

    if all_violations:
        print(f"FAIL: {len(all_violations)} lockfile violation(s) across {len(paths)} file(s):", file=sys.stderr)
        for v in all_violations:
            line = v["line"] if v["line"] is not None else "?"
            print(f"  {v['file']}:{line}: {v['reason']}", file=sys.stderr)
        sys.exit(1)

    print(f"OK: every in-scope uses: reference in {len(paths)} file(s) matches the lockfile.")
    sys.exit(0)


if __name__ == "__main__":
    main()
