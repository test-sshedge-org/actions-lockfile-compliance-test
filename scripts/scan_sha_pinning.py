#!/usr/bin/env python3
"""
Scan a GitHub organization for `uses:` references in GitHub Actions
workflows and composite actions that would fail under the
"Require actions to be pinned to a full-length commit SHA" org policy.

Read-only. Makes no write calls. Uses the `gh` CLI (must already be
authenticated) for all GitHub API access.

By current design, each selected repository's contents are evaluated from
its current DEFAULT BRANCH only. Non-default branches, pull-request head
refs, tags, and historical commits are not inspected. The generated
summary reports this explicitly via `scan_scope` ("default_branch_only"),
`branches_scanned` (repo name -> default branch actually scanned), and
each row's `scanned_ref`. `scan_complete` reflects completeness of that
default-branch scope only -- it is not a claim that every ref across the
org is compliant.

Classification is based on empirically-validated policy behavior:
  - Step-level `uses:` (inside jobs.<id>.steps[]) IS subject to the policy.
  - Job-level `uses:` (jobs.<id>.uses, i.e. a reusable workflow call) is
    NOT subject to the policy, regardless of ref type (tag/branch/SHA).
  - Relative-path refs (./... or $/...) are always exempt (no ref to pin).
  - Docker container actions (docker://image:tag or docker://image@sha256:
    <64-hex>) are UNRESOLVED: live testing showed both a mutable tag and a
    verified, pullable digest produce startup_failure under the enabled
    policy, so neither form is reported as proven compliant. Both require
    manual investigation.
  - A standard action ref is compliant only if the part after the last
    unescaped '@' is a full 40-character hex commit SHA.
  - Org/action allowlist membership is irrelevant to whether pinning is
    required -- it is a separate, independent gate.

Each row carries both a legacy boolean (`sha_pinning_required`: Yes/No) and
an explicit `policy_status` (compliant / noncompliant / exempt / unresolved).
For `policy_status == "unresolved"` (currently: direct `docker://`
references and unparseable `uses:` values), `sha_pinning_required` is set to
"Yes" only so the row keeps surfacing in reports under the legacy schema --
this does NOT mean the scanner has conclusively established that SHA
pinning is the cause of any failure for that row. Consumers that care about
the distinction should read `policy_status`, not `sha_pinning_required`.

`policy_status` evaluates the SHA-pinning requirement ONLY. It does not
evaluate the org's action allowlist (a separate, independent gate -- see
above) and `policy_status == "compliant"` is not a guarantee that the
workflow will be permitted to run under all of an org's Actions policies.
This scanner does not fetch or evaluate the allowlist.

The summary also reports scan COMPLETENESS, separate from policy findings:
`repos_scanned` (legacy, kept for backward compatibility) and
`repos_selected` both count repos chosen for scanning after filtering;
`repos_successfully_scanned` counts only repos scanned with no
coverage-affecting problem (tree fetch failure, truncated tree, default
branch lookup failure, file fetch failure, or YAML parse failure).
`scan_complete` is True only when there are zero such problems across the
whole run. All coverage-affecting problems are also written as structured
records to `sha_pinning_scan_errors.json`; a repo with no candidate
workflow/action files is NOT an error and still counts as successfully
scanned.

For a `noncompliant` row whose mutable ref (tag/branch/short SHA) resolves
successfully, each row also carries `resolved_sha` (the resolved full
commit SHA -- same value as the legacy `suggested_value`, kept for
backward compatibility), `suggested_uses` (the complete replacement
`uses:` value, preserving the full owner/repo/subpath prefix before the
'@'), and `resolved_at_utc` (an ISO-8601 UTC timestamp generated locally at
resolution time, no extra API call). All three are empty for refs that
were never resolved (already-compliant, exempt, Docker, unparseable) and
for resolution attempts that failed. A resolved SHA is a point-in-time
result -- a tag/branch may move after the scan -- so the mapping should be
re-verified before any actual edit, and `suggested_uses` is a SHA-pinning
suggestion only; it does not guarantee the org's action allowlist (or any
other Actions policy) will permit the result.

Beyond the occurrence-level report, this script also writes a
deduplicated DEPENDENCY CATALOG (`sha_pinning_dependency_catalog.csv/json`)
of unique external `owner/repo[/subpath]@ref` dependencies -- step-level
actions and job-level reusable-workflow calls only (local/self-repo paths,
Docker references, and unparseable values stay occurrence-only).
Deduplication key is (dependency_type, `normalized_uses`) --
`normalized_uses` (via normalize_github_uses()) lowercases ONLY the
owner/repo identity portion of the value (GitHub's repo identity is
case-insensitive), never the subpath/workflow-filename/ref, so
"AudioReach/repo@v1" and "Audioreach/repo@v1" collapse into one catalog
entry while different refs or subpaths are never merged. The original
occurrence-level `current_ref` is NEVER rewritten; each catalog entry
preserves every original casing variant in `observed_uses_variants` and
tags each occurrence with its own `original_uses`. Each entry also
carries a stable `dependency_id` (a SHA-256-derived hash of
(dependency_type, normalized_uses), via compute_dependency_id()) --
deterministic across scans/process runs and unaffected by occurrence
metadata, resolved SHA, or policy_status, so it can serve as a join key
for a later test-org evidence phase without fuzzy matching. NOTE:
dependency_id's identity input changed from the literal current_uses to
normalized_uses in this version -- IDs from older scans must not be
joined against evidence collected under this or later versions. This
catalog is inventory only, to seed a later, separate test-org validation
phase; every entry's `test_validation_status` starts at "not_tested" --
no execution evidence is implied.

Repository VISIBILITY is scoped via `--visibility` (public/private/
internal/all); default is "public" -- private and internal repos are
excluded unless explicitly requested. Visibility is read from GitHub's
own repository metadata (never inferred from the repo name), and the
filter is applied before `--max-repos`, so the cap selects from the
already-visibility-filtered set. `--repo NAME` also checks that repo's
actual visibility against `--visibility` and refuses to scan it silently
on a mismatch. Each occurrence row carries `repo_visibility`, and the
summary reports `repository_visibility_scope` and
`selected_repo_visibility_counts`. Excluding a repo by visibility is not a
scan error -- it does not affect `scan_complete`, which applies only to
the explicitly selected scope.

Pass `--jira-comments` to additionally write `sha_pinning_jira_comments.json`
-- an ordered list of ready-to-post Jira comment bodies (Markdown, matching
the format: "Repo: <link>" / "File: <path> Lines: <line links>"), split by
category (no-findings repos; findings repos with file/line links; a note
that job-level reusable-workflow calls need no change; a separate block for
unresolved/Docker references; and a closing "summary_table" comment for
this one org -- see below) and chunked to stay under a configurable
character budget per comment (`--jira-comment-max-chars`, default 15000 --
this Jira Data Center instance's actual hard limit is 16384 characters per
comment body; 15000 leaves a safety margin since header/link lengths vary).
Filenames and URLs are rendered with backtick-code-span text and `%5F`-
encoded underscores in link targets, because Jira's Markdown renderer
otherwise corrupts underscores it mistakes for italic-emphasis markers --
this double-encoding was empirically verified to survive Jira's renderer
and still resolve correctly as a GitHub URL. Jira's renderer separately
treats a `+like this+` run as underline markup and silently drops the `+`
characters -- comment text generated by this script never relies on `+`
for anything other than literal addition inside a sentence, and any
future edit must preserve that. This script never calls the Jira API
itself -- it only writes local comment text for a human or agent to
review and post.

Every `--jira-comments` run also appends one "summary_table" category
comment: a one-row table (repos scanned, repos needing changes + ref
count, repos confirmed clean, repos excluded for incomplete coverage
[named], Docker/unresolved ref count) for this org, meant to be posted
LAST, after that org's own no-findings/findings/unresolved comments.

For a MULTI-ORG rollout (scanning several orgs and reporting them
together), run this script once per org as usual, then run it again with
`--aggregate-org-summaries DIR1 DIR2 ...` (one output directory per
already-scanned org) instead of `--org`/`--repo`/the scan itself, to
produce ONE combined summary-table comment covering every org (same
columns as the single-org table, plus a closing Totals row). This final
combined comment should be posted last, after every org's own comments.
`--aggregate-org-summaries` never re-scans GitHub -- it only reads each
directory's existing `sha_pinning_scan_summary.json` / `sha_pinning_scan.json`.

Usage:
    python scan_sha_pinning.py --org test-sshedge-org [--repo NAME] \\
        [--output-dir DIR] [--max-repos N] [--include-forks] [--include-archived] \\
        [--visibility public|private|internal|all] [--jira-comments] \\
        [--jira-comment-max-chars N]

    python scan_sha_pinning.py --aggregate-org-summaries DIR1 DIR2 ... \\
        [--output-dir DIR] [--jira-comment-max-chars N]

Regression tests: tests/test_scan_sha_pinning.py (stdlib unittest, no
network access) covers every pure/local-logic function in this file. Run
it after any change here, before trusting the change against a real scan:
    python -I tests/test_scan_sha_pinning.py
See SKILL.md's "Regression test suite" section for what it covers and
when it's NOT sufficient (anything depending on live Jira/GitHub behavior
still needs a real re-verification).
"""

import argparse
import csv
import hashlib
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import yaml

FULL_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
DOCKER_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")

# Cache resolved commit SHAs across the whole run:
# (owner, repo, ref) -> (sha, resolved_at_utc) or (None, None)
_sha_cache = {}


def gh_api(path, jq=None, paginate=False):
    """Run `gh api <path>` and return parsed JSON (or raw text if jq given)."""
    cmd = ["gh", "api", path]
    if paginate:
        cmd.append("--paginate")
    if jq:
        cmd += ["--jq", jq]
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        return None, result.stderr.strip()
    return result.stdout, None


def list_org_repos(org, include_forks, include_archived, max_repos, visibility):
    """List org repos, filtered by fork/archived status and repository
    `visibility` metadata as reported by GitHub (never inferred from the
    repo name). visibility is one of "public", "private", "internal", or
    "all" (no visibility filtering). Visibility filtering is applied in
    the same pass as the fork/archived filters, BEFORE the max_repos cap,
    so --max-repos selects from the eligible (post-visibility-filter) set
    rather than truncating first and filtering second."""
    out, err = gh_api(f"orgs/{org}/repos", jq=".[] | {name, fork, archived, default_branch, visibility}",
                       paginate=True)
    if out is None:
        print(f"ERROR listing repos for org {org}: {err}", file=sys.stderr)
        return []
    repos = []
    for line in out.strip().splitlines():
        if not line.strip():
            continue
        r = json.loads(line)
        if r.get("fork") and not include_forks:
            continue
        if r.get("archived") and not include_archived:
            continue
        if visibility != "all" and r.get("visibility") != visibility:
            continue
        repos.append(r)
        if max_repos and len(repos) >= max_repos:
            break
    return repos


def get_default_branch(org, repo):
    out, err = gh_api(f"repos/{org}/{repo}", jq=".default_branch")
    if out is None:
        return None
    return out.strip()


def get_repo_metadata(org, repo):
    """Fetch the single-repo metadata needed for --repo mode: default
    branch and visibility (reported by GitHub, never inferred from the
    repo name). Returns a dict ({"default_branch": ..., "visibility": ...})
    or None if the repo lookup failed."""
    out, err = gh_api(f"repos/{org}/{repo}", jq="{default_branch, visibility}")
    if out is None:
        return None
    try:
        return json.loads(out)
    except json.JSONDecodeError:
        return None


def resolve_explicit_repos(org, repo_names, visibility):
    """Resolve and validate an explicit list of --repo names (order
    preserved, duplicates collapsed to first occurrence). For each name,
    this is the same validation a single --repo name has always gone
    through: fetch metadata via get_repo_metadata(), require a
    default_branch, and (unless visibility == "all") require its actual
    visibility to match the requested scope.

    Returns (repos, failed):
      repos:  list of {"name", "default_branch", "visibility"} dicts --
              same shape list_org_repos() returns, so the scan loop needs
              no branching by source.
      failed: list of {"repo": name, "reason": str} dicts, one per name
              that could not be resolved or whose visibility didn't match.

    Never prints, never raises, never exits -- the caller decides whether
    to warn/record/abort."""
    repos = []
    failed = []
    for name in dict.fromkeys(repo_names):
        meta = get_repo_metadata(org, name)
        if not meta or not meta.get("default_branch"):
            failed.append({"repo": name, "reason": f"could not resolve metadata for {org}/{name}"})
            continue
        actual_visibility = meta.get("visibility")
        if visibility != "all" and actual_visibility != visibility:
            failed.append({"repo": name, "reason": (
                f"{org}/{name} has visibility '{actual_visibility}', which does not match the "
                f"requested --visibility '{visibility}'. Pass --visibility {actual_visibility} "
                f"(or --visibility all) to scan it explicitly.")})
            continue
        repos.append({"name": name, "default_branch": meta["default_branch"], "visibility": actual_visibility})
    return repos, failed


def list_candidate_files(org, repo, branch):
    """Return (paths, err, truncated). paths covers files under
    .github/workflows/ (*.yml,*.yaml) plus any action.yml / action.yaml
    anywhere in the repo tree. truncated is True if the recursive Git tree
    response itself reported truncation (best-effort results only)."""
    out, err = gh_api(f"repos/{org}/{repo}/git/trees/{branch}?recursive=true", jq=None)
    if out is None:
        return [], err, False
    try:
        tree = json.loads(out)
    except json.JSONDecodeError:
        return [], "bad tree response", False

    truncated = bool(tree.get("truncated"))
    if truncated:
        print(f"  WARN {org}/{repo}: tree listing truncated (very large repo); some files may be missed",
              file=sys.stderr)

    paths = []
    for entry in tree.get("tree", []):
        if entry.get("type") != "blob":
            continue
        p = entry["path"]
        if p.startswith(".github/workflows/") and (p.endswith(".yml") or p.endswith(".yaml")):
            paths.append(p)
        elif p.endswith("/action.yml") or p.endswith("/action.yaml") or p in ("action.yml", "action.yaml"):
            paths.append(p)
    return paths, None, truncated


def fetch_file_text(org, repo, path, ref):
    out, err = gh_api(f"repos/{org}/{repo}/contents/{path}?ref={ref}", jq=".content")
    if out is None:
        return None, err
    import base64
    b64 = out.strip().strip('"').replace("\\n", "")
    try:
        return base64.b64decode(b64).decode("utf-8", errors="replace"), None
    except Exception as e:
        return None, str(e)


def resolve_tag_object_to_commit(owner, repo, obj_type, obj_sha, max_depth=5):
    """Dereference a Git tag ref's initial object (type/sha, as returned by
    `git/refs/tags/{ref}`) down to the underlying commit SHA.

    A lightweight tag's object is already type "commit" -- used directly,
    no extra API call. An annotated tag's object is type "tag" (its SHA
    identifies the tag object itself, NOT a commit, even though it is also
    40 hex chars and would otherwise pass FULL_SHA_RE) -- that tag object
    must be fetched via `git/tags/{sha}` to find what it actually points
    at, which may be a commit or (rarely) another tag object.

    Follows the chain up to max_depth tag-object hops. Returns the commit
    SHA on success, or None if: the final object type is not "commit", a
    cycle is detected, or max_depth is exceeded -- never guesses."""
    seen = set()
    hops = 0
    while True:
        if obj_type == "commit":
            return obj_sha if obj_sha and FULL_SHA_RE.match(obj_sha) else None
        if obj_type != "tag" or not obj_sha:
            return None
        if obj_sha in seen:
            return None
        seen.add(obj_sha)
        hops += 1
        if hops > max_depth:
            return None
        out, _ = gh_api(f"repos/{owner}/{repo}/git/tags/{obj_sha}", jq=".object")
        if not out:
            return None
        try:
            obj = json.loads(out)
        except json.JSONDecodeError:
            return None
        if not isinstance(obj, dict):
            return None
        obj_type, obj_sha = obj.get("type"), obj.get("sha")


def resolve_sha(owner, repo, ref):
    """Resolve a tag/branch/short-SHA to its full 40-char commit SHA.
    Tries the commits endpoint first (works for tags, short/full SHAs, and
    most branches), then falls back to the branches endpoint (handles some
    branch names the commits endpoint rejects) and the tags endpoint. The
    tags fallback dereferences annotated-tag objects to their underlying
    commit via resolve_tag_object_to_commit() -- a lightweight tag's SHA is
    used directly, but an annotated tag's ref object SHA identifies the tag
    object, not a commit, and is never used as-is.

    Returns (sha, resolved_at_utc): resolved_at_utc is an ISO-8601 UTC
    timestamp (e.g. "2026-11-17T15:45:12Z") generated locally at the moment
    of a successful resolution -- no extra API call is made to obtain it.
    Both are None if resolution failed. Results (including the timestamp)
    are cached per (owner, repo, ref) for the rest of the run, so rows that
    share a cached resolution also share its resolved_at_utc."""
    key = (owner, repo, ref)
    if key in _sha_cache:
        return _sha_cache[key]

    sha = None
    out, _ = gh_api(f"repos/{owner}/{repo}/commits/{ref}", jq=".sha")
    if out:
        candidate = out.strip().strip('"')
        if FULL_SHA_RE.match(candidate):
            sha = candidate

    if sha is None:
        out, _ = gh_api(f"repos/{owner}/{repo}/branches/{ref}", jq=".commit.sha")
        if out:
            candidate = out.strip().strip('"')
            if FULL_SHA_RE.match(candidate):
                sha = candidate

    if sha is None:
        out, _ = gh_api(f"repos/{owner}/{repo}/git/refs/tags/{ref}", jq=".object")
        if out:
            try:
                obj = json.loads(out)
            except json.JSONDecodeError:
                obj = None
            if isinstance(obj, dict):
                sha = resolve_tag_object_to_commit(owner, repo, obj.get("type"), obj.get("sha"))

    resolved_at_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if sha else None
    _sha_cache[key] = (sha, resolved_at_utc)
    return sha, resolved_at_utc


def split_action_ref(uses_value):
    """Split 'owner/repo[/subpath]@ref' into (owner, repo, ref). Handles
    the case where subpaths contain no '@' (actions refs have exactly one
    '@', the last one, separating path from ref)."""
    if "@" not in uses_value:
        return None, None, None
    path_part, ref = uses_value.rsplit("@", 1)
    segments = path_part.split("/")
    if len(segments) < 2:
        return None, None, ref
    owner, repo = segments[0], segments[1]
    return owner, repo, ref


def classify_uses(uses_value, is_job_level, *, pin_reusable_workflows=False):
    """
    Returns dict: {
      category, requires_pinning (bool), compliant (bool), policy_status (str),
      suggested_value (str or None), resolved_sha (str or None),
      suggested_uses (str or None), resolved_at_utc (str or None),
      pin_suggested (bool), notes (str)
    }

    policy_status is one of "compliant", "noncompliant", "exempt", "unresolved".
    It is the explicit, more granular status; requires_pinning/compliant are
    kept for backward compatibility with existing report consumers (see notes
    in SKILL.md on the "unresolved" case, which cannot be represented exactly
    by those two booleans alone).

    resolved_sha / suggested_uses / resolved_at_utc are populated ONLY when a
    mutable ref (tag/branch/short SHA) was actually resolved during this
    scan: resolved_sha is the resolved full commit SHA (same value as the
    legacy suggested_value, kept for backward compatibility); suggested_uses
    is the complete replacement `uses:` value, preserving the full
    owner/repo/subpath prefix; resolved_at_utc is the ISO-8601 UTC timestamp
    of that resolution. All three are None for refs that were never put
    through ref resolution (already-compliant full SHA, exempt categories,
    Docker, unparseable) and for resolution attempts that failed.

    pin_reusable_workflows (default False) is an opt-in: when True, a
    job-level (is_job_level=True) reference on a mutable ref is ALSO
    resolved to a suggested full SHA, reusing the same resolve_sha() used
    for step-level actions -- purely as a convenience suggestion. This
    NEVER changes policy_status (stays "exempt") or category (stays
    "job_level_reusable_workflow") for a job-level entry: reusable-workflow
    calls remain genuinely exempt from the SHA-pinning policy regardless of
    this flag. pin_suggested is True only when this opt-in resolution
    actually produced a suggestion; it is always False for every other
    branch and for the default (flag-off) job-level case.
    """
    uses_value = uses_value.strip()

    if uses_value.startswith("./") or uses_value.startswith("$/"):
        return {
            "category": "relative_or_self_repo_path",
            "requires_pinning": False,
            "compliant": True,
            "policy_status": "exempt",
            "suggested_value": None,
            "resolved_sha": None,
            "suggested_uses": None,
            "resolved_at_utc": None,
            "pin_suggested": False,
            "notes": "Relative (./) or self-repository ($/) reference. No ref to pin; always exempt.",
        }

    if is_job_level:
        resolved_sha_val = None
        suggested_uses_val = None
        resolved_at_utc_val = None
        notes = ("Job-level uses: (reusable workflow call) is exempt from the SHA-pinning policy "
                  "regardless of ref type.")
        if pin_reusable_workflows:
            owner, repo, ref = split_action_ref(uses_value)
            if owner and repo and ref and not FULL_SHA_RE.match(ref):
                action_path = uses_value.rsplit("@", 1)[0]
                resolved, resolved_at_utc = resolve_sha(owner, repo, ref)
                if resolved:
                    resolved_sha_val = resolved
                    suggested_uses_val = f"{action_path}@{resolved}"
                    resolved_at_utc_val = resolved_at_utc
                    notes += (f" --pin-reusable-workflows requested an opt-in SHA-pinning SUGGESTION "
                              f"for this exempt reference; resolved '@{ref}' to a full commit SHA "
                              f"({resolved_at_utc}, point-in-time). This is NOT a policy requirement -- "
                              f"policy_status stays 'exempt'; suggested_uses is an optional convenience "
                              f"only.")
                else:
                    notes += (" --pin-reusable-workflows requested an opt-in suggestion, but automatic "
                              "resolution failed -- no suggestion available; does not affect policy_status.")
        return {
            "category": "job_level_reusable_workflow",
            "requires_pinning": False,
            "compliant": True,
            "policy_status": "exempt",
            "suggested_value": resolved_sha_val,
            "resolved_sha": resolved_sha_val,
            "suggested_uses": suggested_uses_val,
            "resolved_at_utc": resolved_at_utc_val,
            "pin_suggested": bool(resolved_sha_val),
            "notes": notes,
        }

    if uses_value.startswith("docker://"):
        image_ref = uses_value[len("docker://"):]
        if "@" in image_ref:
            _, digest = image_ref.rsplit("@", 1)
            if DOCKER_DIGEST_RE.match(digest):
                return {
                    "category": "docker_digest_unresolved",
                    "requires_pinning": True,
                    "compliant": False,
                    "policy_status": "unresolved",
                    "suggested_value": None,
                    "resolved_sha": None,
                    "suggested_uses": None,
                    "resolved_at_utc": None,
                    "pin_suggested": False,
                    "notes": "Docker action is pinned to a syntactically valid sha256 digest, but live "
                             "testing showed a verified, pullable digest still produced startup_failure "
                             "under the enabled policy. Do NOT report this as proven compliant -- requires "
                             "manual investigation.",
                }
            return {
                "category": "docker_invalid_digest_form",
                "requires_pinning": True,
                "compliant": False,
                "policy_status": "unresolved",
                "suggested_value": None,
                "resolved_sha": None,
                "suggested_uses": None,
                "resolved_at_utc": None,
                "pin_suggested": False,
                "notes": "Docker action has an @ suffix that is not a valid sha256 digest -- the digest "
                         "form itself does not match the scanner's expected sha256 pattern, so no policy "
                         "determination can be made. Requires manual investigation.",
            }
        return {
            "category": "docker_tag_unresolved",
            "requires_pinning": True,
            "compliant": False,
            "policy_status": "unresolved",
            "suggested_value": None,
            "resolved_sha": None,
            "suggested_uses": None,
            "resolved_at_utc": None,
            "pin_suggested": False,
            "notes": "Docker action uses a mutable tag. Live testing showed this produces startup_failure, "
                     "but switching to a digest is NOT confirmed to resolve it (a verified digest also "
                     "produced startup_failure) -- requires manual investigation, not an automatic "
                     "digest-remediation suggestion.",
        }

    owner, repo, ref = split_action_ref(uses_value)
    if ref is None:
        return {
            "category": "unparseable",
            "requires_pinning": True,
            "compliant": False,
            "policy_status": "unresolved",
            "suggested_value": None,
            "resolved_sha": None,
            "suggested_uses": None,
            "resolved_at_utc": None,
            "pin_suggested": False,
            "notes": "Could not parse a ref (no '@') from this uses: value. The scanner cannot determine "
                     "what this reference is, so it is not conclusively SHA-noncompliant -- requires "
                     "manual investigation.",
        }

    if FULL_SHA_RE.match(ref):
        return {
            "category": "compliant_full_sha",
            "requires_pinning": False,
            "compliant": True,
            "policy_status": "compliant",
            "suggested_value": None,
            "resolved_sha": None,
            "suggested_uses": None,
            "resolved_at_utc": None,
            "pin_suggested": False,
            "notes": "Already pinned to a full 40-character commit SHA. SHA-pinning compliant; other "
                     "organization Actions policies such as allowlisting are not evaluated by this scanner.",
        }

    # Tag, branch, or short SHA -- needs pinning. Try to resolve.
    action_path = uses_value.rsplit("@", 1)[0]
    resolved, resolved_at_utc = resolve_sha(owner, repo, ref) if owner and repo else (None, None)
    category = "needs_pinning_short_sha" if re.match(r"^[0-9a-f]{7,39}$", ref) else "needs_pinning_tag_or_branch"
    notes = f"Step-level action ref '@{ref}' is not a full SHA; this fails under the SHA-pinning policy."
    if resolved:
        notes += (f" Resolved via GitHub API from '{owner}/{repo}@{ref}'. This is a point-in-time "
                  f"resolution ({resolved_at_utc}) -- a tag/branch may move afterward, so verify the "
                  f"ref-to-SHA mapping again before making an actual edit. suggested_uses is a "
                  f"SHA-pinning remediation suggestion only; it does not guarantee the result will pass "
                  f"the org's action allowlist or any other Actions policy.")
    else:
        notes += " Could not resolve full SHA automatically (repo/ref lookup failed) -- resolve manually."

    return {
        "category": category,
        "requires_pinning": True,
        "compliant": False,
        "policy_status": "noncompliant",
        "suggested_value": resolved,
        "resolved_sha": resolved,
        "suggested_uses": f"{action_path}@{resolved}" if resolved else None,
        "resolved_at_utc": resolved_at_utc,
        "pin_suggested": False,
        "notes": notes,
    }


def extract_uses_entries(file_text):
    """
    Parse the workflow/action YAML and return a list of dicts, one per
    `uses:` entry found, each with: line_no, raw_line, uses_value, is_job_level.
    Uses YAML parsing to find the logical structure, then maps back to line
    numbers by re-scanning the raw text (YAML parsers don't give reliable
    line numbers for nested maps via PyYAML's SafeLoader).
    """
    try:
        data = yaml.safe_load(file_text)
    except yaml.YAMLError as e:
        return [], f"YAML parse error: {e}"

    if not isinstance(data, dict):
        return [], None

    entries = []  # (uses_value, is_job_level)

    jobs = data.get("jobs")
    if isinstance(jobs, dict):
        for job_id, job in jobs.items():
            if not isinstance(job, dict):
                continue
            if "uses" in job and isinstance(job["uses"], str):
                entries.append((job["uses"], True))
            steps = job.get("steps")
            if isinstance(steps, list):
                for step in steps:
                    if isinstance(step, dict) and isinstance(step.get("uses"), str):
                        entries.append((step["uses"], False))

    # Composite action files (action.yml) have runs.steps, not jobs.*.steps
    runs = data.get("runs")
    if isinstance(runs, dict) and runs.get("using") == "composite":
        steps = runs.get("steps")
        if isinstance(steps, list):
            for step in steps:
                if isinstance(step, dict) and isinstance(step.get("uses"), str):
                    entries.append((step["uses"], False))

    # Now map each uses_value to a line number by scanning raw text in order.
    # Build a regex that matches `uses:` lines and extract the value, walking
    # the file top-to-bottom and consuming matches in the order found. This is
    # a heuristic (duplicate identical uses: values on different lines are
    # matched in textual order), which is sufficient for reporting purposes.
    lines = file_text.splitlines()
    # Matches 'uses:' either as a plain mapping key or as the first key of a
    # YAML list item (e.g. '- uses: foo' or '  - name: x' ... handled by
    # requiring 'uses:' to start the key, optionally preceded by '- ').
    uses_line_re = re.compile(r"^\s*(?:-\s*)?uses:\s*(.+?)\s*(?:#.*)?$")
    found_lines = []
    for i, line in enumerate(lines, start=1):
        m = uses_line_re.match(line)
        if m:
            val = m.group(1).strip().strip("'").strip('"')
            found_lines.append((i, line, val))

    results = []
    used_line_idx = set()
    for uses_value, is_job_level in entries:
        match = None
        for idx, (line_no, raw_line, val) in enumerate(found_lines):
            if idx in used_line_idx:
                continue
            if val == uses_value:
                match = (line_no, raw_line)
                used_line_idx.add(idx)
                break
        if match:
            line_no, raw_line = match
        else:
            line_no, raw_line = None, None
        results.append({
            "uses_value": uses_value,
            "is_job_level": is_job_level,
            "line_no": line_no,
            "raw_line": raw_line,
        })

    return results, None


# Maps an occurrence row's `category` to the dependency catalog's
# `dependency_type`. Categories not present here are out of catalog scope
# (relative/self-repo paths, Docker references, unparseable values) and
# remain visible only in the occurrence-level scan report.
_CATALOG_CATEGORY_TO_DEP_TYPE = {
    "job_level_reusable_workflow": "job_reusable_workflow",
    "compliant_full_sha": "step_action",
    "needs_pinning_short_sha": "step_action",
    "needs_pinning_tag_or_branch": "step_action",
}


def normalize_github_uses(current_uses):
    """Normalize the GitHub repository-identity portion of a standard
    `owner/repo[/subpath]@ref` value for CATALOG IDENTITY purposes only --
    never used to rewrite occurrence-level/source values. Lowercases ONLY
    the owner and repo segments (GitHub repository identity is
    case-insensitive), leaving the subpath, workflow filename, and ref
    exactly as written -- those are not known to be case-insensitive and
    are not normalized "for convenience". If the value doesn't have the
    expected owner/repo[/...]@ref shape, it is returned unchanged (this
    should not happen in practice: callers only invoke this for values
    that already passed split_action_ref successfully)."""
    if "@" not in current_uses:
        return current_uses
    path_part, ref = current_uses.rsplit("@", 1)
    segments = path_part.split("/")
    if len(segments) < 2:
        return current_uses
    segments[0] = segments[0].lower()
    segments[1] = segments[1].lower()
    return "/".join(segments) + "@" + ref


def compute_dependency_id(dependency_type, normalized_uses):
    """Derive a stable, deterministic dependency_id from ONLY the two
    identity fields that define a dependency catalog entry: dependency_type
    and normalized_uses (the case-normalized `uses:` value -- see
    normalize_github_uses()). Nothing else (org, occurrence metadata,
    resolved SHA, policy_status, timestamps, original casing variants)
    feeds into this -- those can legitimately change between scans, but
    the identity of "this external dependency/ref" must not.

    Canonical string: "<dependency_type>|<normalized_uses>", hashed with
    SHA-256 (not Python's hash(), which is not a stable cross-run/
    cross-process identifier) over its UTF-8 bytes. Returns
    "dep_<first 16 hex chars of the digest>".

    NOTE on stability: this function's input changed from the literal
    current_uses to normalized_uses as part of Change 11 (case-insensitive
    GitHub identity normalization). dependency_id values from scans
    performed BEFORE Change 11 for any owner/repo whose production casing
    was non-canonical are different after this change -- do not join those
    older IDs against evidence collected under this or later versions."""
    canonical = f"{dependency_type}|{normalized_uses}"
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return f"dep_{digest[:16]}"


def build_dependency_catalog(all_rows):
    """Build a deduplicated catalog of unique external dependencies
    (owner/repo[/subpath]@ref) from occurrence-level scan rows.

    Deduplication key is (dependency_type, normalized_uses) --
    normalized_uses case-normalizes only the owner/repo identity portion
    (see normalize_github_uses()), so e.g. "AudioReach/repo@v1" and
    "Audioreach/repo@v1" collapse into ONE catalog entry, while different
    refs (@v3 vs @v4), different subpaths, or different casing in the
    subpath/workflow-filename/ref are always kept as separate entries --
    normalization is applied ONLY to the owner/repo segments, never
    "for convenience" elsewhere. Only step-level actions and job-level
    reusable-workflow calls are included (see _CATALOG_CATEGORY_TO_DEP_TYPE);
    local/self-repo paths, Docker references, and unparseable values are
    already excluded before normalization is ever applied to them. This is
    an inventory for a later, separate test-org validation phase, so every
    entry's test_validation_status starts at "not_tested" -- no execution
    evidence is fabricated or implied here.

    When multiple original casing variants collapse into one entry, the
    original occurrence-level `current_ref` values are NEVER rewritten --
    they remain exactly as scanned in `sha_pinning_scan.csv`/`.json`, and
    the catalog preserves each original spelling verbatim in
    `observed_uses_variants` (sorted, unique) and tags each occurrence
    record with the specific `original_uses` it came from. The catalog's
    own `current_uses` field is set to `normalized_uses` as a deterministic
    representative value (not dependent on scan/input ordering, unlike
    "first variant seen").

    If variants in one normalized group resolved to DIFFERENT commit SHAs
    during this scan, that is a genuine resolution inconsistency -- it is
    never silently resolved by picking one; resolved_sha/suggested_uses/
    resolved_at_utc are left empty for that entry and a WARN is printed,
    same treatment as an inconsistent policy_status.

    Returns a list sorted by (dependency_type, normalized_uses)."""
    groups = {}
    for r in all_rows:
        dep_type = _CATALOG_CATEGORY_TO_DEP_TYPE.get(r["category"])
        if dep_type is None:
            continue
        current_uses = r["current_ref"]
        if "@" not in current_uses:
            continue
        normalized_uses = normalize_github_uses(current_uses)
        groups.setdefault((dep_type, normalized_uses), []).append(r)

    catalog = []
    seen_ids = {}  # dependency_id -> (dep_type, normalized_uses) that produced it
    for (dep_type, normalized_uses), rows in groups.items():
        statuses = sorted(set(r["policy_status"] for r in rows))
        if len(statuses) > 1:
            print(f"  WARN dependency catalog: inconsistent policy_status for {dep_type} "
                  f"'{normalized_uses}': {statuses} -- left empty in the catalog for manual review",
                  file=sys.stderr)
            policy_status = ""
        else:
            policy_status = statuses[0]

        current_uses = normalized_uses  # deterministic representative value
        action_or_workflow_path, current_ref_name = current_uses.rsplit("@", 1)
        observed_uses_variants = sorted(set(r["current_ref"] for r in rows))

        occurrences = sorted(
            ({"org": r["org"], "repo": r["repo"], "file": r["file"], "line": r["line"],
              "scanned_ref": r["scanned_ref"], "repo_visibility": r["repo_visibility"],
              "original_uses": r["current_ref"]} for r in rows),
            key=lambda o: (o["repo"], o["file"], o["line"] if o["line"] is not None else -1),
        )

        resolved_shas = sorted(set(r["resolved_sha"] for r in rows if r["resolved_sha"]))
        if len(resolved_shas) > 1:
            print(f"  WARN dependency catalog: inconsistent resolved_sha across casing variants "
                  f"for {dep_type} '{normalized_uses}': {resolved_shas} -- left empty in the "
                  f"catalog for manual review (variants: {observed_uses_variants})",
                  file=sys.stderr)
            resolved_sha = ""
            suggested_uses = ""
            resolved_at_utc = ""
        elif resolved_shas:
            resolved_sha = resolved_shas[0]
            suggested_uses = f"{action_or_workflow_path}@{resolved_sha}"
            # Deterministic regardless of input order: earliest timestamp
            # among rows that produced this resolved_sha.
            ts_candidates = sorted(r["resolved_at_utc"] for r in rows
                                    if r["resolved_sha"] == resolved_sha and r["resolved_at_utc"])
            resolved_at_utc = ts_candidates[0] if ts_candidates else ""
        else:
            resolved_sha = ""
            suggested_uses = ""
            resolved_at_utc = ""

        dependency_id = compute_dependency_id(dep_type, normalized_uses)
        # Defensive collision check: this ID is a truncated hash, so distinct
        # identities colliding is extremely unlikely but must never be
        # silently merged -- that would corrupt the stable-ID contract this
        # field exists to provide.
        if dependency_id in seen_ids and seen_ids[dependency_id] != (dep_type, normalized_uses):
            raise RuntimeError(
                f"dependency_id collision: '{dependency_id}' was generated for both "
                f"{seen_ids[dependency_id]!r} and {(dep_type, normalized_uses)!r}. "
                "Refusing to generate a dependency catalog with a non-unique dependency_id."
            )
        seen_ids[dependency_id] = (dep_type, normalized_uses)
        pin_suggested = any(r.get("pin_suggested") for r in rows)

        catalog.append({
            "dependency_id": dependency_id,
            "dependency_type": dep_type,
            "action_or_workflow_path": action_or_workflow_path,
            "current_uses": current_uses,
            "normalized_uses": normalized_uses,
            "current_ref_name": current_ref_name,
            "policy_status": policy_status,
            "occurrence_count": len(rows),
            "affected_repos": sorted(set(r["repo"] for r in rows)),
            "affected_files": sorted(set(f"{r['repo']}/{r['file']}" for r in rows)),
            "observed_uses_variants": observed_uses_variants,
            "occurrences": occurrences,
            "resolved_sha": resolved_sha,
            "suggested_uses": suggested_uses,
            "resolved_at_utc": resolved_at_utc,
            "test_validation_status": "not_tested",
            "pin_suggested": pin_suggested,
        })

    catalog.sort(key=lambda e: (e["dependency_type"], e["normalized_uses"]))
    return catalog


def build_reusable_workflow_usage(org, all_rows, branches_scanned, incomplete_scan_repos):
    """One row per selected repo (every repo in branches_scanned or
    incomplete_scan_repos), reporting job-level reusable-workflow
    (jobs.<id>.uses) usage. Purely derived from rows this run already
    classified -- no new scan pass, no new resolve_sha calls.

    uses_reusable_workflow is a tri-state string, not a boolean:
    "yes" / "no" / "unknown". Repos whose scan coverage was incomplete
    get "unknown", NEVER "no" -- coverage wasn't proven complete there,
    so absence of a job-level finding is not proof of absence (same
    principle as this scanner's existing incomplete_scan_repos handling
    for pinning findings -- see SKILL.md's "Scan completeness" section).
    The occurrence count is always the real observed count even under
    incomplete coverage; only the human-facing verdict is gated to
    "unknown".

    Returns a list of dicts, sorted by repo name:
      {org, repo, scanned_ref, scan_coverage: "complete"|"incomplete",
       uses_reusable_workflow: "yes"|"no"|"unknown",
       job_level_reusable_workflow_count, distinct_reusable_workflow_refs
       (sorted, unique current_ref), occurrences
       ([{"file", "line", "current_ref"}, ...], sorted by file/line)}."""
    by_repo = {}
    for r in all_rows:
        if r["category"] == "job_level_reusable_workflow":
            by_repo.setdefault(r["repo"], []).append(r)

    incomplete_set = set(incomplete_scan_repos)
    all_known_repos = set(branches_scanned.keys()) | incomplete_set

    rows = []
    for repo in sorted(all_known_repos):
        job_rows = by_repo.get(repo, [])
        coverage = "incomplete" if repo in incomplete_set else "complete"
        if coverage == "incomplete":
            usage = "unknown"
        else:
            usage = "yes" if job_rows else "no"
        occurrences = sorted(
            ({"file": r["file"], "line": r["line"], "current_ref": r["current_ref"]} for r in job_rows),
            key=lambda o: (o["file"], o["line"] if o["line"] is not None else -1),
        )
        rows.append({
            "org": org,
            "repo": repo,
            "scanned_ref": branches_scanned.get(repo, ""),
            "scan_coverage": coverage,
            "uses_reusable_workflow": usage,
            "job_level_reusable_workflow_count": len(job_rows),
            "distinct_reusable_workflow_refs": sorted(set(r["current_ref"] for r in job_rows)),
            "occurrences": occurrences,
        })
    return rows


def scan_repo(org, repo_name, default_branch, repo_visibility, pin_reusable_workflows=False):
    """Returns (rows, scan_errors, truncated). scan_errors is a list of
    structured dicts ({org, repo, file, operation, error}) for coverage-
    affecting problems (tree fetch failure, tree truncation, file fetch
    failure, YAML parse failure) -- NOT for ordinary policy findings.
    truncated is True if the repo's recursive Git tree response itself was
    truncated (best-effort results only, coverage incomplete). repo_visibility
    is carried through onto each row as-is; it does not affect classification.
    pin_reusable_workflows is forwarded to classify_uses() as-is (see its
    docstring) -- off by default."""
    rows = []
    scan_errors = []
    paths, err, truncated = list_candidate_files(org, repo_name, default_branch)
    if err:
        print(f"  WARN {org}/{repo_name}: could not list tree: {err}", file=sys.stderr)
        scan_errors.append({
            "org": org, "repo": repo_name, "file": None,
            "operation": "list_tree", "error": err,
        })
        return rows, scan_errors, truncated
    if truncated:
        scan_errors.append({
            "org": org, "repo": repo_name, "file": None,
            "operation": "list_tree",
            "error": "Recursive Git tree response was truncated; some files may be missed.",
        })
    for path in paths:
        text, err = fetch_file_text(org, repo_name, path, default_branch)
        if err or text is None:
            print(f"  WARN {org}/{repo_name}/{path}: could not fetch: {err}", file=sys.stderr)
            scan_errors.append({
                "org": org, "repo": repo_name, "file": path,
                "operation": "fetch_file", "error": err,
            })
            continue
        entries, parse_err = extract_uses_entries(text)
        if parse_err:
            print(f"  WARN {org}/{repo_name}/{path}: {parse_err}", file=sys.stderr)
            scan_errors.append({
                "org": org, "repo": repo_name, "file": path,
                "operation": "parse_yaml", "error": parse_err,
            })
            continue
        for e in entries:
            classification = classify_uses(e["uses_value"], e["is_job_level"],
                                            pin_reusable_workflows=pin_reusable_workflows)
            rows.append({
                "org": org,
                "repo": repo_name,
                "file": path,
                "line": e["line_no"],
                "scanned_ref": default_branch,
                "repo_visibility": repo_visibility,
                "content": (e["raw_line"] or "").strip(),
                "current_ref": e["uses_value"],
                "sha_pinning_required": "Yes" if classification["requires_pinning"] else "No",
                "suggested_value": classification["suggested_value"] or "",
                "category": classification["category"],
                "policy_status": classification["policy_status"],
                "resolved_sha": classification["resolved_sha"] or "",
                "suggested_uses": classification["suggested_uses"] or "",
                "resolved_at_utc": classification["resolved_at_utc"] or "",
                "notes": classification["notes"],
                "pin_suggested": classification["pin_suggested"],
            })
    return rows, scan_errors, truncated


def _jira_encode_path(path):
    """Percent-encode underscores in a URL path segment. Combined with
    backtick-wrapping the human-readable filename text (see
    build_jira_comments()), this survives Jira's Markdown renderer, which
    otherwise treats `_..._` as italic-emphasis markers and corrupts both
    the displayed filename and the link target. GitHub itself decodes
    `%5F` back to `_` when resolving the URL, so the link still resolves
    correctly -- this was verified against a live GitHub blob URL."""
    return path.replace("_", "%5F")


def _jira_repo_tree_url(org, repo, branch):
    return (f"https://github.com/{_jira_encode_path(org)}/{_jira_encode_path(repo)}/"
            f"tree/{_jira_encode_path(branch)}")


def _jira_blob_line_url(org, repo, branch, file, line):
    return (f"https://github.com/{_jira_encode_path(org)}/{_jira_encode_path(repo)}/"
            f"blob/{_jira_encode_path(branch)}/{_jira_encode_path(file)}#L{line}")


def _split_into_chunks(blocks, max_chars):
    """Join a list of text blocks (each already newline-terminated) into
    as few chunks as possible without exceeding max_chars per chunk, and
    without ever splitting a single block across two chunks. A single
    block larger than max_chars becomes its own oversized chunk (reported
    as-is; callers that can produce oversized blocks should pre-split them
    into smaller pieces -- see _repo_blocks_by_file() -- before calling
    this; it is only used directly where blocks are known to be small,
    e.g. one `Repo:` line per no-findings repo)."""
    chunks = []
    current = []
    current_len = 0
    for block in blocks:
        block_len = len(block)
        if current and current_len + block_len > max_chars:
            chunks.append("".join(current).rstrip())
            current = []
            current_len = 0
        current.append(block)
        current_len += block_len
    if current:
        chunks.append("".join(current).rstrip())
    return chunks


def _repo_blocks_by_file(repos_in_order, file_lines_fn, repo_header_fn, max_chars):
    """Chunk a set of repos' content under max_chars, splitting at FILE
    boundaries within a repo (not just at repo boundaries) when a single
    repo's content alone would exceed max_chars -- this was discovered to
    be necessary in practice (a repo with ~200 noncompliant lines across
    38 files produced a single oversized block under the old repo-only
    chunking, which Jira rejected outright with "exceeds the allowed
    limit"). The repo's header line is re-emitted (with a "(continued)"
    marker) at the top of each subsequent chunk the repo spans.

    repos_in_order: list of repo names, in the order to emit them.
    file_lines_fn(repo) -> ordered list of per-file text blocks (each
      already newline-terminated, NOT including the repo header).
    repo_header_fn(repo, continued: bool) -> the `Repo: ...` header line
      (with trailing newline) for that repo, continued=True on 2nd+ chunk.
    Returns a list of chunk strings (each rstrip()'d, no further
    processing needed by the caller)."""
    chunks = []
    current = []
    current_len = 0

    def flush():
        nonlocal current, current_len
        if current:
            chunks.append("".join(current).rstrip())
            current = []
            current_len = 0

    for repo in repos_in_order:
        file_blocks = file_lines_fn(repo)
        header = repo_header_fn(repo, False)
        # Does the whole repo (header + all its file blocks) fit in a
        # fresh chunk? If the current chunk already has content and adding
        # this repo would overflow it, start a new chunk first.
        repo_total = len(header) + sum(len(b) for b in file_blocks)
        if current and current_len + repo_total > max_chars:
            flush()
        if repo_total <= max_chars or not file_blocks:
            # Small enough to never need internal splitting (or has no
            # file blocks at all, e.g. would never happen here but kept
            # defensive) -- emit as a single unit.
            current.append(header)
            current_len += len(header)
            for b in file_blocks:
                current.append(b)
                current_len += len(b)
            current.append("\n")
            current_len += 1
            continue
        # This repo alone exceeds max_chars even in a fresh chunk -- split
        # its file blocks across multiple chunks, re-emitting the repo
        # header (marked continued) at the top of each chunk after the
        # first one this repo appears in.
        continued = False
        current.append(repo_header_fn(repo, continued))
        current_len += len(current[-1])
        for b in file_blocks:
            if len(b) > max_chars:
                # A single file's own line-list is larger than the whole
                # budget (not observed in practice, but handled rather
                # than silently producing an oversized chunk): emit it
                # alone as its own chunk, oversized, rather than crashing.
                flush()
                chunks.append(b.rstrip())
                continue
            if current_len + len(b) > max_chars:
                flush()
                continued = True
                current.append(repo_header_fn(repo, continued))
                current_len += len(current[-1])
            current.append(b)
            current_len += len(b)
        current.append("\n")
        current_len += 1
    flush()
    return chunks


def build_jira_comments(org, all_rows, branches_scanned, max_chars=15000):
    """Build ready-to-post Jira comment bodies from occurrence-level scan
    rows, matching the agreed format:
        Repo: <link>
        File: <path> Lines: <line link>, <line link>, ...
    split into categories:
      - "no_findings": repo(s) with zero noncompliant rows
      - "findings": repo(s) with noncompliant rows, file/line links, plus
        a one-line note that job-level reusable-workflow calls need no
        change (not itemized individually)
      - "unresolved": occurrence rows with policy_status == "unresolved"
        (direct docker:// references and unparseable values) -- flagged
        for separate manual investigation, no remediation implied
    Each category's content is chunked to stay under `max_chars` per
    comment, splitting only at whole-repo boundaries. Returns a list of
    dicts: {"category": ..., "part": N, "parts_total": M, "body": "..."}.

    This function only builds text -- it never calls the Jira API."""
    all_repos = sorted(branches_scanned.keys())
    noncompliant = [r for r in all_rows if r["policy_status"] == "noncompliant"]
    unresolved = [r for r in all_rows if r["policy_status"] == "unresolved"]

    by_repo = {}
    for r in noncompliant:
        by_repo.setdefault(r["repo"], {}).setdefault(r["file"], []).append(r)
    affected_repos = sorted(by_repo.keys())
    no_findings_repos = [r for r in all_repos if r not in by_repo]

    comments = []

    # --- Category: no findings ---
    if no_findings_repos:
        header = (f"No SHA-pinning findings (public repos scanned, "
                  f"{len(no_findings_repos)} of {len(all_repos)}):\n\n")
        blocks = [f"Repo: {_jira_repo_tree_url(org, r, branches_scanned[r])}\n"
                  for r in no_findings_repos]
        chunks = _split_into_chunks(blocks, max_chars - len(header))
        for i, chunk in enumerate(chunks):
            body = chunk if i > 0 else header + chunk
            comments.append({"category": "no_findings", "part": i + 1,
                              "parts_total": len(chunks), "body": body})

    # --- Category: findings ---
    if affected_repos:
        header = (f"SHA-pinning findings (public repos scanned, "
                  f"{len(affected_repos)} of {len(all_repos)} affected):\n\n"
                  "Note: job-level reusable-workflow calls (`jobs.<id>.uses:`) are exempt "
                  "from this policy and need no change. Not itemized individually below.\n\n")

        def findings_file_lines(repo):
            branch = branches_scanned[repo]
            out = []
            for file in sorted(by_repo[repo]):
                file_rows = sorted(by_repo[repo][file], key=lambda r: r["line"])
                line_links = ", ".join(
                    f"[L{r['line']}]({_jira_blob_line_url(org, repo, branch, file, r['line'])})"
                    for r in file_rows
                )
                out.append(f"File: `{file}` Lines: {line_links}\n")
            return out

        def findings_repo_header(repo, continued):
            branch = branches_scanned[repo]
            suffix = " (continued)" if continued else ""
            return f"Repo: {_jira_repo_tree_url(org, repo, branch)}{suffix}\n"

        chunks = _repo_blocks_by_file(affected_repos, findings_file_lines, findings_repo_header,
                                       max_chars - len(header))
        for i, chunk in enumerate(chunks):
            body = chunk if i > 0 else header + chunk
            comments.append({"category": "findings", "part": i + 1,
                              "parts_total": len(chunks), "body": body})

    # --- Category: unresolved / Docker ---
    if unresolved:
        header = (f"Unresolved / manual-review references ({len(unresolved)} occurrence(s)) "
                  "-- not proven compliant or noncompliant by this scanner; requires separate "
                  "investigation before any remediation decision. Includes direct `docker://` "
                  "references and any `uses:` value this scanner could not parse.\n\n")
        by_repo_unresolved = {}
        for r in unresolved:
            by_repo_unresolved.setdefault(r["repo"], []).append(r)
        unresolved_repos = sorted(by_repo_unresolved)

        def unresolved_file_lines(repo):
            branch = branches_scanned.get(repo, "")
            out = []
            for r in sorted(by_repo_unresolved[repo], key=lambda r: (r["file"], r["line"] or -1)):
                line_link = (f"[L{r['line']}]({_jira_blob_line_url(org, repo, branch, r['file'], r['line'])})"
                             if branch and r["line"] else f"L{r['line']}")
                out.append(f"File: `{r['file']}` Line: {line_link} -- `{r['current_ref']}` ({r['category']})\n")
            return out

        def unresolved_repo_header(repo, continued):
            branch = branches_scanned.get(repo, "")
            suffix = " (continued)" if continued else ""
            if branch:
                return f"Repo: {_jira_repo_tree_url(org, repo, branch)}{suffix}\n"
            return f"Repo: `{org}/{repo}` (branch unresolved){suffix}\n"

        chunks = _repo_blocks_by_file(unresolved_repos, unresolved_file_lines, unresolved_repo_header,
                                       max_chars - len(header))
        for i, chunk in enumerate(chunks):
            body = chunk if i > 0 else header + chunk
            comments.append({"category": "unresolved", "part": i + 1,
                              "parts_total": len(chunks), "body": body})

    return comments


def compute_org_table_row(org, summary, all_rows):
    """Compute one row's worth of data for the Jira org-wise summary table
    (see build_jira_summary_table()), using exactly the repo-bucketing
    rules established for the QSWCCT-25770 multi-org rollout:
      - "excluded" -- repo is in summary["incomplete_scan_repos"] (tree
        truncated, default-branch lookup failed, a file fetch/parse
        failed). Coverage is NOT proven complete for these, so they are
        never counted as "clean" even with zero noncompliant rows, and
        never counted as "needing changes" even if a noncompliant row
        happened to be found before the error -- they need manual
        follow-up, not an automated verdict either way.
      - "needing changes" -- repo has >=1 policy_status: noncompliant row
        AND is not excluded.
      - "clean" -- every other selected repo (zero noncompliant rows, not
        excluded, and not unresolved-only).
    `org` and `summary`/`all_rows` must come from the same scan run (that
    org's own sha_pinning_scan_summary.json / sha_pinning_scan.json)."""
    all_known_repos = set(summary["branches_scanned"].keys()) | set(summary.get("incomplete_scan_repos", []))
    incomplete_repos = sorted(summary.get("incomplete_scan_repos", []))
    noncompliant_repos = sorted(set(r["repo"] for r in all_rows if r["policy_status"] == "noncompliant"))
    unresolved_rows = [r for r in all_rows if r["policy_status"] == "unresolved"]
    unresolved_repos = sorted(set(r["repo"] for r in unresolved_rows))

    clean_repos = sorted(all_known_repos - set(noncompliant_repos) - set(incomplete_repos) - set(unresolved_repos))
    needs_changes = sorted(set(noncompliant_repos) - set(incomplete_repos))
    noncompliant_ref_count = sum(1 for r in all_rows if r["policy_status"] == "noncompliant")

    repos_selected = summary.get("repos_selected", len(all_known_repos))
    if len(clean_repos) + len(needs_changes) + len(incomplete_repos) != repos_selected:
        print(f"WARN compute_org_table_row({org}): clean({len(clean_repos)}) + "
              f"needs_changes({len(needs_changes)}) + excluded({len(incomplete_repos)}) != "
              f"repos_selected({repos_selected}) -- counts below may not fully reconcile; "
              f"check that org's sha_pinning_scan_errors.json.", file=sys.stderr)

    return {
        "org": org,
        "repos_selected": repos_selected,
        "repos_needing_changes": len(needs_changes),
        "noncompliant_ref_count": noncompliant_ref_count,
        "repos_clean": len(clean_repos),
        "repos_excluded": len(incomplete_repos),
        "excluded_repo_names": incomplete_repos,
        "unresolved_ref_count": len(unresolved_rows),
        "unresolved_repo_count": len(unresolved_repos),
    }


def build_jira_summary_table(org_rows, max_chars=15000):
    """Build the final ready-to-post Jira comment(s) for the org-wise
    summary table: one row per org (from compute_org_table_row()) plus a
    closing Totals row. Works identically whether `org_rows` has one entry
    (a single-org run) or many (a multi-org rollout) -- this is the one
    piece of output meant to always be posted LAST, after all of an org's
    (or all orgs') no-findings/findings/unresolved comments, so a reader
    can see the whole rollout's shape without opening every comment.

    Markdown-escaping quirks (load-bearing, do not remove):
      - Excluded-repo names are backtick-wrapped (no raw underscores
        outside a code span) for the same reason as build_jira_comments():
        Jira's renderer mistakes bare `_..._` for italic-emphasis markers.
      - This function never emits an unpaired or paired `+` around text.
        Jira's renderer separately treats `+text+` as underline markup and
        silently drops the `+` characters -- discovered when an early
        "7 clean + 12 needing changes + 0 excluded = 19 selected" line lost
        its plus signs when actually posted. Any future edit to this
        function's text must keep avoiding `+` runs (use commas/semicolons
        instead).

    This function only builds text -- it never calls the Jira API."""
    intro = "SHA-pinning scan -- org-wise summary\n\n"
    column_header = ("|| Org || Public repos scanned || Repos needing changes || "
                      "Refs to update || Repos confirmed clean || Repos excluded "
                      "(incomplete coverage) || Excluded repo(s) || Docker / "
                      "unresolved refs ||\n")

    def row_line(r):
        excluded_str = (", ".join(f"`{name}`" for name in r["excluded_repo_names"])
                         if r["excluded_repo_names"] else "-")
        return (f"| {r['org']} | {r['repos_selected']} | {r['repos_needing_changes']} | "
                f"{r['noncompliant_ref_count']} | {r['repos_clean']} | {r['repos_excluded']} | "
                f"{excluded_str} | {r['unresolved_ref_count']} |\n")

    totals = {
        "repos_selected": sum(r["repos_selected"] for r in org_rows),
        "repos_needing_changes": sum(r["repos_needing_changes"] for r in org_rows),
        "noncompliant_ref_count": sum(r["noncompliant_ref_count"] for r in org_rows),
        "repos_clean": sum(r["repos_clean"] for r in org_rows),
        "repos_excluded": sum(r["repos_excluded"] for r in org_rows),
        "unresolved_ref_count": sum(r["unresolved_ref_count"] for r in org_rows),
    }
    total_line = (f"| *Total* | {totals['repos_selected']} | {totals['repos_needing_changes']} | "
                  f"{totals['noncompliant_ref_count']} | {totals['repos_clean']} | "
                  f"{totals['repos_excluded']} | - | {totals['unresolved_ref_count']} |\n")

    notes = (
        "\nNotes:\n"
        "- \"Repos excluded (incomplete coverage)\" means the repository's Git tree was "
        "too large for GitHub's recursive tree API, or its default branch could not be "
        "resolved, during scanning -- coverage is NOT proven complete, so these repos are "
        "deliberately left out of their org's no-findings list and need manual/follow-up "
        "review before being treated as confirmed clean.\n"
        "- \"Docker / unresolved refs\" counts policy_status: unresolved occurrences "
        "(direct docker:// references and unparseable uses: values) -- see each affected "
        "org's separate unresolved comment, if any, for details. No remediation is implied.\n"
    )

    row_blocks = [row_line(r) for r in org_rows] + [total_line]
    budget = max_chars - len(intro) - len(column_header) - len(notes)
    chunks = _split_into_chunks(row_blocks, budget)

    comments = []
    for i, chunk in enumerate(chunks):
        body = column_header + chunk
        if i == 0:
            body = intro + body
        if i == len(chunks) - 1:
            body = body + notes
        comments.append({"category": "summary_table", "part": i + 1,
                          "parts_total": len(chunks), "body": body})
    return comments


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--org", help="GitHub organization to scan (required unless "
                                   "--aggregate-org-summaries is used)")
    ap.add_argument("--repo", nargs="+", metavar="NAME",
                     help="Limit scan to one or more repo names within --org (space-separated). "
                          "Omit to scan the whole org.")
    ap.add_argument("--output-dir", default="./sha_pinning_scan_output", help="Directory to write CSV/JSON reports")
    ap.add_argument("--max-repos", type=int, default=0, help="Cap number of repos scanned (0 = no cap)")
    ap.add_argument("--include-forks", action="store_true", help="Include forked repos (default: skip)")
    ap.add_argument("--include-archived", action="store_true", help="Include archived repos (default: skip)")
    ap.add_argument("--visibility", choices=["public", "private", "internal", "all"], default="public",
                     help="Repository visibility to scan: public (default), private, internal, or all "
                          "(every visibility visible to the authenticated account, subject to the other "
                          "existing filters). Default is public-only.")
    ap.add_argument("--pin-reusable-workflows", action="store_true",
                     help="Opt-in: also resolve job-level reusable-workflow uses: refs "
                          "(jobs.<id>.uses) on a mutable tag/branch/short-SHA to a suggested full "
                          "commit SHA, reusing the same resolution used for step-level actions. Does "
                          "NOT change policy_status (stays 'exempt') or category (stays "
                          "'job_level_reusable_workflow') -- reusable-workflow calls remain exempt "
                          "from the SHA-pinning policy regardless of this flag. Off by default.")
    ap.add_argument("--jira-comments", action="store_true",
                     help="Also write sha_pinning_jira_comments.json: ready-to-post Jira comment "
                          "bodies (no-findings repos, findings with file/line links, unresolved/"
                          "Docker references, and a closing org-wise summary-table comment for this "
                          "one org), chunked under --jira-comment-max-chars. This script never posts "
                          "to Jira itself -- it only writes local comment text.")
    ap.add_argument("--jira-comment-max-chars", type=int, default=15000,
                     help="Max characters per generated Jira comment body before splitting into "
                          "multiple parts (default: 15000, safely under this Jira Data Center "
                          "instance's observed 16384-char hard limit per comment; only used with "
                          "--jira-comments / --aggregate-org-summaries).")
    ap.add_argument("--aggregate-org-summaries", nargs="+", metavar="SCAN_OUTPUT_DIR",
                     help="Skip scanning entirely. Instead, for each given output directory "
                          "(one per org already scanned via a prior run of this script, each "
                          "with its own sha_pinning_scan_summary.json / sha_pinning_scan.json), "
                          "build a single combined org-wise summary-table comment covering all "
                          "of them, and write it to sha_pinning_org_summary_table.json in "
                          "--output-dir. Use this after scanning each org separately -- e.g. "
                          "running this script once per org in a multi-org rollout -- to produce "
                          "the one final rollup comment that should be posted LAST, after every "
                          "org's own no-findings/findings/unresolved comments. --org is ignored "
                          "in this mode.")
    args = ap.parse_args()

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    if args.aggregate_org_summaries:
        org_rows = []
        for d in args.aggregate_org_summaries:
            scan_dir = Path(d)
            summary = json.load(open(scan_dir / "sha_pinning_scan_summary.json"))
            org_all_rows = json.load(open(scan_dir / "sha_pinning_scan.json"))
            org_rows.append(compute_org_table_row(summary["org"], summary, org_all_rows))
        table_comments = build_jira_summary_table(org_rows, max_chars=args.jira_comment_max_chars)
        table_path = out_dir / "sha_pinning_org_summary_table.json"
        with open(table_path, "w") as f:
            json.dump(table_comments, f, indent=2)
        print(json.dumps(table_comments, indent=2))
        print(f"\nOrg summary table: {table_path}", file=sys.stderr)
        return

    if not args.org:
        print("ERROR: --org is required unless --aggregate-org-summaries is used", file=sys.stderr)
        sys.exit(1)

    all_rows = []
    all_scan_errors = []
    truncated_tree_repos = []
    incomplete_scan_repos = []
    successfully_scanned_count = 0
    branches_scanned = {}
    selected_repo_visibility_counts = {"public": 0, "private": 0, "internal": 0}

    if args.repo:
        repos, failed_repos = resolve_explicit_repos(args.org, args.repo, args.visibility)
        for f in failed_repos:
            print(f"  WARN {args.org}/{f['repo']}: {f['reason']}", file=sys.stderr)
            all_scan_errors.append({
                "org": args.org, "repo": f["repo"], "file": None,
                "operation": "repo_validation", "error": f["reason"],
            })
            incomplete_scan_repos.append(f["repo"])
        if not repos:
            print(f"ERROR: none of the requested --repo repositories could be scanned for "
                  f"{args.org}: {[f['repo'] for f in failed_repos]}", file=sys.stderr)
            sys.exit(1)
    else:
        repos = list_org_repos(args.org, args.include_forks, args.include_archived, args.max_repos,
                                args.visibility)

    print(f"Scanning {len(repos)} repo(s) in {args.org} (read-only, visibility={args.visibility})...",
          file=sys.stderr)

    for r in repos:
        name = r["name"]
        repo_visibility = r.get("visibility")
        if repo_visibility in selected_repo_visibility_counts:
            selected_repo_visibility_counts[repo_visibility] += 1
        branch = r.get("default_branch") or get_default_branch(args.org, name)
        if not branch:
            print(f"  WARN {args.org}/{name}: could not resolve default branch", file=sys.stderr)
            all_scan_errors.append({
                "org": args.org, "repo": name, "file": None,
                "operation": "get_default_branch", "error": "could not resolve default branch",
            })
            incomplete_scan_repos.append(name)
            continue
        print(f"  {args.org}/{name} ({branch}, {repo_visibility})", file=sys.stderr)
        branches_scanned[name] = branch
        rows, repo_scan_errors, truncated = scan_repo(args.org, name, branch, repo_visibility,
                                                       pin_reusable_workflows=args.pin_reusable_workflows)
        all_rows.extend(rows)
        all_scan_errors.extend(repo_scan_errors)
        if truncated:
            truncated_tree_repos.append(name)
        if repo_scan_errors:
            incomplete_scan_repos.append(name)
        else:
            successfully_scanned_count += 1

    needs_fix = [r for r in all_rows if r["sha_pinning_required"] == "Yes"]
    unresolved = [r for r in all_rows if r["policy_status"] == "unresolved"]

    csv_path = out_dir / "sha_pinning_scan.csv"
    with open(csv_path, "w", newline="") as f:
        fieldnames = ["org", "repo", "file", "line", "scanned_ref", "repo_visibility", "content",
                      "current_ref", "sha_pinning_required", "suggested_value", "category",
                      "policy_status", "resolved_sha", "suggested_uses", "resolved_at_utc", "notes",
                      "pin_suggested"]
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(all_rows)

    json_path = out_dir / "sha_pinning_scan.json"
    with open(json_path, "w") as f:
        json.dump(all_rows, f, indent=2)

    policy_status_counts = {"compliant": 0, "noncompliant": 0, "exempt": 0, "unresolved": 0}
    for r in all_rows:
        policy_status_counts[r["policy_status"]] += 1

    errors_path = out_dir / "sha_pinning_scan_errors.json"
    with open(errors_path, "w") as f:
        json.dump(all_scan_errors, f, indent=2)

    incomplete_scan_repos = sorted(set(incomplete_scan_repos))
    truncated_tree_repos = sorted(set(truncated_tree_repos))
    files_failed_to_fetch = [e for e in all_scan_errors if e["operation"] == "fetch_file"]
    files_failed_to_parse = [e for e in all_scan_errors if e["operation"] == "parse_yaml"]
    scan_complete = len(all_scan_errors) == 0

    dependency_catalog = build_dependency_catalog(all_rows)

    catalog_csv_path = out_dir / "sha_pinning_dependency_catalog.csv"
    with open(catalog_csv_path, "w", newline="") as f:
        catalog_fieldnames = ["dependency_id", "dependency_type", "action_or_workflow_path",
                               "current_uses", "normalized_uses", "current_ref_name", "policy_status",
                               "occurrence_count", "affected_repos", "affected_files",
                               "observed_uses_variants", "occurrences", "resolved_sha",
                               "suggested_uses", "resolved_at_utc", "test_validation_status",
                               "pin_suggested"]
        writer = csv.DictWriter(f, fieldnames=catalog_fieldnames)
        writer.writeheader()
        for entry in dependency_catalog:
            row = dict(entry)
            row["affected_repos"] = ";".join(entry["affected_repos"])
            row["affected_files"] = ";".join(entry["affected_files"])
            row["observed_uses_variants"] = ";".join(entry["observed_uses_variants"])
            row["occurrences"] = json.dumps(entry["occurrences"])
            writer.writerow(row)

    catalog_json_path = out_dir / "sha_pinning_dependency_catalog.json"
    with open(catalog_json_path, "w") as f:
        json.dump(dependency_catalog, f, indent=2)

    reusable_workflow_usage = build_reusable_workflow_usage(args.org, all_rows, branches_scanned,
                                                              incomplete_scan_repos)

    usage_fieldnames = ["org", "repo", "scanned_ref", "scan_coverage", "uses_reusable_workflow",
                        "job_level_reusable_workflow_count", "distinct_reusable_workflow_refs",
                        "occurrences"]
    usage_csv_path = out_dir / "sha_pinning_reusable_workflow_usage.csv"
    with open(usage_csv_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=usage_fieldnames)
        writer.writeheader()
        for entry in reusable_workflow_usage:
            row = dict(entry)
            row["distinct_reusable_workflow_refs"] = ";".join(entry["distinct_reusable_workflow_refs"])
            row["occurrences"] = json.dumps(entry["occurrences"])
            writer.writerow(row)

    usage_json_path = out_dir / "sha_pinning_reusable_workflow_usage.json"
    with open(usage_json_path, "w") as f:
        json.dump(reusable_workflow_usage, f, indent=2)

    unique_step_actions = [e for e in dependency_catalog if e["dependency_type"] == "step_action"]
    unique_job_reusable_workflows = [e for e in dependency_catalog if e["dependency_type"] == "job_reusable_workflow"]
    unique_noncompliant_step_dependencies = [e for e in unique_step_actions if e["policy_status"] == "noncompliant"]
    # dependencies_requiring_test_validation: unique catalog entries that should
    # later be evaluated in the test-org campaign. For this initial
    # implementation that is noncompliant step actions (the ones that would
    # actually need a workflow edit) plus every external job-level reusable
    # workflow (exempt from mandatory pinning, but still a dependency whose
    # nested step-level actions may affect startup validation -- see SKILL.md).
    # Already-compliant step actions are deliberately excluded.
    dependencies_requiring_test_validation = unique_noncompliant_step_dependencies + unique_job_reusable_workflows

    summary = {
        "org": args.org,
        "pin_reusable_workflows_requested": args.pin_reusable_workflows,
        "classification_scope": "policy_status evaluates the full-length action SHA-pinning requirement "
                                 "only. It does not evaluate organization action allowlists or guarantee "
                                 "that a workflow will be permitted to run.",
        "scan_scope": "default_branch_only",
        "scan_scope_description": "Only each selected repository's current default branch was scanned. "
                                   "Non-default branches, pull request head refs, tags, and historical "
                                   "commits were not inspected.",
        "branches_scanned": branches_scanned,
        "repository_visibility_scope": args.visibility,
        "selected_repo_visibility_counts": selected_repo_visibility_counts,
        "repos_scanned": len(repos),
        "repos_selected": len(repos),
        "repos_successfully_scanned": successfully_scanned_count,
        "repos_with_incomplete_coverage": len(incomplete_scan_repos),
        "incomplete_scan_repos": incomplete_scan_repos,
        "truncated_tree_repos": truncated_tree_repos,
        "files_failed_to_fetch": files_failed_to_fetch,
        "files_failed_to_parse": files_failed_to_parse,
        "scan_complete": scan_complete,
        "total_uses_references": len(all_rows),
        "references_requiring_pinning": len(needs_fix),
        "affected_repos": sorted(set(r["repo"] for r in needs_fix)),
        "affected_files": sorted(set(f"{r['repo']}/{r['file']}" for r in needs_fix)),
        "policy_status_counts": policy_status_counts,
        "unresolved_references_count": len(unresolved),
        "unresolved_references": [
            {"repo": r["repo"], "file": r["file"], "line": r["line"], "current_ref": r["current_ref"],
             "category": r["category"]}
            for r in unresolved
        ],
        "unique_dependencies": len(dependency_catalog),
        "unique_step_actions": len(unique_step_actions),
        "unique_job_reusable_workflows": len(unique_job_reusable_workflows),
        "unique_noncompliant_step_dependencies": len(unique_noncompliant_step_dependencies),
        "dependencies_requiring_test_validation": len(dependencies_requiring_test_validation),
        "repos_using_reusable_workflows": sum(
            1 for r in reusable_workflow_usage if r["uses_reusable_workflow"] == "yes"),
        "repos_without_reusable_workflows": sum(
            1 for r in reusable_workflow_usage if r["uses_reusable_workflow"] == "no"),
        "repos_with_unknown_reusable_workflow_usage": sum(
            1 for r in reusable_workflow_usage if r["uses_reusable_workflow"] == "unknown"),
    }
    summary_path = out_dir / "sha_pinning_scan_summary.json"
    with open(summary_path, "w") as f:
        json.dump(summary, f, indent=2)

    jira_comments_path = None
    if args.jira_comments:
        jira_comments = build_jira_comments(args.org, all_rows, branches_scanned,
                                             max_chars=args.jira_comment_max_chars)
        org_table_row = compute_org_table_row(args.org, summary, all_rows)
        jira_comments.extend(build_jira_summary_table([org_table_row],
                                                        max_chars=args.jira_comment_max_chars))
        jira_comments_path = out_dir / "sha_pinning_jira_comments.json"
        with open(jira_comments_path, "w") as f:
            json.dump(jira_comments, f, indent=2)

    print(json.dumps(summary, indent=2))
    print(f"\nFull CSV:         {csv_path}", file=sys.stderr)
    print(f"Full JSON:        {json_path}", file=sys.stderr)
    print(f"Scan errors:      {errors_path}", file=sys.stderr)
    print(f"Dependency CSV:   {catalog_csv_path}", file=sys.stderr)
    print(f"Dependency JSON:  {catalog_json_path}", file=sys.stderr)
    print(f"Reusable-workflow usage CSV:  {usage_csv_path}", file=sys.stderr)
    print(f"Reusable-workflow usage JSON: {usage_json_path}", file=sys.stderr)
    print(f"Summary JSON:     {summary_path}", file=sys.stderr)
    if jira_comments_path:
        print(f"Jira comments:    {jira_comments_path}", file=sys.stderr)


if __name__ == "__main__":
    main()
