#!/usr/bin/env python3
"""Reconcile public, opt-in diagnostic/compatibility reports; never authorize Apply."""
from __future__ import annotations

import csv
import io
import json
import os
from pathlib import Path
import sys
import urllib.request
import urllib.parse
from collections import defaultdict

import record_diagnostic_observation as diagnostics
import record_successful_fix as success
import record_offline_fix as offline

PROJECT = diagnostics.PROJECT
D = Path("data/diagnostic-observations.csv")
S = Path("data/successful-fixes.csv")
O = Path("data/offline-fixes.csv")
R = Path("data/diagnostic-review.csv")
# Operator compared FileVersion and fixed PE fields for #95 / #97.
# Never derive this association from anonymous reports alone.
VERSION_FIELDS = {
    "cf8e1a0cf10758b88304b5f71a7ff6e582206ad683a896fa056c7c3550950533":
        ("10.0.26100.6725", "10.0.26100.7309"),
}
MAX_ROWS = 20000
REVIEW_COLUMNS = ("dll_version", "dll_sha256", "issue_numbers", "observations",
                  "review_status", "verification", "file_version", "pe_version")


def dump_csv(columns, rows):
    output = io.StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=columns, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return output.getvalue()


def read_csv(value, columns):
    reader = csv.DictReader(io.StringIO(value))
    if tuple(reader.fieldnames or ()) != tuple(columns):
        raise ValueError("Unexpected CSV schema")
    rows = list(reader)
    if len(rows) > MAX_ROWS or any(None in r or None in r.values() for r in rows):
        raise ValueError("Malformed or oversized CSV")
    return rows


def preserve_counts(previous, rebuilt, fields):
    counts = {tuple(r[k] for k in fields): int(r["report_count"]) for r in rebuilt}
    for row in previous:
        if counts.get(tuple(row[k] for k in fields), 0) < int(row["report_count"]):
            raise ValueError("Previously collected compatibility evidence is absent from source; review required")


def build_review(observations, successful, offline_rows):
    versions_by_hash = defaultdict(set)
    success_pairs, offline_pairs, known = set(), set(), set()
    for rows, pairs in ((successful, success_pairs), (offline_rows, offline_pairs)):
        for row in rows:
            version = row["dll_version"]
            if not diagnostics.DLL.fullmatch(version):
                continue
            known.add(version)
            for key in ("original_sha256", "patched_sha256"):
                digest = row[key]
                if diagnostics.HASH.fullmatch(digest):
                    pairs.add((version, digest))
                    versions_by_hash[digest].add(version)
    grouped = defaultdict(set)
    for row in observations:
        v, h = row["dll_version"], row["dll_sha256"]
        if not diagnostics.DLL.fullmatch(v) or not diagnostics.HASH.fullmatch(h):
            raise ValueError("Malformed diagnostic version/hash")
        if not row["issue_number"].isascii() or not row["issue_number"].isdecimal():
            raise ValueError("Malformed diagnostic issue number")
        grouped[(v, h)].add(int(row["issue_number"]))
        versions_by_hash[h].add(v)
    result = []
    for (v, h), numbers in sorted(grouped.items()):
        fields = VERSION_FIELDS.get(h, ("", ""))
        if fields[0] and versions_by_hash[h] == set(fields):
            status = "DISTINCT_VERSION_FIELDS"
        elif len(versions_by_hash[h]) > 1:
            status = "VERSION_HASH_CONFLICT"
        elif (v, h) in success_pairs:
            status = "EXACT_REPORTED_SUCCESS"
        elif (v, h) in offline_pairs:
            status = "EXACT_OFFLINE_ONLY"
        elif v in known:
            status = "KNOWN_VERSION_NEW_HASH"
        else:
            status = "UNSEEN_VERSION"
        result.append(dict(zip(REVIEW_COLUMNS, (v, h, "|".join(map(str, sorted(numbers))),
                           len(numbers), status, "unverified", *fields))))
    return dump_csv(REVIEW_COLUMNS, result)


def reconcile(issues, comments, current):
    observations = current[D]
    # Existing diagnostic evidence is retained even if the issue disappears.
    for issue in issues:
        observations, _ = diagnostics.apply_event(
            {"action": "opened", "issue": issue, "repository": {"full_name": PROJECT}}, observations)
    successful = dump_csv(success.COLUMNS, [])
    offline_data = dump_csv(offline.COLUMNS, [])
    # Rebuild from unique original public comments, not event delivery count.
    # Replay after a push conflict or repeated run cannot inflate counts.
    ids = set()
    for comment in sorted(comments, key=lambda c: (c["created_at"], c["id"])):
        cid = comment["id"]
        if not isinstance(cid, int) or isinstance(cid, bool) or cid <= 0 or cid in ids:
            raise ValueError("Duplicate or invalid source comment ID")
        ids.add(cid)
        if not isinstance(comment.get("user"), dict):
            continue
        event = {"action": "created", "issue": {"number": 1}, "comment": comment}
        successful, _ = success.apply_comment(event, successful)
        offline_data, _ = offline.apply_event(event, offline_data)
    sr = success.load_rows(successful)
    orows = read_csv(offline_data, offline.COLUMNS)
    preserve_counts(success.load_rows(current[S]), sr, success.COLUMNS[:11])
    preserve_counts(read_csv(current[O], offline.COLUMNS), orows, offline.COLUMNS[:8])
    reviewed = build_review(read_csv(observations, diagnostics.COLUMNS), sr, orows)
    return {D: observations, S: successful, O: offline_data, R: reviewed}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("Unexpected GitHub API redirect")


def fetch_pages(path, token, query=None):
    opener = urllib.request.build_opener(NoRedirect)
    rows = []
    for page in range(1, 202):
        params = dict(query or {}, per_page=100, page=page)
        url = "https://api.github.com/repos/" + PROJECT + path + "?" + urllib.parse.urlencode(params)
        request = urllib.request.Request(url, headers={
            "Authorization": "Bearer " + token,
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "TermsrvPatcherUnified-diagnostics-reconciliation",
        })
        with opener.open(request, timeout=30) as response:
            raw = response.read(16 * 1024 * 1024 + 1)
        if len(raw) > 16 * 1024 * 1024:
            raise ValueError("GitHub page too large")
        batch = json.loads(raw)
        if not isinstance(batch, list) or len(batch) > 100 or any(not isinstance(x, dict) for x in batch):
            raise ValueError("Invalid GitHub page")
        rows.extend(batch)
        if len(rows) > MAX_ROWS:
            raise ValueError("GitHub collection exceeds safe reconciliation bound")
        if len(batch) < 100:
            return rows
    raise ValueError("GitHub pagination did not complete")


def self_test():
    h, h2, h3, h4 = (x * 64 for x in "abcd")
    def obs(v, digest, issue):
        return {"dll_version": v, "dll_sha256": digest, "issue_number": str(issue)}
    def fix(v, a, b):
        return {"dll_version": v, "original_sha256": a, "patched_sha256": b}
    a, b, c = "10.0.1.1", "10.0.1.2", "10.0.1.3"
    review = build_review([obs(a,h,1),obs(b,h,2),obs(a,h2,3),obs(a,h3,4),obs(c,h4,5)],
                          [fix(a,h,h2)], [])
    states = {(r["dll_version"],r["dll_sha256"]):r["review_status"]
              for r in read_csv(review, REVIEW_COLUMNS)}
    assert states == {(a,h):"VERSION_HASH_CONFLICT",(b,h):"VERSION_HASH_CONFLICT",
                      (a,h2):"EXACT_REPORTED_SUCCESS",(a,h3):"KNOWN_VERSION_NEW_HASH",
                      (c,h4):"UNSEEN_VERSION"}
    assert "EXACT_OFFLINE_ONLY" in build_review([obs(c,h4,5)], [], [fix(c,h3,h4)])
    digest, (text, pe) = next(iter(VERSION_FIELDS.items()))
    sample = [obs(text, digest, 95), obs(pe, digest, 97)]
    rows = read_csv(build_review(sample, [], []), REVIEW_COLUMNS)
    assert len(rows) == 2 and all(r["review_status"] == "DISTINCT_VERSION_FIELDS" and
        r["file_version"] == text and r["pe_version"] == pe and
        r["verification"] == "unverified" for r in rows)
    assert build_review(sample + [obs(c, digest, 98)], [], []).count("VERSION_HASH_CONFLICT") == 3
    row = {"key":"x","report_count":"2"}
    preserve_counts([row], [row], ("key",))
    try:
        preserve_counts([row], [{"key":"x","report_count":"1"}], ("key",))
    except ValueError:
        pass
    else:
        raise AssertionError("historical evidence loss was not detected")
    empty = {D:dump_csv(diagnostics.COLUMNS, []), S:dump_csv(success.COLUMNS, []),
             O:dump_csv(offline.COLUMNS, [])}
    first = reconcile([], [], empty)
    assert reconcile([], [], first) == first
    body = "\n".join((success.V1, "windows=Windows 11", "release=24H2",
                     "build=26100", "ubr=1234", "file=termsrv.dll", "dll=10.0.1.1",
                     "app=1.0.0", "mode=manual"))
    comment = {"id": 1, "created_at": "2026-11-09T05:00:00Z",
               "user": {"type": "User"}, "body": body}
    recorded = reconcile([], [comment], empty)
    assert reconcile([], [comment], recorded) == recorded
    assert success.load_rows(recorded[S])[0]["report_count"] == "1"
    try:
        reconcile([], [], recorded)
    except ValueError:
        pass
    else:
        raise AssertionError("missing previously collected comment was not detected")
    print("PASS: review classifications, unverified evidence boundary, count-loss guard and idempotence")


def main():
    if sys.argv[1:] == ["--self-test"]:
        self_test()
        return
    if len(sys.argv) == 3 and sys.argv[1] == "--fixture":
        fixture = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
        issues, comments = fixture["issues"], fixture["comments"]
    elif not sys.argv[1:]:
        if os.environ.get("GITHUB_REPOSITORY") != PROJECT or not os.environ.get("GH_TOKEN"):
            raise ValueError("Expected repository and scoped GitHub token")
        token = os.environ["GH_TOKEN"]
        issues = fetch_pages("/issues", token, {"state":"all","sort":"created","direction":"asc"})
        comments = fetch_pages("/issues/1/comments", token)
    else:
        raise ValueError("Invalid arguments")
    updates = reconcile(issues, comments, {p:p.read_text(encoding="utf-8") for p in (D,S,O)})
    for path, value in updates.items():
        tmp = path.with_suffix(".csv.tmp")
        tmp.write_text(value, encoding="utf-8")
        tmp.replace(path)
    rows = read_csv(updates[R], REVIEW_COLUMNS)
    pending = sum(r["review_status"] != "EXACT_REPORTED_SUCCESS" for r in rows)
    print(f"Reconciled {len(rows)} distinct DLL version/hash pairs; {pending} need review. All UNVERIFIED.")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
            summary.write(f"### Unverified DLL observations\n\n{len(rows)} distinct pairs; {pending} need review.\n\n")
            summary.write("| DLL version | SHA-256 prefix | Issues | Review |\n|---|---|---|---|\n")
            for row in rows[:100]:
                numbers = row["issue_numbers"].replace("|", ", ")
                summary.write(f"| {row['dll_version']} | {row['dll_sha256'][:12]} | {numbers[:300]} | {row['review_status']} |\n")
            if len(rows) > 100:
                summary.write("\nFirst 100 rows shown; see data/diagnostic-review.csv for all results.\n")


if __name__ == "__main__":
    main()
