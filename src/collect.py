#!/usr/bin/env python3
"""Collect raw data for bear-mini-research.

For each repo in sample.csv at its pinned commit SHA:
  1. clone/fetch the repo at that SHA into .cache/repos/
  2. run OpenSSF Scorecard (once per repo, JSON)
  3. run Syft (SPDX JSON + CycloneDX JSON)
  4. run OSV-Scanner on the CycloneDX SBOM with --all-packages (JSON)

Raw files are saved under data/raw/. Every command and result is written to
data/raw/run_manifest.json. Failures are logged, not raised, so one bad tool
run does not stop the loop. The GitHub token is read from GITHUB_AUTH_TOKEN
and is never written to a log or manifest.
"""
from __future__ import annotations

import csv
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "sample.csv"
RAW = ROOT / "data" / "raw"
CACHE = ROOT / ".cache" / "repos"
MANIFEST = RAW / "run_manifest.json"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def repo_slug(repo: str) -> str:
    return repo.replace("/", "__")


def read_sample() -> list[dict]:
    with SAMPLE.open(newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    for row in rows:
        for key in ("repo", "ecosystem", "commit_sha"):
            if not row.get(key):
                raise SystemExit(f"sample.csv: missing {key} in row {row}")
    return rows


def run_command(cmd: list[str], log_path: Path, env: dict | None = None,
                timeout: int = 900) -> tuple[int, str, str, str, str]:
    started = utc_now()
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, env=env,
            timeout=timeout, cwd=str(ROOT),
        )
        code, out, err = proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as exc:
        code = 124
        out = exc.stdout or ""
        err = (exc.stderr or "") + f"\nTIMEOUT after {timeout}s"
    except FileNotFoundError as exc:
        code = 127
        out = ""
        err = f"command not found: {exc}"
    finished = utc_now()
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("w", encoding="utf-8") as fh:
        fh.write(f"$ {' '.join(cmd)}\n")
        fh.write(f"started: {started}\nfinished: {finished}\nexit_code: {code}\n")
        fh.write("\n--- stdout ---\n" + out)
        fh.write("\n--- stderr ---\n" + err)
    return code, out, err, started, finished


def tool_versions() -> dict:
    versions = {"scorecard": "unknown", "syft": "unknown", "osv-scanner": "unknown"}
    try:
        out = subprocess.run(["scorecard", "version"], capture_output=True, text=True,
                             timeout=30).stdout
        m = re.search(r"GitVersion:\s*(\S+)", out)
        if m:
            versions["scorecard"] = m.group(1)
    except Exception:
        pass
    try:
        out = subprocess.run(["syft", "version"], capture_output=True, text=True,
                             timeout=30).stdout
        m = re.search(r"^Version:\s*(\S+)", out, re.MULTILINE)
        if m:
            versions["syft"] = m.group(1)
    except Exception:
        pass
    try:
        out = subprocess.run(["osv-scanner", "--version"], capture_output=True, text=True,
                             timeout=30).stdout
        m = re.search(r"osv-scanner version:\s*(\S+)", out)
        if m:
            versions["osv-scanner"] = m.group(1)
    except Exception:
        pass
    return versions


def ensure_repo(repo: str, sha: str) -> tuple[Path, dict]:
    """Clone or refresh a repo at exactly the pinned commit SHA."""
    dest = CACHE / repo_slug(repo)
    started = utc_now()
    url = f"https://github.com/{repo}.git"
    log_path = RAW / "deps" / "logs" / f"{repo_slug(repo)}.git.log"
    log_lines: list[str] = []
    code = 0

    def git(args: list[str]) -> subprocess.CompletedProcess:
        proc = subprocess.run(["git", *args], capture_output=True, text=True,
                              cwd=str(dest) if dest.exists() else str(CACHE),
                              timeout=300)
        log_lines.append(f"$ git {' '.join(args)} -> {proc.returncode}\n{proc.stderr}")
        return proc

    try:
        if dest.exists():
            head = subprocess.run(["git", "-C", str(dest), "rev-parse", "HEAD"],
                                  capture_output=True, text=True).stdout.strip()
            if head != sha:
                shutil.rmtree(dest)
        if not dest.exists():
            dest.mkdir(parents=True, exist_ok=True)
            for args in (
                ["init", "-q"],
                ["remote", "add", "origin", url],
                ["fetch", "--depth", "1", "-q", "origin", sha],
                ["checkout", "-q", "--detach", "FETCH_HEAD"],
            ):
                proc = git(args)
                if proc.returncode != 0:
                    code = proc.returncode
                    break
        if code == 0:
            head = subprocess.run(["git", "-C", str(dest), "rev-parse", "HEAD"],
                                  capture_output=True, text=True).stdout.strip()
            if head != sha:
                code = 1
                log_lines.append(f"HEAD mismatch: expected {sha}, got {head}")
    except Exception as exc:  # noqa: BLE001 - log and continue
        code = 1
        log_lines.append(f"exception: {exc}")

    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text("\n".join(log_lines) + "\n", encoding="utf-8")
    finished = utc_now()
    run = {
        "repo": repo,
        "step": "clone",
        "tool": "git",
        "tool_version": subprocess.run(["git", "--version"], capture_output=True,
                                       text=True).stdout.strip(),
        "command": f"git fetch --depth 1 origin {sha} && git checkout FETCH_HEAD",
        "pinned_commit_sha": sha,
        "scanned_commit_sha": sha,
        "started_at": started,
        "finished_at": finished,
        "exit_code": code,
        "status": "ok" if code == 0 else "failed",
        "data_source": f"{url} (public GitHub repository)",
        "outputs": [str(dest.relative_to(ROOT))],
        "log": str(log_path.relative_to(ROOT)),
    }
    return dest, run


def run_scorecard(repo: str, sha: str, env: dict) -> dict:
    slug = repo_slug(repo)
    out_path = RAW / "scorecard" / f"{slug}.json"
    log_path = RAW / "scorecard" / f"{slug}.log"
    cmd = ["scorecard", "--repo", f"github.com/{repo}", "--format", "json", "--show-details"]
    started = utc_now()
    if not env.get("GITHUB_AUTH_TOKEN"):
        log_path.write_text("GITHUB_AUTH_TOKEN is not set; scorecard was not run.\n",
                            encoding="utf-8")
        return {
            "repo": repo, "step": "scorecard", "tool": "scorecard",
            "tool_version": TOOL_VERSIONS["scorecard"], "command": " ".join(cmd),
            "pinned_commit_sha": sha, "scanned_commit_sha": "",
            "started_at": started, "finished_at": utc_now(), "exit_code": None,
            "status": "failed",
            "notes": "GITHUB_AUTH_TOKEN is not set; scorecard was not run.",
            "data_source": "OpenSSF Scorecard via GitHub API",
            "outputs": [], "log": str(log_path.relative_to(ROOT)),
        }

    code, out, err, started, finished = run_command(cmd, log_path, env=env, timeout=900)
    scanned_sha = ""
    status = "failed"
    outputs: list[str] = []
    notes = ""
    if code == 0:
        try:
            data = json.loads(out)
            out_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
            scanned_sha = (data.get("repo") or {}).get("commit", "") or ""
            status = "ok"
            outputs = [str(out_path.relative_to(ROOT))]
        except json.JSONDecodeError as exc:
            notes = f"scorecard output was not valid JSON: {exc}"
    else:
        notes = err.strip()[:500]
    return {
        "repo": repo, "step": "scorecard", "tool": "scorecard",
        "tool_version": TOOL_VERSIONS["scorecard"], "command": " ".join(cmd),
        "pinned_commit_sha": sha, "scanned_commit_sha": scanned_sha,
        "started_at": started, "finished_at": finished, "exit_code": code,
        "status": status, "notes": notes,
        "data_source": "OpenSSF Scorecard (GitHub API); scans the remote default branch",
        "outputs": outputs, "log": str(log_path.relative_to(ROOT)),
    }


def run_syft(repo: str, repo_dir: Path, sha: str) -> dict:
    slug = repo_slug(repo)
    spdx_path = RAW / "sboms" / f"{slug}.spdx.json"
    cdx_path = RAW / "sboms" / f"{slug}.cdx.json"
    log_path = RAW / "sboms" / f"{slug}.log"
    cmd = [
        "syft", "scan", f"dir:{repo_dir}",
        "-o", f"spdx-json={spdx_path}",
        "-o", f"cyclonedx-json={cdx_path}",
    ]
    code, out, err, started, finished = run_command(cmd, log_path, timeout=900)
    outputs = []
    status = "failed"
    notes = ""
    if code == 0 and spdx_path.exists() and cdx_path.exists():
        status = "ok"
        outputs = [str(spdx_path.relative_to(ROOT)), str(cdx_path.relative_to(ROOT))]
    else:
        notes = (err or out).strip()[:500]
    return {
        "repo": repo, "step": "syft", "tool": "syft",
        "tool_version": TOOL_VERSIONS["syft"], "command": " ".join(cmd),
        "pinned_commit_sha": sha, "scanned_commit_sha": sha,
        "started_at": started, "finished_at": finished, "exit_code": code,
        "status": status, "notes": notes,
        "data_source": "Local files at the pinned commit (Syft SBOM)",
        "outputs": outputs, "log": str(log_path.relative_to(ROOT)),
    }


def run_osv(repo: str, sha: str) -> dict:
    slug = repo_slug(repo)
    sbom_path = RAW / "sboms" / f"{slug}.cdx.json"
    out_path = RAW / "osv" / f"{slug}.osv.json"
    log_path = RAW / "osv" / f"{slug}.log"
    cmd = [
        "osv-scanner", "scan", "source", "-L", str(sbom_path),
        "--all-packages", "--format", "json", "--output-file", str(out_path),
    ]
    if not sbom_path.exists():
        log_path.write_text("CycloneDX SBOM is missing; osv-scanner was not run.\n",
                            encoding="utf-8")
        return {
            "repo": repo, "step": "osv", "tool": "osv-scanner",
            "tool_version": TOOL_VERSIONS["osv-scanner"], "command": " ".join(cmd),
            "pinned_commit_sha": sha, "scanned_commit_sha": sha,
            "started_at": utc_now(), "finished_at": utc_now(), "exit_code": None,
            "status": "failed", "notes": "CycloneDX SBOM is missing; osv-scanner was not run.",
            "data_source": "OSV.dev via osv-scanner (CycloneDX SBOM input)",
            "outputs": [], "log": str(log_path.relative_to(ROOT)),
        }

    code, out, err, started, finished = run_command(cmd, log_path, timeout=900)
    outputs: list[str] = []
    status = "failed"
    notes = ""
    valid_json = False
    if out_path.exists():
        try:
            json.loads(out_path.read_text(encoding="utf-8"))
            valid_json = True
        except (json.JSONDecodeError, OSError):
            valid_json = False
    if valid_json and code in (0, 1):
        # osv-scanner exits 1 when it finds vulnerabilities; that is a valid result.
        status = "ok"
        outputs = [str(out_path.relative_to(ROOT))]
        if code == 1:
            notes = "exit code 1: osv-scanner found one or more vulnerabilities"
    else:
        notes = (err or out).strip()[:500]
    return {
        "repo": repo, "step": "osv", "tool": "osv-scanner",
        "tool_version": TOOL_VERSIONS["osv-scanner"], "command": " ".join(cmd),
        "pinned_commit_sha": sha, "scanned_commit_sha": sha,
        "started_at": started, "finished_at": finished,
        "exit_code": code, "status": status, "notes": notes,
        "data_source": "OSV.dev public vulnerability database; package PURLs from the CycloneDX SBOM",
        "outputs": outputs, "log": str(log_path.relative_to(ROOT)),
    }


def save_manifest(runs: list[dict]) -> None:
    payload = {
        "pilot": "bear-mini-research",
        "generated_at": utc_now(),
        "sample_file": "sample.csv",
        "tool_versions": TOOL_VERSIONS,
        "token_note": "GITHUB_AUTH_TOKEN was read from the environment and is not recorded.",
        "security_data_changes_over_time": (
            "Scorecard and OSV results are snapshots. Re-running collect.py later "
            "can produce different numbers."
        ),
        "runs": runs,
    }
    MANIFEST.parent.mkdir(parents=True, exist_ok=True)
    MANIFEST.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def main() -> int:
    global TOOL_VERSIONS
    RAW.mkdir(parents=True, exist_ok=True)
    CACHE.mkdir(parents=True, exist_ok=True)
    for sub in ("scorecard", "sboms", "osv", "deps/logs"):
        (RAW / sub).mkdir(parents=True, exist_ok=True)

    TOOL_VERSIONS = tool_versions()
    rows = read_sample()
    env = os.environ.copy()

    runs: list[dict] = []
    repos: dict[str, str] = {}
    for row in rows:
        repo, sha = row["repo"], row["commit_sha"]
        if repo in repos and repos[repo] != sha:
            raise SystemExit(f"sample.csv: {repo} has two different SHAs")
        repos[repo] = sha

    for repo, sha in repos.items():
        print(f"[collect] {repo} @ {sha[:12]}")
        repo_dir, clone_run = ensure_repo(repo, sha)
        runs.append(clone_run)
        save_manifest(runs)
        if clone_run["status"] != "ok":
            print(f"  clone failed; skipping scans for {repo}")
            continue

        print("  scorecard ...", flush=True)
        sc_run = run_scorecard(repo, sha, env)
        runs.append(sc_run)
        save_manifest(runs)
        print(f"    {sc_run['status']} (exit {sc_run['exit_code']})")

        print("  syft ...", flush=True)
        syft_run = run_syft(repo, repo_dir, sha)
        runs.append(syft_run)
        save_manifest(runs)
        print(f"    {syft_run['status']} (exit {syft_run['exit_code']})")

        print("  osv-scanner ...", flush=True)
        osv_run = run_osv(repo, sha)
        runs.append(osv_run)
        save_manifest(runs)
        print(f"    {osv_run['status']} (exit {osv_run['exit_code']})")

    save_manifest(runs)
    ok = sum(1 for r in runs if r["status"] == "ok")
    print(f"[collect] done: {ok}/{len(runs)} commands ok; manifest at {MANIFEST}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
