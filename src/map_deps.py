#!/usr/bin/env python3
"""Map package PURLs to source repositories and Scorecard results.

For every PURL in data/processed/packages.csv:
  * read registry metadata (npm registry or PyPI JSON API) for the source repo
  * normalize the repo URL to owner/repo on github.com
  * record one map_status:
        mapped_scored   -> repo identified and public Scorecard API returned a score
        mapped_no_score -> repo identified, but no Scorecard score was available
        unmapped        -> no GitHub repo could be identified
        ambiguous       -> metadata pointed to more than one GitHub repo
  * look up an existing Scorecard result from api.securityscorecards.dev
    (cached on disk, rate-limited, never scans every dependency itself)

A missing Scorecard result is NEVER treated as a low score.

Outputs:
  data/processed/dep_repo_map.csv
  data/processed/coverage.csv
  data/raw/deps/registry/...       cached (trimmed) registry responses
  data/raw/deps/scorecard_cache/... cached Scorecard API lookups
  data/raw/deps/map_manifest.json  mapping run summary

Set BEAR_OFFLINE=1 to use only cached metadata and make no network requests.
"""
from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "sample.csv"
PROCESSED = ROOT / "data" / "processed"
RAW = ROOT / "data" / "raw"
REGISTRY_CACHE = RAW / "deps" / "registry"
SCORECARD_CACHE = RAW / "deps" / "scorecard_cache"
MAP_MANIFEST = RAW / "deps" / "map_manifest.json"

OFFLINE = os.environ.get("BEAR_OFFLINE") == "1"
USER_AGENT = "bear-mini-research/0.1 (student pilot; read-only public data)"
REGISTRY_DELAY = 0.15
SCORECARD_DELAY = 0.25

_last_call = {"registry": 0.0, "scorecard": 0.0}


def _ssl_context() -> ssl.SSLContext:
    try:
        import certifi  # type: ignore
        return ssl.create_default_context(cafile=certifi.where())
    except Exception:
        return ssl.create_default_context()


SSL_CONTEXT = _ssl_context()


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def repo_slug(repo: str) -> str:
    return repo.replace("/", "__")


def read_csv(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def write_csv(path: Path, fieldnames: list[str], rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def safe_filename(text: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]+", "_", text).strip("_") or "x"
    digest = hashlib.sha1(text.encode("utf-8")).hexdigest()[:8]
    return f"{slug[:80]}-{digest}"


def purl_parts(purl: str) -> tuple[str, str, str] | None:
    if not purl or not purl.startswith("pkg:"):
        return None
    rest = purl[4:].split("?", 1)[0].split("#", 1)[0]
    if "/" not in rest:
        return None
    ptype, path = rest.split("/", 1)
    from urllib.parse import unquote
    path = unquote(path)
    if not path:
        return None
    if "@" in path:
        name, version = path.rsplit("@", 1)
    else:
        name, version = path, ""
    return ptype.lower(), name, version


def normalize_github_repo(value) -> str | None:
    """Return canonical lower-case owner/repo for a GitHub URL, else None."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    # npm shorthand: github:owner/repo
    m = re.match(r"^github:([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)", text)
    if m:
        owner, repo = m.group(1), m.group(2)
        return f"{owner}/{repo}".removesuffix(".git").lower()
    # npm also uses bare GitHub shorthands such as "owner/repo"
    if re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", text):
        owner, repo = text.split("/", 1)
        return f"{owner}/{repo}".removesuffix(".git").lower()
    m = re.search(
        r"github\.com[/:]([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)",
        text, flags=re.IGNORECASE,
    )
    if not m:
        return None
    owner, repo = m.group(1), m.group(2)
    repo = re.sub(r"\.git$", "", repo, flags=re.IGNORECASE)
    if not owner or not repo or owner.lower() in {"sponsors", "features"}:
        return None
    return f"{owner}/{repo}".lower()


def extract_candidates(ecosystem: str, metadata: dict) -> list[str]:
    """Extract candidate source repos from a trimmed registry response."""
    candidates: list[str] = []
    if ecosystem == "npm":
        repo = metadata.get("repository")
        url = repo.get("url") if isinstance(repo, dict) else repo
        found = normalize_github_repo(url)
        if found:
            candidates.append(found)
        if not candidates:
            found = normalize_github_repo(metadata.get("homepage"))
            if found:
                candidates.append(found)
    elif ecosystem == "pypi":
        info = metadata.get("info") or {}
        urls = info.get("project_urls") or {}
        if isinstance(urls, dict):
            source_keys = ("source", "source code", "repository", "code", "github", "git")
            for key, value in urls.items():
                if str(key).strip().lower() in source_keys:
                    found = normalize_github_repo(value)
                    if found:
                        candidates.append(found)
            if not candidates:
                for key, value in urls.items():
                    if str(key).strip().lower() in ("homepage", "home"):
                        found = normalize_github_repo(value)
                        if found:
                            candidates.append(found)
        if not candidates:
            found = normalize_github_repo(info.get("home_page"))
            if found:
                candidates.append(found)
    # dedupe, keep order
    out: list[str] = []
    for c in candidates:
        if c not in out:
            out.append(c)
    return out


def _urlopen_json(url: str, timeout: int = 30) -> tuple[int | None, dict | None, str]:
    req = urllib.request.Request(url, headers={
        "User-Agent": USER_AGENT,
        "Accept": "application/json",
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=SSL_CONTEXT) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw), ""
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read().decode("utf-8", errors="replace")[:300]
        except Exception:
            pass
        return exc.code, None, body
    except Exception as exc:  # network failure
        return None, None, str(exc)


def lookup_registry(ecosystem: str, name: str) -> tuple[dict | None, str]:
    """Return (trimmed_metadata, source_note). Cached on disk."""
    eco = "npm" if ecosystem == "npm" else "pypi"
    cache_dir = REGISTRY_CACHE / eco
    cache_dir.mkdir(parents=True, exist_ok=True)
    cache_path = cache_dir / f"{safe_filename(name.lower())}.json"
    if cache_path.exists():
        try:
            cached = json.loads(cache_path.read_text(encoding="utf-8"))
            return cached.get("metadata"), "cache"
        except json.JSONDecodeError:
            pass
    if OFFLINE:
        return None, "offline_cache_miss"

    if eco == "npm":
        url = f"https://registry.npmjs.org/{quote(name, safe='')}/latest"
    else:
        url = f"https://pypi.org/pypi/{quote(name.lower(), safe='')}/json"

    wait = REGISTRY_DELAY - (time.monotonic() - _last_call["registry"])
    if wait > 0:
        time.sleep(wait)
    status, body, error = _urlopen_json(url)
    _last_call["registry"] = time.monotonic()

    trimmed = None
    note = ""
    if status == 200 and isinstance(body, dict):
        if eco == "npm":
            trimmed = {
                "name": body.get("name"),
                "repository": body.get("repository"),
                "homepage": body.get("homepage"),
            }
        else:
            info = body.get("info") or {}
            trimmed = {"info": {
                "name": info.get("name"),
                "project_urls": info.get("project_urls"),
                "home_page": info.get("home_page"),
            }}
        note = "network"
    elif status == 404:
        note = "not_found"
    else:
        note = f"error:{status}:{error[:120] if error else ''}"

    cache_dir.mkdir(parents=True, exist_ok=True)
    cache_path.write_text(json.dumps({
        "fetched_at": utc_now(), "url": url, "http_status": status,
        "metadata": trimmed, "note": note,
    }, indent=2), encoding="utf-8")
    return trimmed, note


def lookup_scorecard(source_repo: str) -> tuple[float | None, str]:
    """Return (overall_score, status) from the public Scorecard API, cached."""
    SCORECARD_CACHE.mkdir(parents=True, exist_ok=True)
    cache_path = SCORECARD_CACHE / f"{safe_filename(source_repo.lower())}.json"
    if cache_path.exists():
        try:
            cached = json.loads(cache_path.read_text(encoding="utf-8"))
            score = cached.get("score")
            status = cached.get("status") or ("found" if score is not None else "not_found")
            return score, status
        except json.JSONDecodeError:
            pass
    if OFFLINE:
        return None, "offline_cache_miss"

    url = f"https://api.securityscorecards.dev/projects/github.com/{source_repo}"
    status_code = None
    body = None
    error = ""
    for attempt in range(3):
        wait = SCORECARD_DELAY - (time.monotonic() - _last_call["scorecard"])
        if wait > 0:
            time.sleep(wait)
        status_code, body, error = _urlopen_json(url)
        _last_call["scorecard"] = time.monotonic()
        if status_code == 429:
            time.sleep(3 + attempt * 2)
            continue
        break

    score: float | None = None
    lookup_status = "error"
    if status_code == 200 and isinstance(body, dict):
        raw = body.get("score")
        if isinstance(raw, (int, float)) and raw >= 0:
            score = raw
            lookup_status = "found"
        else:
            lookup_status = "not_found"
    elif status_code == 404:
        lookup_status = "not_found"
    elif status_code is None and OFFLINE:
        lookup_status = "offline_cache_miss"
    else:
        lookup_status = "error"

    cache_path.write_text(json.dumps({
        "fetched_at": utc_now(),
        "url": url,
        "http_status": status_code,
        "score": score,
        "status": lookup_status,
        "date": (body or {}).get("date") if isinstance(body, dict) else None,
        "scorecard_version": ((body or {}).get("scorecard") or {}).get("version")
        if isinstance(body, dict) else None,
        "error": error[:200] if error else "",
    }, indent=2), encoding="utf-8")
    return score, lookup_status


def is_valid_purl(purl: str) -> bool:
    return bool(re.match(r"^pkg:[A-Za-z0-9.+-]+/[^@]+(@[^?#]+)?(\?.*)?$", purl or ""))


def osv_purls_for_repo(repo: str) -> set[str]:
    path = RAW / "osv" / f"{repo_slug(repo)}.osv.json"
    purls: set[str] = set()
    if not path.exists():
        return purls
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return purls
    if not isinstance(data, dict):
        return purls
    for result in data.get("results") or []:
        for entry in result.get("packages") or []:
            purl = ((entry.get("package") or {}).get("purl") or "")
            if purl:
                purls.add(purl)
    return purls


def prefetch_registry(purls: list[str], workers: int = 4) -> None:
    """Fetch registry metadata once per unique package name, concurrently."""
    names = set()
    for purl in purls:
        parts = purl_parts(purl)
        if parts and parts[0] in ("npm", "pypi") and is_valid_purl(purl):
            names.add(("npm" if parts[0] == "npm" else "pypi", parts[1]))
    todo = sorted(names)
    print(f"[map_deps] registry prefetch: {len(todo)} unique package names", flush=True)
    done = 0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(lookup_registry, eco, name): (eco, name)
                   for eco, name in todo}
        for fut in as_completed(futures):
            done += 1
            try:
                fut.result()
            except Exception as exc:  # noqa: BLE001 - keep going, cache miss is recorded later
                print(f"[map_deps] registry error for {futures[fut]}: {exc}", flush=True)
            if done % 100 == 0:
                print(f"[map_deps] registry prefetch {done}/{len(todo)}", flush=True)


def prefetch_scorecard(purls: list[str], workers: int = 3) -> None:
    """Look up each single-candidate source repo once, with a small worker pool."""
    repos = set()
    for purl in purls:
        parts = purl_parts(purl)
        if not parts or parts[0] not in ("npm", "pypi") or not is_valid_purl(purl):
            continue
        eco = "npm" if parts[0] == "npm" else "pypi"
        metadata, _note = lookup_registry(eco, parts[1])
        candidates = extract_candidates(eco, metadata) if metadata else []
        if len(candidates) == 1:
            repos.add(candidates[0])
    todo = sorted(repos)
    print(f"[map_deps] scorecard prefetch: {len(todo)} unique source repos", flush=True)
    done = 0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(lookup_scorecard, repo): repo for repo in todo}
        for fut in as_completed(futures):
            done += 1
            try:
                fut.result()
            except Exception as exc:  # noqa: BLE001 - cache miss is recorded later
                print(f"[map_deps] scorecard error for {futures[fut]}: {exc}", flush=True)
            if done % 100 == 0:
                print(f"[map_deps] scorecard prefetch {done}/{len(todo)}", flush=True)


def main() -> int:
    packages = read_csv(PROCESSED / "packages.csv")
    sample_rows = read_csv(SAMPLE)

    unique_purls = sorted({row["purl"] for row in packages if row.get("purl")})
    prefetch_registry(unique_purls)
    prefetch_scorecard(unique_purls)

    map_rows = []
    status_counts: dict[str, int] = {}
    for purl in unique_purls:
        parts = purl_parts(purl)
        source_repo = ""
        scorecard_overall: object = ""
        scorecard_status = "not_attempted"
        map_status = "unmapped"
        if parts and parts[0] in ("npm", "pypi") and is_valid_purl(purl):
            ptype, name, _version = parts
            ecosystem = "npm" if ptype == "npm" else "pypi"
            metadata, note = lookup_registry(ecosystem, name)
            candidates = extract_candidates(ecosystem, metadata) if metadata else []
            if len(candidates) == 0:
                map_status = "unmapped"
            elif len(candidates) > 1:
                map_status = "ambiguous"
                source_repo = ";".join(candidates)
            else:
                source_repo = candidates[0]
                score, sc_status = lookup_scorecard(source_repo)
                scorecard_status = sc_status
                if score is not None:
                    map_status = "mapped_scored"
                    scorecard_overall = score
                else:
                    map_status = "mapped_no_score"
        status_counts[map_status] = status_counts.get(map_status, 0) + 1
        map_rows.append({
            "purl": purl,
            "source_repo": source_repo,
            "map_status": map_status,
            "scorecard_overall": scorecard_overall,
            "scorecard_status": scorecard_status,
        })
        if len(map_rows) % 100 == 0:
            print(f"[map_deps] mapped {len(map_rows)}/{len(unique_purls)} purls", flush=True)

    write_csv(PROCESSED / "dep_repo_map.csv", [
        "purl", "source_repo", "map_status", "scorecard_overall", "scorecard_status",
    ], map_rows)
    dep_map = {row["purl"]: row for row in map_rows}

    repos: list[str] = []
    for row in sample_rows:
        if row["repo"] not in repos:
            repos.append(row["repo"])

    coverage_rows = []
    for repo in repos:
        repo_pkgs = [p for p in packages if p["repo"] == repo]
        osv_purls = osv_purls_for_repo(repo)
        with_purl = [p for p in repo_pkgs if p.get("purl")]
        with_repo = [p for p in with_purl
                     if dep_map.get(p["purl"], {}).get("map_status")
                     in ("mapped_scored", "mapped_no_score")]
        with_scorecard = [p for p in with_purl
                          if dep_map.get(p["purl"], {}).get("map_status") == "mapped_scored"]
        with_osv = [p for p in with_purl if p["purl"] in osv_purls]
        coverage_rows.append({
            "repo": repo,
            "deps_total": len(repo_pkgs),
            "deps_with_purl": len(with_purl),
            "deps_with_repo": len(with_repo),
            "deps_with_scorecard": len(with_scorecard),
            "deps_with_osv_result": len(with_osv),
        })

    write_csv(PROCESSED / "coverage.csv", [
        "repo", "deps_total", "deps_with_purl", "deps_with_repo",
        "deps_with_scorecard", "deps_with_osv_result",
    ], coverage_rows)

    MAP_MANIFEST.parent.mkdir(parents=True, exist_ok=True)
    MAP_MANIFEST.write_text(json.dumps({
        "generated_at": utc_now(),
        "offline": OFFLINE,
        "unique_purls": len(unique_purls),
        "map_status_counts": status_counts,
        "registry_cache": str(REGISTRY_CACHE.relative_to(ROOT)),
        "scorecard_cache": str(SCORECARD_CACHE.relative_to(ROOT)),
        "data_sources": [
            "https://registry.npmjs.org/<name>/latest",
            "https://pypi.org/pypi/<name>/json",
            "https://api.securityscorecards.dev/projects/github.com/<owner>/<repo>",
        ],
    }, indent=2), encoding="utf-8")

    print(f"[map_deps] purls={len(unique_purls)} statuses={status_counts}")
    print(f"[map_deps] coverage rows={len(coverage_rows)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
