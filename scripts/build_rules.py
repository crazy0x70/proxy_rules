"""Build, merge, deduplicate, and render multi-client proxy rulesets."""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import hashlib
import http.client
import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

import yaml

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from client_renderers import write_all_outputs  # noqa: E402
from rule_merger import (  # noqa: E402
    CATEGORIES,
    resolve_cross_category_conflicts,
)
from rule_parser import (  # noqa: E402
    RuleEntry,
    contains_forbidden_token,
    get_active_sanitize_policy,
    load_fakeip_seed_file,
    load_sanitize_policy,
    load_yaml_payload_file,
    parse_rules,
    summarize_entry_types,
)

REPO_ROOT = SCRIPT_DIR.parent
MAX_CONCURRENCY_PER_HOST = 4
DEFAULT_RETRIES = 4
DEFAULT_TIMEOUT_SEC = 45
USER_AGENT = "Mozilla/5.0 (compatible; ProxyRulesSync/1.0)"


class FetchError(RuntimeError):
    """Raised when fetching an upstream rule file fails or returns invalid content.

    Error messages intentionally omit raw URLs and hostnames so public CI logs
    never disclose upstream rule sources.
    """


def _is_html_body(content: bytes, content_type: str = "") -> bool:
    ct = content_type.lower()
    if "text/html" in ct or "application/xhtml" in ct:
        return True
    head = content[:512].lstrip().lower()
    return head.startswith((b"<!doctype", b"<html", b"<?xml"))


def _to_jsdelivr_url(raw_url: str) -> str | None:
    prefix = "https://raw.githubusercontent.com/"
    if not raw_url.startswith(prefix):
        return None
    rest = raw_url[len(prefix) :]
    parts = rest.split("/", 3)
    if len(parts) != 4:
        return None
    owner, repo, branch, path = parts
    return f"https://cdn.jsdelivr.net/gh/{owner}/{repo}@{branch}/{path}"


def _is_real_stdlib_urlopen() -> bool:
    fn = urllib.request.urlopen
    return getattr(fn, "__module__", "") == "urllib.request"


def _fetch_via_curl(url: str, timeout: int, *, source_label: str) -> bytes:
    proc = subprocess.run(
        [
            "curl",
            "-sS",
            "--fail-with-body",
            "-L",
            "--connect-timeout",
            "15",
            "--max-time",
            str(timeout),
            "--retry",
            "2",
            "--retry-delay",
            "1",
            "-A",
            USER_AGENT,
            url,
        ],
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise FetchError(f"curl transport failed (exit={proc.returncode}) for {source_label}")
    body = proc.stdout
    if _is_html_body(body):
        raise FetchError(f"Rejected HTML response body for {source_label}")
    return body


def _parse_retry_after(headers: Any) -> float | None:
    if headers is None:
        return None
    raw = headers.get("Retry-After")
    if not raw:
        return None
    try:
        secs = float(str(raw).strip())
    except ValueError:
        return None
    return max(1.0, min(secs, 30.0))


def _summarize_exc(exc: Exception | None) -> str:
    if exc is None:
        return "unknown error"
    if isinstance(exc, urllib.error.HTTPError):
        return f"HTTP {exc.code}"
    if isinstance(exc, FetchError):
        return str(exc)
    return type(exc).__name__


def fetch_url_bytes(
    url: str,
    *,
    source_label: str = "source",
    retries: int = DEFAULT_RETRIES,
    timeout: int = DEFAULT_TIMEOUT_SEC,
) -> bytes:
    """Fetch URL bytes with retry/backoff, HTTP 200 verification, and HTML rejection.

    Never echoes URLs or hostnames in raised errors.
    """
    last_exc: Exception | None = None
    fallback_eligible = False

    for attempt in range(retries):
        sleep_override: float | None = None
        try:
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": USER_AGENT,
                    "Accept": "text/plain, */*",
                },
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                status = getattr(resp, "status", 200)
                if status != 200:
                    raise FetchError(f"Unexpected HTTP {status} for {source_label}")
                content_type = ""
                if hasattr(resp, "headers") and resp.headers is not None:
                    content_type = str(resp.headers.get("Content-Type", ""))
                body = resp.read()
                if _is_html_body(body, content_type):
                    raise FetchError(f"Rejected HTML error/captive body for {source_label}")
                return body
        except urllib.error.HTTPError as exc:
            last_exc = exc
            if exc.code in (403, 429, 500, 502, 503, 504):
                fallback_eligible = True
            if exc.code == 429:
                sleep_override = _parse_retry_after(exc.headers) or (1.5 * (2**attempt))
            if exc.code in (400, 401, 404, 410):
                break
        except (
            http.client.IncompleteRead,
            http.client.RemoteDisconnected,
            ssl.SSLError,
            TimeoutError,
            OSError,
        ) as exc:
            last_exc = exc
            fallback_eligible = True
        except urllib.error.URLError as exc:
            last_exc = exc
            fallback_eligible = True
        except FetchError:
            raise
        except Exception as exc:
            last_exc = exc

        if attempt < retries - 1:
            time.sleep(sleep_override if sleep_override is not None else 0.5 * (2**attempt))

    # Only use curl/CDN fallback for real transport/rate-limit/CDN errors when urlopen is unmocked
    if fallback_eligible and _is_real_stdlib_urlopen():
        for curl_attempt in range(retries):
            try:
                return _fetch_via_curl(url, timeout=timeout, source_label=source_label)
            except Exception as curl_exc:
                last_exc = curl_exc
                if curl_attempt < retries - 1:
                    time.sleep(0.5 * (2**curl_attempt))
        mirror = _to_jsdelivr_url(url)
        if mirror:
            for mirror_attempt in range(retries):
                try:
                    return _fetch_via_curl(
                        mirror, timeout=timeout, source_label=f"{source_label}[mirror]"
                    )
                except Exception as mirror_exc:
                    last_exc = mirror_exc
                    if mirror_attempt < retries - 1:
                        time.sleep(0.5 * (2**mirror_attempt))

    raise FetchError(f"Failed to fetch {source_label} ({_summarize_exc(last_exc)})")


def cache_relpath_for_url(upstream_key: str, url: str) -> Path:
    parsed = urllib.parse.urlparse(url)
    digest = hashlib.sha256(url.encode("utf-8")).hexdigest()[:12]
    safe_name = Path(parsed.path).name or "rules.txt"
    return Path(upstream_key) / f"{digest}_{safe_name}"


def _read_upstreams_raw_text(config_path: Path | None) -> str:
    if config_path is not None and config_path.is_file():
        return config_path.read_text(encoding="utf-8")
    env_path = os.environ.get("UPSTREAMS_CONFIG_PATH", "").strip()
    if env_path:
        p = Path(env_path)
        if p.is_file():
            return p.read_text(encoding="utf-8")
    env_b64 = os.environ.get("UPSTREAMS_CONFIG_B64", "").strip()
    if env_b64:
        return base64.b64decode(env_b64).decode("utf-8")
    raise FileNotFoundError(
        "Upstream config not found. Provide --config, UPSTREAMS_CONFIG_PATH, or UPSTREAMS_CONFIG_B64."
    )


def load_upstreams_config(config_path: Path | None) -> dict[str, Any]:
    raw_text = _read_upstreams_raw_text(config_path)
    if contains_forbidden_token(raw_text):
        raise ValueError("Forbidden token detected in upstream configuration")
    data = yaml.safe_load(raw_text)
    if not isinstance(data, dict) or "upstreams" not in data:
        raise ValueError("Invalid upstream config format: missing 'upstreams' mapping")
    upstreams = data["upstreams"]
    if not isinstance(upstreams, dict) or not upstreams:
        raise ValueError("Invalid upstream config format: 'upstreams' must be a non-empty mapping")

    policy = get_active_sanitize_policy()
    if policy.allowed_upstream_keys and set(upstreams.keys()) != set(policy.allowed_upstream_keys):
        raise ValueError(
            f"Upstream group count/keys mismatch against sanitize policy (count={len(upstreams)})"
        )

    for idx, (_key, block) in enumerate(upstreams.items(), start=1):
        sources = (block or {}).get("sources", [])
        if not isinstance(sources, list):
            raise ValueError(f"Invalid sources list in upstream group #{idx}")
        for sidx, src in enumerate(sources, start=1):
            cat = src.get("category")
            if cat not in CATEGORIES:
                raise ValueError(f"Unknown category '{cat}' in upstream group #{idx} item #{sidx}")
            url_low = str(src.get("url", "")).lower()
            if "ai.yaml" in url_low or "fakeip-filter.list" in url_low:
                raise ValueError(
                    f"Disallowed static seed source referenced in upstream group #{idx} item #{sidx}"
                )
    return upstreams


def fetch_all_to_cache(
    upstreams: dict[str, Any],
    staging_cache_dir: Path,
    *,
    max_per_host: int = MAX_CONCURRENCY_PER_HOST,
) -> dict[str, bytes]:
    """Concurrently fetch all upstream sources with bounded per-host concurrency."""
    tasks: list[tuple[int, str, dict[str, Any]]] = []
    idx = 0
    for upstream_key, block in upstreams.items():
        for src in block.get("sources", []):
            idx += 1
            tasks.append((idx, upstream_key, src))

    host_locks: dict[str, threading.Semaphore] = {}
    lock_guard = threading.Lock()

    def get_sem(host: str) -> threading.Semaphore:
        with lock_guard:
            if host not in host_locks:
                host_locks[host] = threading.Semaphore(max_per_host)
            return host_locks[host]

    def worker(item: tuple[int, str, dict[str, Any]]) -> tuple[str, bytes]:
        seq, upstream_key, src = item
        url = src["url"]
        cat = src.get("category", "unknown")
        fmt = src.get("format", "unknown")
        label = f"src#{seq:03d}[{cat}/{fmt}]"
        host = urllib.parse.urlparse(url).netloc
        sem = get_sem(host)
        with sem:
            data = fetch_url_bytes(url, source_label=label)
        rel = cache_relpath_for_url(upstream_key, url)
        dest = staging_cache_dir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        return url, data

    results: dict[str, bytes] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        future_map = {pool.submit(worker, t): t for t in tasks}
        for future in concurrent.futures.as_completed(future_map):
            url, data = future.result()
            results[url] = data
    return results


def _sha256_sorted_lines(lines: list[str]) -> str:
    payload = "\n".join(sorted(lines)).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def run_build(
    *,
    fetch: bool,
    dry_run: bool,
    config_path: Path | None,
    sanitize_config_path: Path | None,
    seeds_dir: Path,
    cache_dir: Path,
    output_dir: Path,
    report_path: Path,
) -> dict[str, Any]:
    load_sanitize_policy(sanitize_config_path)
    upstreams = load_upstreams_config(config_path)

    # Load static pinned seeds (never fetched over network)
    ai_seed_path = seeds_dir / "ai.yaml"
    fakeip_seed_path = seeds_dir / "fakeip-filter.list"
    ai_seed_entries = load_yaml_payload_file(str(ai_seed_path), pinned=True)
    fakeip_entries = load_fakeip_seed_file(str(fakeip_seed_path))
    ai_seed_raw_lines = [
        str(x).strip()
        for x in (yaml.safe_load(ai_seed_path.read_text(encoding="utf-8")) or {}).get(
            "payload", []
        )
        if str(x).strip()
    ]

    raw_by_category: dict[str, list[RuleEntry]] = {cat: [] for cat in CATEGORIES}
    raw_by_category["AI"].extend(ai_seed_entries)

    with tempfile.TemporaryDirectory(prefix="proxy_rules_build_") as tmp_str:
        tmp_root = Path(tmp_str)
        staging_cache = tmp_root / "cache"
        staging_dist = tmp_root / "dist"

        if fetch:
            staging_cache.mkdir(parents=True, exist_ok=True)
            fetched_map = fetch_all_to_cache(upstreams, staging_cache)
            active_cache = staging_cache
        else:
            fetched_map = {}
            if not cache_dir.exists():
                raise FileNotFoundError(
                    f"Offline cache directory not found: {cache_dir}. Run with --fetch first."
                )
            active_cache = cache_dir

        # Parse all upstream sources (fail-closed if any cached file missing or invalid)
        seq = 0
        for upstream_key, block in upstreams.items():
            for src in block.get("sources", []):
                seq += 1
                url = src["url"]
                cat = src["category"]
                fmt = src["format"]
                label = f"src#{seq:03d}[{cat}/{fmt}]"
                allow_empty = bool(src.get("allow_empty", False))
                if fetch:
                    raw_bytes = fetched_map[url]
                else:
                    cached_file = active_cache / cache_relpath_for_url(upstream_key, url)
                    if not cached_file.exists():
                        raise FileNotFoundError(f"Missing cached upstream file for {label}")
                    raw_bytes = cached_file.read_bytes()

                if _is_html_body(raw_bytes):
                    raise FetchError(f"Cached file contains HTML body for {label}")

                text = raw_bytes.decode("utf-8-sig", errors="replace")
                parsed, _skipped = parse_rules(text, fmt, pinned=False)
                if not parsed and not allow_empty:
                    non_comment = [
                        ln.strip()
                        for ln in text.splitlines()
                        if ln.strip() and not ln.strip().startswith(("#", "//", ";"))
                    ]
                    if non_comment:
                        raise ValueError(f"Zero valid rules parsed from non-empty {label}")
                raw_by_category[cat].extend(parsed)

        # Resolve intra-category dedup + cross-category conflicts
        resolved_by_cat, intra_stats, conflicts = resolve_cross_category_conflicts(
            raw_by_category
        )

        # Render multi-client artifacts into staging_dist
        render_stats, fakeip_stats = write_all_outputs(
            staging_dist, resolved_by_cat, fakeip_entries
        )

        # Build deterministic, attribution-free manifest
        manifest: dict[str, Any] = {
            "schema_version": 1,
            "categories_order": list(CATEGORIES),
            "seeds": {
                "ai_count": len(ai_seed_raw_lines),
                "ai_sha256": _sha256_sorted_lines(ai_seed_raw_lines),
                "fakeip_count": len(fakeip_entries),
                "fakeip_sha256": _sha256_sorted_lines(fakeip_entries),
            },
            "categories": {},
            "cross_category_conflicts": [c.to_dict() for c in conflicts],
            "fakeip": fakeip_stats,
            "totals": {
                "categories": len(CATEGORIES),
                "merged_rules": sum(len(v) for v in resolved_by_cat.values()),
                "cross_category_resolved": sum(c.count for c in conflicts),
                "mihomo_domain": sum(r.mihomo_domain for r in render_stats.values()),
                "mihomo_ip": sum(r.mihomo_ip for r in render_stats.values()),
                "mihomo_classical": sum(
                    r.mihomo_classical for r in render_stats.values()
                ),
                "loon": sum(r.loon for r in render_stats.values()),
                "quantumultx": sum(r.quantumultx for r in render_stats.values()),
            },
        }
        for cat in CATEGORIES:
            manifest["categories"][cat] = {
                "priority": CATEGORIES.index(cat) + 1,
                "intra_dedup": intra_stats[cat].to_dict(),
                "merged_count": len(resolved_by_cat[cat]),
                "rule_types": summarize_entry_types(resolved_by_cat[cat]),
                "rendered": render_stats[cat].to_dict(),
            }

        manifest_json = json.dumps(manifest, indent=2, sort_keys=True) + "\n"

        if not dry_run:
            # Commit cache if fetched
            if fetch:
                cache_dir.parent.mkdir(parents=True, exist_ok=True)
                if cache_dir.exists():
                    shutil.rmtree(cache_dir)
                shutil.copytree(staging_cache, cache_dir)

            # Commit dist atomically via sibling temp swap
            output_dir.parent.mkdir(parents=True, exist_ok=True)
            swap_dir = output_dir.parent / f".{output_dir.name}.staging.{os.getpid()}"
            if swap_dir.exists():
                shutil.rmtree(swap_dir)
            shutil.copytree(staging_dist, swap_dir)
            old_dir = output_dir.parent / f".{output_dir.name}.old.{os.getpid()}"
            if old_dir.exists():
                shutil.rmtree(old_dir)
            if output_dir.exists():
                output_dir.rename(old_dir)
            swap_dir.rename(output_dir)
            if old_dir.exists():
                shutil.rmtree(old_dir)

            # Write manifest
            report_path.parent.mkdir(parents=True, exist_ok=True)
            report_path.write_text(manifest_json, encoding="utf-8")

        return manifest


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Fetch, merge, deduplicate, and render multi-client proxy rulesets."
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--fetch",
        action="store_true",
        help="Fetch latest upstream rules into cache before building.",
    )
    mode.add_argument(
        "--offline",
        action="store_true",
        help="Build using cached upstream rules only (no network calls).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Run full merge and render in temp dir without mutating dist/ or reports/.",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=REPO_ROOT / "config" / "upstreams.yaml",
        help="Path to upstream configuration YAML (or set UPSTREAMS_CONFIG_PATH/B64).",
    )
    parser.add_argument(
        "--sanitize-config",
        type=Path,
        default=None,
        help="Path to sanitize policy JSON (or set SANITIZE_CONFIG_PATH/B64).",
    )
    parser.add_argument(
        "--seeds-dir",
        type=Path,
        default=REPO_ROOT / "seeds",
        help="Directory containing static seed files.",
    )
    parser.add_argument(
        "--cache-dir",
        type=Path,
        default=REPO_ROOT / ".cache" / "upstreams",
        help="Directory for cached upstream downloads.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=REPO_ROOT / "dist",
        help="Output directory for generated client rulesets.",
    )
    parser.add_argument(
        "--report-path",
        type=Path,
        default=REPO_ROOT / "reports" / "manifest.json",
        help="Output path for build manifest JSON.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    use_fetch = bool(args.fetch)
    if not args.fetch and not args.offline:
        use_fetch = False

    manifest = run_build(
        fetch=use_fetch,
        dry_run=bool(args.dry_run),
        config_path=args.config,
        sanitize_config_path=args.sanitize_config,
        seeds_dir=args.seeds_dir,
        cache_dir=args.cache_dir,
        output_dir=args.output_dir,
        report_path=args.report_path,
    )
    totals = manifest["totals"]
    print(
        f"Build {'(dry-run) ' if args.dry_run else ''}complete: "
        f"categories={totals['categories']}, "
        f"merged_rules={totals['merged_rules']}, "
        f"conflicts_resolved={totals['cross_category_resolved']}, "
        f"mihomo_classical={totals['mihomo_classical']}, "
        f"loon={totals['loon']}, "
        f"quantumultx={totals['quantumultx']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
