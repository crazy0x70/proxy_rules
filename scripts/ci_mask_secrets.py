"""Register GitHub Actions log masks for all secret upstream URLs, hosts, and tokens."""

from __future__ import annotations

import argparse
import json
import urllib.parse
from pathlib import Path

import yaml

GENERIC_SKIP = frozenset({"http://", "https://", "this_rule_set", "made_by"})


def collect_mask_values(upstreams_path: Path | None, sanitize_path: Path | None) -> list[str]:
    values: set[str] = set()

    if upstreams_path and upstreams_path.is_file():
        data = yaml.safe_load(upstreams_path.read_text(encoding="utf-8")) or {}
        upstreams = data.get("upstreams", {}) if isinstance(data, dict) else {}
        if isinstance(upstreams, dict):
            for key, block in upstreams.items():
                if len(str(key)) >= 3:
                    values.add(str(key))
                if not isinstance(block, dict):
                    continue
                for field in ("repo", "base_url"):
                    v = str(block.get(field) or "").strip()
                    if len(v) >= 3:
                        values.add(v)
                        for part in v.replace("https://", "").replace("http://", "").split("/"):
                            if len(part) >= 3:
                                values.add(part)
                for src in block.get("sources") or []:
                    if not isinstance(src, dict):
                        continue
                    url = str(src.get("url") or "").strip()
                    if not url:
                        continue
                    values.add(url)
                    parsed = urllib.parse.urlparse(url)
                    if parsed.netloc and parsed.netloc not in ("raw.githubusercontent.com", "github.com"):
                        values.add(parsed.netloc)
                    segs = [s for s in parsed.path.split("/") if s]
                    if parsed.netloc == "raw.githubusercontent.com" and len(segs) >= 2:
                        values.add(segs[0])
                        values.add(segs[1])
                        values.add(f"{segs[0]}/{segs[1]}")

    if sanitize_path and sanitize_path.is_file():
        sdata = json.loads(sanitize_path.read_text(encoding="utf-8"))
        for list_key in ("forbidden_tokens", "banned_attribution_tokens", "allowed_upstream_keys"):
            for item in sdata.get(list_key) or []:
                s = str(item).strip()
                if len(s) >= 3 and s.lower() not in GENERIC_SKIP:
                    values.add(s)
                    values.add(s.lower())

    return sorted(values, key=lambda x: (-len(x), x))


def main() -> int:
    parser = argparse.ArgumentParser(description="Emit GitHub Actions ::add-mask:: directives.")
    parser.add_argument("--upstreams", type=Path, default=None)
    parser.add_argument("--sanitize", type=Path, default=None)
    args = parser.parse_args()

    masks = collect_mask_values(args.upstreams, args.sanitize)
    for val in masks:
        if "\n" not in val and "\r" not in val:
            print(f"::add-mask::{val}")
    print(f"Registered {len(masks)} log masks.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
