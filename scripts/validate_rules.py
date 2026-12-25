"""Automated validation gate for generated proxy rulesets, seeds, privacy, and workflows."""

from __future__ import annotations

import argparse
import configparser
import ipaddress
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

import yaml

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from rule_merger import CATEGORIES, _PrefixIndex  # noqa: E402
from rule_parser import (  # noqa: E402
    DEFAULT_ATTRIBUTION_TOKENS,
    contains_forbidden_token,
    get_active_sanitize_policy,
    load_fakeip_seed_file,
    load_sanitize_policy,
    load_yaml_payload_file,
    normalize_classical_rule,
)

REPO_ROOT = SCRIPT_DIR.parent

LOON_SUPPORTED_TYPES = frozenset(
    {
        "DOMAIN",
        "DOMAIN-SUFFIX",
        "DOMAIN-KEYWORD",
        "DOMAIN-WILDCARD",
        "IP-CIDR",
        "IP-CIDR6",
        "IP-ASN",
        "DEST-PORT",
        "SRC-PORT",
        "PROCESS-NAME",
        "USER-AGENT",
    }
)

QX_SUPPORTED_TYPES = frozenset(
    {
        "HOST",
        "HOST-SUFFIX",
        "HOST-KEYWORD",
        "HOST-WILDCARD",
        "IP-CIDR",
        "IP6-CIDR",
        "IP-ASN",
        "USER-AGENT",
    }
)

SKIP_SCAN_DIRS = frozenset({".git", ".cache", "__pycache__", ".pytest_cache", "local_docs"})
SKIP_PUBLIC_SOURCE_DIRS = frozenset(
    {".git", ".cache", "__pycache__", ".pytest_cache", "config", "local_docs", "dist"}
)

ALLOWED_PUBLIC_URL_PREFIXES: tuple[str, ...] = (
    "https://raw.githubusercontent.com/crazy0x70/proxy_rules/",
    "https://github.com/crazy0x70/proxy_rules",
)


def _iter_non_comment_lines(text: str) -> list[str]:
    out: list[str] = []
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith("#") or s.startswith(";") or s.startswith("//"):
            continue
        out.append(s)
    return out


def _parent_suffixes(domain: str, *, include_self: bool) -> list[str]:
    labels = domain.split(".")
    start = 0 if include_self else 1
    return [".".join(labels[i:]) for i in range(start, len(labels)) if labels[i]]


def _is_entry_semantically_covered(
    target_type: str,
    target_val: str,
    rule_keys: set[tuple[str, str]],
    suffixes: set[str],
    v4_nets: list[ipaddress.IPv4Network],
    v6_nets: list[ipaddress.IPv6Network],
) -> bool:
    if (target_type, target_val) in rule_keys:
        return True
    if target_type == "DOMAIN":
        return any(s in suffixes for s in _parent_suffixes(target_val, include_self=True))
    if target_type == "DOMAIN-SUFFIX":
        return any(s in suffixes for s in _parent_suffixes(target_val, include_self=False))
    if target_type == "IP-CIDR":
        net = ipaddress.ip_network(target_val, strict=False)
        return any(net.subnet_of(super_net) for super_net in v4_nets)  # type: ignore[arg-type]
    if target_type == "IP-CIDR6":
        net = ipaddress.ip_network(target_val, strict=False)
        return any(net.subnet_of(super_net) for super_net in v6_nets)  # type: ignore[arg-type]
    return False


def _has_disallowed_attribution(
    text: str,
    *,
    allow_urls: bool,
    allow_generic_canaries: bool = False,
    allow_fakeip_hosts: bool,
) -> bool:
    policy = get_active_sanitize_policy()
    low = text.lower()
    exc_tok = policy.allowed_fakeip_exception_token
    for token in policy.banned_attribution_tokens:
        if allow_urls and token in ("http://", "https://"):
            continue
        if allow_generic_canaries and token in DEFAULT_ATTRIBUTION_TOKENS:
            continue
        if token not in low:
            continue
        if allow_fakeip_hosts and exc_tok and token == exc_tok:
            scrubbed = low
            for allowed_host in policy.allowed_fakeip_exception_hosts:
                scrubbed = scrubbed.replace(allowed_host, "")
            if exc_tok not in scrubbed:
                continue
        return True
    return False


def validate_all(
    *,
    repo_root: Path = REPO_ROOT,
    dist_dir: Path | None = None,
    report_path: Path | None = None,
    config_path: Path | None = None,
    sanitize_config_path: Path | None = None,
) -> tuple[bool, list[str], dict[str, Any]]:
    policy = load_sanitize_policy(sanitize_config_path)

    dist_dir = dist_dir or (repo_root / "dist")
    report_path = report_path or (repo_root / "reports" / "manifest.json")
    seeds_dir = repo_root / "seeds"
    workflow_path = repo_root / ".github" / "workflows" / "update-rules.yml"

    errors: list[str] = []

    # 1. Workspace-wide forbidden token scan (never echoes matched secret tokens)
    scanned_files = 0
    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_SCAN_DIRS]
        for fname in filenames:
            if fname.endswith(".pyc"):
                continue
            fpath = Path(dirpath) / fname
            rel = fpath.relative_to(repo_root)
            # Skip local gitignored sanitize policy definition itself
            if rel.as_posix() == "config/sanitize.json":
                continue
            scanned_files += 1
            try:
                content = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError as exc:
                errors.append(f"Failed reading {rel}: {exc}")
                continue
            if contains_forbidden_token(content):
                errors.append(f"Forbidden token detected in {rel}")

    # 1b. Public-tracked source tree zero-attribution leak scan
    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_PUBLIC_SOURCE_DIRS]
        for fname in filenames:
            if fname.endswith(".pyc"):
                continue
            fpath = Path(dirpath) / fname
            rel = fpath.relative_to(repo_root)
            try:
                content = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            is_fakeip_seed = rel.as_posix() == "seeds/fakeip-filter.list"
            is_code_or_test = rel.parts[0] in ("scripts", "tests")
            if _has_disallowed_attribution(
                content,
                allow_urls=True,
                allow_generic_canaries=is_code_or_test,
                allow_fakeip_hosts=is_fakeip_seed,
            ):
                errors.append(f"Upstream attribution token leaked into public repo file {rel}")

    # 2. Attribution & URL scan across dist/ and reports/manifest.json
    dist_files = sorted(p for p in dist_dir.rglob("*") if p.is_file()) if dist_dir.exists() else []
    if not dist_files:
        errors.append(f"No output files found under {dist_dir}")

    files_to_check = list(dist_files)
    if report_path.exists():
        files_to_check.append(report_path)
    else:
        errors.append(f"Missing manifest report: {report_path}")

    for fpath in files_to_check:
        text = fpath.read_text(encoding="utf-8")
        is_fakeip_file = "fakeip-filter" in fpath.name
        if contains_forbidden_token(text):
            errors.append(f"Forbidden token found in {fpath.name}")
        if _has_disallowed_attribution(
            text,
            allow_urls=False,
            allow_fakeip_hosts=is_fakeip_file,
        ):
            errors.append(f"Banned attribution or URL detected in {fpath}")

    # 3. Validate format & syntax of all 25 categories across Mihomo, Loon, Quantumult X
    classical_parsed_by_cat: dict[str, list[Any]] = {}
    for cat in CATEGORIES:
        # Mihomo domain YAML + TXT
        dom_yaml = dist_dir / "mihomo" / "domain" / f"{cat}.yaml"
        dom_txt = dist_dir / "mihomo" / "domain" / f"{cat}.txt"
        if not dom_yaml.exists() or not dom_txt.exists():
            errors.append(f"Missing Mihomo domain files for {cat}")
        else:
            ydata = yaml.safe_load(dom_yaml.read_text(encoding="utf-8"))
            if not isinstance(ydata, dict) or not isinstance(ydata.get("payload"), list):
                errors.append(f"Invalid YAML payload structure in {dom_yaml}")
            else:
                txt_lines = _iter_non_comment_lines(dom_txt.read_text(encoding="utf-8"))
                if [str(x) for x in ydata["payload"]] != txt_lines:
                    errors.append(f"Mismatch between {dom_yaml} and {dom_txt}")
                for item in txt_lines:
                    if "," in item or " " in item or "*" in item or "?" in item:
                        errors.append(f"Invalid domainset entry '{item}' in {dom_txt}")

        # Mihomo ip YAML + TXT
        ip_yaml = dist_dir / "mihomo" / "ip" / f"{cat}.yaml"
        ip_txt = dist_dir / "mihomo" / "ip" / f"{cat}.txt"
        if not ip_yaml.exists() or not ip_txt.exists():
            errors.append(f"Missing Mihomo ip files for {cat}")
        else:
            ydata = yaml.safe_load(ip_yaml.read_text(encoding="utf-8"))
            if not isinstance(ydata, dict) or not isinstance(ydata.get("payload"), list):
                errors.append(f"Invalid YAML payload structure in {ip_yaml}")
            else:
                txt_lines = _iter_non_comment_lines(ip_txt.read_text(encoding="utf-8"))
                if [str(x) for x in ydata["payload"]] != txt_lines:
                    errors.append(f"Mismatch between {ip_yaml} and {ip_txt}")
                for item in txt_lines:
                    try:
                        ipaddress.ip_network(item, strict=False)
                    except ValueError:
                        errors.append(f"Invalid IP CIDR '{item}' in {ip_txt}")

        # Mihomo classical YAML
        cls_yaml = dist_dir / "mihomo" / "classical" / f"{cat}.yaml"
        if not cls_yaml.exists():
            errors.append(f"Missing Mihomo classical file for {cat}")
        else:
            ydata = yaml.safe_load(cls_yaml.read_text(encoding="utf-8"))
            if not isinstance(ydata, dict) or not isinstance(ydata.get("payload"), list):
                errors.append(f"Invalid YAML payload structure in {cls_yaml}")
            else:
                cat_entries = []
                for item in ydata["payload"]:
                    entry = normalize_classical_rule(str(item))
                    if entry is None or entry.rule_type == "USER-AGENT":
                        errors.append(f"Invalid classical rule '{item}' in {cls_yaml}")
                    else:
                        cat_entries.append(entry)
                classical_parsed_by_cat[cat] = cat_entries

        # Loon .list
        loon_list = dist_dir / "loon" / f"{cat}.list"
        if not loon_list.exists():
            errors.append(f"Missing Loon rule file for {cat}")
        else:
            for line in _iter_non_comment_lines(loon_list.read_text(encoding="utf-8")):
                rtype = line.split(",", 1)[0].strip().upper()
                if rtype not in LOON_SUPPORTED_TYPES:
                    errors.append(f"Unsupported Loon rule '{line}' in {loon_list}")

        # Quantumult X .list
        qx_list = dist_dir / "quantumultx" / f"{cat}.list"
        if not qx_list.exists():
            errors.append(f"Missing Quantumult X rule file for {cat}")
        else:
            for line in _iter_non_comment_lines(qx_list.read_text(encoding="utf-8")):
                parts = [p.strip() for p in line.split(",")]
                if len(parts) not in (3, 4):
                    errors.append(f"Invalid QX field count in '{line}' ({qx_list})")
                    continue
                if parts[0].upper() not in QX_SUPPORTED_TYPES:
                    errors.append(f"Unsupported QX rule type '{parts[0]}' in {qx_list}")
                if parts[2] != cat:
                    errors.append(f"QX policy mismatch '{parts[2]}' != '{cat}' in {qx_list}")
                if len(parts) == 4 and parts[3].lower() != "no-resolve":
                    errors.append(f"Invalid QX option '{parts[3]}' in {qx_list}")

    # 4. Validate FakeIP artifacts & 100% seed coverage
    ai_seed_entries = load_yaml_payload_file(str(seeds_dir / "ai.yaml"), pinned=True)
    fakeip_seed_entries = load_fakeip_seed_file(str(seeds_dir / "fakeip-filter.list"))

    ai_entries = classical_parsed_by_cat.get("AI", [])
    ai_keys = {e.key for e in ai_entries}
    ai_suffixes = {e.value for e in ai_entries if e.rule_type == "DOMAIN-SUFFIX"}
    ai_v4 = [
        ipaddress.ip_network(e.value, strict=False)
        for e in ai_entries
        if e.rule_type == "IP-CIDR"
    ]
    ai_v6 = [
        ipaddress.ip_network(e.value, strict=False)
        for e in ai_entries
        if e.rule_type == "IP-CIDR6"
    ]

    for seed in ai_seed_entries:
        if not _is_entry_semantically_covered(
            seed.rule_type, seed.value, ai_keys, ai_suffixes, ai_v4, ai_v6  # type: ignore[arg-type]
        ):
            errors.append(
                f"AI seed rule missing semantic coverage in Mihomo AI.yaml: {seed.format_classical()}"
            )

    loon_ai_path = dist_dir / "loon" / "AI.list"
    if loon_ai_path.exists():
        loon_entries = [
            e
            for ln in _iter_non_comment_lines(loon_ai_path.read_text(encoding="utf-8"))
            if (e := normalize_classical_rule(ln)) is not None
        ]
        l_keys = {e.key for e in loon_entries}
        l_suf = {e.value for e in loon_entries if e.rule_type == "DOMAIN-SUFFIX"}
        l_v4 = [ipaddress.ip_network(e.value, strict=False) for e in loon_entries if e.rule_type == "IP-CIDR"]
        l_v6 = [ipaddress.ip_network(e.value, strict=False) for e in loon_entries if e.rule_type == "IP-CIDR6"]
        for seed in ai_seed_entries:
            if seed.rule_type == "DOMAIN-REGEX":
                continue
            if not _is_entry_semantically_covered(
                seed.rule_type, seed.value, l_keys, l_suf, l_v4, l_v6  # type: ignore[arg-type]
            ):
                errors.append(
                    f"AI seed rule missing semantic coverage in Loon AI.list: {seed.format_classical()}"
                )

    qx_ai_path = dist_dir / "quantumultx" / "AI.list"
    if qx_ai_path.exists():
        qx_type_rev = {
            "HOST": "DOMAIN",
            "HOST-SUFFIX": "DOMAIN-SUFFIX",
            "HOST-KEYWORD": "DOMAIN-KEYWORD",
            "HOST-WILDCARD": "DOMAIN-WILDCARD",
            "IP-CIDR": "IP-CIDR",
            "IP6-CIDR": "IP-CIDR6",
            "IP-ASN": "IP-ASN",
            "USER-AGENT": "USER-AGENT",
        }
        q_keys: set[tuple[str, str]] = set()
        q_suf: set[str] = set()
        q_v4: list[ipaddress.IPv4Network] = []
        q_v6: list[ipaddress.IPv6Network] = []
        for ln in _iter_non_comment_lines(qx_ai_path.read_text(encoding="utf-8")):
            parts = [p.strip() for p in ln.split(",")]
            if len(parts) < 2:
                continue
            mapped = qx_type_rev.get(parts[0].upper())
            if not mapped:
                continue
            val = parts[1]
            q_keys.add((mapped, val))
            if mapped == "DOMAIN-SUFFIX":
                q_suf.add(val)
            elif mapped == "IP-CIDR":
                q_v4.append(ipaddress.ip_network(val, strict=False))  # type: ignore[arg-type]
            elif mapped == "IP-CIDR6":
                q_v6.append(ipaddress.ip_network(val, strict=False))  # type: ignore[arg-type]
        for seed in ai_seed_entries:
            if seed.rule_type in ("DOMAIN-REGEX", "PROCESS-NAME", "SRC-PORT", "DST-PORT"):
                continue
            if not _is_entry_semantically_covered(
                seed.rule_type, seed.value, q_keys, q_suf, q_v4, q_v6
            ):
                errors.append(
                    f"AI seed rule missing semantic coverage in QX AI.list: {seed.format_classical()}"
                )

    mihomo_fip_yaml = dist_dir / "mihomo" / "fakeip-filter.yaml"
    mihomo_fip_list = dist_dir / "mihomo" / "fakeip-filter.list"
    if not mihomo_fip_yaml.exists() or not mihomo_fip_list.exists():
        errors.append("Missing Mihomo fakeip-filter files")
    else:
        fip_y = yaml.safe_load(mihomo_fip_yaml.read_text(encoding="utf-8"))
        fip_payload = [str(x) for x in (fip_y or {}).get("payload", [])]
        fip_lines = _iter_non_comment_lines(mihomo_fip_list.read_text(encoding="utf-8"))
        if set(fip_payload) != set(fakeip_seed_entries) or len(fip_payload) != len(fakeip_seed_entries):
            errors.append("Mihomo fakeip-filter.yaml does not match 100% of fakeip seed")
        if set(fip_lines) != set(fakeip_seed_entries) or len(fip_lines) != len(fakeip_seed_entries):
            errors.append("Mihomo fakeip-filter.list does not match 100% of fakeip seed")

    for client, fname, section, key in (
        ("Loon", "fakeip-filter.conf", "General", "real-ip"),
        ("QuantumultX", "fakeip-filter.conf", "general", "dns_exclusion_list"),
    ):
        subdir = "loon" if client == "Loon" else "quantumultx"
        conf_path = dist_dir / subdir / fname
        if not conf_path.exists():
            errors.append(f"Missing {client} {fname}")
            continue
        cp = configparser.ConfigParser()
        cp.read_string(conf_path.read_text(encoding="utf-8"))
        if not cp.has_section(section) or not cp.has_option(section, key):
            errors.append(f"Invalid INI structure in {conf_path}")
            continue
        raw_vals = cp.get(section, key)
        items = [x.strip() for x in raw_vals.split(",") if x.strip()]
        item_set = set(items)
        if "*" in item_set:
            errors.append(f"Bare '*' must not appear in {conf_path}")
        for seed_entry in fakeip_seed_entries:
            if seed_entry == "*":
                continue
            if seed_entry.startswith("+."):
                dom = seed_entry[2:]
                if dom not in item_set or f"*.{dom}" not in item_set:
                    errors.append(
                        f"Missing expanded FakeIP entry for '{seed_entry}' in {conf_path}"
                    )
            else:
                if seed_entry not in item_set:
                    errors.append(f"Missing FakeIP entry '{seed_entry}' in {conf_path}")

    # 5. Cross-category duplicate / subsumption invariant check across 25 categories
    seen_keys: dict[tuple[str, str], str] = {}
    seen_suffixes: dict[str, str] = {}
    seen_v4 = _PrefixIndex(4)
    seen_v6 = _PrefixIndex(6)
    ai_pinned_keys = {e.key for e in ai_seed_entries}
    ai_seed_domains = [e.value for e in ai_seed_entries if e.rule_type in ("DOMAIN", "DOMAIN-SUFFIX")]
    ai_seed_v4 = [ipaddress.ip_network(e.value, strict=False) for e in ai_seed_entries if e.rule_type == "IP-CIDR"]
    ai_seed_v6 = [ipaddress.ip_network(e.value, strict=False) for e in ai_seed_entries if e.rule_type == "IP-CIDR6"]

    def _is_ai_pinned_entry(entry: Any) -> bool:
        if entry.key in ai_pinned_keys:
            return True
        if entry.rule_type == "DOMAIN-SUFFIX":
            suf = entry.value
            return any(d == suf or d.endswith("." + suf) for d in ai_seed_domains)
        if entry.rule_type == "IP-CIDR":
            net = ipaddress.ip_network(entry.value, strict=False)
            return any(s.subnet_of(net) for s in ai_seed_v4)  # type: ignore[arg-type]
        if entry.rule_type == "IP-CIDR6":
            net = ipaddress.ip_network(entry.value, strict=False)
            return any(s.subnet_of(net) for s in ai_seed_v6)  # type: ignore[arg-type]
        return False

    for cat in CATEGORIES:
        entries = classical_parsed_by_cat.get(cat, [])
        for e in entries:
            is_ai_pinned = cat == "AI" and _is_ai_pinned_entry(e)
            if not is_ai_pinned:
                if e.key in seen_keys:
                    errors.append(
                        f"Cross-category duplicate {e.format_classical()} in {cat} (already in {seen_keys[e.key]})"
                    )
                if e.rule_type == "DOMAIN":
                    for s in _parent_suffixes(e.value, include_self=True):
                        if s in seen_suffixes:
                            errors.append(
                                f"Cross-category domain subsumption leak {e.format_classical()} in {cat} (covered by {seen_suffixes[s]})"
                            )
                            break
                elif e.rule_type == "DOMAIN-SUFFIX":
                    for s in _parent_suffixes(e.value, include_self=False):
                        if s in seen_suffixes:
                            errors.append(
                                f"Cross-category suffix subsumption leak {e.format_classical()} in {cat} (covered by {seen_suffixes[s]})"
                            )
                            break
                elif e.rule_type == "IP-CIDR":
                    net = ipaddress.ip_network(e.value, strict=False)
                    owner = seen_v4.find_covering_owner(net)  # type: ignore[arg-type]
                    if owner is not None:
                        errors.append(
                            f"Cross-category IP-CIDR subsumption leak {e.format_classical()} in {cat} (covered by {owner})"
                        )
                elif e.rule_type == "IP-CIDR6":
                    net = ipaddress.ip_network(e.value, strict=False)
                    owner = seen_v6.find_covering_owner(net)  # type: ignore[arg-type]
                    if owner is not None:
                        errors.append(
                            f"Cross-category IP-CIDR6 subsumption leak {e.format_classical()} in {cat} (covered by {owner})"
                        )
        for e in entries:
            seen_keys.setdefault(e.key, cat)
            if e.rule_type == "DOMAIN-SUFFIX":
                seen_suffixes.setdefault(e.value, cat)
            elif e.rule_type == "IP-CIDR":
                seen_v4.add(ipaddress.ip_network(e.value, strict=False), cat)  # type: ignore[arg-type]
            elif e.rule_type == "IP-CIDR6":
                seen_v6.add(ipaddress.ip_network(e.value, strict=False), cat)  # type: ignore[arg-type]

    # 6. Audit upstream config (if provided or locally available) & workflow
    active_cfg = config_path
    if active_cfg is None:
        env_cfg = os.environ.get("UPSTREAMS_CONFIG_PATH", "").strip()
        if env_cfg:
            active_cfg = Path(env_cfg)
        elif (repo_root / "config" / "upstreams.yaml").is_file():
            active_cfg = repo_root / "config" / "upstreams.yaml"

    if active_cfg is not None and active_cfg.is_file():
        raw_cfg = active_cfg.read_text(encoding="utf-8")
        if contains_forbidden_token(raw_cfg):
            errors.append("Forbidden token detected in upstream configuration")
        cfg = yaml.safe_load(raw_cfg)
        upstreams = (cfg or {}).get("upstreams", {})
        if policy.allowed_upstream_keys and set(upstreams.keys()) != set(policy.allowed_upstream_keys):
            errors.append(f"Upstream config keys mismatch policy (count={len(upstreams)})")
        for _k, block in upstreams.items():
            for src in (block or {}).get("sources", []):
                u_low = str(src.get("url", "")).lower()
                if "ai.yaml" in u_low or "fakeip-filter.list" in u_low:
                    errors.append("Static seed file must not appear in daily upstream fetch queue")

    if not workflow_path.exists():
        errors.append(f"Missing {workflow_path}")
    else:
        wf_text = workflow_path.read_text(encoding="utf-8")
        wf = yaml.safe_load(wf_text)
        if not isinstance(wf, dict):
            errors.append("Invalid workflow YAML")
        else:
            perms = wf.get("permissions", {})
            if not isinstance(perms, dict) or perms.get("contents") != "write":
                errors.append("Workflow permissions.contents must be 'write'")
            triggers = wf.get("on", wf.get(True, {}))
            sched = triggers.get("schedule") if isinstance(triggers, dict) else None
            if not sched or not isinstance(sched, list) or not any("cron" in s for s in sched if isinstance(s, dict)):
                errors.append("Workflow must define a daily schedule.cron trigger")
            for required in (
                "UPSTREAMS_CONFIG_B64",
                "SANITIZE_CONFIG_B64",
                "ci_mask_secrets.py",
                "build_rules.py",
                "--fetch",
                "validate_rules.py",
                "publish_release.sh",
            ):
                if required not in wf_text:
                    errors.append(f"Workflow missing required directive '{required}'")
            if "http://" in wf_text.lower() or "https://" in wf_text.lower():
                errors.append("Workflow must not contain raw http:// or https:// URLs")

    # 7. Audit README.md URLs (must only reference this repository)
    readme_path = repo_root / "README.md"
    if not readme_path.exists():
        errors.append(f"Missing {readme_path}")
    else:
        readme_text = readme_path.read_text(encoding="utf-8")
        for url in re.findall(r"https?://[^\s)`'\"<>]+", readme_text):
            if not url.startswith(ALLOWED_PUBLIC_URL_PREFIXES):
                errors.append(f"Disallowed external URL '{url}' in README.md")

    manifest: dict[str, Any] = {}
    if report_path.exists():
        manifest = json.loads(report_path.read_text(encoding="utf-8"))

    summary = {
        "scanned_workspace_files": scanned_files,
        "dist_files": len(dist_files),
        "errors_count": len(errors),
        "manifest": manifest,
    }
    return len(errors) == 0, errors, summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate proxy rulesets, seeds, privacy, and CI.")
    parser.add_argument("--config", type=Path, default=None)
    parser.add_argument("--sanitize-config", type=Path, default=None)
    args = parser.parse_args(argv)

    ok, errors, summary = validate_all(
        config_path=args.config,
        sanitize_config_path=args.sanitize_config,
    )
    manifest = summary.get("manifest", {})
    print("=== Validation Summary ===")
    print(f"Workspace files scanned (forbidden tokens): {summary['scanned_workspace_files']}")
    print(f"Generated dist files validated: {summary['dist_files']}")

    if manifest:
        cats = manifest.get("categories", {})
        print("\n=== Per-Category Rule Counts & Intra-Dedup ===")
        print(
            f"{'Category':<14} {'Raw':>8} {'IntraDedup':>10} {'MihomoCls':>10} {'MihomoDom':>10} {'MihomoIP':>9} {'Loon':>9} {'QX':>9}"
        )
        for cat in CATEGORIES:
            cinfo = cats.get(cat, {})
            ded = cinfo.get("intra_dedup", {})
            rnd = cinfo.get("rendered", {})
            intra_removed = (
                ded.get("exact_removed", 0)
                + ded.get("domain_subsumed", 0)
                + ded.get("cidr_collapsed_delta", 0)
            )
            print(
                f"{cat:<14} {ded.get('raw_count', 0):>8} {intra_removed:>10} "
                f"{rnd.get('mihomo_classical', 0):>10} {rnd.get('mihomo_domain', 0):>10} "
                f"{rnd.get('mihomo_ip', 0):>9} {rnd.get('loon', 0):>9} {rnd.get('quantumultx', 0):>9}"
            )
        totals = manifest.get("totals", {})
        print(
            f"\nTotals: merged={totals.get('merged_rules', 0)}, "
            f"cross_category_conflicts_resolved={totals.get('cross_category_resolved', 0)}, "
            f"mihomo_classical={totals.get('mihomo_classical', 0)}, "
            f"loon={totals.get('loon', 0)}, quantumultx={totals.get('quantumultx', 0)}"
        )

    if not ok:
        print(f"\nVALIDATION FAILED with {len(errors)} error(s):")
        for err in errors[:50]:
            print(f"  - {err}")
        return 1

    print("\nVALIDATION PASSED: 0 errors, 100% seed coverage, 0 attribution leaks, 0 forbidden strings.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
