"""Parsing, normalization, and sanitization utilities for proxy rule sets."""

from __future__ import annotations

import base64
import ipaddress
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Sequence

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent

DEFAULT_ATTRIBUTION_TOKENS: tuple[str, ...] = (
    "this_rule_set",
    "made_by",
    "http://",
    "https://",
)


@dataclass(frozen=True)
class SanitizePolicy:
    """Externalized sanitization and source-isolation policy."""

    forbidden_tokens: tuple[str, ...] = ()
    banned_attribution_tokens: tuple[str, ...] = DEFAULT_ATTRIBUTION_TOKENS
    allowed_upstream_keys: frozenset[str] = frozenset()
    allowed_fakeip_exception_token: str = ""
    allowed_fakeip_exception_hosts: frozenset[str] = frozenset()


_ACTIVE_POLICY: SanitizePolicy | None = None


def _policy_from_dict(data: dict) -> SanitizePolicy:
    forbidden = tuple(
        str(x).strip().lower() for x in (data.get("forbidden_tokens") or []) if str(x).strip()
    )
    raw_attr = [
        str(x).strip().lower()
        for x in (data.get("banned_attribution_tokens") or [])
        if str(x).strip()
    ]
    merged_attr: list[str] = []
    for tok in (*DEFAULT_ATTRIBUTION_TOKENS, *raw_attr):
        if tok not in merged_attr:
            merged_attr.append(tok)
    allowed_keys = frozenset(
        str(x).strip() for x in (data.get("allowed_upstream_keys") or []) if str(x).strip()
    )
    exc_token = str(data.get("allowed_fakeip_exception_token") or "").strip().lower()
    exc_hosts = frozenset(
        str(x).strip().lower()
        for x in (data.get("allowed_fakeip_exception_hosts") or [])
        if str(x).strip()
    )
    return SanitizePolicy(
        forbidden_tokens=forbidden,
        banned_attribution_tokens=tuple(merged_attr),
        allowed_upstream_keys=allowed_keys,
        allowed_fakeip_exception_token=exc_token,
        allowed_fakeip_exception_hosts=exc_hosts,
    )


def load_sanitize_policy(config_path: str | Path | None = None) -> SanitizePolicy:
    """Load sanitize policy from explicit path, env var, local gitignored file, or safe baseline."""
    global _ACTIVE_POLICY

    if config_path is not None:
        p = Path(config_path)
        data = json.loads(p.read_text(encoding="utf-8"))
        _ACTIVE_POLICY = _policy_from_dict(data)
        return _ACTIVE_POLICY

    env_path = os.environ.get("SANITIZE_CONFIG_PATH", "").strip()
    if env_path:
        p = Path(env_path)
        if p.is_file():
            data = json.loads(p.read_text(encoding="utf-8"))
            _ACTIVE_POLICY = _policy_from_dict(data)
            return _ACTIVE_POLICY

    env_b64 = os.environ.get("SANITIZE_CONFIG_B64", "").strip()
    if env_b64:
        raw = base64.b64decode(env_b64).decode("utf-8")
        data = json.loads(raw)
        _ACTIVE_POLICY = _policy_from_dict(data)
        return _ACTIVE_POLICY

    local_default = REPO_ROOT / "config" / "sanitize.json"
    if local_default.is_file():
        data = json.loads(local_default.read_text(encoding="utf-8"))
        _ACTIVE_POLICY = _policy_from_dict(data)
        return _ACTIVE_POLICY

    _ACTIVE_POLICY = SanitizePolicy()
    return _ACTIVE_POLICY


def set_active_sanitize_policy(policy: SanitizePolicy | None) -> None:
    """Override the active sanitize policy (primarily for isolated unit tests)."""
    global _ACTIVE_POLICY
    _ACTIVE_POLICY = policy


def get_active_sanitize_policy() -> SanitizePolicy:
    """Return the active sanitize policy, loading lazily if needed."""
    if _ACTIVE_POLICY is None:
        return load_sanitize_policy()
    return _ACTIVE_POLICY


def get_forbidden_tokens() -> tuple[str, ...]:
    """Return lowercase forbidden tokens from active sanitize policy."""
    return get_active_sanitize_policy().forbidden_tokens


SUPPORTED_RULE_TYPES: frozenset[str] = frozenset(
    {
        "DOMAIN",
        "DOMAIN-SUFFIX",
        "DOMAIN-KEYWORD",
        "DOMAIN-WILDCARD",
        "DOMAIN-REGEX",
        "IP-CIDR",
        "IP-CIDR6",
        "IP-ASN",
        "PROCESS-NAME",
        "SRC-PORT",
        "DST-PORT",
        "USER-AGENT",
    }
)

_LOWERCASE_TYPES: frozenset[str] = frozenset(
    {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD"}
)

_DOMAIN_STRIP_DOT_TYPES: frozenset[str] = frozenset({"DOMAIN", "DOMAIN-SUFFIX"})

_INLINE_COMMENT_RE = re.compile(r"\s+(?:#|//|;).*$")
_PORT_RE = re.compile(r"^\d{1,5}(?:[-:]\d{1,5})?(?:/\d{1,5})?$")


@dataclass(frozen=True)
class RuleEntry:
    """Canonical normalized proxy routing rule."""

    rule_type: str
    value: str
    options: tuple[str, ...] = ()
    pinned: bool = False

    @property
    def key(self) -> tuple[str, str]:
        return (self.rule_type, self.value)

    def format_classical(self) -> str:
        if self.options:
            return f"{self.rule_type},{self.value},{','.join(self.options)}"
        return f"{self.rule_type},{self.value}"


def contains_forbidden_token(text: str) -> bool:
    """Return True if text matches any forbidden token (case-insensitive)."""
    low = text.lower()
    for token in get_forbidden_tokens():
        if token in low:
            return True
    return False


def is_banned_routing_rule_text(text: str) -> bool:
    """Return True if a rule line contains canary, attribution, URL, or forbidden tokens."""
    policy = get_active_sanitize_policy()
    low = text.lower()
    for token in policy.forbidden_tokens:
        if token in low:
            return True
    for token in policy.banned_attribution_tokens:
        if token in low:
            return True
    return False


def is_banned_fakeip_entry(entry: str) -> bool:
    """Check FakeIP entry while permitting explicitly allowlisted WebUI hostnames."""
    policy = get_active_sanitize_policy()
    low = entry.lower()
    for token in policy.forbidden_tokens:
        if token in low:
            return True
    for token in policy.banned_attribution_tokens:
        if (
            policy.allowed_fakeip_exception_token
            and token == policy.allowed_fakeip_exception_token
            and low in policy.allowed_fakeip_exception_hosts
        ):
            continue
        if token in low:
            return True
    return False


def _strip_inline_comment(line: str) -> str:
    """Strip inline comments preceded by whitespace, avoiding DOMAIN-REGEX values."""
    upper = line.lstrip().upper()
    if upper.startswith("DOMAIN-REGEX,"):
        return line.strip()
    return _INLINE_COMMENT_RE.sub("", line).strip()


def _clean_lines(text: str) -> Iterable[str]:
    text = text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith("#") or s.startswith(";") or s.startswith("//"):
            continue
        s = _strip_inline_comment(s)
        if s:
            yield s


def normalize_classical_rule(raw_rule: str, *, pinned: bool = False) -> RuleEntry | None:
    """Parse and normalize a single classical rule string. Returns None if skipped/invalid."""
    s = raw_rule.strip()
    if not s or s.startswith("#") or s.startswith(";") or s.startswith("//"):
        return None
    s = _strip_inline_comment(s)
    if not s or is_banned_routing_rule_text(s):
        return None

    parts = [p.strip() for p in s.split(",")]
    if len(parts) < 2:
        return None

    raw_type = parts[0].upper()
    if raw_type == "DEST-PORT":
        raw_type = "DST-PORT"
    elif raw_type == "IP6-CIDR":
        raw_type = "IP-CIDR6"

    if raw_type not in SUPPORTED_RULE_TYPES:
        return None

    if raw_type == "DOMAIN-REGEX":
        # Regex patterns may legitimately contain commas inside quantifiers like {1,3}
        rest = s[len(parts[0]) + 1 :].strip()
        val = rest
        options: tuple[str, ...] = ()
    else:
        val = parts[1]
        opt_list: list[str] = []
        for opt in parts[2:]:
            opt_low = opt.lower()
            if opt_low == "no-resolve" and "no-resolve" not in opt_list:
                opt_list.append("no-resolve")
        options = tuple(opt_list)

    if not val:
        return None

    if raw_type in _LOWERCASE_TYPES:
        val = val.lower()
    if raw_type in _DOMAIN_STRIP_DOT_TYPES:
        val = val.rstrip(".")
        if val.startswith("+."):
            val = val[2:]
        if not val or " " in val or "/" in val:
            return None

    if raw_type in ("IP-CIDR", "IP-CIDR6"):
        try:
            net = ipaddress.ip_network(val, strict=False)
        except ValueError:
            return None
        raw_type = "IP-CIDR" if net.version == 4 else "IP-CIDR6"
        val = str(net)
        if "no-resolve" not in options:
            options = ("no-resolve",)
    elif raw_type == "IP-ASN":
        if not val.isdigit() or int(val) <= 0:
            return None
        val = str(int(val))
        if "no-resolve" not in options:
            options = ("no-resolve",)
    elif raw_type in ("SRC-PORT", "DST-PORT"):
        if not _PORT_RE.match(val):
            return None

    if is_banned_routing_rule_text(val):
        return None

    return RuleEntry(rule_type=raw_type, value=val, options=options, pinned=pinned)


def parse_rules(
    text: str,
    fmt: str,
    *,
    pinned: bool = False,
) -> tuple[list[RuleEntry], int]:
    """Parse upstream text in given format into canonical RuleEntry objects.

    Returns (entries, skipped_count).
    """
    entries: list[RuleEntry] = []
    skipped = 0

    if fmt == "yaml_payload":
        cleaned = text.lstrip("\ufeff")
        data = yaml.safe_load(cleaned)
        if data is None:
            return [], 0
        if not isinstance(data, dict) or "payload" not in data:
            raise ValueError("yaml_payload input must be a mapping with 'payload' key")
        payload = data.get("payload") or []
        if not isinstance(payload, list):
            raise ValueError("yaml_payload 'payload' must be a list")
        for item in payload:
            entry = normalize_classical_rule(str(item), pinned=pinned)
            if entry is None:
                skipped += 1
            else:
                entries.append(entry)
        return entries, skipped

    if fmt == "classical":
        for line in _clean_lines(text):
            entry = normalize_classical_rule(line, pinned=pinned)
            if entry is None:
                skipped += 1
            else:
                entries.append(entry)
        return entries, skipped

    if fmt == "mihomo_domainset":
        for line in _clean_lines(text):
            if is_banned_routing_rule_text(line):
                skipped += 1
                continue
            val = line.lower().rstrip(".")
            if val.startswith("+."):
                domain = val[2:].lstrip(".")
                if not domain or " " in domain or "/" in domain:
                    skipped += 1
                    continue
                entries.append(RuleEntry("DOMAIN-SUFFIX", domain, (), pinned=pinned))
            elif val.startswith("."):
                domain = val.lstrip(".")
                if not domain or " " in domain or "/" in domain:
                    skipped += 1
                    continue
                entries.append(RuleEntry("DOMAIN-SUFFIX", domain, (), pinned=pinned))
            elif "*" in val or "?" in val:
                entries.append(RuleEntry("DOMAIN-WILDCARD", val, (), pinned=pinned))
            else:
                if " " in val or "/" in val:
                    skipped += 1
                    continue
                entries.append(RuleEntry("DOMAIN", val, (), pinned=pinned))
        return entries, skipped

    if fmt == "mihomo_ipset":
        for line in _clean_lines(text):
            if is_banned_routing_rule_text(line):
                skipped += 1
                continue
            candidate = line.split(",")[0].strip()
            try:
                net = ipaddress.ip_network(candidate, strict=False)
            except ValueError:
                skipped += 1
                continue
            rtype = "IP-CIDR" if net.version == 4 else "IP-CIDR6"
            entries.append(RuleEntry(rtype, str(net), ("no-resolve",), pinned=pinned))
        return entries, skipped

    raise ValueError(f"Unsupported rule input format: {fmt}")


def parse_fakeip_list(text: str) -> list[str]:
    """Parse FakeIP filter entries preserving exact domain, +.suffix, and wildcard patterns."""
    seen: set[str] = set()
    result: list[str] = []
    for line in _clean_lines(text):
        entry = line.strip()
        if not entry:
            continue
        if entry != "*":
            entry = entry.lower()
        if is_banned_fakeip_entry(entry):
            continue
        if entry not in seen:
            seen.add(entry)
            result.append(entry)
    return result


def load_yaml_payload_file(path: str, *, pinned: bool = False) -> list[RuleEntry]:
    with open(path, "r", encoding="utf-8-sig") as fh:
        entries, _ = parse_rules(fh.read(), "yaml_payload", pinned=pinned)
    return entries


def load_fakeip_seed_file(path: str) -> list[str]:
    with open(path, "r", encoding="utf-8-sig") as fh:
        return parse_fakeip_list(fh.read())


def summarize_entry_types(entries: Sequence[RuleEntry]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for entry in entries:
        counts[entry.rule_type] = counts.get(entry.rule_type, 0) + 1
    return dict(sorted(counts.items()))
