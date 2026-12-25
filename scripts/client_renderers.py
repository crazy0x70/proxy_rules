"""Multi-client output renderers for Mihomo/OpenClash, Loon, and Quantumult X."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

from rule_parser import RuleEntry


@dataclass
class RenderStats:
    mihomo_domain: int = 0
    mihomo_ip: int = 0
    mihomo_classical: int = 0
    loon: int = 0
    quantumultx: int = 0
    skipped: dict[str, dict[str, int]] | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "mihomo_domain": self.mihomo_domain,
            "mihomo_ip": self.mihomo_ip,
            "mihomo_classical": self.mihomo_classical,
            "loon": self.loon,
            "quantumultx": self.quantumultx,
            "skipped": self.skipped or {},
        }


def _yaml_quote(item: str) -> str:
    return "'" + item.replace("'", "''") + "'"


def render_yaml_payload(
    items: Sequence[str],
    *,
    category: str,
    behavior: str,
) -> str:
    lines = [
        f"# Category: {category}",
        f"# Behavior: {behavior}",
        f"# Count: {len(items)}",
    ]
    if not items:
        lines.append("payload: []")
    else:
        lines.append("payload:")
        for item in items:
            lines.append(f"  - {_yaml_quote(item)}")
    return "\n".join(lines) + "\n"


def render_text_lines(
    items: Sequence[str],
    *,
    category: str,
    behavior: str,
    client: str | None = None,
) -> str:
    lines = [f"# Category: {category}"]
    if client:
        lines.append(f"# Client: {client}")
    lines.append(f"# Behavior: {behavior}")
    lines.append(f"# Count: {len(items)}")
    lines.extend(items)
    return "\n".join(lines) + "\n"


def _mihomo_domain_entries(entries: Sequence[RuleEntry]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for e in entries:
        if e.rule_type == "DOMAIN":
            item = e.value
        elif e.rule_type == "DOMAIN-SUFFIX":
            item = f"+.{e.value}"
        else:
            continue
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _mihomo_ip_entries(entries: Sequence[RuleEntry]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for e in entries:
        if e.rule_type in ("IP-CIDR", "IP-CIDR6") and e.value not in seen:
            seen.add(e.value)
            out.append(e.value)
    return out


def _mihomo_classical_entries(
    entries: Sequence[RuleEntry],
) -> tuple[list[str], dict[str, int]]:
    out: list[str] = []
    skipped: dict[str, int] = defaultdict(int)
    for e in entries:
        if e.rule_type == "USER-AGENT":
            skipped["USER-AGENT"] += 1
            continue
        if e.rule_type in ("IP-CIDR", "IP-CIDR6", "IP-ASN"):
            out.append(f"{e.rule_type},{e.value},no-resolve")
        else:
            out.append(f"{e.rule_type},{e.value}")
    return out, dict(sorted(skipped.items()))


def _loon_entries(
    entries: Sequence[RuleEntry],
) -> tuple[list[str], dict[str, int]]:
    out: list[str] = []
    skipped: dict[str, int] = defaultdict(int)
    for e in entries:
        if e.rule_type == "DOMAIN-REGEX":
            skipped["DOMAIN-REGEX"] += 1
            continue
        if e.rule_type == "DST-PORT":
            out.append(f"DEST-PORT,{e.value}")
        elif e.rule_type in ("IP-CIDR", "IP-CIDR6", "IP-ASN"):
            out.append(f"{e.rule_type},{e.value},no-resolve")
        else:
            out.append(f"{e.rule_type},{e.value}")
    return out, dict(sorted(skipped.items()))


def _qx_entries(
    entries: Sequence[RuleEntry],
    category: str,
) -> tuple[list[str], dict[str, int]]:
    out: list[str] = []
    skipped: dict[str, int] = defaultdict(int)
    mapping = {
        "DOMAIN": "HOST",
        "DOMAIN-SUFFIX": "HOST-SUFFIX",
        "DOMAIN-KEYWORD": "HOST-KEYWORD",
        "DOMAIN-WILDCARD": "HOST-WILDCARD",
        "USER-AGENT": "USER-AGENT",
    }
    for e in entries:
        if e.rule_type in ("DOMAIN-REGEX", "PROCESS-NAME", "SRC-PORT", "DST-PORT"):
            skipped[e.rule_type] += 1
            continue
        if e.rule_type == "IP-CIDR":
            out.append(f"IP-CIDR,{e.value},{category},no-resolve")
        elif e.rule_type == "IP-CIDR6":
            out.append(f"IP6-CIDR,{e.value},{category},no-resolve")
        elif e.rule_type == "IP-ASN":
            out.append(f"IP-ASN,{e.value},{category},no-resolve")
        elif e.rule_type in mapping:
            out.append(f"{mapping[e.rule_type]},{e.value},{category}")
        else:
            skipped[e.rule_type] += 1
    return out, dict(sorted(skipped.items()))


def expand_fakeip_for_real_ip(entries: Sequence[str]) -> tuple[list[str], int]:
    """Convert FakeIP patterns for Loon real-ip / QX dns_exclusion_list.

    - '+.domain' expands into both 'domain' and '*.domain' (deduplicated).
    - Bare '*' is skipped to prevent disabling Fake-IP globally.
    Returns (expanded_list, skipped_star_count).
    """
    out: list[str] = []
    seen: set[str] = set()
    skipped_star = 0

    for item in entries:
        if item == "*":
            skipped_star += 1
            continue
        if item.startswith("+."):
            domain = item[2:]
            for expanded in (domain, f"*.{domain}"):
                if expanded not in seen:
                    seen.add(expanded)
                    out.append(expanded)
        else:
            if item not in seen:
                seen.add(item)
                out.append(item)
    return out, skipped_star


def write_all_outputs(
    output_dir: Path,
    categories_map: dict[str, Sequence[RuleEntry]],
    fakeip_entries: Sequence[str],
) -> tuple[dict[str, RenderStats], dict[str, object]]:
    """Render and write all Mihomo, Loon, and Quantumult X rule files."""
    mihomo_domain_dir = output_dir / "mihomo" / "domain"
    mihomo_ip_dir = output_dir / "mihomo" / "ip"
    mihomo_classical_dir = output_dir / "mihomo" / "classical"
    loon_dir = output_dir / "loon"
    qx_dir = output_dir / "quantumultx"

    for d in (mihomo_domain_dir, mihomo_ip_dir, mihomo_classical_dir, loon_dir, qx_dir):
        d.mkdir(parents=True, exist_ok=True)

    category_stats: dict[str, RenderStats] = {}

    for category, entries in categories_map.items():
        domain_items = _mihomo_domain_entries(entries)
        ip_items = _mihomo_ip_entries(entries)
        classical_items, mihomo_skipped = _mihomo_classical_entries(entries)
        loon_items, loon_skipped = _loon_entries(entries)
        qx_items, qx_skipped = _qx_entries(entries, category)

        (mihomo_domain_dir / f"{category}.yaml").write_text(
            render_yaml_payload(domain_items, category=category, behavior="domain"),
            encoding="utf-8",
        )
        (mihomo_domain_dir / f"{category}.txt").write_text(
            render_text_lines(
                domain_items, category=category, behavior="domain", client="Mihomo"
            ),
            encoding="utf-8",
        )

        (mihomo_ip_dir / f"{category}.yaml").write_text(
            render_yaml_payload(ip_items, category=category, behavior="ipcidr"),
            encoding="utf-8",
        )
        (mihomo_ip_dir / f"{category}.txt").write_text(
            render_text_lines(
                ip_items, category=category, behavior="ipcidr", client="Mihomo"
            ),
            encoding="utf-8",
        )

        (mihomo_classical_dir / f"{category}.yaml").write_text(
            render_yaml_payload(
                classical_items, category=category, behavior="classical"
            ),
            encoding="utf-8",
        )

        (loon_dir / f"{category}.list").write_text(
            render_text_lines(
                loon_items, category=category, behavior="classical", client="Loon"
            ),
            encoding="utf-8",
        )

        (qx_dir / f"{category}.list").write_text(
            render_text_lines(
                qx_items, category=category, behavior="filter", client="QuantumultX"
            ),
            encoding="utf-8",
        )

        skipped_map: dict[str, dict[str, int]] = {}
        if mihomo_skipped:
            skipped_map["mihomo_classical"] = mihomo_skipped
        if loon_skipped:
            skipped_map["loon"] = loon_skipped
        if qx_skipped:
            skipped_map["quantumultx"] = qx_skipped

        category_stats[category] = RenderStats(
            mihomo_domain=len(domain_items),
            mihomo_ip=len(ip_items),
            mihomo_classical=len(classical_items),
            loon=len(loon_items),
            quantumultx=len(qx_items),
            skipped=skipped_map,
        )

    # Render FakeIP outputs
    (output_dir / "mihomo" / "fakeip-filter.yaml").write_text(
        render_yaml_payload(
            fakeip_entries, category="FakeIPFilter", behavior="fakeip-filter"
        ),
        encoding="utf-8",
    )
    (output_dir / "mihomo" / "fakeip-filter.list").write_text(
        render_text_lines(
            fakeip_entries,
            category="FakeIPFilter",
            behavior="fakeip-filter",
            client="Mihomo",
        ),
        encoding="utf-8",
    )

    expanded_fakeip, skipped_star = expand_fakeip_for_real_ip(fakeip_entries)
    joined_fakeip = ", ".join(expanded_fakeip)

    loon_fakeip = "\n".join(
        [
            "# Category: FakeIPFilter",
            "# Client: Loon",
            f"# Count: {len(expanded_fakeip)}",
            "[General]",
            f"real-ip = {joined_fakeip}",
            "",
        ]
    )
    (loon_dir / "fakeip-filter.conf").write_text(loon_fakeip, encoding="utf-8")

    qx_fakeip = "\n".join(
        [
            "# Category: FakeIPFilter",
            "# Client: QuantumultX",
            f"# Count: {len(expanded_fakeip)}",
            "[general]",
            f"dns_exclusion_list = {joined_fakeip}",
            "",
        ]
    )
    (qx_dir / "fakeip-filter.conf").write_text(qx_fakeip, encoding="utf-8")

    fakeip_stats: dict[str, object] = {
        "seed_count": len(fakeip_entries),
        "mihomo_count": len(fakeip_entries),
        "loon_count": len(expanded_fakeip),
        "quantumultx_count": len(expanded_fakeip),
        "skipped_bare_wildcard_in_loon_qx": skipped_star,
    }
    return category_stats, fakeip_stats
