"""Rule deduplication, domain/CIDR subsumption, and priority conflict resolution."""

from __future__ import annotations

import ipaddress
from collections import defaultdict
from dataclasses import dataclass
from typing import Iterable, Sequence

from rule_parser import RuleEntry

CATEGORIES: tuple[str, ...] = (
    "Private",
    "Advertising",
    "EncryptedDNS",
    "AppleCN",
    "GoogleCN",
    "Direct",
    "Speedtest",
    "AI",
    "Telegram",
    "GitHub",
    "Dev",
    "YouTube",
    "Netflix",
    "Disney",
    "Spotify",
    "TikTok",
    "Streaming",
    "SocialMedia",
    "Google",
    "Apple",
    "Microsoft",
    "Games",
    "Finance",
    "Proxy",
    "China",
)

CATEGORY_PRIORITY: dict[str, int] = {
    cat: idx + 1 for idx, cat in enumerate(CATEGORIES)
}


@dataclass
class IntraDedupStats:
    raw_count: int = 0
    exact_removed: int = 0
    domain_subsumed: int = 0
    cidr_collapsed_delta: int = 0
    final_count: int = 0

    def to_dict(self) -> dict[str, int]:
        return {
            "raw_count": self.raw_count,
            "exact_removed": self.exact_removed,
            "domain_subsumed": self.domain_subsumed,
            "cidr_collapsed_delta": self.cidr_collapsed_delta,
            "final_count": self.final_count,
        }


@dataclass
class ConflictRecord:
    winner: str
    loser: str
    count: int
    samples: list[str]

    def to_dict(self) -> dict[str, object]:
        return {
            "winner": self.winner,
            "loser": self.loser,
            "count": self.count,
            "samples": self.samples,
        }


def _parent_suffixes(domain: str, *, include_self: bool) -> list[str]:
    """Return domain suffixes from most specific to TLD."""
    labels = domain.split(".")
    start = 0 if include_self else 1
    return [".".join(labels[i:]) for i in range(start, len(labels)) if labels[i]]


def _cidr_prefix_key(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> tuple[int, int]:
    width = 32 if net.version == 4 else 128
    shift = width - net.prefixlen
    return net.prefixlen, int(net.network_address) >> shift


class _PrefixIndex:
    """Fast prefix-length bucketed supernet lookup for IPv4 or IPv6 networks."""

    def __init__(self, version: int) -> None:
        self.width = 32 if version == 4 else 128
        self.buckets: dict[int, dict[int, str]] = {}

    def add(self, net: ipaddress.IPv4Network | ipaddress.IPv6Network, owner: str) -> None:
        plen, bits = _cidr_prefix_key(net)
        bucket = self.buckets.setdefault(plen, {})
        if bits not in bucket:
            bucket[bits] = owner

    def find_covering_owner(
        self, net: ipaddress.IPv4Network | ipaddress.IPv6Network
    ) -> str | None:
        addr_int = int(net.network_address)
        plen = net.prefixlen
        for k in sorted(self.buckets.keys()):
            if k > plen:
                break
            bits = addr_int >> (self.width - k)
            owner = self.buckets[k].get(bits)
            if owner is not None:
                return owner
        return None


def deduplicate_category(entries: Sequence[RuleEntry]) -> tuple[list[RuleEntry], IntraDedupStats]:
    """Deduplicate and subsume rules within a single category."""
    stats = IntraDedupStats(raw_count=len(entries))

    # 1. Exact dedup preserving pinned=True if any duplicate is pinned
    by_key: dict[tuple[str, str], RuleEntry] = {}
    for entry in entries:
        existing = by_key.get(entry.key)
        if existing is None:
            by_key[entry.key] = entry
        else:
            stats.exact_removed += 1
            if entry.pinned and not existing.pinned:
                by_key[entry.key] = RuleEntry(
                    rule_type=existing.rule_type,
                    value=existing.value,
                    options=existing.options,
                    pinned=True,
                )

    # 2. Domain suffix subsumption (child suffix -> parent suffix, domain -> suffix)
    suffix_entries: dict[str, RuleEntry] = {
        e.value: e for e in by_key.values() if e.rule_type == "DOMAIN-SUFFIX"
    }

    kept_suffixes: dict[str, RuleEntry] = {}
    # Process shorter (broader) suffixes first so parent covers child directly
    for suf in sorted(suffix_entries.keys(), key=lambda s: (s.count("."), s)):
        entry = suffix_entries[suf]
        covered_by: str | None = None
        for parent in _parent_suffixes(suf, include_self=False):
            if parent in kept_suffixes:
                covered_by = parent
                break
        if covered_by is not None:
            stats.domain_subsumed += 1
            if entry.pinned and not kept_suffixes[covered_by].pinned:
                cov = kept_suffixes[covered_by]
                kept_suffixes[covered_by] = RuleEntry(
                    cov.rule_type, cov.value, cov.options, pinned=True
                )
        else:
            kept_suffixes[suf] = entry

    other_entries: list[RuleEntry] = []
    v4_nets: list[ipaddress.IPv4Network] = []
    v6_nets: list[ipaddress.IPv6Network] = []
    pinned_v4_idx = _PrefixIndex(4)
    pinned_v6_idx = _PrefixIndex(6)
    v4_raw_pinned_count = 0
    v6_raw_pinned_count = 0

    for entry in by_key.values():
        if entry.rule_type == "DOMAIN-SUFFIX":
            continue
        if entry.rule_type == "DOMAIN":
            covered_by = None
            for parent in _parent_suffixes(entry.value, include_self=True):
                if parent in kept_suffixes:
                    covered_by = parent
                    break
            if covered_by is not None:
                stats.domain_subsumed += 1
                if entry.pinned and not kept_suffixes[covered_by].pinned:
                    cov = kept_suffixes[covered_by]
                    kept_suffixes[covered_by] = RuleEntry(
                        cov.rule_type, cov.value, cov.options, pinned=True
                    )
                continue
            other_entries.append(entry)
        elif entry.rule_type == "IP-CIDR":
            net = ipaddress.ip_network(entry.value, strict=False)
            assert isinstance(net, ipaddress.IPv4Network)
            v4_nets.append(net)
            if entry.pinned:
                pinned_v4_idx.add(net, "pinned")
                v4_raw_pinned_count += 1
        elif entry.rule_type == "IP-CIDR6":
            net = ipaddress.ip_network(entry.value, strict=False)
            assert isinstance(net, ipaddress.IPv6Network)
            v6_nets.append(net)
            if entry.pinned:
                pinned_v6_idx.add(net, "pinned")
                v6_raw_pinned_count += 1
        else:
            other_entries.append(entry)

    # 3. IP CIDR collapse
    collapsed_v4 = list(ipaddress.collapse_addresses(v4_nets)) if v4_nets else []
    collapsed_v6 = list(ipaddress.collapse_addresses(v6_nets)) if v6_nets else []
    stats.cidr_collapsed_delta = (len(v4_nets) - len(collapsed_v4)) + (
        len(v6_nets) - len(collapsed_v6)
    )

    pinned_v4_set = (
        {
            net
            for net in collapsed_v4
            if _is_supernet_of_any(net, [n for n in v4_nets if pinned_v4_idx.find_covering_owner(n)])
        }
        if v4_raw_pinned_count
        else set()
    )
    pinned_v6_set = (
        {
            net
            for net in collapsed_v6
            if _is_supernet_of_any(net, [n for n in v6_nets if pinned_v6_idx.find_covering_owner(n)])
        }
        if v6_raw_pinned_count
        else set()
    )

    result: list[RuleEntry] = []
    result.extend(kept_suffixes.values())
    result.extend(other_entries)
    for net in collapsed_v4:
        result.append(
            RuleEntry(
                "IP-CIDR",
                str(net),
                ("no-resolve",),
                pinned=net in pinned_v4_set,
            )
        )
    for net in collapsed_v6:
        result.append(
            RuleEntry(
                "IP-CIDR6",
                str(net),
                ("no-resolve",),
                pinned=net in pinned_v6_set,
            )
        )

    result.sort(key=_entry_sort_key)
    stats.final_count = len(result)
    return result, stats


def _is_supernet_of_any(
    candidate: ipaddress.IPv4Network | ipaddress.IPv6Network,
    subnets: Iterable[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> bool:
    for sub in subnets:
        if sub.subnet_of(candidate):  # type: ignore[arg-type]
            return True
    return False


def _entry_sort_key(entry: RuleEntry) -> tuple[str, str]:
    return (entry.rule_type, entry.value)


def resolve_cross_category_conflicts(
    raw_by_category: dict[str, Sequence[RuleEntry]],
) -> tuple[dict[str, list[RuleEntry]], dict[str, IntraDedupStats], list[ConflictRecord]]:
    """Run intra-category dedup, AI seed pinning, and priority 1..25 sweep."""
    deduped: dict[str, list[RuleEntry]] = {}
    intra_stats: dict[str, IntraDedupStats] = {}

    for cat in CATEGORIES:
        entries, stats = deduplicate_category(raw_by_category.get(cat, ()))
        deduped[cat] = entries
        intra_stats[cat] = stats

    conflict_counts: dict[tuple[str, str], int] = defaultdict(int)
    conflict_samples: dict[tuple[str, str], list[str]] = defaultdict(list)

    def record_conflict(winner: str, loser: str, entry: RuleEntry) -> None:
        pair = (winner, loser)
        conflict_counts[pair] += 1
        samples = conflict_samples[pair]
        if len(samples) < 5:
            samples.append(entry.format_classical())

    # Pass 1: Seed Pinning Invariant for AI pinned rules
    ai_pinned = [e for e in deduped.get("AI", ()) if e.pinned]
    if ai_pinned:
        pinned_keys = {e.key for e in ai_pinned}
        pinned_suffixes = {e.value for e in ai_pinned if e.rule_type == "DOMAIN-SUFFIX"}
        pinned_v4 = _PrefixIndex(4)
        pinned_v6 = _PrefixIndex(6)
        for e in ai_pinned:
            if e.rule_type == "IP-CIDR":
                pinned_v4.add(ipaddress.ip_network(e.value, strict=False), "AI")  # type: ignore[arg-type]
            elif e.rule_type == "IP-CIDR6":
                pinned_v6.add(ipaddress.ip_network(e.value, strict=False), "AI")  # type: ignore[arg-type]

        for cat in CATEGORIES:
            if cat == "AI":
                continue
            kept: list[RuleEntry] = []
            for entry in deduped[cat]:
                removed = False
                if entry.key in pinned_keys:
                    removed = True
                elif entry.rule_type in ("DOMAIN", "DOMAIN-SUFFIX") and pinned_suffixes:
                    for suf in _parent_suffixes(entry.value, include_self=True):
                        if suf in pinned_suffixes:
                            removed = True
                            break
                elif entry.rule_type == "IP-CIDR":
                    net = ipaddress.ip_network(entry.value, strict=False)
                    if pinned_v4.find_covering_owner(net) is not None:  # type: ignore[arg-type]
                        removed = True
                elif entry.rule_type == "IP-CIDR6":
                    net = ipaddress.ip_network(entry.value, strict=False)
                    if pinned_v6.find_covering_owner(net) is not None:  # type: ignore[arg-type]
                        removed = True

                if removed:
                    record_conflict("AI", cat, entry)
                else:
                    kept.append(entry)
            deduped[cat] = kept

    # Pass 2: Standard Priority Sweep (1 -> 25)
    owner_by_key: dict[tuple[str, str], str] = {}
    suffix_owner: dict[str, str] = {}
    v4_owners = _PrefixIndex(4)
    v6_owners = _PrefixIndex(6)

    resolved: dict[str, list[RuleEntry]] = {}
    for cat in CATEGORIES:
        kept_entries: list[RuleEntry] = []
        for entry in deduped[cat]:
            winner: str | None = None
            if not entry.pinned:
                winner = owner_by_key.get(entry.key)
                if winner is None and entry.rule_type == "DOMAIN":
                    for suf in _parent_suffixes(entry.value, include_self=True):
                        if suf in suffix_owner:
                            winner = suffix_owner[suf]
                            break
                elif winner is None and entry.rule_type == "DOMAIN-SUFFIX":
                    for suf in _parent_suffixes(entry.value, include_self=False):
                        if suf in suffix_owner:
                            winner = suffix_owner[suf]
                            break
                elif winner is None and entry.rule_type == "IP-CIDR":
                    net = ipaddress.ip_network(entry.value, strict=False)
                    winner = v4_owners.find_covering_owner(net)  # type: ignore[arg-type]
                elif winner is None and entry.rule_type == "IP-CIDR6":
                    net = ipaddress.ip_network(entry.value, strict=False)
                    winner = v6_owners.find_covering_owner(net)  # type: ignore[arg-type]

            if winner is not None:
                record_conflict(winner, cat, entry)
            else:
                kept_entries.append(entry)

        # Register kept rules of `cat` into global priority indices
        for entry in kept_entries:
            owner_by_key.setdefault(entry.key, cat)
            if entry.rule_type == "DOMAIN-SUFFIX":
                suffix_owner.setdefault(entry.value, cat)
            elif entry.rule_type == "IP-CIDR":
                v4_owners.add(ipaddress.ip_network(entry.value, strict=False), cat)  # type: ignore[arg-type]
            elif entry.rule_type == "IP-CIDR6":
                v6_owners.add(ipaddress.ip_network(entry.value, strict=False), cat)  # type: ignore[arg-type]

        kept_entries.sort(key=_entry_sort_key)
        resolved[cat] = kept_entries

    conflicts = [
        ConflictRecord(
            winner=w,
            loser=l,
            count=conflict_counts[(w, l)],
            samples=conflict_samples[(w, l)],
        )
        for (w, l) in sorted(
            conflict_counts.keys(),
            key=lambda pair: (
                CATEGORY_PRIORITY.get(pair[0], 999),
                CATEGORY_PRIORITY.get(pair[1], 999),
                pair[0],
                pair[1],
            ),
        )
    ]

    return resolved, intra_stats, conflicts
