import ipaddress
import json
from pathlib import Path
import sys
import unittest

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from rule_merger import deduplicate_category, resolve_cross_category_conflicts  # noqa: E402
from rule_parser import (  # noqa: E402
    RuleEntry,
    SanitizePolicy,
    get_active_sanitize_policy,
    normalize_classical_rule,
    parse_fakeip_list,
    parse_rules,
    set_active_sanitize_policy,
)
DIST_DIR = REPO_ROOT / "dist"
SEEDS_DIR = REPO_ROOT / "seeds"
MANIFEST_PATH = REPO_ROOT / "reports" / "manifest.json"

CATEGORIES = [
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
]

ALLOWED_CLASSICAL_TYPES = {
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
}

def _active_banned_routing_tokens() -> tuple[str, ...]:
    policy = get_active_sanitize_policy()
    return tuple(dict.fromkeys((*policy.banned_attribution_tokens, *policy.forbidden_tokens)))


def parse_classical_entry(raw: str) -> tuple[str, str, tuple[str, ...]]:
    parts = [p.strip() for p in raw.split(",")]
    rule_type = parts[0].upper()
    if rule_type == "DOMAIN-REGEX":
        # Regex values may contain commas in quantifiers like {1,3}.
        value = ",".join(parts[1:]).strip()
        return rule_type, value, ()
    value = parts[1] if len(parts) > 1 else ""
    options = tuple(p.lower() for p in parts[2:] if p)
    return rule_type, value, options


def iter_parent_suffixes(domain: str):
    labels = domain.split(".")
    for i in range(1, len(labels)):
        yield ".".join(labels[i:])


def is_domain_covered_by_suffixes(domain: str, suffixes: set[str], strict: bool = False) -> bool:
    if not strict and domain in suffixes:
        return True
    return any(parent in suffixes for parent in iter_parent_suffixes(domain))


def load_yaml_payload(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8")
    data = yaml.safe_load(text)
    assert isinstance(data, dict), f"{path} must parse to a YAML mapping"
    payload = data.get("payload")
    assert isinstance(payload, list), f"{path} must contain a 'payload' list"
    return [str(item) for item in payload]


def load_pinned_ai_rules() -> tuple[set[tuple[str, str]], set[str], list, list]:
    raw_items = load_yaml_payload(SEEDS_DIR / "ai.yaml")
    exact: set[tuple[str, str]] = set()
    suffixes: set[str] = set()
    v4_nets = []
    v6_nets = []
    for item in raw_items:
        rtype, val, _ = parse_classical_entry(item)
        if rtype == "DEST-PORT":
            rtype = "DST-PORT"
        if rtype in {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD"}:
            val = val.lower().rstrip(".")
        elif rtype == "IP-CIDR":
            net = ipaddress.ip_network(val, strict=False)
            val = str(net)
            if net.version == 6:
                rtype = "IP-CIDR6"
                v6_nets.append(net)
            else:
                v4_nets.append(net)
        elif rtype == "IP-CIDR6":
            net = ipaddress.ip_network(val, strict=False)
            val = str(net)
            v6_nets.append(net)
        exact.add((rtype, val))
        if rtype == "DOMAIN-SUFFIX":
            suffixes.add(val)
    return exact, suffixes, v4_nets, v6_nets


def is_pinned_ai_rule(
    rtype: str,
    val: str,
    pinned_exact: set[tuple[str, str]],
    pinned_suffixes: set[str],
    pinned_v4: list,
    pinned_v6: list,
) -> bool:
    if (rtype, val) in pinned_exact:
        return True
    if rtype in {"DOMAIN", "DOMAIN-SUFFIX"} and is_domain_covered_by_suffixes(val, pinned_suffixes):
        return True
    if rtype == "IP-CIDR":
        net = ipaddress.ip_network(val, strict=False)
        return any(net.subnet_of(p) for p in pinned_v4)
    if rtype == "IP-CIDR6":
        net = ipaddress.ip_network(val, strict=False)
        return any(net.subnet_of(p) for p in pinned_v6)
    return False


def is_ai_pinned_effective(
    rtype: str,
    val: str,
    pinned_exact: set[tuple[str, str]],
    pinned_suffixes: set[str],
    pinned_v4: list,
    pinned_v6: list,
) -> bool:
    if is_pinned_ai_rule(rtype, val, pinned_exact, pinned_suffixes, pinned_v4, pinned_v6):
        return True
    if rtype == "DOMAIN-SUFFIX":
        # Upstream DOMAIN-SUFFIX in AI that subsumed a pinned DOMAIN/DOMAIN-SUFFIX inherits pinned=True
        for t, d in pinned_exact:
            if t in {"DOMAIN", "DOMAIN-SUFFIX"} and (d == val or d.endswith("." + val)):
                return True
    elif rtype == "IP-CIDR":
        net = ipaddress.IPv4Network(val, strict=False)
        if any(p.subnet_of(net) for p in pinned_v4):
            return True
    elif rtype == "IP-CIDR6":
        net = ipaddress.IPv6Network(val, strict=False)
        if any(p.subnet_of(net) for p in pinned_v6):
            return True
    return False


class TestParserAndMergerInvariants(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.category_rules: dict[str, list[tuple[str, str, tuple[str, ...]]]] = {}
        for cat in CATEGORIES:
            path = DIST_DIR / "mihomo" / "classical" / f"{cat}.yaml"
            if path.is_file():
                payload = load_yaml_payload(path)
                cls.category_rules[cat] = [parse_classical_entry(item) for item in payload]

    def test_all_25_categories_generated(self):
        missing = [cat for cat in CATEGORIES if cat not in self.category_rules]
        self.assertEqual(missing, [], f"Missing classical YAML categories: {missing}")

    def test_normalization_and_sanitization_across_all_categories(self):
        for cat in CATEGORIES:
            path = DIST_DIR / "mihomo" / "classical" / f"{cat}.yaml"
            raw_bytes = path.read_bytes()
            self.assertFalse(raw_bytes.startswith(b"\xef\xbb\xbf"), f"BOM found in {path}")
            self.assertNotIn(b"\r\n", raw_bytes, f"CRLF found in {path}")

            banned_tokens = _active_banned_routing_tokens()
            for rtype, val, opts in self.category_rules[cat]:
                self.assertIn(rtype, ALLOWED_CLASSICAL_TYPES, f"{cat}: invalid type {rtype}")
                self.assertNotEqual(rtype, "DEST-PORT", f"{cat}: DEST-PORT not normalized to DST-PORT")
                lowered = f"{rtype},{val}".lower()
                for banned in banned_tokens:
                    self.assertNotIn(banned, lowered, f"{cat}: banned token detected in {rtype},{val}")

                if rtype in {"DOMAIN", "DOMAIN-SUFFIX"}:
                    self.assertEqual(val, val.lower(), f"{cat}: non-lowercase domain {val}")
                    self.assertFalse(val.endswith("."), f"{cat}: trailing dot in {val}")
                elif rtype in {"DOMAIN-KEYWORD", "DOMAIN-WILDCARD"}:
                    self.assertEqual(val, val.lower(), f"{cat}: non-lowercase pattern {val}")
                elif rtype == "IP-CIDR":
                    net = ipaddress.ip_network(val, strict=False)
                    self.assertEqual(net.version, 4, f"{cat}: IPv6 in IP-CIDR: {val}")
                    self.assertEqual(val, str(net), f"{cat}: uncanonical CIDR {val}")
                    self.assertIn("no-resolve", opts, f"{cat}: missing no-resolve on IP-CIDR {val}")
                elif rtype == "IP-CIDR6":
                    net = ipaddress.ip_network(val, strict=False)
                    self.assertEqual(net.version, 6, f"{cat}: IPv4 in IP-CIDR6: {val}")
                    self.assertEqual(val, str(net), f"{cat}: uncanonical CIDR6 {val}")
                    self.assertIn("no-resolve", opts, f"{cat}: missing no-resolve on IP-CIDR6 {val}")
                elif rtype == "IP-ASN":
                    self.assertTrue(val.isdigit() and int(val) > 0, f"{cat}: invalid ASN {val}")
                    self.assertIn("no-resolve", opts, f"{cat}: missing no-resolve on IP-ASN {val}")

    def test_intra_category_dedup_domain_subsumption_and_cidr_collapse(self):
        for cat in CATEGORIES:
            rules = self.category_rules[cat]
            seen_keys: set[tuple[str, str]] = set()
            suffixes: set[str] = set()
            domains: list[str] = []
            v4_nets = []
            v6_nets = []

            for rtype, val, _ in rules:
                key = (rtype, val)
                self.assertNotIn(key, seen_keys, f"{cat}: intra-category duplicate {key}")
                seen_keys.add(key)

                if rtype == "DOMAIN-SUFFIX":
                    suffixes.add(val)
                elif rtype == "DOMAIN":
                    domains.append(val)
                elif rtype == "IP-CIDR":
                    v4_nets.append(ipaddress.IPv4Network(val))
                elif rtype == "IP-CIDR6":
                    v6_nets.append(ipaddress.IPv6Network(val))

            for dom in domains:
                self.assertFalse(
                    is_domain_covered_by_suffixes(dom, suffixes, strict=False),
                    f"{cat}: DOMAIN,{dom} is subsumed by intra-category DOMAIN-SUFFIX",
                )
            for suf in suffixes:
                self.assertFalse(
                    is_domain_covered_by_suffixes(suf, suffixes, strict=True),
                    f"{cat}: DOMAIN-SUFFIX,{suf} is subsumed by parent DOMAIN-SUFFIX",
                )

            collapsed_v4 = list(ipaddress.collapse_addresses(v4_nets))
            self.assertEqual(
                set(v4_nets),
                set(collapsed_v4),
                f"{cat}: IPv4 CIDRs not fully collapsed ({len(v4_nets)} -> {len(collapsed_v4)})",
            )
            collapsed_v6 = list(ipaddress.collapse_addresses(v6_nets))
            self.assertEqual(
                set(v6_nets),
                set(collapsed_v6),
                f"{cat}: IPv6 CIDRs not fully collapsed ({len(v6_nets)} -> {len(collapsed_v6)})",
            )

    def test_cross_category_priority_and_ai_seed_pinning(self):
        pinned_exact, pinned_suffixes, pinned_v4, pinned_v6 = load_pinned_ai_rules()

        # Pinned AI rules must NOT leak into any non-AI category (exact or narrower).
        for cat in CATEGORIES:
            if cat == "AI":
                continue
            for rtype, val, _ in self.category_rules[cat]:
                self.assertFalse(
                    is_pinned_ai_rule(rtype, val, pinned_exact, pinned_suffixes, pinned_v4, pinned_v6),
                    f"Non-AI category {cat} contains pinned AI rule or narrower subset: {(rtype, val)}",
                )

        # Priority sweep 1 -> 25 across all categories: no exact, domain-subsumed, or CIDR-subsumed collisions.
        seen_exact: dict[tuple[str, str], str] = {}
        seen_suffixes: dict[str, str] = {}
        seen_v4_by_len: dict[int, dict[int, str]] = {}
        seen_v6_by_len: dict[int, dict[int, str]] = {}

        for cat in CATEGORIES:
            for rtype, val, _ in self.category_rules[cat]:
                ai_pinned = cat == "AI" and is_ai_pinned_effective(
                    rtype, val, pinned_exact, pinned_suffixes, pinned_v4, pinned_v6
                )
                key = (rtype, val)

                if not ai_pinned:
                    self.assertNotIn(
                        key,
                        seen_exact,
                        f"Cross-category duplicate {key}: {seen_exact.get(key)} vs {cat}",
                    )
                    if rtype in {"DOMAIN", "DOMAIN-SUFFIX"}:
                        if val in seen_suffixes:
                            self.fail(
                                f"Cross-category domain subsumption {key}: "
                                f"DOMAIN-SUFFIX,{val} in {seen_suffixes[val]} covers {cat}"
                            )
                        for parent in iter_parent_suffixes(val):
                            if parent in seen_suffixes:
                                self.fail(
                                    f"Cross-category domain subsumption {key}: "
                                    f"DOMAIN-SUFFIX,{parent} in {seen_suffixes[parent]} covers {cat}"
                                )
                    elif rtype == "IP-CIDR":
                        net = ipaddress.IPv4Network(val)
                        addr_int = int(net.network_address)
                        for plen, net_map in seen_v4_by_len.items():
                            if plen <= net.prefixlen:
                                mask = ((1 << plen) - 1) << (32 - plen) if plen else 0
                                masked = addr_int & mask
                                if masked in net_map:
                                    self.fail(
                                        f"Cross-category IPv4 subsumption: {net} in {cat} "
                                        f"is subnet of {ipaddress.IPv4Network((masked, plen))} in {net_map[masked]}"
                                    )
                    elif rtype == "IP-CIDR6":
                        net = ipaddress.IPv6Network(val)
                        addr_int = int(net.network_address)
                        for plen, net_map in seen_v6_by_len.items():
                            if plen <= net.prefixlen:
                                mask = ((1 << plen) - 1) << (128 - plen) if plen else 0
                                masked = addr_int & mask
                                if masked in net_map:
                                    self.fail(
                                        f"Cross-category IPv6 subsumption: {net} in {cat} "
                                        f"is subnet of {ipaddress.IPv6Network((masked, plen))} in {net_map[masked]}"
                                    )

                seen_exact.setdefault(key, cat)
                if rtype == "DOMAIN-SUFFIX":
                    seen_suffixes.setdefault(val, cat)
                elif rtype == "IP-CIDR":
                    net = ipaddress.IPv4Network(val)
                    seen_v4_by_len.setdefault(net.prefixlen, {}).setdefault(int(net.network_address), cat)
                elif rtype == "IP-CIDR6":
                    net = ipaddress.IPv6Network(val)
                    seen_v6_by_len.setdefault(net.prefixlen, {}).setdefault(int(net.network_address), cat)

    def test_manifest_reports_dedup_conflicts_and_skips(self):
        self.assertTrue(MANIFEST_PATH.is_file(), f"Missing manifest at {MANIFEST_PATH}")
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        self.assertIsInstance(manifest, dict)
        serialized = json.dumps(manifest).lower()
        self.assertNotIn("http://", serialized)
        self.assertNotIn("https://", serialized)
        self.assertTrue(
            any(k in manifest for k in ("categories", "category_counts", "stats")),
            "Manifest should contain per-category statistics",
        )


class TestParserAndMergerUnit(unittest.TestCase):
    def test_normalization_bom_crlf_comments_and_types(self):
        raw = (
            "\ufeff# Header comment\r\n"
            "// Slash comment\r\n"
            "; Semicolon comment\r\n"
            "DOMAIN,Example.COM.  # inline comment\r\n"
            "DOMAIN-SUFFIX,+.Sub.Example.ORG.\r\n"
            "DEST-PORT,443 ; inline\r\n"
            "IP6-CIDR,2001:db8::1/32\r\n"
            "IP-CIDR,192.168.1.5/24\r\n"
            "IP-ASN,13335\r\n"
            "DOMAIN-REGEX,^foo-[0-9]{1,3}\\.bar$\r\n"
        )
        entries, skipped = parse_rules(raw, "classical")
        self.assertEqual(skipped, 0)
        formatted = [e.format_classical() for e in entries]
        self.assertEqual(
            formatted,
            [
                "DOMAIN,example.com",
                "DOMAIN-SUFFIX,sub.example.org",
                "DST-PORT,443",
                "IP-CIDR6,2001:db8::/32,no-resolve",
                "IP-CIDR,192.168.1.0/24,no-resolve",
                "IP-ASN,13335,no-resolve",
                "DOMAIN-REGEX,^foo-[0-9]{1,3}\\.bar$",
            ],
        )

    def test_input_format_adapters(self):
        dom_entries, _ = parse_rules("+.OpenAI.com.\nApi.OpenAI.com.\n*foo*.net\n", "mihomo_domainset")
        self.assertEqual(
            [(e.rule_type, e.value) for e in dom_entries],
            [
                ("DOMAIN-SUFFIX", "openai.com"),
                ("DOMAIN", "api.openai.com"),
                ("DOMAIN-WILDCARD", "*foo*.net"),
            ],
        )

        ip_entries, _ = parse_rules("10.0.0.5/8\n2001:db8:1::1/48\n", "mihomo_ipset")
        self.assertEqual(
            [(e.rule_type, e.value, e.options) for e in ip_entries],
            [
                ("IP-CIDR", "10.0.0.0/8", ("no-resolve",)),
                ("IP-CIDR6", "2001:db8:1::/48", ("no-resolve",)),
            ],
        )

        yaml_text = "payload:\n  - 'DOMAIN-SUFFIX,Anthropic.com'\n  - 'PROCESS-NAME,Claude'\n"
        yaml_entries, _ = parse_rules(yaml_text, "yaml_payload", pinned=True)
        self.assertEqual(len(yaml_entries), 2)
        self.assertTrue(all(e.pinned for e in yaml_entries))

        prev_policy = get_active_sanitize_policy()
        try:
            set_active_sanitize_policy(
                SanitizePolicy(
                    forbidden_tokens=("secret-src-a", "secret-repo-b", "secret-filter-c"),
                    banned_attribution_tokens=(
                        "this_rule_set",
                        "made_by",
                        "http://",
                        "https://",
                        "vendor-alpha",
                        "vendor-beta",
                        "panelbrand",
                    ),
                    allowed_fakeip_exception_token="panelbrand",
                    allowed_fakeip_exception_hosts=frozenset({"ui.panelbrand.example"}),
                )
            )
            fakeip_entries = parse_fakeip_list(
                "# comment\n*\n+.Local.Domain\nUI.PanelBrand.Example\nBlocked.PanelBrand.Example\n"
            )
            self.assertEqual(fakeip_entries, ["*", "+.local.domain", "ui.panelbrand.example"])
        finally:
            set_active_sanitize_policy(prev_policy)

    def test_canary_watermark_and_forbidden_token_filtering(self):
        prev_policy = get_active_sanitize_policy()
        try:
            set_active_sanitize_policy(
                SanitizePolicy(
                    forbidden_tokens=("secret-src-a", "secret-repo-b", "secret-filter-c"),
                    banned_attribution_tokens=(
                        "this_rule_set",
                        "made_by",
                        "http://",
                        "https://",
                        "vendor-alpha",
                        "vendor-beta",
                        "panelbrand",
                    ),
                )
            )
            lines = [
                "DOMAIN-KEYWORD,this_rule_set_is_made_by_demo",
                "DOMAIN,vendor-alpha.example.com",
                "DOMAIN,vendor-beta.example.com",
                "DOMAIN,panelbrand.example.com",
                "DOMAIN,secret-src-a.example.com",
                "DOMAIN-SUFFIX,secret-repo-b.org",
                "DOMAIN-KEYWORD,secret-filter-c",
                "DOMAIN,valid.example.com",
            ]
            entries, skipped = parse_rules("\n".join(lines), "classical")
            self.assertEqual(skipped, 7)
            self.assertEqual([(e.rule_type, e.value) for e in entries], [("DOMAIN", "valid.example.com")])
            stripped = normalize_classical_rule("DOMAIN,good.com // https://example.com")
            self.assertEqual(stripped, RuleEntry("DOMAIN", "good.com"))
            self.assertIsNone(normalize_classical_rule("DOMAIN-KEYWORD,https://example.com"))
        finally:
            set_active_sanitize_policy(prev_policy)

    def test_intra_category_subsumption_and_cidr_collapse(self):
        entries = [
            RuleEntry("DOMAIN-SUFFIX", "example.com"),
            RuleEntry("DOMAIN-SUFFIX", "sub.example.com"),
            RuleEntry("DOMAIN", "a.sub.example.com"),
            RuleEntry("DOMAIN", "example.com"),
            RuleEntry("DOMAIN-SUFFIX", "openaicom.imgix.net"),
            RuleEntry("DOMAIN", "openaicom.imgix.net", pinned=True),
            RuleEntry("IP-CIDR", "192.0.2.0/25", ("no-resolve",)),
            RuleEntry("IP-CIDR", "192.0.2.128/25", ("no-resolve",)),
            RuleEntry("IP-CIDR6", "2001:db8:0:1::/64", ("no-resolve",)),
            RuleEntry("IP-CIDR6", "2001:db8:0:2::/64", ("no-resolve",)),
            RuleEntry("IP-CIDR6", "2001:db8:0:1::10/128", ("no-resolve",)),
        ]
        deduped, stats = deduplicate_category(entries)
        self.assertEqual(stats.domain_subsumed, 4)
        self.assertEqual(stats.cidr_collapsed_delta, 2)
        keys = {(e.rule_type, e.value) for e in deduped}
        self.assertEqual(
            keys,
            {
                ("DOMAIN-SUFFIX", "example.com"),
                ("DOMAIN-SUFFIX", "openaicom.imgix.net"),
                ("IP-CIDR", "192.0.2.0/24"),
                ("IP-CIDR6", "2001:db8:0:1::/64"),
                ("IP-CIDR6", "2001:db8:0:2::/64"),
            },
        )
        imgix_entry = next(e for e in deduped if e.value == "openaicom.imgix.net")
        self.assertTrue(imgix_entry.pinned)

    def test_cross_category_priority_subsumption_and_ai_pinning(self):
        raw = {
            "Advertising": [
                RuleEntry("DOMAIN-SUFFIX", "sentry.io"),
                RuleEntry("DOMAIN-SUFFIX", "ads.example.com"),
                RuleEntry("IP-CIDR", "198.51.100.0/24", ("no-resolve",)),
            ],
            "Direct": [
                RuleEntry("DOMAIN-SUFFIX", "imgix.net"),
                RuleEntry("DOMAIN", "liveperson.net"),
            ],
            "AI": [
                RuleEntry("DOMAIN-SUFFIX", "sentry.io", pinned=True),
                RuleEntry("DOMAIN-SUFFIX", "openaicom.imgix.net"),
                RuleEntry("DOMAIN", "openaicom.imgix.net", pinned=True),
                RuleEntry("DOMAIN", "liveperson.net", pinned=True),
            ],
            "Proxy": [
                RuleEntry("DOMAIN-SUFFIX", "sub.ads.example.com"),
                RuleEntry("DOMAIN", "x.ads.example.com"),
                RuleEntry("IP-CIDR", "198.51.100.64/26", ("no-resolve",)),
                RuleEntry("DOMAIN", "keep.proxy.example"),
            ],
        }
        resolved, _, _ = resolve_cross_category_conflicts(raw)
        self.assertNotIn(("DOMAIN-SUFFIX", "sentry.io"), {e.key for e in resolved["Advertising"]})
        self.assertNotIn(("DOMAIN", "liveperson.net"), {e.key for e in resolved["Direct"]})
        self.assertIn(("DOMAIN-SUFFIX", "imgix.net"), {e.key for e in resolved["Direct"]})
        self.assertEqual(
            {e.key for e in resolved["AI"]},
            {
                ("DOMAIN-SUFFIX", "sentry.io"),
                ("DOMAIN-SUFFIX", "openaicom.imgix.net"),
                ("DOMAIN", "liveperson.net"),
            },
        )
        self.assertEqual({e.key for e in resolved["Proxy"]}, {("DOMAIN", "keep.proxy.example")})


if __name__ == "__main__":
    unittest.main()
