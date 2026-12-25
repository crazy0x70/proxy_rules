import configparser
import ipaddress
from pathlib import Path
import sys
import tempfile
import unittest

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from client_renderers import expand_fakeip_for_real_ip, render_yaml_payload, write_all_outputs  # noqa: E402
from rule_parser import RuleEntry  # noqa: E402
DIST_DIR = REPO_ROOT / "dist"
SEEDS_DIR = REPO_ROOT / "seeds"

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

LOON_ALLOWED_TYPES = {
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

QX_ALLOWED_TYPES = {
    "HOST",
    "HOST-SUFFIX",
    "HOST-KEYWORD",
    "HOST-WILDCARD",
    "IP-CIDR",
    "IP6-CIDR",
    "IP-ASN",
    "USER-AGENT",
}

QX_TO_CANONICAL = {
    "HOST": "DOMAIN",
    "HOST-SUFFIX": "DOMAIN-SUFFIX",
    "HOST-KEYWORD": "DOMAIN-KEYWORD",
    "HOST-WILDCARD": "DOMAIN-WILDCARD",
    "IP-CIDR": "IP-CIDR",
    "IP6-CIDR": "IP-CIDR6",
    "IP-ASN": "IP-ASN",
    "USER-AGENT": "USER-AGENT",
}


def non_comment_lines(path: Path) -> list[str]:
    lines = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        s = raw.strip()
        if not s or s.startswith("#") or s.startswith(";") or s.startswith("//"):
            continue
        lines.append(s)
    return lines


def load_yaml_with_single_quote_check(path: Path) -> list[str]:
    raw_text = path.read_text(encoding="utf-8")
    data = yaml.safe_load(raw_text)
    assert isinstance(data, dict), f"{path}: top-level YAML must be a mapping"
    assert "payload" in data and isinstance(data["payload"], list), f"{path}: missing payload list"

    for line in raw_text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or s in {"payload:", "payload: []"}:
            continue
        if s.startswith("- "):
            val = s[2:].strip()
            assert len(val) >= 2 and val.startswith("'") and val.endswith("'"), (
                f"{path}: YAML list item must be single-quoted, got: {s}"
            )
    return [str(x) for x in data["payload"]]


def parse_rule_line(line: str) -> tuple[str, str, tuple[str, ...]]:
    parts = [p.strip() for p in line.split(",")]
    rtype = parts[0].upper()
    if rtype == "DOMAIN-REGEX":
        return rtype, ",".join(parts[1:]).strip(), ()
    val = parts[1] if len(parts) > 1 else ""
    opts = tuple(p.lower() for p in parts[2:] if p)
    return rtype, val, opts


def iter_parent_suffixes(domain: str):
    labels = domain.split(".")
    for i in range(1, len(labels)):
        yield ".".join(labels[i:])


def build_semantic_index(entries: list[tuple[str, str]]) -> dict:
    exact = set(entries)
    suffixes = {val for t, val in entries if t == "DOMAIN-SUFFIX"}
    v4 = [ipaddress.IPv4Network(val, strict=False) for t, val in entries if t == "IP-CIDR"]
    v6 = [ipaddress.IPv6Network(val, strict=False) for t, val in entries if t == "IP-CIDR6"]
    return {"exact": exact, "suffixes": suffixes, "v4": v4, "v6": v6}


def is_semantically_covered(rtype: str, val: str, index: dict) -> bool:
    if (rtype, val) in index["exact"]:
        return True
    if rtype in {"DOMAIN", "DOMAIN-SUFFIX"}:
        if val in index["suffixes"] or any(p in index["suffixes"] for p in iter_parent_suffixes(val)):
            return True
    elif rtype == "IP-CIDR":
        net = ipaddress.IPv4Network(val, strict=False)
        return any(net.subnet_of(existing) for existing in index["v4"])
    elif rtype == "IP-CIDR6":
        net = ipaddress.IPv6Network(val, strict=False)
        return any(net.subnet_of(existing) for existing in index["v6"])
    return False


def parse_ini_csv_list(path: Path, section: str, key: str) -> list[str]:
    cp = configparser.ConfigParser(interpolation=None)
    cp.read_string(path.read_text(encoding="utf-8"))
    assert cp.has_section(section), f"{path}: missing [{section}] section"
    assert cp.has_option(section, key), f"{path}: missing '{key}' option in [{section}]"
    raw = cp.get(section, key)
    return [item.strip() for item in raw.split(",") if item.strip()]


class TestRenderersAndSeeds(unittest.TestCase):
    def test_dist_directory_layout_has_no_stray_files(self):
        expected_files: set[Path] = {
            DIST_DIR / "mihomo" / "fakeip-filter.yaml",
            DIST_DIR / "mihomo" / "fakeip-filter.list",
            DIST_DIR / "loon" / "fakeip-filter.conf",
            DIST_DIR / "quantumultx" / "fakeip-filter.conf",
        }
        for cat in CATEGORIES:
            expected_files.update(
                {
                    DIST_DIR / "mihomo" / "domain" / f"{cat}.yaml",
                    DIST_DIR / "mihomo" / "domain" / f"{cat}.txt",
                    DIST_DIR / "mihomo" / "ip" / f"{cat}.yaml",
                    DIST_DIR / "mihomo" / "ip" / f"{cat}.txt",
                    DIST_DIR / "mihomo" / "classical" / f"{cat}.yaml",
                    DIST_DIR / "loon" / f"{cat}.list",
                    DIST_DIR / "quantumultx" / f"{cat}.list",
                }
            )

        actual_files = {p for p in DIST_DIR.rglob("*") if p.is_file()}
        self.assertEqual(actual_files, expected_files, "dist/ file set mismatch")

    def test_mihomo_domain_ip_and_classical_consistency(self):
        for cat in CATEGORIES:
            classical_items = load_yaml_with_single_quote_check(DIST_DIR / "mihomo" / "classical" / f"{cat}.yaml")
            domain_yaml_items = load_yaml_with_single_quote_check(DIST_DIR / "mihomo" / "domain" / f"{cat}.yaml")
            domain_txt_items = non_comment_lines(DIST_DIR / "mihomo" / "domain" / f"{cat}.txt")
            ip_yaml_items = load_yaml_with_single_quote_check(DIST_DIR / "mihomo" / "ip" / f"{cat}.yaml")
            ip_txt_items = non_comment_lines(DIST_DIR / "mihomo" / "ip" / f"{cat}.txt")

            self.assertEqual(domain_yaml_items, domain_txt_items, f"{cat}: mihomo domain yaml/txt mismatch")
            self.assertEqual(ip_yaml_items, ip_txt_items, f"{cat}: mihomo ip yaml/txt mismatch")

            expected_domains: set[str] = set()
            expected_ips: set[str] = set()
            for item in classical_items:
                rtype, val, _ = parse_rule_line(item)
                self.assertNotEqual(rtype, "USER-AGENT", f"{cat}: USER-AGENT must be skipped in Mihomo classical")
                if rtype == "DOMAIN":
                    expected_domains.add(val)
                elif rtype == "DOMAIN-SUFFIX":
                    expected_domains.add(f"+.{val}")
                elif rtype in {"IP-CIDR", "IP-CIDR6"}:
                    expected_ips.add(val)

            for d in domain_yaml_items:
                self.assertNotIn("*", d, f"{cat}: wildcard must not appear in mihomo domain behavior: {d}")
                self.assertNotIn("?", d, f"{cat}: wildcard must not appear in mihomo domain behavior: {d}")
            for cidr in ip_yaml_items:
                ipaddress.ip_network(cidr, strict=False)

            self.assertEqual(set(domain_yaml_items), expected_domains, f"{cat}: domain behavior mismatch with classical")
            self.assertEqual(set(ip_yaml_items), expected_ips, f"{cat}: ip behavior mismatch with classical")

    def test_loon_renderer_syntax_and_parity(self):
        for cat in CATEGORIES:
            classical_items = load_yaml_with_single_quote_check(DIST_DIR / "mihomo" / "classical" / f"{cat}.yaml")
            loon_lines = non_comment_lines(DIST_DIR / "loon" / f"{cat}.list")

            loon_entries: set[tuple[str, str]] = set()
            for line in loon_lines:
                rtype, val, opts = parse_rule_line(line)
                self.assertIn(rtype, LOON_ALLOWED_TYPES, f"{cat}: invalid Loon type {rtype} in {line}")
                self.assertNotEqual(rtype, "DOMAIN-REGEX", f"{cat}: Loon must skip DOMAIN-REGEX")
                self.assertNotEqual(rtype, "DST-PORT", f"{cat}: Loon must use DEST-PORT instead of DST-PORT")
                if rtype in {"IP-CIDR", "IP-CIDR6", "IP-ASN"}:
                    self.assertIn("no-resolve", opts, f"{cat}: Loon {rtype} missing no-resolve: {line}")
                if rtype == "IP-CIDR":
                    self.assertEqual(ipaddress.ip_network(val, strict=False).version, 4)
                elif rtype == "IP-CIDR6":
                    self.assertEqual(ipaddress.ip_network(val, strict=False).version, 6)
                elif rtype == "IP-ASN":
                    self.assertTrue(val.isdigit() and int(val) > 0)
                canon_type = "DST-PORT" if rtype == "DEST-PORT" else rtype
                loon_entries.add((canon_type, val))

            expected_for_loon = {
                (rtype, val)
                for rtype, val, _ in (parse_rule_line(x) for x in classical_items)
                if rtype != "DOMAIN-REGEX"
            }
            self.assertTrue(
                expected_for_loon.issubset(loon_entries),
                f"{cat}: Loon list missing classical rules: {expected_for_loon - loon_entries}",
            )

    def test_quantumultx_renderer_syntax_and_parity(self):
        qx_skip_types = {"DOMAIN-REGEX", "PROCESS-NAME", "SRC-PORT", "DST-PORT"}
        for cat in CATEGORIES:
            classical_items = load_yaml_with_single_quote_check(DIST_DIR / "mihomo" / "classical" / f"{cat}.yaml")
            qx_lines = non_comment_lines(DIST_DIR / "quantumultx" / f"{cat}.list")

            qx_canonical_entries: set[tuple[str, str]] = set()
            for line in qx_lines:
                parts = [p.strip() for p in line.split(",")]
                rtype = parts[0].upper()
                self.assertIn(rtype, QX_ALLOWED_TYPES, f"{cat}: invalid QX type {rtype} in {line}")
                if rtype in {"IP-CIDR", "IP6-CIDR", "IP-ASN"}:
                    self.assertEqual(len(parts), 4, f"{cat}: QX {rtype} must have 4 fields: {line}")
                    self.assertEqual(parts[2], cat, f"{cat}: QX policy mismatch in {line}")
                    self.assertEqual(parts[3].lower(), "no-resolve", f"{cat}: QX missing no-resolve in {line}")
                else:
                    self.assertEqual(len(parts), 3, f"{cat}: QX {rtype} must have 3 fields: {line}")
                    self.assertEqual(parts[2], cat, f"{cat}: QX policy mismatch in {line}")

                val = parts[1]
                if rtype == "IP-CIDR":
                    self.assertEqual(ipaddress.ip_network(val, strict=False).version, 4)
                elif rtype == "IP6-CIDR":
                    self.assertEqual(ipaddress.ip_network(val, strict=False).version, 6)
                elif rtype == "IP-ASN":
                    self.assertTrue(val.isdigit() and int(val) > 0)

                qx_canonical_entries.add((QX_TO_CANONICAL[rtype], val))

            expected_for_qx = {
                (rtype, val)
                for rtype, val, _ in (parse_rule_line(x) for x in classical_items)
                if rtype not in qx_skip_types
            }
            self.assertTrue(
                expected_for_qx.issubset(qx_canonical_entries),
                f"{cat}: QX list missing classical rules: {expected_for_qx - qx_canonical_entries}",
            )

    def test_ai_seed_312_rules_and_100_percent_semantic_coverage(self):
        ai_seed_path = SEEDS_DIR / "ai.yaml"
        self.assertTrue(ai_seed_path.is_file(), "Missing seeds/ai.yaml")
        raw_seed_text = ai_seed_path.read_text(encoding="utf-8")
        for line in raw_seed_text.splitlines():
            s = line.strip()
            self.assertFalse(s.startswith("#") or s.startswith(";") or s.startswith("//"), f"Comment in seed: {s}")
        self.assertNotIn("http://", raw_seed_text.lower())
        self.assertNotIn("https://", raw_seed_text.lower())

        seed_doc = yaml.safe_load(raw_seed_text)
        self.assertIsInstance(seed_doc, dict, "seeds/ai.yaml must be a YAML mapping")
        seed_payload = seed_doc.get("payload")
        self.assertIsInstance(seed_payload, list, "seeds/ai.yaml must contain a 'payload' list")
        seed_payload = [str(x) for x in seed_payload]
        self.assertEqual(len(seed_payload), 312, f"Expected 312 AI seed entries, got {len(seed_payload)}")

        parsed_seed: list[tuple[str, str]] = []
        for item in seed_payload:
            rtype, val, _ = parse_rule_line(item)
            if rtype == "DEST-PORT":
                rtype = "DST-PORT"
            if rtype in {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD"}:
                val = val.lower().rstrip(".")
            elif rtype in {"IP-CIDR", "IP-CIDR6"}:
                net = ipaddress.ip_network(val, strict=False)
                rtype = "IP-CIDR6" if net.version == 6 else "IP-CIDR"
                val = str(net)
            parsed_seed.append((rtype, val))

        # 1. Mihomo classical AI.yaml: 100% of all 312 seed entries
        mihomo_ai = [
            parse_rule_line(x)[:2]
            for x in load_yaml_with_single_quote_check(DIST_DIR / "mihomo" / "classical" / "AI.yaml")
        ]
        mihomo_idx = build_semantic_index(mihomo_ai)
        for rtype, val in parsed_seed:
            self.assertTrue(
                is_semantically_covered(rtype, val, mihomo_idx),
                f"AI seed rule missing from Mihomo AI.yaml: {(rtype, val)}",
            )

        # 2. Loon AI.list: 100% of Loon-supported seed entries (all except DOMAIN-REGEX)
        loon_ai = [
            ("DST-PORT" if t == "DEST-PORT" else t, v)
            for t, v, _ in (parse_rule_line(x) for x in non_comment_lines(DIST_DIR / "loon" / "AI.list"))
        ]
        loon_idx = build_semantic_index(loon_ai)
        for rtype, val in parsed_seed:
            if rtype == "DOMAIN-REGEX":
                continue
            self.assertTrue(
                is_semantically_covered(rtype, val, loon_idx),
                f"AI seed rule missing from Loon AI.list: {(rtype, val)}",
            )

        # 3. Quantumult X AI.list: 100% of QX-supported seed entries
        qx_ai = []
        for line in non_comment_lines(DIST_DIR / "quantumultx" / "AI.list"):
            parts = [p.strip() for p in line.split(",")]
            qx_ai.append((QX_TO_CANONICAL[parts[0].upper()], parts[1]))
        qx_idx = build_semantic_index(qx_ai)
        for rtype, val in parsed_seed:
            if rtype in {"DOMAIN-REGEX", "PROCESS-NAME", "SRC-PORT", "DST-PORT"}:
                continue
            self.assertTrue(
                is_semantically_covered(rtype, val, qx_idx),
                f"AI seed rule missing from QX AI.list: {(rtype, val)}",
            )

    def test_fakeip_seed_748_rules_and_multi_client_renderers(self):
        seed_path = SEEDS_DIR / "fakeip-filter.list"
        self.assertTrue(seed_path.is_file(), "Missing seeds/fakeip-filter.list")
        raw_lines = seed_path.read_text(encoding="utf-8").splitlines()
        for line in raw_lines:
            s = line.strip()
            self.assertFalse(s.startswith("#") or s.startswith(";") or s.startswith("//"), f"Comment in seed: {s}")
        self.assertNotIn("http://", "\n".join(raw_lines).lower())
        self.assertNotIn("https://", "\n".join(raw_lines).lower())

        seed_entries = [line.strip() for line in raw_lines if line.strip()]
        self.assertEqual(len(seed_entries), 748, f"Expected 748 fakeip seed entries, got {len(seed_entries)}")
        seed_set = set(seed_entries)

        # Mihomo fakeip-filter.yaml & .list
        mihomo_yaml_path = DIST_DIR / "mihomo" / "fakeip-filter.yaml"
        mihomo_yaml_raw = mihomo_yaml_path.read_text(encoding="utf-8")
        self.assertIn("'*'", mihomo_yaml_raw, "Bare '*' must be single-quoted in mihomo fakeip-filter.yaml")
        mihomo_yaml_items = load_yaml_with_single_quote_check(mihomo_yaml_path)
        mihomo_list_items = non_comment_lines(DIST_DIR / "mihomo" / "fakeip-filter.list")

        self.assertEqual(set(mihomo_yaml_items), seed_set, "Mihomo fakeip-filter.yaml coverage mismatch")
        self.assertEqual(set(mihomo_list_items), seed_set, "Mihomo fakeip-filter.list coverage mismatch")

        # Loon fakeip-filter.conf & Quantumult X fakeip-filter.conf
        loon_items = set(parse_ini_csv_list(DIST_DIR / "loon" / "fakeip-filter.conf", "General", "real-ip"))
        qx_items = set(
            parse_ini_csv_list(DIST_DIR / "quantumultx" / "fakeip-filter.conf", "general", "dns_exclusion_list")
        )

        self.assertNotIn("*", loon_items, "Bare '*' must be excluded from Loon real-ip")
        self.assertNotIn("*", qx_items, "Bare '*' must be excluded from QX dns_exclusion_list")

        non_star_seeds = [entry for entry in seed_entries if entry != "*"]
        self.assertEqual(len(non_star_seeds), 747)

        for entry in non_star_seeds:
            if entry.startswith("+."):
                apex = entry[2:]
                wildcard = f"*.{apex}"
                self.assertIn(apex, loon_items, f"Loon fakeip-filter.conf missing apex '{apex}' for '{entry}'")
                self.assertIn(wildcard, loon_items, f"Loon fakeip-filter.conf missing wildcard '{wildcard}' for '{entry}'")
                self.assertIn(apex, qx_items, f"QX fakeip-filter.conf missing apex '{apex}' for '{entry}'")
                self.assertIn(wildcard, qx_items, f"QX fakeip-filter.conf missing wildcard '{wildcard}' for '{entry}'")
            else:
                self.assertIn(entry, loon_items, f"Loon fakeip-filter.conf missing '{entry}'")
                self.assertIn(entry, qx_items, f"QX fakeip-filter.conf missing '{entry}'")


class TestClientRenderersUnit(unittest.TestCase):
    def test_synthetic_multi_client_rendering_and_fakeip_expansion(self):
        yaml_empty = render_yaml_payload([], category="EmptyCat", behavior="domain")
        self.assertIn("payload: []", yaml_empty)
        self.assertEqual(yaml.safe_load(yaml_empty)["payload"], [])

        yaml_star = render_yaml_payload(["*", "it's.example", "+.ai.com"], category="FakeIPFilter", behavior="fakeip-filter")
        self.assertIn("  - '*'", yaml_star)
        self.assertIn("  - 'it''s.example'", yaml_star)
        self.assertEqual(yaml.safe_load(yaml_star)["payload"], ["*", "it's.example", "+.ai.com"])

        expanded, skipped_star = expand_fakeip_for_real_ip(["*", "+.openai.com", "time.*.com", "openai.com"])
        self.assertEqual(skipped_star, 1)
        self.assertEqual(expanded, ["openai.com", "*.openai.com", "time.*.com"])

        entries = [
            RuleEntry("DOMAIN", "a.example.com"),
            RuleEntry("DOMAIN-SUFFIX", "b.example.com"),
            RuleEntry("DOMAIN-KEYWORD", "kw"),
            RuleEntry("DOMAIN-WILDCARD", "*wild*.example"),
            RuleEntry("DOMAIN-REGEX", "^re\\.example$"),
            RuleEntry("IP-CIDR", "1.2.3.0/24", ("no-resolve",)),
            RuleEntry("IP-CIDR6", "2001:db8::/32", ("no-resolve",)),
            RuleEntry("IP-ASN", "13335", ("no-resolve",)),
            RuleEntry("PROCESS-NAME", "curl"),
            RuleEntry("SRC-PORT", "1080"),
            RuleEntry("DST-PORT", "443"),
            RuleEntry("USER-AGENT", "TestAgent*"),
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            stats, _ = write_all_outputs(tmp, {"AI": entries}, ["*", "+.local.lan", "exact.host"])
            self.assertEqual(stats["AI"].skipped["mihomo_classical"], {"USER-AGENT": 1})
            self.assertEqual(stats["AI"].skipped["loon"], {"DOMAIN-REGEX": 1})
            self.assertEqual(
                stats["AI"].skipped["quantumultx"],
                {"DOMAIN-REGEX": 1, "DST-PORT": 1, "PROCESS-NAME": 1, "SRC-PORT": 1},
            )

            loon_lines = non_comment_lines(tmp / "loon" / "AI.list")
            self.assertIn("DEST-PORT,443", loon_lines)
            self.assertNotIn("DST-PORT,443", loon_lines)
            self.assertFalse(any(ln.startswith("DOMAIN-REGEX,") for ln in loon_lines))

            qx_lines = non_comment_lines(tmp / "quantumultx" / "AI.list")
            self.assertIn("HOST,a.example.com,AI", qx_lines)
            self.assertIn("HOST-SUFFIX,b.example.com,AI", qx_lines)
            self.assertIn("IP-CIDR,1.2.3.0/24,AI,no-resolve", qx_lines)
            self.assertIn("IP6-CIDR,2001:db8::/32,AI,no-resolve", qx_lines)
            self.assertIn("IP-ASN,13335,AI,no-resolve", qx_lines)
            self.assertIn("USER-AGENT,TestAgent*,AI", qx_lines)


if __name__ == "__main__":
    unittest.main()
