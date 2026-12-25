import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import urllib.error

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from build_rules import FetchError, cache_relpath_for_url, fetch_url_bytes  # noqa: E402
from ci_mask_secrets import collect_mask_values  # noqa: E402
from rule_parser import (  # noqa: E402
    DEFAULT_ATTRIBUTION_TOKENS,
    get_active_sanitize_policy,
    load_sanitize_policy,
)

DIST_DIR = REPO_ROOT / "dist"
SEEDS_DIR = REPO_ROOT / "seeds"
REPORTS_DIR = REPO_ROOT / "reports"
WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "update-rules.yml"
BUILD_SCRIPT = REPO_ROOT / "scripts" / "build_rules.py"
VALIDATE_SCRIPT = REPO_ROOT / "scripts" / "validate_rules.py"
PUBLISH_SCRIPT = REPO_ROOT / "scripts" / "publish_release.sh"


def snapshot_tree_hashes(root: Path) -> dict[str, str]:
    hashes: dict[str, str] = {}
    if not root.exists():
        return hashes
    for path in sorted(root.rglob("*")):
        if path.is_file():
            rel = path.relative_to(root).as_posix()
            hashes[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
    return hashes


class TestSanitizationAndWorkflow(unittest.TestCase):
    def setUp(self):
        load_sanitize_policy()

    def test_zero_attribution_urls_and_canaries_in_dist_and_manifest(self):
        dist_files = sorted(p for p in DIST_DIR.rglob("*") if p.is_file())
        self.assertGreater(len(dist_files), 0, "dist/ must contain generated rule files")

        policy = get_active_sanitize_policy()
        targets = list(dist_files)
        manifest_path = REPORTS_DIR / "manifest.json"
        self.assertTrue(manifest_path.is_file(), "Missing reports/manifest.json")
        targets.append(manifest_path)

        exc_tok = policy.allowed_fakeip_exception_token
        for path in targets:
            text = path.read_text(encoding="utf-8")
            lowered = text.lower()
            self.assertNotIn("http://", lowered, f"HTTP URL found in {path}")
            self.assertNotIn("https://", lowered, f"HTTPS URL found in {path}")

            for token in policy.forbidden_tokens:
                self.assertNotIn(token, lowered, f"Forbidden token found in {path}")

            is_fakeip_dist = path.parent != REPORTS_DIR and path.name.startswith("fakeip-filter.")
            for token in policy.banned_attribution_tokens:
                if token in ("http://", "https://"):
                    continue
                if is_fakeip_dist and exc_tok and token == exc_tok:
                    for line in text.splitlines():
                        s = line.strip()
                        if s.startswith("#") or s.startswith(";") or s.startswith("//"):
                            self.assertNotIn(token, s.lower(), f"Comment in {path} leaks banned token")
                    scrubbed = lowered
                    for host in policy.allowed_fakeip_exception_hosts:
                        scrubbed = scrubbed.replace(host, "")
                    self.assertNotIn(token, scrubbed, f"Unexpected attribution token in {path}")
                else:
                    self.assertNotIn(token, lowered, f"Attribution/canary token found in {path}")

    def test_zero_forbidden_and_attribution_tokens_in_public_tracked_files(self):
        skip_dirs = {".git", "__pycache__", ".cache", ".pytest_cache", "config", "local_docs", "dist"}
        policy = get_active_sanitize_policy()
        exc_tok = policy.allowed_fakeip_exception_token
        scanned = 0

        for path in sorted(REPO_ROOT.rglob("*")):
            if not path.is_file():
                continue
            rel_parts = path.relative_to(REPO_ROOT).parts
            if any(part in skip_dirs for part in rel_parts):
                continue
            scanned += 1
            text = path.read_bytes().decode("utf-8", errors="ignore").lower()
            rel_str = path.relative_to(REPO_ROOT).as_posix()

            for token in policy.forbidden_tokens:
                self.assertNotIn(token, text, f"Forbidden token leaked in tracked file {rel_str}")

            is_fakeip_seed = rel_str == "seeds/fakeip-filter.list"
            is_code_or_test = rel_parts[0] in ("scripts", "tests")
            for token in policy.banned_attribution_tokens:
                if token in ("http://", "https://"):
                    continue
                if is_code_or_test and token in DEFAULT_ATTRIBUTION_TOKENS:
                    continue
                if is_fakeip_seed and exc_tok and token == exc_tok:
                    scrubbed = text
                    for host in policy.allowed_fakeip_exception_hosts:
                        scrubbed = scrubbed.replace(host, "")
                    self.assertNotIn(token, scrubbed, f"Attribution token leaked in {rel_str}")
                else:
                    self.assertNotIn(token, text, f"Attribution token leaked in tracked file {rel_str}")

        self.assertGreater(scanned, 10, "Expected tracked public files to be scanned")

    def test_fetch_error_redacts_urls_and_hostnames(self):
        secret_url = "https://secret-upstream.invalid/hidden-org/hidden-repo/main/list.txt"
        err = urllib.error.HTTPError(secret_url, 404, "Not Found", hdrs=None, fp=None)
        with mock.patch("urllib.request.urlopen", side_effect=err):
            with self.assertRaises(FetchError) as ctx:
                fetch_url_bytes(secret_url, source_label="src#007[AI/classical]", retries=1)
        msg = str(ctx.exception)
        self.assertIn("src#007[AI/classical]", msg)
        self.assertIn("HTTP 404", msg)
        self.assertNotIn("secret-upstream.invalid", msg)
        self.assertNotIn("hidden-org", msg)
        self.assertNotIn("hidden-repo", msg)

    def test_ci_mask_secrets_collects_urls_hosts_and_tokens(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            up = tmp / "upstreams.yaml"
            san = tmp / "sanitize.json"
            up.write_text(
                yaml.safe_dump(
                    {
                        "version": 1,
                        "upstreams": {
                            "group_alpha": {
                                "repo": "AlphaOwner/AlphaRepo",
                                "sources": [
                                    {
                                        "category": "Direct",
                                        "format": "classical",
                                        "url": "https://raw.githubusercontent.com/AlphaOwner/AlphaRepo/main/a.list",
                                    },
                                    {
                                        "category": "Proxy",
                                        "format": "classical",
                                        "url": "https://rules.custom-host.invalid/path/b.txt",
                                    },
                                ],
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
            san.write_text(
                json.dumps(
                    {
                        "forbidden_tokens": ["secret-forbid"],
                        "banned_attribution_tokens": ["alphaowner", "http://"],
                        "allowed_upstream_keys": ["group_alpha"],
                    }
                ),
                encoding="utf-8",
            )
            masks = collect_mask_values(up, san)
            self.assertIn("https://raw.githubusercontent.com/AlphaOwner/AlphaRepo/main/a.list", masks)
            self.assertIn("AlphaOwner/AlphaRepo", masks)
            self.assertIn("rules.custom-host.invalid", masks)
            self.assertIn("secret-forbid", masks)
            self.assertNotIn("http://", masks)

    def test_github_workflow_daily_schedule_secrets_and_permissions(self):
        self.assertTrue(WORKFLOW_PATH.is_file(), f"Missing {WORKFLOW_PATH}")
        raw_text = WORKFLOW_PATH.read_text(encoding="utf-8")
        wf = yaml.safe_load(raw_text)
        self.assertIsInstance(wf, dict)

        top_perms = wf.get("permissions", {})
        has_write_perm = isinstance(top_perms, dict) and top_perms.get("contents") == "write"
        self.assertTrue(has_write_perm, "Workflow must grant permissions.contents == 'write'")

        triggers = wf.get("on") if "on" in wf else wf.get(True)
        self.assertIsInstance(triggers, dict, "Workflow must define 'on' triggers")
        self.assertIn("schedule", triggers)
        self.assertIn("workflow_dispatch", triggers)

        cron_expr = str(triggers["schedule"][0].get("cron", "")).strip()
        cron_fields = cron_expr.split()
        self.assertEqual(len(cron_fields), 5)
        self.assertEqual(cron_fields[2:], ["*", "*", "*"])

        for required in (
            "UPSTREAMS_CONFIG_B64",
            "SANITIZE_CONFIG_B64",
            "ci_mask_secrets.py",
            "build_rules.py",
            "--fetch",
            "validate_rules.py",
            "publish_release.sh",
            "timeout-minutes",
        ):
            self.assertIn(required, raw_text)
        self.assertNotIn("http://", raw_text.lower())
        self.assertNotIn("https://", raw_text.lower())

    def test_docs_readme_and_publish_script(self):
        readme = REPO_ROOT / "README.md"
        arch = REPO_ROOT / "docs" / "architecture.md"
        self.assertTrue(readme.is_file())
        self.assertTrue(arch.is_file())
        self.assertTrue(PUBLISH_SCRIPT.is_file())

        readme_text = readme.read_text(encoding="utf-8")
        for url in re.findall(r"https?://[^\s)`'\"<>]+", readme_text):
            self.assertTrue(
                url.startswith("https://raw.githubusercontent.com/crazy0x70/proxy_rules/")
                or url.startswith("https://github.com/crazy0x70/proxy_rules"),
                f"Disallowed URL in README.md: {url}",
            )
        publish_text = PUBLISH_SCRIPT.read_text(encoding="utf-8")
        self.assertIn("--orphan", publish_text)
        self.assertIn("release", publish_text)

    def test_validate_rules_cli_exits_zero(self):
        proc = subprocess.run(
            [sys.executable, str(VALIDATE_SCRIPT)],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"validate_rules.py exited {proc.returncode}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
        )

    def test_build_rules_offline_dry_run_non_mutation_and_fail_closed(self):
        dist_before = snapshot_tree_hashes(DIST_DIR)
        manifest_before = (REPORTS_DIR / "manifest.json").read_bytes() if (REPORTS_DIR / "manifest.json").is_file() else b""

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            empty_cache = tmp_path / "empty_cache"
            empty_cache.mkdir()
            tmp_out = tmp_path / "out"
            tmp_report = tmp_path / "manifest.json"
            syn_sanitize = tmp_path / "sanitize.json"
            syn_sanitize.write_text(
                json.dumps(
                    {
                        "forbidden_tokens": ["secret-forbid-x"],
                        "banned_attribution_tokens": ["this_rule_set", "made_by", "vendor-demo"],
                        "allowed_upstream_keys": ["source_a", "source_b", "source_c", "source_d"],
                    }
                ),
                encoding="utf-8",
            )

            syn_config = tmp_path / "upstreams.yaml"
            syn_upstreams = {
                "version": 1,
                "upstreams": {
                    "source_a": {
                        "sources": [
                            {
                                "category": "Direct",
                                "format": "classical",
                                "url": "https://cdn.example.invalid/source-a/direct.list",
                            }
                        ]
                    },
                    "source_b": {
                        "sources": [
                            {
                                "category": "Advertising",
                                "format": "classical",
                                "url": "https://cdn.example.invalid/source-b/ads.txt",
                            }
                        ]
                    },
                    "source_c": {
                        "sources": [
                            {
                                "category": "AI",
                                "format": "classical",
                                "url": "https://cdn.example.invalid/source-c/ai.txt",
                            }
                        ]
                    },
                    "source_d": {
                        "sources": [
                            {
                                "category": "Proxy",
                                "format": "mihomo_domainset",
                                "url": "https://cdn.example.invalid/source-d/proxy.list",
                            }
                        ]
                    },
                },
            }
            syn_config.write_text(yaml.safe_dump(syn_upstreams), encoding="utf-8")

            # 1. Empty cache in --offline mode must fail closed without mutating dist/ or reports/
            fail_proc = subprocess.run(
                [
                    sys.executable,
                    str(BUILD_SCRIPT),
                    "--offline",
                    "--config",
                    str(syn_config),
                    "--sanitize-config",
                    str(syn_sanitize),
                    "--cache-dir",
                    str(empty_cache),
                    "--dry-run",
                    "--output-dir",
                    str(tmp_out),
                    "--report-path",
                    str(tmp_report),
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(fail_proc.returncode, 0, "--offline with empty cache must fail closed")
            self.assertNotIn("cdn.example.invalid", fail_proc.stderr + fail_proc.stdout)

            # 2. Synthetic cache --offline --dry-run succeeds and leaves dist/ & reports/ untouched
            syn_cache = tmp_path / "syn_cache"
            sample_payloads = {
                ("source_a", "https://cdn.example.invalid/source-a/direct.list"): "DOMAIN-SUFFIX,direct.example.cn\n",
                ("source_b", "https://cdn.example.invalid/source-b/ads.txt"): "DOMAIN-SUFFIX,ads.example.com\nDOMAIN-SUFFIX,sentry.io\n",
                ("source_c", "https://cdn.example.invalid/source-c/ai.txt"): "DOMAIN-KEYWORD,this_rule_set_is_made_by_demo\nDOMAIN,vendor-demo.example.net\nDOMAIN,extra-ai.example.com\n",
                ("source_d", "https://cdn.example.invalid/source-d/proxy.list"): "+.gfw.example.org\n",
            }
            for (up_key, url), body in sample_payloads.items():
                dest = syn_cache / cache_relpath_for_url(up_key, url)
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(body, encoding="utf-8")

            syn_proc = subprocess.run(
                [
                    sys.executable,
                    str(BUILD_SCRIPT),
                    "--offline",
                    "--dry-run",
                    "--config",
                    str(syn_config),
                    "--sanitize-config",
                    str(syn_sanitize),
                    "--seeds-dir",
                    str(SEEDS_DIR),
                    "--cache-dir",
                    str(syn_cache),
                    "--output-dir",
                    str(DIST_DIR),
                    "--report-path",
                    str(REPORTS_DIR / "manifest.json"),
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                syn_proc.returncode,
                0,
                f"Synthetic --offline --dry-run failed:\nSTDOUT:\n{syn_proc.stdout}\nSTDERR:\n{syn_proc.stderr}",
            )
            self.assertIn("Build (dry-run) complete:", syn_proc.stdout)

            syn_build_proc = subprocess.run(
                [
                    sys.executable,
                    str(BUILD_SCRIPT),
                    "--offline",
                    "--config",
                    str(syn_config),
                    "--sanitize-config",
                    str(syn_sanitize),
                    "--seeds-dir",
                    str(SEEDS_DIR),
                    "--cache-dir",
                    str(syn_cache),
                    "--output-dir",
                    str(tmp_out),
                    "--report-path",
                    str(tmp_report),
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(syn_build_proc.returncode, 0, syn_build_proc.stderr)
            syn_manifest = json.loads(tmp_report.read_text(encoding="utf-8"))
            self.assertEqual(syn_manifest["seeds"]["ai_count"], 312)
            self.assertEqual(syn_manifest["seeds"]["fakeip_count"], 748)
            self.assertGreaterEqual(syn_manifest["categories"]["AI"]["merged_count"], 300)

        dist_after = snapshot_tree_hashes(DIST_DIR)
        manifest_after = (REPORTS_DIR / "manifest.json").read_bytes() if (REPORTS_DIR / "manifest.json").is_file() else b""
        self.assertEqual(dist_before, dist_after, "dist/ was mutated during --dry-run")
        self.assertEqual(manifest_before, manifest_after, "reports/manifest.json was mutated during --dry-run")


if __name__ == "__main__":
    unittest.main()
