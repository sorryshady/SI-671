import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import URLError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from download_sources import fetch
from clean_reproduce import validate_manifest
from inspect_pair import inspect_pair, pair_evidence


class ManifestTests(unittest.TestCase):
    def test_manifest_must_match_committed_copy_exactly(self):
        committed = (json.dumps({"command": "python3 scripts/reproduce_tables.py RAW_DIRECTORY", "sources": {"15.1": {"sha256": "fixed-source-hash"}},
                                 "csv_sha256_first_run": {"groups.csv": "fixed-csv-hash"}}, indent=2, sort_keys=True) + "\n").encode()
        self.assertEqual(validate_manifest(committed, committed)["csv_sha256_first_run"]["groups.csv"], "fixed-csv-hash")
        for section, key, value in (("sources", "15.1", {}), ("csv_sha256_first_run", "groups.csv", "changed"), ("command", None, "changed")):
            changed = json.loads(committed)
            if key is None:
                changed[section] = value
            else:
                changed[section][key] = value
            with self.assertRaisesRegex(ValueError, "differs from the committed manifest"):
                validate_manifest((json.dumps(changed, indent=2, sort_keys=True) + "\n").encode(), committed)
        with self.assertRaises(ValueError):
            validate_manifest(committed + b" ", committed)

class Response(io.BytesIO):
    def __init__(self, content, length=None):
        super().__init__(content)
        self.headers = {"Content-Length": str(len(content) if length is None else length)}


class DownloaderTests(unittest.TestCase):
    def test_download_verified_cache_and_wrong_cache_replacement(self):
        good = b"complete source"
        expected = hashlib.sha256(good).hexdigest()
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "raw.json"
            path.write_bytes(b"wrong cache")
            with patch("download_sources.urlopen", return_value=Response(good)) as opener:
                self.assertEqual(fetch("https://example.test/source", path, expected)["status"], "downloaded")
                self.assertEqual(opener.call_args.kwargs["timeout"], 60)
            with patch("download_sources.urlopen", side_effect=AssertionError("cache must not GET")):
                self.assertEqual(fetch("https://example.test/source", path, expected)["status"], "verified_cache")
            self.assertEqual(path.read_bytes(), good)

    def test_hash_network_and_truncated_failures_preserve_previous_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "raw.json"
            path.write_bytes(b"previous")
            cases = [Response(b"bad"), Response(b"cut", length=100), URLError("offline")]
            for case in cases:
                with patch("download_sources.urlopen", **({"side_effect": case} if isinstance(case, Exception) else {"return_value": case})):
                    with self.assertRaises((ValueError, URLError)):
                        fetch("https://example.test/source", path, hashlib.sha256(b"expected").hexdigest())
                self.assertEqual(path.read_bytes(), b"previous")
                self.assertEqual(list(Path(temporary).glob(".download-*")), [])


class NotebookSemanticsTests(unittest.TestCase):
    def setUp(self):
        self.profiles = {"15.1": {"g": {"A", "B"}, "empty": set()},
                         "18.0": {"g": {"A", "B"}, "empty": {"A"}, "new": {"A", "B"}}}
        self.techniques = {"15.1": dict.fromkeys("ABZ"), "18.0": dict.fromkeys("ABZX")}

    def test_metrics_reversed_and_dynamic_accounting(self):
        a = pair_evidence(self.profiles, self.techniques, "A", "B")
        self.assertEqual(a, pair_evidence(self.profiles, self.techniques, "B", "A"))
        self.assertEqual(a["releases"]["15.1"]["full_metrics"]["support"], .5)
        self.assertEqual(a["count_decomposition"], {"delta": 1, "catalog": 1, "common_links": 0})
        self.assertIn("+1", a["explanation"])
        self.assertIsNone(a["null"]["15.1"]["q95"])

    def test_undefined_unavailable_and_actionable_input_errors(self):
        zero = pair_evidence(self.profiles, self.techniques, "A", "Z")
        self.assertEqual(zero["releases"]["15.1"]["full_metrics"]["support"], 0)
        self.assertIsNone(zero["releases"]["15.1"]["full_metrics"]["lift"])
        absent = pair_evidence(self.profiles, self.techniques, "A", "X")
        self.assertFalse(absent["matched_eligible"])
        self.assertIsNone(absent["releases"]["15.1"]["full_metrics"]["support"])
        self.assertEqual(absent["releases"]["15.1"]["full_pair_count"], 0)
        with self.assertRaisesRegex(ValueError, "Unknown catalog"):
            pair_evidence(self.profiles, self.techniques, "A", "unknown")
        with self.assertRaisesRegex(ValueError, "two different"):
            inspect_pair(Path("/unused"), "T0001", "T0001")
        with self.assertRaisesRegex(ValueError, "Use two ATT&CK"):
            inspect_pair(Path("/unused"), "bad", "T0001")

    def test_selected_null_flag_reversal_zero_and_diagnostic_warning(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "null.csv"
            path.write_text("release,technique_a,technique_b,observed_count,null_q95,null_mean,sampling_diagnostics_passed\n15.1,A,B,1,0,0.0,True\n18.0,A,B,2,1,1.0,False\n")
            result = pair_evidence(self.profiles, self.techniques, "A", "B", path)
            self.assertEqual(result, pair_evidence(self.profiles, self.techniques, "B", "A", path))
            self.assertTrue(result["null"]["15.1"]["strict_observed_gt_q95"])
            self.assertEqual(result["null"]["15.1"]["q95"], 0)
            self.assertIsNone(result["null"]["18.0"]["strict_observed_gt_q95"])


if __name__ == "__main__":
    unittest.main()
