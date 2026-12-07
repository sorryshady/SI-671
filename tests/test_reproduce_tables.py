import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import reproduce_tables as pipeline


def node(kind, suffix, external_id, **flags):
    return {"type": kind, "id": f"{kind}--{suffix}", "name": suffix,
            "external_references": [{"source_name": "other", "external_id": "ignored"},
                                    {"source_name": "mitre-attack", "external_id": external_id}], **flags}


def fixture():
    objects = [node("intrusion-set", "g", "G0001"), node("intrusion-set", "isolated", "G0002"),
               node("intrusion-set", "revoked", "G0003", revoked=True),
               node("intrusion-set", "deprecated", "G0004", x_mitre_deprecated=True),
               node("attack-pattern", "t", "T0001.001"), node("attack-pattern", "isolated", "T0002"),
               node("attack-pattern", "revoked", "T0003", revoked=True),
               node("attack-pattern", "deprecated", "T0004", x_mitre_deprecated=True),
               {"type": "malware", "id": "malware--m"}]
    def edge(source, target, **flags):
        objects.append({"type": "relationship", "id": f"relationship--{len(objects)}",
                        "relationship_type": "uses", "source_ref": source, "target_ref": target, **flags})
    edge("intrusion-set--g", "attack-pattern--t")
    edge("intrusion-set--g", "attack-pattern--t")
    edge("attack-pattern--t", "intrusion-set--g")
    edge("intrusion-set--g", "malware--m")
    edge("malware--m", "attack-pattern--isolated")
    for suffix in ("revoked", "deprecated"):
        edge(f"intrusion-set--{suffix}", "attack-pattern--t")
        edge("intrusion-set--g", f"attack-pattern--{suffix}")
    edge("intrusion-set--isolated", "attack-pattern--isolated", revoked=True)
    edge("intrusion-set--isolated", "attack-pattern--isolated", x_mitre_deprecated=True)
    edge("intrusion-set--isolated", "attack-pattern--isolated", relationship_type="related-to")
    return {"type": "bundle", "objects": objects}


class ReproductionTests(unittest.TestCase):
    def test_active_direct_edges_and_full_universes(self):
        bundle = fixture()
        tables, stats = pipeline.extract(bundle, "test")
        self.assertEqual(tables["groups"], [("test", "G0001", "g"), ("test", "G0002", "isolated")])
        self.assertEqual(tables["techniques"], [("test", "T0001.001", "t"), ("test", "T0002", "isolated")])
        self.assertEqual(tables["group_techniques"], [("test", "G0001", "T0001.001")])
        self.assertEqual((stats["direct_relationship_rows"], stats["unique_pairs"],
                          stats["zero_degree_groups"], stats["zero_degree_techniques"]), (2, 1, 1, 1))
        bundle["objects"].reverse()
        self.assertEqual(pipeline.extract(bundle, "test"), (tables, stats))

    def test_failures_preserve_previous_outputs(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = root / "out"
            output.mkdir()
            for name in pipeline.HEADERS:
                (output / f"{name}.csv").write_bytes(b"previous output\n")
            content = json.dumps(fixture()).encode()
            for release in pipeline.SOURCES:
                (root / f"enterprise-attack-{release}.json").write_bytes(content)
            result = subprocess.run([sys.executable, pipeline.__file__, str(root), "--output-dir", str(output)],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            self.assertIn("SHA-256 mismatch", result.stderr)
            hashes = {release: hashlib.sha256(content).hexdigest() for release in pipeline.SOURCES}
            invalid = b'{"type":"bundle","objects":[]}'
            (root / "enterprise-attack-18.0.json").write_bytes(invalid)
            hashes["18.0"] = hashlib.sha256(invalid).hexdigest()
            with patch.dict(pipeline.SOURCES, hashes):
                with self.assertRaisesRegex(ValueError, "nonempty objects"):
                    pipeline.reproduce(root, output)
            for name in pipeline.HEADERS:
                self.assertEqual((output / f"{name}.csv").read_bytes(), b"previous output\n")


if __name__ == "__main__":
    unittest.main()
