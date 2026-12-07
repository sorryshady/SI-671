"""Reproduce direct Enterprise ATT&CK group-to-technique tables, offline."""

import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import re
import sys
import tempfile


SOURCES = {
    "15.1": "a57988bffe402bb3e19d92dbe80a12143e1970b814e013e080f9df2fa5a3f6bc",
    "18.0": "ff94838b09edfe7d59eec1cd7af0a1e229c4bc0ae0bdfa98ad170aeec9c3e272",
}
HEADERS = {
    "groups": ("release", "group_id", "name"),
    "techniques": ("release", "technique_id", "name"),
    "group_techniques": ("release", "group_id", "technique_id"),
}


def active(obj):
    return not obj.get("revoked", False) and not obj.get("x_mitre_deprecated", False)


def extract(bundle, release):
    """Validate the bundle and retain active nodes plus direct, active uses links."""
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle":
        raise ValueError(f"{release}: expected a STIX bundle")
    objects = bundle.get("objects")
    if not isinstance(objects, list) or not objects:
        raise ValueError(f"{release}: expected a nonempty objects list")
    seen = set()
    nodes = {"intrusion-set": {}, "attack-pattern": {}}
    external_ids = {kind: set() for kind in nodes}
    for obj in objects:
        if not isinstance(obj, dict):
            raise ValueError(f"{release}: object must be a dictionary")
        stix_id, kind = obj.get("id"), obj.get("type")
        if not isinstance(stix_id, str) or not isinstance(kind, str) or not stix_id.startswith(kind + "--"):
            raise ValueError(f"{release}: missing or invalid STIX id/type")
        if stix_id in seen:
            raise ValueError(f"{release}: duplicate STIX id {stix_id}")
        seen.add(stix_id)
        for flag in ("revoked", "x_mitre_deprecated"):
            if flag in obj and not isinstance(obj[flag], bool):
                raise ValueError(f"{release}: {stix_id}: {flag} must be boolean")
        if kind not in nodes or not active(obj):
            continue
        refs = obj.get("external_references", [])
        if not isinstance(refs, list) or any(not isinstance(ref, dict) for ref in refs):
            raise ValueError(f"{release}: {stix_id}: invalid external references")
        ids = [ref.get("external_id") for ref in refs if ref.get("source_name") == "mitre-attack"]
        pattern = r"G\d{4}" if kind == "intrusion-set" else r"T\d{4}(?:\.\d{3})?"
        if len(ids) != 1 or not isinstance(ids[0], str) or not re.fullmatch(pattern, ids[0]):
            raise ValueError(f"{release}: {stix_id}: expected one valid mitre-attack external ID")
        if ids[0] in external_ids[kind]:
            raise ValueError(f"{release}: duplicate external ID {ids[0]}")
        name = obj.get("name")
        if not isinstance(name, str) or not name.strip():
            raise ValueError(f"{release}: {stix_id}: missing name")
        external_ids[kind].add(ids[0])
        nodes[kind][stix_id] = (ids[0], name)
    groups, techniques = nodes["intrusion-set"], nodes["attack-pattern"]
    pairs = []
    for obj in objects:
        if obj["type"] != "relationship" or not active(obj) or obj.get("relationship_type") != "uses":
            continue
        source, target = obj.get("source_ref"), obj.get("target_ref")
        if not isinstance(source, str) or not isinstance(target, str):
            raise ValueError(f"{release}: uses relationship has invalid endpoints")
        if source in groups and target in techniques:
            pairs.append((groups[source][0], techniques[target][0]))
    unique_pairs = sorted(set(pairs))
    tables = {
        "groups": [(release, *node) for node in sorted(groups.values())],
        "techniques": [(release, *node) for node in sorted(techniques.values())],
        "group_techniques": [(release, *pair) for pair in unique_pairs],
    }
    stats = {
        "objects": len(objects), "groups": len(groups), "techniques": len(techniques),
        "direct_relationship_rows": len(pairs), "unique_pairs": len(unique_pairs),
        "zero_degree_groups": len(groups) - len({g for g, _ in unique_pairs}),
        "zero_degree_techniques": len(techniques) - len({t for _, t in unique_pairs}),
    }
    return tables, stats


def reproduce(raw_dir, output_dir):
    raw = {}
    for release, expected in SOURCES.items():
        path = raw_dir / f"enterprise-attack-{release}.json"
        raw[release] = path.read_bytes()
        actual = hashlib.sha256(raw[release]).hexdigest()
        if actual != expected:
            raise ValueError(f"{path}: SHA-256 mismatch: expected {expected}, got {actual}")
    tables = {name: [] for name in HEADERS}
    counts = {}
    for release, content in raw.items():
        extracted, counts[release] = extract(json.loads(content), release)
        for name, rows in extracted.items():
            tables[name].extend(rows)
    rendered = {}
    for name, rows in tables.items():
        buffer = io.StringIO(newline="")
        writer = csv.writer(buffer, lineterminator="\n")
        writer.writerow(HEADERS[name])
        writer.writerows(sorted(rows))
        rendered[name] = buffer.getvalue()
    # Stage all files only after both sources pass hash and structural validation.
    output_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output_dir) as temporary:
        for name, content in rendered.items():
            (Path(temporary) / f"{name}.csv").write_text(content, encoding="utf-8", newline="")
        for name in rendered:
            (Path(temporary) / f"{name}.csv").replace(output_dir / f"{name}.csv")
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("raw_dir", type=Path, help="directory containing both pinned JSON bundles")
    parser.add_argument("--output-dir", type=Path, default=Path(__file__).resolve().parents[1] / "data/processed")
    args = parser.parse_args()
    try:
        counts = reproduce(args.raw_dir, args.output_dir)
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    print(json.dumps(counts, indent=2, sort_keys=True))
    print(f"Wrote 3 CSV tables to {args.output_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
