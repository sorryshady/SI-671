"""One allowlisted, isolated reproduction and exact comparison to the reviewed Git base."""

from datetime import date
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
BASE = "49e8b7ec809663e197af1d91486b8f546b5c5f0e"
DESIGNS = {
    "Pair null design.md": "f5dcf057cbf7180cd0fe071ac336b1f874676fccce3332130d44ea3d9f662ce4",
    "Rule bootstrap design.md": "558ee2ac6dbb4faf681651aa4ad7115a6027faeea913ea1e9a54081dbadcf877",
    "Community design.md": "580088c15572a75d220a6f936e1d859fb92d01b290cb7d34580619a00abd468b",
    "Robustness design.md": "749a7a4df1c075bad260b23ab673aa4d4d5e6acd8e3c0dd2fce7c11fa4aac13c",
}
RESULTS = ("changed_rule_dossiers.json", "community_contributions.csv", "community_membership.csv", "community_null.csv", "community_summary.json",
           "pair_decomposition.csv", "pair_null.csv", "pair_null_summary.json", "pair_null_traces.json", "pair_summary.json", "robustness_crosswalk.csv",
           "robustness_summary.json", "rule_bootstrap.csv", "rule_bootstrap_summary.json")
PACKAGES = {"numpy": "1.26.4", "matplotlib": "3.8.4", "mlxtend": "0.23.4", "pandas": "2.2.2", "scikit-learn": "1.7.2", "scipy": "1.16.2",
            "joblib": "1.5.2", "networkx": "3.4.2", "nbformat": "5.10.4", "nbclient": "0.10.2", "ipykernel": "7.1.0"}


def digest(content):
    return hashlib.sha256(content).hexdigest()


def reference(path):
    return subprocess.run(["git", "show", f"{BASE}:{path}"], cwd=ROOT, check=True, capture_output=True).stdout


def validate_manifest(candidate, baseline):
    expected = json.loads(baseline)
    # Only remove attribution (now in the report's AI-use section) and alias the historical command directory.
    expected["command"] = "python3 scripts/reproduce_tables.py RAW_DIRECTORY"
    del expected["independent_review"]
    if candidate != (json.dumps(expected, indent=2, sort_keys=True) + "\n").encode():
        raise ValueError("candidate input manifest differs from reviewed base beyond contributions metadata")
    return json.loads(candidate)


def copy_frozen_designs(candidate):
    for name, reviewed_hash in DESIGNS.items():
        path = ROOT / "memory bank" / name
        if digest(path.read_bytes()) != reviewed_hash:
            raise ValueError(f"current design differs from reviewed editorial copy: {name}")
        target = candidate / "memory bank" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(reference(f"memory bank/{name}"))


def main():
    workspace = Path(tempfile.mkdtemp(prefix="si671-clean-")).resolve()
    candidate, raw = workspace / "candidate", workspace / "raw"
    candidate.mkdir()
    raw.mkdir()
    receipt_path = ROOT / "data/delivery_validation.json"
    previous = json.loads(receipt_path.read_text()) if receipt_path.exists() else {}
    receipt = {"validated_on": date.today().isoformat(), "reference_commit": BASE, "workspace": str(workspace), "candidate": str(candidate),
               "raw_directory": str(raw), "status": "running", "stages": [], "comparisons": []}
    if previous.get("status") == "failed":
        receipt["prior_preflight_failure"] = {key: previous[key] for key in ("workspace", "failure", "stages")}
    def save():
        receipt_path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    env.update({"PYTHONNOUSERSITE": "1", "MPLBACKEND": "Agg", "MPLCONFIGDIR": str(candidate / ".mplconfig"),
        "JUPYTER_CONFIG_DIR": str(candidate / ".jupyter_config"), "JUPYTER_DATA_DIR": str(candidate / ".jupyter_data"),
        "JUPYTER_RUNTIME_DIR": str(candidate / ".jupyter_runtime"), "JUPYTER_PATH": str(candidate / ".jupyter_data"), "IPYTHONDIR": str(candidate / ".ipython")})
    logs = workspace / "logs"
    logs.mkdir()
    def run(name, command):
        print(name, flush=True)
        result = subprocess.run([str(part) for part in command], cwd=candidate, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        (logs / f"{name}.log").write_text(result.stdout)
        receipt["stages"].append({"name": name, "command": [str(part) for part in command], "returncode": result.returncode,
            "log": str(logs / f"{name}.log"), "stdout_sha256": digest(result.stdout.encode()), "stdout_tail": result.stdout[-1200:]})
        save()
        if result.returncode:
            raise RuntimeError(f"{name} failed; see {logs / (name + '.log')}")
        return result.stdout
    try:
        expected = {f"results/{name}": reference(f"results/{name}") for name in RESULTS}
        for path in ("report/figures/rule_bootstrap.png", "data/association_validation.json"):
            expected[path] = reference(path)
        manifest_bytes = reference("data/validation.json")
        manifest = validate_manifest((ROOT / "data/validation.json").read_bytes(), manifest_bytes)
        source_files = [*ROOT.glob("scripts/*.py"), *ROOT.glob("tests/*.py"), *ROOT.glob("requirements*.txt"),
                        ROOT / "scripts/MITRE-LICENSE.txt", ROOT / "scripts/license_source.json", ROOT / "data/validation.json"]
        copy_frozen_designs(candidate)
        for source in source_files:
            target = candidate / source.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
        notebook = json.loads((ROOT / "notebooks/pair_inspection.ipynb").read_text())
        for cell in notebook["cells"]:
            if cell["cell_type"] == "code":
                cell["outputs"], cell["execution_count"] = [], None
        (candidate / "notebooks").mkdir()
        notebook_path = candidate / "notebooks/pair_inspection.ipynb"
        notebook_path.write_text(json.dumps(notebook, indent=1) + "\n")
        inventory = {str(path.relative_to(candidate)): digest(path.read_bytes()) for path in sorted(candidate.rglob("*")) if path.is_file()}
        if any((candidate / path).exists() for path in ("data/processed", "results", "report", "data/association_validation.json", ".venv")) or list(raw.iterdir()):
            raise ValueError("fresh candidate contains forbidden generated/cache inputs")
        receipt["input_inventory_sha256"] = inventory
        receipt["isolation_before_run"] = {"forbidden_generated_inputs_absent": True, "raw_directory_empty": True, "references_outside_candidate": True,
            "cleared_notebook_outputs": True, "allowlist": "scripts/tests/requirements/cleared notebook, four original designs from frozen Git base, attribution-removed data/validation.json only"}
        run("venv", [sys.executable, "-m", "venv", candidate / ".venv"])
        python = candidate / ".venv/bin/python"
        run("install", [python, "-m", "pip", "install", "-r", "requirements-reproduce.txt"])
        runtime = json.loads(run("runtime", [python, "-c", "import importlib.metadata as m,json,sys,site,platform; print(json.dumps({'python':platform.python_version(),'executable':sys.executable,'prefix':sys.prefix,'base_prefix':sys.base_prefix,'user_site_enabled':site.ENABLE_USER_SITE,'sys_path':sys.path,'packages':{d.metadata['Name'].lower():d.version for d in m.distributions()}}))"]))
        if runtime["python"] != "3.12.3" or runtime["prefix"] != str(candidate / ".venv") or runtime["base_prefix"] == runtime["prefix"] or runtime["user_site_enabled"]:
            raise ValueError("runtime is not the required isolated Python 3.12.3 environment")
        if "include-system-site-packages = false" not in (candidate / ".venv/pyvenv.cfg").read_text():
            raise ValueError("venv unexpectedly inherits system site packages")
        if any(runtime["packages"].get(name) != version for name, version in PACKAGES.items()):
            raise ValueError("required runtime package version mismatch")
        receipt["runtime"] = runtime
        downloaded = json.loads(run("download", [python, "scripts/download_sources.py", raw]))
        cached = json.loads(run("cache", [python, "scripts/download_sources.py", raw]))
        if any(source["status"] != "downloaded" for source in downloaded["sources"].values()) or any(source["status"] != "verified_cache" for source in cached["sources"].values()):
            raise ValueError("expected actual GET then verified-cache reuse")
        receipt["fresh_download"] = downloaded
        receipt["cache_reuse"] = cached
        tests = run("tests", [python, "-m", "unittest", "discover", "-s", "tests", "-v"])
        receipt["test_count"] = int(re.search(r"Ran (\d+) tests", tests).group(1))
        commands = [("ingestion", "reproduce_tables.py", [raw]), ("library_parity", "validate_association_metrics.py", []),
                    ("decomposition", "decompose_pairs.py", []), ("pair_null", "pair_null.py", []), ("bootstrap", "bootstrap_rules.py", []),
                    ("communities", "communities.py", []), ("robustness", "robustness.py", [raw])]
        for name, script, arguments in commands:
            run(name, [python, "scripts/" + script, *arguments])
        receipt["notebook"] = json.loads(run("notebook", [python, "scripts/execute_notebook.py", notebook_path]))
        for name, expected_hash in manifest["csv_sha256_first_run"].items():
            path = f"data/processed/{name}"
            actual_hash = digest((candidate / path).read_bytes())
            receipt["comparisons"].append({"path": path, "actual_sha256": actual_hash, "expected_sha256": expected_hash, "comparison": "exact_manifest_hash", "passed": actual_hash == expected_hash})
        for path, reference_bytes in expected.items():
            actual = (candidate / path).read_bytes()
            normalized, exception = actual, None
            if path == "data/association_validation.json":
                obj, old = json.loads(actual), json.loads(reference_bytes)
                date.fromisoformat(old["validated_on"])
                if obj["validated_on"] != receipt["validated_on"]:
                    raise ValueError("association validation date is not actual run date")
                normalized = actual.replace(json.dumps(obj["validated_on"]).encode(), json.dumps(old["validated_on"]).encode(), 1)
                exception = "validated actual run validated_on; replaced only with validated historical date"
            elif path == "results/robustness_summary.json":
                obj, old = json.loads(actual), json.loads(reference_bytes)
                if obj["command"] != f"python3 scripts/robustness.py {raw}" or not old["command"].startswith("python3 scripts/robustness.py /"):
                    raise ValueError("robustness command is not the actual/baseline raw directory")
                normalized = actual.replace(json.dumps(obj["command"]).encode(), json.dumps(old["command"]).encode(), 1)
                exception = "validated exact actual command; replaced only raw-directory argument with baseline"
            receipt["comparisons"].append({"path": path, "actual_sha256": digest(actual), "expected_sha256": digest(reference_bytes),
                "normalized_sha256": digest(normalized), "comparison": exception or "exact_bytes", "passed": normalized == reference_bytes})
        if len(receipt["comparisons"]) != 19 or not all(row["passed"] for row in receipt["comparisons"]):
            raise ValueError("19-artifact exact reproduction gate failed")
        shutil.copyfile(notebook_path, ROOT / "notebooks/pair_inspection.ipynb")
        receipt["status"] = "passed"
        receipt["scientific_artifacts_passed"] = 19
        print("PASS: 19 scientific artifacts and executed notebook", flush=True)
    except Exception as error:
        receipt["status"], receipt["failure"] = "failed", f"{type(error).__name__}: {error}"
        print(receipt["failure"], file=sys.stderr)
        return 1
    finally:
        save()
    return 0


if __name__ == "__main__":
    sys.exit(main())
