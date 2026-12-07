"""Execute the cleared demo with a private kernelspec for this exact interpreter."""

import json
from pathlib import Path
import sys

import nbformat
from nbclient import NotebookClient
from jupyter_client.kernelspec import KernelSpecManager


def execute(path):
    root = Path.cwd()
    kernel_root = root / ".jupyter_data/kernels/si671-clean"
    kernel_root.mkdir(parents=True, exist_ok=True)
    (kernel_root / "kernel.json").write_text(json.dumps({"argv": [sys.executable, "-m", "ipykernel_launcher", "-f", "{connection_file}"],
        "display_name": "SI671 isolated environment", "language": "python"}))
    spec = KernelSpecManager().get_kernel_spec("si671-clean")
    if spec.argv[0] != sys.executable:
        raise ValueError("notebook kernelspec is not the fresh interpreter")
    notebook = nbformat.read(path, as_version=4)
    for cell in notebook.cells:
        if cell.cell_type == "code":
            cell.outputs, cell.execution_count = [], None
    NotebookClient(notebook, timeout=180, kernel_name="si671-clean", resources={"metadata": {"path": str(root)}}).execute()
    receipt = notebook.cells[-1].outputs[0].data["application/vnd.si671.delivery+json"]
    if receipt["kernel_executable"] != sys.executable or receipt["kernel_prefix"] != sys.prefix:
        raise ValueError("executed notebook used the wrong environment")
    evidence = receipt["evidence"]
    if (receipt["pair"] != ["T1204.001", "T1566.002"] or evidence["count_decomposition"] != {"delta": 0, "catalog": 2, "common_links": -2}
            or [evidence["releases"][r]["full_pair_count"] for r in ("15.1", "18.0")] != [39, 39]
            or [evidence["releases"][r]["matched_pair_count"] for r in ("15.1", "18.0")] != [39, 37]
            or [evidence["releases"][r]["full_group_denominator"] for r in ("15.1", "18.0")] != [149, 172]
            or [evidence["null"][r]["q95"] for r in ("15.1", "18.0")] != [21, 23]
            or not all(evidence["null"][r]["strict_observed_gt_q95"] is True for r in ("15.1", "18.0"))):
        raise ValueError("default notebook semantic acceptance failed")
    nbformat.write(notebook, path)
    print(json.dumps({"semantic_checks": "passed", "executed_code_cells": sum(cell.cell_type == "code" for cell in notebook.cells), **receipt}, sort_keys=True))


if __name__ == "__main__":
    execute(Path(sys.argv[1]))
