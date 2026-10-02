#!/usr/bin/env python3
import csv
import json
import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BENCHMARK_CSV = ROOT / "data" / "smart-contract-vulnerability-benchmark.csv"
CONTRACTS_DIR = ROOT / "contracts"
MYTHRIL_BIN = ROOT / ".venv-mythril" / "bin" / "myth"
SOLC_BIN = Path("/opt/homebrew/bin/solc")
OUTPUT_JSON = ROOT / "reports" / "mythril-benchmark-metrics.json"


def resolve_contract_path(contract_name: str) -> Path:
    normalized = (contract_name or "").strip()
    if not normalized:
        return CONTRACTS_DIR / "missing.sol"
    if normalized.endswith(".sol"):
        return CONTRACTS_DIR / normalized
    return CONTRACTS_DIR / f"{normalized}.sol"


def extract_json_payload(text):
    if not text or not text.strip():
        return None

    stripped = text.strip()
    if stripped.startswith("{") and stripped.endswith("}"):
        try:
            return json.loads(stripped)
        except json.JSONDecodeError:
            pass

    start = stripped.find("{")
    end = stripped.rfind("}")
    if start != -1 and end != -1 and end > start:
        candidate = stripped[start:end + 1]
        try:
            return json.loads(candidate)
        except json.JSONDecodeError:
            pass

    return None


def run_mythril(contract_path: Path):
    env = os.environ.copy()
    env["PATH"] = str(ROOT / ".venv-mythril" / "bin") + os.pathsep + env.get("PATH", "")
    env["SOLCX_BINARY_PATH"] = str(SOLC_BIN)

    cmd = [
        str(MYTHRIL_BIN),
        "analyze",
        str(contract_path),
        "-o",
        "json",
        "--execution-timeout",
        "20",
        "--solver-timeout",
        "5000",
    ]

    try:
        proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, env=env, timeout=90)
    except subprocess.TimeoutExpired:
        return []

    for stream in (proc.stdout, proc.stderr):
        payload = extract_json_payload(stream)
        if isinstance(payload, dict):
            issues = payload.get("issues", [])
            if issues:
                return issues
            if payload.get("success") is False and payload.get("error"):
                return []

    return []


def evaluate():
    if not BENCHMARK_CSV.exists():
        raise FileNotFoundError(f"Benchmark CSV not found: {BENCHMARK_CSV}")

    tp = fp = fn = tn = 0
    details = []
    total_rows = 0

    with BENCHMARK_CSV.open(newline="") as csvfile:
        reader = csv.DictReader(csvfile)
        for row in reader:
            contract_name = (row.get("Contract") or "").strip()
            if not contract_name:
                continue

            total_rows += 1
            ground_truth = (row.get("Ground truth") or "").strip().lower()
            contract_path = resolve_contract_path(contract_name)
            if not contract_path.exists():
                details.append({
                    "contract": contract_name,
                    "ground_truth": ground_truth,
                    "detected": False,
                    "issues": 0,
                    "status": "missing_file",
                })
                if ground_truth == "vulnerable":
                    fn += 1
                else:
                    tn += 1
                continue

            issues = run_mythril(contract_path)
            detected = bool(issues)

            if ground_truth == "vulnerable":
                if detected:
                    tp += 1
                else:
                    fn += 1
            else:
                if detected:
                    fp += 1
                else:
                    tn += 1

            details.append({
                "contract": contract_name,
                "ground_truth": ground_truth,
                "detected": detected,
                "issues": len(issues),
                "status": "ok",
            })

    total = total_rows
    accuracy = (tp + tn) / total * 100 if total else 0.0
    precision = tp / (tp + fp) * 100 if (tp + fp) else 0.0
    recall = tp / (tp + fn) * 100 if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

    result = {
        "dataset": "Smart Contract Vulnerability Benchmark",
        "total_contracts": total_rows,
        "confusion_matrix": {
            "TP": tp,
            "FP": fp,
            "FN": fn,
            "TN": tn,
        },
        "metrics": {
            "accuracy": round(accuracy, 2),
            "precision": round(precision, 2),
            "recall": round(recall, 2),
            "f1_score": round(f1, 2),
        },
        "details": details,
    }

    OUTPUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_JSON.write_text(json.dumps(result, indent=2))

    print(json.dumps({
        "confusion_matrix": result["confusion_matrix"],
        "metrics": result["metrics"],
        "output_file": str(OUTPUT_JSON)
    }, indent=2))


if __name__ == "__main__":
    evaluate()
