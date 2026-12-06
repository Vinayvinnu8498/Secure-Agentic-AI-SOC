"""Paired selective-policy comparison without modifying the historical baseline."""

import argparse
import asyncio
import gc
import hashlib
import json
import logging
import os
from pathlib import Path
import random
import sys
import tempfile
from unittest.mock import patch

from .ai_effectiveness_benchmark import BUDGET, HERE, MODELS, ORDER_SEED, load_corpus, ollama, run_case, write_results
from .ai_effectiveness_scoring import summarize_runs


BASELINE = HERE / "ai_effectiveness_results.json"
HOLDOUT = HERE / "ai_effectiveness_holdout.json"
MODEL = "llama3.2:1b"


def read_frozen_holdout():
    raw = HOLDOUT.read_bytes().replace(b"\r\n", b"\n")
    digest = hashlib.sha256(raw).hexdigest()
    if digest != HOLDOUT.with_suffix(".sha256").read_text(encoding="ascii").strip():
        raise ValueError("Frozen holdout checksum mismatch")
    return digest, json.loads(raw)["scenarios"]


async def run(args, root, inputs, metadata):
    from mcp_server import mcp
    from llm_client import _protect_alert_data

    installed = {item["name"]: item["digest"] for item in ollama("tags")["models"]} if not args.deterministic_only else {}
    if not args.deterministic_only:
        metadata["ollama_model"] = args.model
        metadata["ollama_model_digest"] = installed[args.model]
        metadata["ollama_version"] = ollama("version")["version"]
    _protect_alert_data({"benchmark": "Privacy engine warm-up"})
    app = mcp.streamable_http_app()
    async with mcp.session_manager.run():
        modes = ("deterministic",) if args.deterministic_only else (
            (args.model,) if args.assisted_only else ("deterministic", args.model)
        )
        for mode in modes:
            if mode != "deterministic":
                ollama("generate", {"model": MODEL, "prompt": "Respond with OK", "stream": False,
                                    "options": {"num_predict": 1}})
            for corpus, scenario in inputs:
                directory = root / f"{len(metadata['runs']):03d}"
                directory.mkdir()
                item = await run_case(scenario, mode, directory, app, shadow=False, selective=True)
                item["mode"] = "selective_deterministic" if mode == "deterministic" else "selective_ollama"
                item["corpus"] = corpus
                item["model_calls"] = sum("independent_source" in step for step in item["decisions"]["planner"])
                metadata["runs"].append(item)
                write_results(args.output, metadata)
                print(f"{item['mode']} {corpus} {scenario['id']} complete", flush=True)
    metadata["summary"] = {
        corpus: summarize_runs([item for item in metadata["runs"] if item["corpus"] == corpus])
        for corpus in sorted({name for name, _ in inputs})
    }
    metadata["complete"] = not args.case and not args.family and (args.assisted_only or not args.deterministic_only)
    metadata["selected_scope_completed"] = True
    write_results(args.output, metadata)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=HERE / "ai_effectiveness_improved_results.json")
    parser.add_argument("--case")
    parser.add_argument("--family", choices=("identity", "email", "privilege", "endpoint", "data_exposure", "network"))
    parser.add_argument("--model", choices=MODELS, default=MODEL)
    mode_selection = parser.add_mutually_exclusive_group()
    mode_selection.add_argument("--deterministic-only", action="store_true")
    mode_selection.add_argument("--assisted-only", action="store_true")
    args = parser.parse_args()
    if args.output.exists() or args.output.resolve() == BASELINE.resolve():
        parser.error("Choose a new output path to preserve existing results")
    digest, frozen = load_corpus()
    holdout_digest, holdout = read_frozen_holdout()
    baseline = BASELINE.read_bytes()
    historical = json.loads(baseline)
    expected = {(mode, item["id"]) for item in frozen
                for mode in ("deterministic", "llama3.2:1b", "llama3.2:3b")}
    observed = {(row["mode"], row["scenario_id"]) for row in historical["runs"]}
    if (not historical["complete"] or len(historical["runs"]) != len(expected) or expected != observed
            or historical["frozen_corpus_sha256"] != digest):
        parser.error("Historical benchmark is incomplete or differs from the frozen corpus")
    if {item["id"] for item in frozen} & {item["id"] for item in holdout}:
        parser.error("Holdout contains historical scenarios")
    inputs = [(corpus, item) for corpus, cases in (("frozen", frozen), ("holdout", holdout)) for item in cases]
    random.Random(ORDER_SEED).shuffle(inputs)
    if args.case:
        inputs = [(name, item) for name, item in inputs if item["id"] == args.case]
        if not inputs:
            parser.error("Unknown scenario")
    if args.family:
        inputs = [(name, item) for name, item in inputs if item["family"] == args.family]
        if not inputs:
            parser.error("No cases in the selected family")
    metadata = {
        "schema_version": "1.0", "fixture_only": True, "complete": False,
        "baseline_sha256": hashlib.sha256(baseline.replace(b"\r\n", b"\n")).hexdigest(),
        "frozen_corpus_sha256": digest, "holdout_sha256": holdout_digest,
        "shared_budget": BUDGET, "execution_order_seed": ORDER_SEED,
        "extra_input_vs_baseline": "incident family used as a collection priority hint",
        "runs": [],
    }
    logging.basicConfig(level=logging.ERROR)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.output.parent, prefix=".soc-selective-") as scratch:
        root = Path(scratch)
        with patch.dict(os.environ, {"SOC_STATE_DB_PATH": str(root / "bootstrap.sqlite3")}):
            try:
                asyncio.run(run(args, root, inputs, metadata))
            finally:
                bootstrap = sys.modules.get("soc_graph")
                if bootstrap is not None:
                    bootstrap.memory.conn.close()
                gc.collect()


if __name__ == "__main__":
    main()
