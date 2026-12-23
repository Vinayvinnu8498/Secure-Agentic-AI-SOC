"""P9 step 3c: the frozen data sets (structure and fairness checks only; holdout lines are not inspected by eye)."""
import hashlib
import json
import re
from pathlib import Path

from command_line_privacy import mask_command_line
from secret_detection import find_secrets

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "evaluations" / "p9"
HOLDOUT_SHA256 = "7dfc237b006c167843017dcd6695412c746bf247ea505477b8bf3494c38372b7"


def load(name):
    return json.loads((DATA / name).read_text(encoding="utf-8"))


def test_holdout_is_frozen_and_its_hash_is_in_the_plan():
    raw = (DATA / "dataset_holdout.json").read_bytes().replace(b"\r\n", b"\n")
    assert hashlib.sha256(raw).hexdigest() == HOLDOUT_SHA256
    assert HOLDOUT_SHA256 in (ROOT / "docs" / "P9_COMMAND_LINE_PLAN.md").read_text(encoding="utf-8")


def test_sizes_and_labels_match_the_plan():
    for name, malicious, benign in (("dataset_dev.json", 40, 40), ("dataset_holdout.json", 57, 60)):
        items = load(name)["items"]
        assert sum(i["label"] == "malicious" for i in items) == malicious
        assert sum(i["label"] == "benign" for i in items) == benign
        assert all(i["source"] == ("atomic-red-team" if i["label"] == "malicious" else "implementer-written")
                   for i in items)


def test_development_and_holdout_do_not_overlap():
    dev, holdout = load("dataset_dev.json")["items"], load("dataset_holdout.json")["items"]
    assert not {i["line"] for i in dev} & {i["line"] for i in holdout}
    dev_tech = {i["technique"] for i in dev if i["label"] == "malicious"}
    holdout_tech = {i["technique"] for i in holdout if i["label"] == "malicious"}
    assert not dev_tech & holdout_tech
    assert len(holdout_tech) == 57 and len({i["id"] for i in dev + holdout}) == len(dev + holdout)


def test_no_giveaways_secrets_or_excluded_lines():
    for name in ("dataset_dev.json", "dataset_holdout.json"):
        for item in load(name)["items"]:
            line = item["line"]
            assert not re.search(r"(?i)atomic|redcanary|\bT1\d{3}|ipconfig", line), item["id"]
            assert not find_secrets(line), item["id"]
            assert len(line) <= 1000
            mask_command_line(line)  # every line can be masked for the model


def test_discovery_techniques_are_excluded():
    discovery = {"T1007", "T1012", "T1016", "T1018", "T1033", "T1049", "T1057", "T1069", "T1082", "T1083",
                 "T1087", "T1135", "T1482", "T1518"}
    for name in ("dataset_dev.json", "dataset_holdout.json"):
        assert not any(i["technique"].split(".")[0] in discovery
                       for i in load(name)["items"] if i["label"] == "malicious")


def test_benign_source_is_labelled_implementer_written():
    source = load("benign_command_lines.json")
    assert "implementer-written" in source["note"].lower() or "Implementer-written" in source["note"]
    assert len(source["lines"]) == 152 and {b["category"] for b in source["lines"]} == {"admin", "dual_use"}
