"""Generate the frozen holdout cases for the analyst-brief re-test (brief-1.3).

Why: attempt 3 (9/10) was measured on the 10 dev cases with a checker that later
proved too weak. A fair score needs cases nobody tuned the wording or checker on.

Rules fixed before generation (2026-12-11):
  - SEED is fixed below and is never changed after the cases are seen.
  - The cases are generated once, written with a SHA-256, and committed before
    the single model run.
  - Shapes are wider than the dev cases on purpose: 1-3 network anchors, each with
    1-3 process candidates inside the 10-minute window, optional coverage
    failures and missing capabilities.
  - Generator v1 (same seed) was discarded on 2026-12-11 before any model run:
    a harness dry run showed 7 of its 10 cases raised no question at all, so it
    could not test the brief. Recorded in the evidence log.

Honest limit: the implementer wrote this generator, so these are holdout cases
(unseen during design), not independent acceptance cases.

  python -m evaluations.diagnostics.brief_holdout_cases          # writes JSON + .sha256
  python -m evaluations.diagnostics.brief_holdout_cases --check  # verifies the frozen file
"""

import argparse
import hashlib
import json
import random
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
CASES = HERE / "brief_holdout_cases.json"
DIGEST = HERE / "brief_holdout_cases.sha256"
SEED = 20261211
COUNT = 10
FAMILIES = ["endpoint", "network", "identity", "unknown"]
ALL_CAPABILITIES = ["identity_signins", "endpoint_alerts", "endpoint_processes", "network_activity", "file_activity"]


def _case(rng, number):
    family = rng.choice(FAMILIES)
    native = rng.random() < 0.7
    account = f"hold{number:02d}@example.test"
    events = []
    # Each network anchor gets 1-3 process candidates in the 10 minutes before it (the correlation window),
    # so every anchor raises a question. Its native link points at one, none, a shared instance, or nothing.
    anchors = sorted(rng.sample(range(60, 300, 20), rng.randint(1, 3)))
    process_number = 0
    for i, anchor in enumerate(anchors, start=1):
        candidates = []
        for minute in sorted(rng.sample(range(anchor - 9, anchor), rng.randint(1, 3))):
            process_number += 1
            candidates.append({"id": f"p{process_number}", "kind": "process", "minute": minute,
                               "instance": f"k{process_number}"})
        shape = rng.choice(["match", "match", "none", "shared", "missing"])
        if shape == "shared" and len(candidates) >= 2:
            candidates[1]["instance"] = candidates[0]["instance"]
        instance = {"match": rng.choice(candidates)["instance"], "none": "k99", "missing": None,
                    "shared": candidates[0]["instance"]}[shape]
        events.extend(candidates)
        event = {"id": f"n{i}", "kind": "network", "minute": anchor, "instance": instance}
        if rng.random() < 0.3:
            event["account"] = account
        events.append(event)
    if family == "identity" or rng.random() < 0.4:
        events.append({"id": "s1", "kind": "signin", "minute": rng.randint(5, 50), "account": account})
    if rng.random() < 0.4:
        events.append({"id": "a1", "kind": "alert", "minute": rng.randint(300, 330), "account": account})
    if rng.random() < 0.2:
        events.append({"id": "f1", "kind": "file", "minute": rng.randint(300, 330)})
    capabilities = list(ALL_CAPABILITIES)
    if rng.random() < 0.3:
        capabilities.remove(rng.choice(["file_activity", "endpoint_alerts", "identity_signins"]))
    case = {"id": f"hold-{number:02d}", "family": family, "native_process_links": native,
            "authorized_capabilities": capabilities, "events": events}
    if rng.random() < 0.25:
        case["fail_operations"] = [rng.choice(["defender_network_events", "entra_signins"])]
    return case


def generate():
    rng = random.Random(SEED)
    return {
        "schema_version": "1.0",
        "corpus_role": "brief_holdout_implementer_generated",
        "seed": SEED,
        "warning": ("Generated once by a seeded script written by the implementer. Unseen during brief wording and "
                    "checker design, but not independent acceptance cases. Never tune on these."),
        "cases": [_case(rng, number) for number in range(1, COUNT + 1)],
    }


def _bytes(data):
    return (json.dumps(data, indent=2) + "\n").encode("utf-8")


def _normalized(path=CASES):
    # Git on Windows may check the file out with CRLF line endings; the digest covers the LF form.
    return path.read_bytes().replace(b"\r\n", b"\n")


def digest(path=CASES):
    return hashlib.sha256(_normalized(path)).hexdigest()


def check():
    """True only if the frozen file exists, matches its digest, and matches the seed."""
    if not CASES.exists() or not DIGEST.exists():
        return False
    expected = DIGEST.read_text(encoding="utf-8").split()[0]
    return digest() == expected and _normalized() == _bytes(generate())


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    if args.check:
        ok = check()
        print("frozen holdout OK" if ok else "frozen holdout MISSING OR CHANGED")
        return 0 if ok else 1
    if CASES.exists():
        print("Refusing to regenerate: the holdout is already frozen.")
        return 1
    CASES.write_bytes(_bytes(generate()))
    DIGEST.write_text(f"{digest()}  {CASES.name}\n", encoding="utf-8")
    print(f"wrote {CASES.name} sha256 {digest()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
