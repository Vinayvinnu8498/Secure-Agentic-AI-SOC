"""Build evaluations/p9/sigma_process_creation_rules.json from a pinned SigmaHQ checkout (P9 step 3b).

  git clone --depth 1 --branch r2026-07-01 https://github.com/SigmaHQ/sigma.git <dir>
  python scripts/p9_build_sigma_baseline.py <dir>

Selection, fixed by docs/P9_COMMAND_LINE_PLAN.md: Windows process_creation rules, status stable or test, level
medium/high/critical, that compile with sigma_baseline (only command line and executable fields, supported
modifiers and conditions). Everything else is counted by reason, never silently dropped.
"""
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from sigma_baseline import SigmaRuleError, compile_rule  # noqa: E402

TAG = "r2026-07-01"
OUT = ROOT / "evaluations" / "p9" / "sigma_process_creation_rules.json"


def main(checkout):
    checkout = Path(checkout)
    commit = subprocess.run(["git", "-C", str(checkout), "rev-parse", "HEAD"], capture_output=True, text=True,
                            check=True).stdout.strip()
    kept, skipped = [], Counter()
    for path in sorted((checkout / "rules" / "windows" / "process_creation").glob("*.yml")):
        rule = yaml.safe_load(path.read_text(encoding="utf-8"))
        logsource = rule.get("logsource", {})
        if logsource.get("product") != "windows" or logsource.get("category") != "process_creation":
            skipped["not windows process_creation"] += 1
            continue
        if rule.get("status") not in {"stable", "test"}:
            skipped[f"status {rule.get('status')}"] += 1
            continue
        if rule.get("level") not in {"medium", "high", "critical"}:
            skipped[f"level {rule.get('level')}"] += 1
            continue
        entry = {"id": rule["id"], "title": rule["title"], "author": rule.get("author", ""),
                 "level": rule["level"], "status": rule["status"],
                 "tags": [t for t in rule.get("tags", []) if t.startswith("attack.t")],
                 "source_file": path.name, "detection": rule["detection"]}
        try:
            compile_rule(entry)
        except SigmaRuleError as exc:
            skipped[f"unsupported: {exc}"] += 1
            continue
        kept.append(entry)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps({
        "source": {"repository": "https://github.com/SigmaHQ/sigma", "tag": TAG, "commit": commit,
                   "folder": "rules/windows/process_creation"},
        "licence": "Detection Rule License (DRL) 1.1, https://github.com/SigmaHQ/Detection-Rule-License; "
                   "rule authors are kept in each entry and shown with every match.",
        "kept": len(kept), "skipped": dict(sorted(skipped.items())), "rules": kept,
    }, indent=1, ensure_ascii=False, sort_keys=False) + "\n", encoding="utf-8")
    print(f"kept {len(kept)}; skipped {sum(skipped.values())}")
    for reason, count in sorted(skipped.items(), key=lambda kv: -kv[1]):
        print(f"  {count:4}  {reason}")


if __name__ == "__main__":
    main(sys.argv[1])
