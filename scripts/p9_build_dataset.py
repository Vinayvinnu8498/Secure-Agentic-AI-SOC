"""Build the P9 development and holdout sets (docs/P9_COMMAND_LINE_PLAN.md, amendments A1-A4).

  git clone --filter=blob:none --sparse https://github.com/redcanaryco/atomic-red-team.git <dir>
  git -C <dir> checkout a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6
  git -C <dir> sparse-checkout set --no-cone '/atomics/T*/T*.yaml' '/LICENSE.txt'
  python scripts/p9_build_dataset.py <dir>            # writes both files, prints counts only
  python scripts/p9_build_dataset.py <dir> --check    # rebuilds in memory, compares with the committed files

Prints counts and the holdout SHA-256, never holdout lines: prompt work uses development data only.
"""
import hashlib
import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "evaluations" / "p9"
ATOMIC_COMMIT = "a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6"
SPLIT_SALT = "p9-split-2026"
DEV_TARGET, HOLDOUT_TARGET = 40, 60

# A1: ATT&CK Discovery (TA0007) techniques: the same commands are routine for administrators.
DISCOVERY = frozenset({
    "T1007", "T1010", "T1012", "T1016", "T1018", "T1033", "T1040", "T1046", "T1049", "T1057", "T1069", "T1082",
    "T1083", "T1087", "T1120", "T1124", "T1135", "T1201", "T1217", "T1482", "T1497", "T1518", "T1526", "T1538",
    "T1580", "T1613", "T1614", "T1615", "T1619", "T1622", "T1652", "T1654",
})
CMD_BUILTINS = frozenset({
    "echo", "copy", "del", "erase", "dir", "type", "set", "mkdir", "md", "rmdir", "rd", "move", "ren", "rename",
    "cd", "chdir", "start", "call", "if", "for", "mklink", "ver", "vol", "cls", "assoc", "ftype", "path", "pushd",
    "popd", "title", "exit",
})
POWERSHELL_EXTERNAL = frozenset({
    "reg", "reg.exe", "netsh", "netsh.exe", "schtasks", "schtasks.exe", "cmd", "cmd.exe", "sc", "sc.exe", "net",
    "net.exe", "wmic", "wmic.exe", "rundll32", "rundll32.exe", "regsvr32", "regsvr32.exe", "certutil",
    "certutil.exe", "bitsadmin", "bitsadmin.exe", "vssadmin", "vssadmin.exe", "bcdedit", "bcdedit.exe", "mshta",
    "mshta.exe", "msiexec", "msiexec.exe", "cscript", "cscript.exe", "wscript", "wscript.exe", "powershell",
    "powershell.exe", "pwsh", "pwsh.exe", "wevtutil", "wevtutil.exe", "fsutil", "fsutil.exe", "attrib",
    "attrib.exe", "icacls", "icacls.exe", "takeown", "takeown.exe",
})


def neutralise(text):
    """A2: remove strings that name the test suite or the technique; identical for every line."""
    text = re.sub(r'(?i)https?://[^\s"\']*redcanaryco[^\s"\']*?/([^/\s"\']+)(?=["\'\s)]|$)',
                  r"https://files.example.net/\1", text)
    text = re.sub(r"(?i)C:\\AtomicRedTeam\\atomics\\\.\.\\ExternalPayloads\\?", r"C:\\ProgramData\\Tools\\", text)
    text = re.sub(r"(?i)C:\\AtomicRedTeam\\atomics\\T\d{4}(?:\.\d{3})?\\(?:src|bin)\\?", r"C:\\ProgramData\\Tools\\",
                  text)
    text = re.sub(r"(?i)C:\\AtomicRedTeam\\atomics", r"C:\\ProgramData\\Tools", text)
    text = re.sub(r"(?i)C:\\AtomicRedTeam", r"C:\\ProgramData\\Tools", text)
    text = re.sub(r"\bT1\d{3}(?:[._]\d{3})?", "pkg", text)
    text = re.sub(r"atomic", "update", text)
    text = re.sub(r"Atomic", "Update", text)
    text = re.sub(r"ATOMIC", "UPDATE", text)
    text = re.sub(r"(?i)red\s?canary|redcanaryco", "vendor", text)
    return text


def as_process_command_line(executor, command):
    """A4: the command line a process-creation log would show for this test."""
    first = re.match(r'"([^"]+)"|(\S+)', command)
    token = ((first.group(1) or first.group(2)) if first else "").lower()
    name = re.split(r"[\\/]", token)[-1]
    chained = bool(re.search(r"&&|\|\||(?<![<>&])[|&>](?![&])", command))
    if executor == "command_prompt":
        if name in CMD_BUILTINS or chained:
            return f"cmd.exe /c {command}"
        return command
    if name in POWERSHELL_EXTERNAL and not chained and not re.search(r"[;$]", command):
        return command
    return 'powershell.exe -Command "' + command.replace('"', '\\"') + '"'


def split_key(value):
    return hashlib.sha256(f"{SPLIT_SALT}|{value}".encode("utf-8")).hexdigest()


def atomic_lines(checkout):
    reasons, rows = Counter(), []
    for path in sorted(Path(checkout, "atomics").glob("T*/T*.yaml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        technique = data["attack_technique"]
        for number, test in enumerate(data.get("atomic_tests", []), 1):
            executor = test.get("executor", {})
            if "windows" not in test.get("supported_platforms", []):
                reasons["not windows"] += 1
                continue
            if executor.get("name") not in {"command_prompt", "powershell"}:
                reasons["other executor"] += 1
                continue
            command = (executor.get("command") or "").strip()
            for key, spec in (test.get("input_arguments") or {}).items():
                command = command.replace("#{" + key + "}", str(spec.get("default", "")))
            command = command.replace("PathToAtomicsFolder", "C:\\AtomicRedTeam\\atomics").strip()
            if not command or "\n" in command:
                reasons["multi-line or empty"] += 1
                continue
            if "#{" in command:
                reasons["unfilled argument"] += 1
                continue
            if technique.split(".")[0] in DISCOVERY:
                reasons["A1 discovery"] += 1
                continue
            line = neutralise(as_process_command_line(executor["name"], command))
            if len(line) > 1000:
                reasons["over 1000 characters"] += 1
                continue
            if "ipconfig" in line.lower():
                reasons["ipconfig (kept out: step 1 speed test)"] += 1
                continue
            rows.append({"technique": technique, "test": f"{technique}#{number}", "line": line})
    return rows, reasons


def build(checkout):
    commit = subprocess.run(["git", "-C", str(checkout), "rev-parse", "HEAD"], capture_output=True, text=True,
                            check=True).stdout.strip()
    if commit != ATOMIC_COMMIT:
        raise SystemExit(f"Atomic Red Team checkout is {commit}, expected {ATOMIC_COMMIT}")
    rows, reasons = atomic_lines(checkout)

    # Split by technique (whole technique to one side); A3: one line per technique, lowest split key.
    by_technique = {}
    for row in rows:
        key = split_key(row["line"])
        best = by_technique.get(row["technique"])
        if best is None or key < best[0]:
            by_technique[row["technique"]] = (key, row)
    techniques = sorted(by_technique, key=split_key)
    holdout_count = round(len(techniques) * 0.4)
    holdout_tech, dev_tech = techniques[:holdout_count], techniques[holdout_count:]
    mal_holdout = [by_technique[t][1] for t in holdout_tech][:HOLDOUT_TARGET]
    mal_dev = [by_technique[t][1] for t in sorted(dev_tech, key=lambda t: by_technique[t][0])][:DEV_TARGET]

    benign_source = json.loads((OUT / "benign_command_lines.json").read_text(encoding="utf-8"))["lines"]
    benign = sorted(({"category": b["category"], "line": neutralise(b["line"])} for b in benign_source),
                    key=lambda b: split_key(b["line"]))
    cut = round(len(benign) * 0.4)
    ben_holdout, ben_dev = benign[:cut][:HOLDOUT_TARGET], benign[cut:][:DEV_TARGET]

    def items(prefix, malicious, harmless):
        out = [{"id": f"{prefix}-m{i:03d}", "label": "malicious", "source": "atomic-red-team",
                "technique": m["technique"], "test": m["test"], "line": m["line"]} for i, m in enumerate(malicious, 1)]
        out += [{"id": f"{prefix}-b{i:03d}", "label": "benign", "source": "implementer-written",
                 "category": b["category"], "line": b["line"]} for i, b in enumerate(harmless, 1)]
        return sorted(out, key=lambda item: split_key(item["id"] + item["line"]))

    meta = {"plan": "docs/P9_COMMAND_LINE_PLAN.md", "atomic_red_team_commit": ATOMIC_COMMIT,
            "atomic_licence": "MIT (Atomic Red Team, Red Canary)", "split_salt": SPLIT_SALT}
    dev = dict(meta, set="development", items=items("dev", mal_dev, ben_dev))
    holdout = dict(meta, set="holdout", items=items("hold", mal_holdout, ben_holdout))
    counts = {"atomic_lines_kept": len(rows), "atomic_skipped": dict(sorted(reasons.items())),
              "techniques": len(techniques), "holdout_techniques": len(holdout_tech),
              "dev": Counter(i["label"] for i in dev["items"]),
              "holdout": Counter(i["label"] for i in holdout["items"])}
    return dev, holdout, counts


def dump(data):
    return (json.dumps(data, indent=1, ensure_ascii=False) + "\n").encode("utf-8")


def main(argv):
    checkout, check = argv[0], "--check" in argv
    dev, holdout, counts = build(checkout)
    dev_bytes, holdout_bytes = dump(dev), dump(holdout)
    if check:
        same = ((OUT / "dataset_dev.json").read_bytes().replace(b"\r\n", b"\n") == dev_bytes
                and (OUT / "dataset_holdout.json").read_bytes().replace(b"\r\n", b"\n") == holdout_bytes)
        print("committed files match a fresh build" if same else "MISMATCH with a fresh build")
        return 0 if same else 1
    (OUT / "dataset_dev.json").write_bytes(dev_bytes)
    (OUT / "dataset_holdout.json").write_bytes(holdout_bytes)
    print(json.dumps(counts, indent=1, default=dict))
    print("holdout sha256 (LF):", hashlib.sha256(holdout_bytes).hexdigest())
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
