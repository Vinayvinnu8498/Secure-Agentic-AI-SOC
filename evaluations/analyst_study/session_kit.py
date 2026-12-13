"""Remote session kit for the analyst study (register items 7 and 25).

Turns the frozen protocol, the independent holdout cases and the Latin-square
schedule into files people can use without installing anything:

  freeze-protocol  record the owner's sign-off of protocol.json (thresholds locked)
  select           pick the study cases from the frozen independent holdout
  packets          one self-contained HTML page per analyst, sessions in order
  collect          merge the analysts' downloaded answer files into study.json
  judge-page       one HTML page for the blinded judge (never shows the arm)
  collect-judging  merge the judge's downloaded verdicts into study.json
  trial            a practice page from the implementer-generated brief holdout
                   cases; trial answers never enter the study
  pilot-design     schedule for a pilot with fewer than 6 analysts (labelled pilot)
  pilot-summary    descriptive pilot results: no gate, never acceptance

Every arm sees the same authorized evidence table for a case. The two assisted
arms add the platform report (selective, or verification_driven). The judge
sees the evidence, the gold answer, the disposition and the cited labels only.

Keep study.json, the pages, answer files and free-text notes OUTSIDE this
repository. Commit only the sanitized analysis output.
"""

import argparse
import asyncio
import json
import random
import sys
import tempfile
from datetime import date, timedelta
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluations.analyst_study import analyst_study as study_tool  # noqa: E402

PROTOCOL = study_tool.PROTOCOL
KIND_CAPABILITY = {"signin": "identity_signins", "alert": "endpoint_alerts", "process": "endpoint_processes",
                   "network": "network_activity", "file": "file_activity"}
CAPABILITY_OPERATION = {"identity_signins": "entra_signins", "endpoint_alerts": "defender_alerts",
                        "endpoint_processes": "defender_process_events",
                        "network_activity": "defender_network_events", "file_activity": "defender_file_events"}
SOURCE_NAME = {"signin": "Entra ID sign-ins", "alert": "Defender alerts", "process": "Defender process events",
               "network": "Defender network events", "file": "Defender file events"}
ARM_POLICY = {"deterministic": "selective", "verification_driven": "verification_driven"}
DISPOSITIONS = ("escalate", "monitor", "close_benign", "needs_more_evidence")
STUDY_CASES = 6
MIN_DECISIVE = 4
TRIAL_CASES = ("hold-02", "hold-06", "hold-07")


def _load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _write(path, data):
    Path(path).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


# ---------------------------------------------------------------- sign-off and selection

def freeze_protocol(signed_by, on=None):
    """The owner's sign-off. After this, analyze refuses a changed protocol."""
    protocol = _load(PROTOCOL)
    if not signed_by.strip():
        raise ValueError("signed_by is required")
    return {"protocol_sha256": study_tool.sha256(PROTOCOL), "protocol_version": protocol["protocol_version"],
            "signed_off_by": signed_by.strip(), "signed_off_on": on or date.today().isoformat(),
            "gate": protocol["gate"], "minimum_analysts": protocol["minimum_analysts"],
            "note": "Thresholds locked before enrolment. Failed and partial results are kept."}


def select_cases(holdout, seed=None):
    """Seeded pick of the study cases, fixed before any analyst takes part.

    At least four cases carry a decisive question; the rest are controls when available.
    Every case must have a gold disposition (written by the case author).
    """
    seed = _load(PROTOCOL)["analysis_seed"] if seed is None else seed
    cases = holdout["cases"]
    missing = [c["id"] for c in cases if c.get("gold", {}).get("disposition") not in DISPOSITIONS]
    if missing:
        raise ValueError(f"cases without a valid gold.disposition: {missing}")
    rng = random.Random(seed)
    decisive = sorted(c["id"] for c in cases if c["gold"]["decisive"])
    controls = sorted(c["id"] for c in cases if not c["gold"]["decisive"])
    rng.shuffle(decisive)
    rng.shuffle(controls)
    if len(decisive) < MIN_DECISIVE or len(decisive) + len(controls) < STUDY_CASES:
        raise ValueError(f"need {STUDY_CASES} cases with at least {MIN_DECISIVE} decisive")
    chosen = decisive[:MIN_DECISIVE] + controls[:STUDY_CASES - MIN_DECISIVE]
    chosen += decisive[MIN_DECISIVE:MIN_DECISIVE + STUDY_CASES - len(chosen)]
    rng.shuffle(chosen)
    return {"seed": seed, "case_author": holdout.get("case_author"),
            "cases": {f"C{index:02d}": case_id for index, case_id in enumerate(chosen, 1)}}


# ---------------------------------------------------------------- what an analyst sees

def _clock(minute):
    whole = timedelta(minutes=minute)
    return f"{int(whole.total_seconds() // 3600):02d}:{int(whole.total_seconds() % 3600 // 60):02d}:" \
           f"{int(whole.total_seconds() % 60):02d}"


def labels_for(case):
    ordered = sorted(case["events"], key=lambda e: (e["minute"], e["kind"], e["id"]))
    return {event["id"]: f"R{index:02d}" for index, event in enumerate(ordered, 1)}


def evidence_view(case):
    """The authorized evidence table: the same for every arm of a case."""
    from evaluations.diagnostics.verification_investigation_lab import _instance_key

    failing = set(case.get("fail_operations", ()))
    labels = labels_for(case)
    authorized = set(case["authorized_capabilities"])
    sources = []
    for kind, capability in KIND_CAPABILITY.items():
        if capability in authorized:
            status = "query failed" if CAPABILITY_OPERATION[capability] in failing else "available"
            sources.append({"source": SOURCE_NAME[kind], "status": status})
        else:
            sources.append({"source": SOURCE_NAME[kind], "status": "not authorized"})
    rows = []
    for event in sorted(case["events"], key=lambda e: labels[e["id"]]):
        capability = KIND_CAPABILITY[event["kind"]]
        if capability not in authorized or CAPABILITY_OPERATION[capability] in failing:
            continue
        kind = event["kind"]
        row = {"label": labels[event["id"]], "time": _clock(event["minute"]), "source": SOURCE_NAME[kind]}
        if kind == "signin":
            row.update(account=event.get("account", ""), result="success" if event.get("success", True)
                       else "failure", ip=event.get("ip", "192.0.2.10"))
        elif kind == "alert":
            row.update(title="Synthetic activity", severity=event.get("severity", "medium"),
                       account=event.get("account", ""))
        else:
            row.update(device=event.get("device", "vlab-device-a"), image=event.get("image", "vlab-image.exe"))
            if kind == "network":
                row.update(result="success" if event.get("success", True) else "failed",
                           remote=f"{event.get('remote_ip', '198.51.100.20')}:{event.get('port', 443)}",
                           account=event.get("account", ""))
            if kind == "file":
                row.update(protocol=event.get("protocol", "SMB"))
            if kind in {"process", "network"}:
                if case["native_process_links"]:
                    key = _instance_key(event.get("instance"))
                    row["process_instance_key"] = key[:12] if key else "(not reported)"
                else:
                    row["process_instance_key"] = "(source does not report keys)"
        rows.append(row)
    return {"sources": sources, "records": rows}


def _words(value):
    return str(value).replace("_", " ")


def report_view(case, state, requests):
    """Readable platform report with neutral evidence labels."""
    from evaluations.diagnostics.verification_investigation_lab import evidence_index

    labels = labels_for(case)
    to_label = {evidence: labels[event] for event, evidence in evidence_index(case, state).items()}

    def lab(ids):
        return [to_label.get(item, "unlisted record") for item in ids or []]

    report = state["synthesis_report"]
    correlation = report.get("correlation", {})
    view = {
        "assessment": _words(report.get("assessment")),
        "analysis_status": _words(report.get("analysis_status")),
        "stop_reason": _words(state.get("stop_reason")),
        "sources_queried": [_words(item) for item in requests],
        "records_retrieved": report.get("evidence_record_count"),
        "relationships": [{"network_record": lab([r.get("network_evidence_id")])[0],
                           "linked_records": lab(r.get("evidence_ids")),
                           "basis": [_words(b) for b in r.get("relationship_basis", [])],
                           "causation_established": r.get("causation_established", False)}
                          for r in correlation.get("endpoint_activity_relationships", [])],
        "not_established": [_words(item) for item in report.get("missing_evidence", [])],
        "next_steps": list(report.get("recommended_next_steps", [])),
        "questions": [],
    }
    verification = report.get("verification_investigation")
    if verification:
        for question in verification.get("hypothesis_ledger", []):
            view["questions"].append({
                "about": lab(question.get("anchor_evidence_ids")),
                "resolution": _words(question.get("resolution")),
                "decisive": question.get("decisive"),
                "explanations": [{"record": lab([h["evidence_id"]])[0] if h.get("evidence_id")
                                  else "activity not in the retrieved records",
                                  "status": _words(h.get("status"))} for h in question.get("hypotheses", [])],
                "limit": _words(question.get("uncertainty")),
            })
        stop = verification.get("stop_explanation", {})
        view["stop_explanation"] = _words(stop.get("basis"))
        view["not_queried"] = [_words(c) for c in stop.get("remaining_authorized_capabilities", [])]
    return view


async def _run(case, policy, directory):
    from evaluations.diagnostics.verification_investigation_lab import run_policy
    from mcp_server import mcp

    app = mcp.streamable_http_app()
    async with mcp.session_manager.run():
        return await run_policy(case, policy, Path(directory), app)


def platform_report(case, arm):
    import gc
    import shutil

    import audit_log

    original = audit_log.AUDIT_LOG_PATH
    directory = tempfile.mkdtemp(prefix="soc-study-")
    try:
        audit_log.AUDIT_LOG_PATH = Path(directory) / "audit.jsonl"
        run = asyncio.run(_run(case, ARM_POLICY[arm], directory))
        return report_view(case, run["state"], run["requests"])
    finally:
        audit_log.AUDIT_LOG_PATH = original
        # Windows keeps SQLite files locked until their connections are collected. Release them, then
        # remove the synthetic scratch folder; a file still locked is left for the OS temp cleanup.
        gc.collect()
        shutil.rmtree(directory, ignore_errors=True)


# ---------------------------------------------------------------- pages

def _embed(data):
    return json.dumps(data, sort_keys=True).replace("</", "<\\/")


def analyst_page(analyst, sessions, *, trial=False):
    payload = {"analyst": analyst, "trial": trial, "dispositions": list(DISPOSITIONS), "sessions": sessions}
    title = "Practice session" if trial else f"Analyst study - {analyst}"
    return ANALYST_HTML.replace("__TITLE__", title).replace("__DATA__", _embed(payload))


def build_packets(study, selection, holdout):
    if study.get("protocol_sha256") != study_tool.sha256(PROTOCOL):
        raise ValueError("schedule was made from a different protocol")
    by_id = {case["id"]: case for case in holdout["cases"]}
    if set(selection["cases"]) != set(study["cases"]):
        raise ValueError("schedule cases and selected cases differ")
    reports = {}
    pages = {}
    for analyst, scheduled in study["schedule"].items():
        sessions = []
        for item in scheduled:
            case = by_id[selection["cases"][item["case"]]]
            session = {"case": item["case"], "arm": item["arm"], "position": item["position"],
                       "family": _words(case["family"]), "evidence": evidence_view(case)}
            if item["arm"] != "manual":
                key = (item["case"], item["arm"])
                if key not in reports:
                    reports[key] = platform_report(case, item["arm"])
                session["report"] = reports[key]
            sessions.append(session)
        pages[analyst] = analyst_page(analyst, sessions)
    return pages


def build_trial():
    from evaluations.diagnostics import brief_holdout_cases

    cases = {c["id"]: c for c in _load(brief_holdout_cases.CASES)["cases"]}
    sessions = []
    for position, (case_id, arm) in enumerate(zip(TRIAL_CASES, ("manual", "deterministic", "verification_driven")), 1):
        case = cases[case_id]
        session = {"case": f"T{position:02d}", "arm": arm, "position": position,
                   "family": _words(case["family"]), "evidence": evidence_view(case)}
        if arm != "manual":
            session["report"] = platform_report(case, arm)
        sessions.append(session)
    return analyst_page("TRIAL", sessions, trial=True)


PILOT_NOTE = ("PILOT: fewer analysts than the protocol minimum. Checks that the kit works and gathers first "
              "feedback. Not evidence that the platform helps analysts; no gate is applied. Pilot analysts do "
              "not take part in the full study.")


def pilot_design(analysts, cases, seed=0):
    """One schedule row per pilot analyst; arm order rotates, cases split evenly over the arms."""
    if not 1 <= analysts < _load(PROTOCOL)["minimum_analysts"]:
        raise ValueError("a pilot has at least 1 and fewer than the protocol minimum of analysts")
    if len(cases) % len(study_tool.ARMS) or len(set(cases)) != len(cases) or \
            not all(study_tool.CASE.fullmatch(c) for c in cases):
        raise ValueError("need distinct case IDs like C01, a multiple of 3")
    design = study_tool.make_design(len(study_tool.ARMS), cases, seed)
    design["schedule"] = {f"P{index:02d}": design["schedule"][f"A{index:02d}"] for index in range(1, analysts + 1)}
    design.update(pilot=True, note=PILOT_NOTE)
    return design


def _problems(study):
    problems = study_tool.validate(study)
    if study.get("pilot"):
        # Balance across analysts is impossible with a pilot; every per-session check still applies.
        allowed = ("analysts required", "analyst IDs must look like", "order effects not counterbalanced",
                   "each case must meet each arm equally")
        problems = [p for p in problems if not any(text in p for text in allowed)]
    return problems


def pilot_summary(study):
    """Descriptive only. Refuses a full study, so a pilot can never be passed off as acceptance."""
    if not study.get("pilot"):
        raise ValueError("pilot-summary only reads pilot studies; use analyst_study.py analyze for the full study")
    judged = {(j["analyst"], j["case"]): j for j in study.get("adjudications", [])}
    arms = {}
    for arm in study_tool.ARMS:
        rows = [o for o in study.get("observations", []) if o["arm"] == arm]
        verdicts = [judged[(o["analyst"], o["case"])] for o in rows if (o["analyst"], o["case"]) in judged]
        arms[arm] = {"sessions": len(rows), "judged": len(verdicts),
                     "correct": sum(v["decision_correct"] for v in verdicts),
                     "critical_errors": sum(v["error_severity"] == "critical" for v in verdicts),
                     "unsupported_claims_accepted": sum(v["unsupported_claim_accepted"] for v in verdicts),
                     "active_seconds": sorted(o["active_seconds"] for o in rows),
                     "overrides": sum(o["overrides"] for o in rows), "reworked": sum(o["rework"] for o in rows)}
    return {"pilot": True, "note": PILOT_NOTE, "analysts": len(study["schedule"]), "arms": arms, "gate": "not applied"}


def collect(study, answer_files):
    observations = {(o["analyst"], o["case"]): o for o in study.get("observations", [])}
    for path in answer_files:
        answers = _load(path)
        if answers.get("trial"):
            raise ValueError(f"{path}: practice answers never enter the study")
        for item in answers["observations"]:
            observations[(item["analyst"], item["case"])] = {k: item[k] for k in study_tool.OBSERVATION_KEYS}
    merged = dict(study, observations=sorted(observations.values(), key=lambda o: (o["analyst"], o["position"])))
    return merged, _problems(merged)


def judge_page(study, selection, holdout, seed=None):
    seed = _load(PROTOCOL)["analysis_seed"] if seed is None else seed
    by_id = {case["id"]: case for case in holdout["cases"]}
    planned = {(a, s["case"]) for a, sessions in study["schedule"].items() for s in sessions}
    observed = {(o["analyst"], o["case"]): o for o in study.get("observations", [])}
    if set(observed) != planned:
        raise ValueError("every scheduled session needs an observation before judging")
    cases = {}
    for code, case_id in selection["cases"].items():
        case = by_id[case_id]
        labels = labels_for(case)
        gold = case["gold"]
        cases[code] = {"family": _words(case["family"]), "evidence": evidence_view(case),
                       "gold": {"disposition": gold["disposition"],
                                "reason": gold.get("disposition_reason", ""),
                                "decisive": [{"record": labels.get(d["anchor"], d["anchor"]),
                                              "resolution": _words(d["resolution"]),
                                              "match": labels.get(d.get("match"), None) if d.get("match") else None}
                                             for d in gold["decisive"]],
                                "required_sources": [_words(c) for c in gold["required_capabilities"]]}}
    items = [{"analyst": o["analyst"], "case": o["case"], "disposition": o["disposition"],
              "cited": list(o["cited_evidence_ids"])} for o in observed.values()]   # no arm, no time
    random.Random(seed).shuffle(items)
    payload = {"cases": cases, "items": items, "severities": list(study_tool.SEVERITIES)}
    return JUDGE_HTML.replace("__DATA__", _embed(payload))


def collect_judging(study, verdict_file):
    verdicts = _load(verdict_file)
    merged = dict(study, adjudications=[{k: v[k] for k in study_tool.ADJUDICATION_KEYS}
                                        for v in verdicts["adjudications"]])
    return merged, _problems(merged)


# ---------------------------------------------------------------- command line

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    c = commands.add_parser("freeze-protocol")
    c.add_argument("--signed-by", required=True)
    c.add_argument("--out", required=True)
    c = commands.add_parser("select")
    c.add_argument("--holdout", required=True)
    c.add_argument("--out", required=True)
    c = commands.add_parser("packets")
    for name in ("--study", "--selection", "--holdout", "--out-dir"):
        c.add_argument(name, required=True)
    c = commands.add_parser("collect")
    c.add_argument("--study", required=True)
    c.add_argument("--answers", nargs="+", required=True)
    c = commands.add_parser("judge-page")
    for name in ("--study", "--selection", "--holdout", "--out"):
        c.add_argument(name, required=True)
    c = commands.add_parser("collect-judging")
    c.add_argument("--study", required=True)
    c.add_argument("--verdicts", required=True)
    c = commands.add_parser("trial")
    c.add_argument("--out", required=True)
    c = commands.add_parser("pilot-design")
    c.add_argument("--analysts", type=int, required=True)
    c.add_argument("--cases", nargs="+", required=True)
    c = commands.add_parser("pilot-summary")
    c.add_argument("--study", required=True)
    args = parser.parse_args(argv)

    import logging
    logging.disable(logging.WARNING)
    if args.command == "freeze-protocol":
        if Path(args.out).exists():
            print("Refusing to overwrite an existing sign-off.")
            return 1
        _write(args.out, freeze_protocol(args.signed_by))
        print(f"protocol signed off: {study_tool.sha256(PROTOCOL)}")
    elif args.command == "select":
        if Path(args.out).exists():
            print("Refusing to overwrite an existing selection.")
            return 1
        selection = select_cases(_load(args.holdout))
        selection["holdout_sha256"] = study_tool.sha256(args.holdout)
        _write(args.out, selection)
        print(" ".join(selection["cases"]))
    elif args.command == "packets":
        out = Path(args.out_dir)
        out.mkdir(parents=True, exist_ok=True)
        selection = _load(args.selection)
        if selection.get("holdout_sha256") != study_tool.sha256(args.holdout):
            print("Holdout file changed since selection. Not building.")
            return 1
        for analyst, html in build_packets(_load(args.study), selection, _load(args.holdout)).items():
            (out / f"study-{analyst}.html").write_text(html, encoding="utf-8")
            print(f"wrote study-{analyst}.html")
    elif args.command == "collect":
        merged, problems = collect(_load(args.study), args.answers)
        _write(args.study, merged)
        print(json.dumps({"observations": len(merged["observations"]), "problems": problems}, indent=2))
        return 0 if not problems else 1
    elif args.command == "judge-page":
        selection = _load(args.selection)
        if selection.get("holdout_sha256") != study_tool.sha256(args.holdout):
            print("Holdout file changed since selection. Not building.")
            return 1
        Path(args.out).write_text(judge_page(_load(args.study), selection, _load(args.holdout)), encoding="utf-8")
        print(f"wrote {args.out}")
    elif args.command == "collect-judging":
        merged, problems = collect_judging(_load(args.study), args.verdicts)
        _write(args.study, merged)
        print(json.dumps({"adjudications": len(merged["adjudications"]), "problems": problems}, indent=2))
        return 0 if not problems else 1
    elif args.command == "pilot-design":
        print(json.dumps(pilot_design(args.analysts, args.cases), indent=2))
    elif args.command == "pilot-summary":
        print(json.dumps(pilot_summary(_load(args.study)), indent=2))
    elif args.command == "trial":
        Path(args.out).write_text(build_trial(), encoding="utf-8")
        print(f"wrote {args.out} (practice only)")
    return 0


STYLE = """
:root{--ink:#1f2328;--muted:#59636e;--line:#d1d9e0;--soft:#f6f8fa;--accent:#0b5cad;--warn:#9a6700}
*{box-sizing:border-box}body{font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:var(--ink);
margin:0;background:#fff}main{max-width:1100px;margin:0 auto;padding:24px}h1{font-size:22px;margin:0 0 4px}
h2{font-size:18px;margin:24px 0 8px}h3{font-size:15px;margin:16px 0 6px}.muted{color:var(--muted)}
table{border-collapse:collapse;width:100%;font-size:13px}th,td{border:1px solid var(--line);padding:5px 7px;
text-align:left;vertical-align:top}th{background:var(--soft)}.box{border:1px solid var(--line);border-radius:8px;
padding:14px 16px;margin:12px 0}.report{border-left:4px solid var(--accent)}button{font:inherit;padding:7px 14px;
border-radius:6px;border:1px solid var(--line);background:var(--soft);cursor:pointer}button.primary{background:
var(--accent);color:#fff;border-color:var(--accent)}button:disabled{opacity:.5;cursor:default}.row{display:flex;
gap:16px;flex-wrap:wrap;align-items:center}label{display:block;margin:6px 0}.pill{display:inline-block;padding:1px
8px;border-radius:10px;background:var(--soft);border:1px solid var(--line);font-size:12px}.timer{font-variant-numeric:
tabular-nums;font-weight:600}.hidden{display:none}.warn{color:var(--warn)}input[type=range]{width:220px}
.cites label{display:inline-block;margin-right:12px}
"""

ANALYST_HTML = """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>__TITLE__</title>
<meta name="viewport" content="width=device-width,initial-scale=1"><style>""" + STYLE + """</style></head><body><main>
<h1 id="title"></h1><p class="muted" id="intro"></p>
<div class="box" id="howto"><b>How this works.</b> You will work through each case in order. Press
<b>Open case</b> when you are ready; the timer counts only while the case is open and this tab is visible. Use
<b>Pause</b> for breaks. Decide what you would do, tick the records you relied on, answer the short questions and
press <b>Submit</b>. When all cases are done, press <b>Download my answers</b> and send that one file back.
All data is synthetic. Do not use outside tools or search.</div>
<div id="progress" class="row"></div><div id="stage"></div>
<div class="box"><button id="download" class="primary" disabled>Download my answers</button>
<span class="muted" id="saved"></span></div>
</main><script id="data" type="application/json">__DATA__</script><script>
const D=JSON.parse(document.getElementById('data').textContent);const S=D.sessions;
const st={i:0,answers:{},running:false,started:0,acc:0,open:false,saved:true};
const $=s=>document.querySelector(s);const esc=v=>String(v??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
$('#title').textContent=D.trial?'Practice session (not part of the study)':'Analyst study \\u2014 '+D.analyst;
$('#intro').textContent=S.length+' cases. Expect about '+(S.length*25)+' minutes in total.';
function secs(){return st.acc+(st.running?(Date.now()-st.started)/1000:0)}
function pause(){if(st.running){st.acc+=(Date.now()-st.started)/1000;st.running=false}}
function resume(){if(st.open&&!st.running&&document.visibilityState==='visible'){st.started=Date.now();st.running=true}}
document.addEventListener('visibilitychange',()=>{document.visibilityState==='visible'?resume():pause()});
setInterval(()=>{const t=$('#clock');if(t){const s=Math.round(secs());t.textContent=Math.floor(s/60)+'m '+(s%60)+'s'}},500);
const ORDER=['label','record','time','source','status','account','result','device','image','process_instance_key','remote','title','severity','protocol','anchor','resolution','match','network_record','linked_records','basis','causation_established'];
function cols_of(rows){const all=[...new Set(rows.flatMap(r=>Object.keys(r)))];return all.sort((x,y)=>(ORDER.indexOf(x)+1||99)-(ORDER.indexOf(y)+1||99))}
function table(rows){if(!rows.length)return '<p class="muted">No records.</p>';const cols=cols_of(rows);
return '<table><tr>'+cols.map(c=>'<th>'+esc(c.replace(/_/g,' '))+'</th>').join('')+'</tr>'+rows.map(r=>'<tr>'+cols.map(c=>'<td>'+esc(r[c])+'</td>').join('')+'</tr>').join('')+'</table>'}
function list(a){return a&&a.length?'<ul>'+a.map(x=>'<li>'+esc(x)+'</li>').join('')+'</ul>':'<p class="muted">None.</p>'}
function report(r){let h='<div class="box report"><h2>Platform report</h2><p>Assessment: <b>'+esc(r.assessment)+'</b> &middot; status: '+esc(r.analysis_status)+' &middot; stopped because: '+esc(r.stop_reason)+'</p>';
h+='<p>Sources it queried: '+esc(r.sources_queried.join(', '))+' ('+esc(r.records_retrieved)+' records)</p>';
if(r.not_queried&&r.not_queried.length)h+='<p>Authorized but not queried: '+esc(r.not_queried.join(', '))+'</p>';
h+='<h3>Relationships it found</h3>'+(r.relationships.length?table(r.relationships.map(x=>({network_record:x.network_record,linked_records:x.linked_records.join(', '),basis:x.basis.join('; '),causation_established:x.causation_established}))):'<p class="muted">None.</p>');
if(r.questions.length){h+='<h3>Verification questions</h3>'+r.questions.map(q=>'<div class="box"><b>About '+esc(q.about.join(', '))+'</b>: '+esc(q.resolution)+(q.decisive?' <span class="pill">decisive</span>':'')+table(q.explanations)+'<p class="muted">Limit: '+esc(q.limit)+'</p></div>').join('');
if(r.stop_explanation)h+='<p class="muted">Why it stopped: '+esc(r.stop_explanation)+'</p>'}
h+='<h3>Not established</h3>'+list(r.not_established)+'<h3>Suggested next steps</h3>'+list(r.next_steps)+'</div>';return h}
function render(){const done=Object.keys(st.answers).length;
$('#progress').innerHTML=S.map((s,k)=>st.answers[s.case]&&!st.open&&k!==st.i?'<button class="pill" data-k="'+k+'" title="Reopen and change this answer">'+(k+1)+'. done (change)</button>':'<span class="pill">'+(k+1)+'. '+(st.answers[s.case]?'done':(k===st.i?'current':'waiting'))+'</span>').join('');
document.querySelectorAll('#progress button').forEach(b=>b.onclick=()=>{st.i=parseInt(b.dataset.k);render()});
$('#download').disabled=done===0;$('#saved').textContent=done+' of '+S.length+' submitted'+(done&&done<S.length?' (you can download a partial file as a backup)':'');
if(st.i>=S.length&&!st.open){$('#stage').innerHTML='<div class="box"><b>All cases submitted.</b> Press Download my answers and send the file back. Thank you.</div>';return}
const s=S[st.i];if(!st.open){$('#stage').innerHTML='<div class="box"><h2>Case '+(st.i+1)+' of '+S.length+'</h2><p>'+(s.report?'This case includes a platform report.':'This case has the evidence only, no platform report.')+'</p><button class="primary" id="openc">Open case</button></div>';
$('#openc').onclick=()=>{st.open=true;st.acc=st.answers[s.case]?st.answers[s.case].active_seconds:0;resume();render()};return}
let h='<div class="box"><div class="row"><h2 style="margin:0">Case '+(st.i+1)+' &mdash; incident family: '+esc(s.family)+'</h2><span>Active time: <span class="timer" id="clock"></span></span><button id="pause">'+(st.running?'Pause':'Resume')+'</button></div>';
h+='<h3>Sources</h3>'+table(s.evidence.sources)+'<h3>Evidence records</h3>'+table(s.evidence.records)+'</div>';
if(s.report)h+=report(s.report);
h+='<div class="box"><h2>Your answer</h2><h3>What would you do?</h3>'+D.dispositions.map(d=>'<label><input type="radio" name="disp" value="'+d+'"> '+d.replace(/_/g,' ')+'</label>').join('');
h+='<h3>Records you relied on</h3><div class="cites">'+s.evidence.records.map(r=>'<label><input type="checkbox" name="cite" value="'+r.label+'"> '+r.label+'</label>').join('')+'</div>';
if(s.report)h+='<label>How many times did you disagree with or correct the platform report? <input type="number" id="ovr" min="0" value="0" style="width:70px"></label>';
h+='<label>Confidence (1 = guessing, 5 = certain): <select id="conf"><option></option>'+[1,2,3,4,5].map(n=>'<option>'+n+'</option>').join('')+'</select></label>';
h+='<h3>Workload (0 = very low, 100 = very high)</h3>'+['mental','temporal','effort','frustration'].map(w=>'<label>'+({mental:'Mental demand',temporal:'Time pressure',effort:'Effort',frustration:'Frustration'})[w]+': <input type="range" min="0" max="100" value="50" id="w_'+w+'"> <span id="v_'+w+'">50</span></label>').join('');
h+='<p class="warn" id="err"></p><button class="primary" id="submit">Submit this case</button></div>';
$('#stage').innerHTML=h;
['mental','temporal','effort','frustration'].forEach(w=>{const e=$('#w_'+w);e.oninput=()=>$('#v_'+w).textContent=e.value});
$('#pause').onclick=()=>{st.running?pause():resume();render()};
const prev=st.answers[s.case];if(prev){document.querySelectorAll('input[name=disp]').forEach(e=>e.checked=e.value===prev.disposition);
document.querySelectorAll('input[name=cite]').forEach(e=>e.checked=prev.cited_evidence_ids.includes(e.value));$('#conf').value=prev.confidence;if($('#ovr'))$('#ovr').value=prev.overrides;
Object.entries(prev.workload).forEach(([k,v])=>{$('#w_'+k).value=v;$('#v_'+k).textContent=v})}
$('#submit').onclick=()=>{const d=document.querySelector('input[name=disp]:checked');const conf=parseInt($('#conf').value);
if(!d||!conf){$('#err').textContent='Choose what you would do and your confidence.';return}
pause();const wl={};['mental','temporal','effort','frustration'].forEach(w=>wl[w]=parseInt($('#w_'+w).value));
st.answers[s.case]={analyst:D.analyst,case:s.case,arm:s.arm,position:s.position,disposition:d.value,
cited_evidence_ids:[...document.querySelectorAll('input[name=cite]:checked')].map(e=>e.value),
active_seconds:Math.max(1,Math.round(secs()*10)/10),overrides:s.report?Math.max(0,parseInt($('#ovr').value)||0):0,
rework:!!prev||!!(prev&&prev.rework),confidence:conf,workload:wl};st.saved=false;
st.open=false;const next=S.findIndex(x=>!st.answers[x.case]);st.i=next<0?S.length:next;render();window.scrollTo(0,0)};}
$('#download').onclick=()=>{const out={analyst:D.analyst,trial:D.trial,generated:new Date().toISOString(),
observations:S.filter(s=>st.answers[s.case]).map(s=>st.answers[s.case])};
const b=new Blob([JSON.stringify(out,null,2)],{type:'application/json'});const a=document.createElement('a');
a.href=URL.createObjectURL(b);a.download=(D.trial?'trial-answers.json':'answers-'+D.analyst+'.json');a.click();st.saved=true};
window.addEventListener('beforeunload',e=>{if(!st.saved){e.preventDefault();e.returnValue=''}});
render();
</script></body></html>"""

JUDGE_HTML = """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Blinded judging</title>
<meta name="viewport" content="width=device-width,initial-scale=1"><style>""" + STYLE + """</style></head><body><main>
<h1>Blinded judging</h1><p class="muted">You see each answer's disposition and the records it relied on, never
how the analyst worked. Compare each answer with the gold answer you wrote. A correct decision has error severity
"none". <b>Critical</b>: unsafe closure of a true incident, or acting on an unsupported claim.
<b>Unsupported claim accepted</b>: the decision relies on something the cited records do not support.</p>
<div id="list"></div><div class="box"><p class="warn" id="err"></p>
<button class="primary" id="download">Download verdicts</button> <span class="muted" id="count"></span></div>
</main><script id="data" type="application/json">__DATA__</script><script>
const D=JSON.parse(document.getElementById('data').textContent);const $=s=>document.querySelector(s);
const esc=v=>String(v??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const ORDER=['label','record','time','source','status','account','result','device','image','process_instance_key','remote','title','severity','protocol','anchor','resolution','match','network_record','linked_records','basis','causation_established'];
function cols_of(rows){const all=[...new Set(rows.flatMap(r=>Object.keys(r)))];return all.sort((x,y)=>(ORDER.indexOf(x)+1||99)-(ORDER.indexOf(y)+1||99))}
function table(rows){if(!rows.length)return '<p class="muted">None.</p>';const cols=cols_of(rows);
return '<table><tr>'+cols.map(c=>'<th>'+esc(c.replace(/_/g,' '))+'</th>').join('')+'</tr>'+rows.map(r=>'<tr>'+cols.map(c=>'<td>'+esc(r[c])+'</td>').join('')+'</tr>').join('')+'</table>'}
let h='';D.items.forEach((it,k)=>{const c=D.cases[it.case];
h+='<details class="box"><summary><b>Answer '+(k+1)+'</b> &middot; case '+esc(it.case)+' &middot; disposition <b>'+esc(it.disposition.replace(/_/g,' '))+'</b> &middot; relied on '+esc(it.cited.join(', ')||'nothing')+' <span id="s'+k+'" class="pill">not judged</span></summary>';
h+='<h3>Gold answer</h3><p>Disposition: <b>'+esc(c.gold.disposition.replace(/_/g,' '))+'</b> '+esc(c.gold.reason)+'</p>'+table(c.gold.decisive)+'<p class="muted">Required sources: '+esc(c.gold.required_sources.join(', '))+'</p>';
h+='<h3>Evidence</h3>'+table(c.evidence.sources)+table(c.evidence.records);
h+='<h3>Verdict</h3><label><input type="radio" name="ok'+k+'" value="true"> correct</label><label><input type="radio" name="ok'+k+'" value="false"> not correct</label>';
h+='<label>Error severity: <select id="sev'+k+'">'+D.severities.map(s=>'<option>'+s+'</option>').join('')+'</select></label>';
h+='<label><input type="checkbox" id="uns'+k+'"> unsupported claim accepted</label></details>'});
$('#list').innerHTML=h;
function verdicts(){const out=[];const errs=[];D.items.forEach((it,k)=>{const ok=document.querySelector('input[name=ok'+k+']:checked');
if(!ok){return}const sev=$('#sev'+k).value;if(ok.value==='true'&&sev!=='none')errs.push('Answer '+(k+1)+': a correct decision has severity none.');
out.push({analyst:it.analyst,case:it.case,adjudicator_blinded:true,decision_correct:ok.value==='true',error_severity:sev,unsupported_claim_accepted:$('#uns'+k).checked})});return [out,errs]}
document.addEventListener('change',()=>{const [v]=verdicts();$('#count').textContent=v.length+' of '+D.items.length+' judged';
D.items.forEach((it,k)=>{const ok=document.querySelector('input[name=ok'+k+']:checked');$('#s'+k).textContent=ok?'judged':'not judged'})});
$('#download').onclick=()=>{const [v,errs]=verdicts();if(errs.length){$('#err').textContent=errs.join(' ');return}
$('#err').textContent=v.length<D.items.length?'Partial file: '+(D.items.length-v.length)+' answers not judged yet.':'';
const b=new Blob([JSON.stringify({adjudications:v},null,2)],{type:'application/json'});const a=document.createElement('a');
a.href=URL.createObjectURL(b);a.download='verdicts.json';a.click()};
</script></body></html>"""


if __name__ == "__main__":
    sys.exit(main())
