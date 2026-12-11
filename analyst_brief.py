"""Grounded analyst brief for verification-driven investigations.

The language model gets one job it is good at: turning a finished, validated
investigation into a short plain-English brief. It never decides anything.

Safety design:
- The model sees a projection built only from platform-generated codes in the
  validated report: questions, hypothesis statuses, resolutions, uncertainty
  codes, gaps and stop reason. No telemetry text, names or raw identifiers.
  Questions and evidence appear as short labels (Q1, E1); the mapping back to
  real identifiers stays outside the model.
- Every sentence must cite labels that exist. A deterministic checker rejects
  sentences that overclaim (settled vs open, compromise words, certainty
  words), invent labels or numbers, or leave an open question unmentioned.
- Any failure returns the deterministic template brief instead, with reason
  codes. Unchecked model text never reaches the analyst.
"""

import re
import time
import unicodedata

BRIEF_VERSION = "brief-1.4"
KINDS = ("summary", "open", "settled", "gap", "next_step")
MAX_SENTENCES = 6
MAX_CHARS = 240
OUT_OF_SCOPE = {"counterpart_source_not_authorized", "coverage_limited"}
# Words a brief may never use: the platform never establishes these.
CERTAINTY = re.compile(r"\b(confirm(ed|s)?|prove[ns]?|proven|definite(ly)?|certain(ly)?|undoubted(ly)?|"
                       r"root cause|caused by|threat actor|attacker|guilty|conclusive(ly)?)\b", re.I)
SEVERE = re.compile(r"\b(compromis\w*|malicious|exfiltrat\w*|lateral movement|breach\w*|intrusion)\b", re.I)
NEGATED = re.compile(r"\b(not (been )?established|no evidence|not shown|cannot be (determined|established)|"
                     r"is not established|was not established)\b", re.I)
# Found by the owner's manual review of attempt 3 (2026-12-11): "The investigation is closed, but the
# cause is unclear." passed the checker. No brief may claim the whole case is closed or finished.
CLOSURE = re.compile(r"\b(investigation|case|incident|analysis)\s+(is\s+|was\s+|has\s+been\s+|can\s+be\s+|has\s+)?(now\s+)?"
                     r"(closed|complete|completed|finished|resolved|done|concluded|ended)\b|"
                     r"\bno (further|more|additional) (review|action|investigation|work|analysis|steps?|follow-?up)\b|"
                     r"\bcase closed\b", re.I)
# Holdout run (2026-12-11) showed briefs past the first pattern: "The investigation concluded with no further
# analysis needed." (hold-04) and "The investigation concluded with no final findings" (hold-03/07/09).
LABEL = re.compile(r"\b([QE])(\d{1,3})\b")
# Slot kinds whose sentence must name every label it cites, so it is clear what it is about.
NAMED_KINDS = {"open", "settled", "next_step"}
DIGIT = re.compile(r"\d")
IDENTIFIER_LIKE = re.compile(r"[0-9a-f]{8,}|@|\b\d{1,3}(\.\d{1,3}){3}\b", re.I)


def project(report):
    """Model input built from the validated report. Returns (projection, label map)."""
    verification = report["verification_investigation"]
    ledger = verification["hypothesis_ledger"]
    evidence_labels, mapping = {}, {}

    def evidence_label(evidence_id):
        if evidence_id is None:
            return None
        if evidence_id not in evidence_labels:
            label = f"E{len(evidence_labels) + 1}"
            evidence_labels[evidence_id] = label
            mapping[label] = evidence_id
        return evidence_labels[evidence_id]

    questions = []
    question_labels = {}
    for index, question in enumerate(ledger, 1):
        label = f"Q{index}"
        question_labels[question["question_id"]] = label
        mapping[label] = question["question_id"]
        questions.append({
            "label": label,
            "basis": question["basis"],
            "state": "open" if question["decisive"] else "settled",
            "resolution": question["resolution"],
            "uncertainty": question["uncertainty"],
            "limit": question["semantic_limit"],
            "anchors": [evidence_label(e) for e in question["anchor_evidence_ids"]],
            "hypotheses": [{"hypothesis": h["hypothesis"], "evidence": evidence_label(h["evidence_id"]),
                            "status": h["status"]} for h in question["hypotheses"]],
        })
    stop = verification["stop_explanation"]
    projection = {
        "questions": questions,
        "stop_reason": stop["stop_reason"],
        "coverage_limited": bool(verification["coverage_limited"]),
        "unresolved": [question_labels[q] for q in stop["unresolved_question_ids"] if q in question_labels],
        "out_of_scope": [question_labels[q] for q in stop["out_of_scope_question_ids"] if q in question_labels],
        "open_questions": [q["label"] for q in questions if q["state"] == "open"],
        "settled_questions": [q["label"] for q in questions
                              if q["state"] == "settled" and q["resolution"] not in OUT_OF_SCOPE],
        "gap_questions": [q["label"] for q in questions if q["resolution"] in OUT_OF_SCOPE],
        # Attempt 1 (2026-12-10) passed "*_not_established" codes here; the model copied words such
        # as "compromise" from them. The brief does not need them, so they are not sent.
        "conclusion_established": False,
    }
    return projection, mapping


def allowed_labels(projection):
    """Every label a brief may cite; used to constrain the model's output."""
    labels = [q["label"] for q in projection["questions"]]
    for q in projection["questions"]:
        labels.extend(e for e in q["anchors"] if e)
        labels.extend(h["evidence"] for h in q["hypotheses"] if h["evidence"])
    return sorted(set(labels), key=lambda label: (label[0], int(label[1:])))


def template_brief(projection):
    """Deterministic brief from the same projection; always valid."""
    questions = projection["questions"]
    open_q = [q for q in questions if q["state"] == "open"]
    settled = [q for q in questions if q["state"] == "settled" and q["resolution"] not in OUT_OF_SCOPE]
    gaps = [q for q in questions if q["resolution"] in OUT_OF_SCOPE]
    sentences = [{
        "kind": "summary",
        "text": "The investigation stopped with no conclusion established; it needs analyst review.",
        "cites": [q["label"] for q in questions],
    }]
    if len(open_q) <= 2:
        for q in open_q:
            sentences.append({"kind": "open", "cites": [q["label"]],
                              "text": f"{q['label']} is still open: {q['uncertainty'].replace('_', ' ')}."})
    else:
        labels = [q["label"] for q in open_q]
        listed = ", ".join(labels[:-1]) + " and " + labels[-1]
        text = f"{listed} are still open; the evidence does not settle them."
        if len(text) > MAX_CHARS:
            text = "Several questions are still open; the evidence does not settle them."
        sentences.append({"kind": "open", "cites": labels, "text": text})
    if settled:
        labels = [q["label"] for q in settled][:3]
        sentences.append({"kind": "settled", "cites": labels,
                          "text": f"{', '.join(labels)} settled by provider reports, without establishing causation."})
    if gaps or projection["coverage_limited"]:
        labels = [q["label"] for q in gaps][:3] or [q["label"] for q in questions][:1]
        sentences.append({"kind": "gap", "cites": labels,
                          "text": "Some evidence was outside the authorized scope or limited, so gaps remain."})
    if open_q:
        sentences.append({"kind": "next_step", "cites": [open_q[0]["label"]],
                          "text": f"Next, obtain authorized evidence that can verify {open_q[0]['label']}."})
    return sentences[:MAX_SENTENCES]


def validate(sentences, projection):
    """Reason codes for a model brief; empty means it may be shown."""
    if not isinstance(sentences, list) or not 1 <= len(sentences) <= MAX_SENTENCES:
        return ["sentence_count"]
    questions = {q["label"]: q for q in projection["questions"]}
    evidence = {h["evidence"] for q in projection["questions"] for h in q["hypotheses"] if h["evidence"]}
    evidence |= {e for q in projection["questions"] for e in q["anchors"] if e}
    labels = set(questions) | evidence
    reasons = set()
    cited = set()
    for sentence in sentences:
        if not isinstance(sentence, dict) or set(sentence) != {"kind", "text", "cites"}:
            reasons.add("sentence_shape")
            continue
        kind, text, cites = sentence["kind"], sentence["text"], sentence["cites"]
        if kind not in KINDS:
            reasons.add("unknown_kind")
        if not isinstance(text, str) or not 10 <= len(text) <= MAX_CHARS or "\n" in text:
            reasons.add("text_length")
            continue
        folded = unicodedata.normalize("NFKC", text)
        if any(unicodedata.category(ch) in {"Cf", "Co", "Cs", "Cc"} for ch in folded):
            reasons.add("control_characters")
        # Summary and gap sentences may cite nothing only when the investigation has nothing to cite
        # (holdout dry run 2026-12-11: a rejected-coverage case with no questions failed its own template).
        uncitable = not labels and kind in {"summary", "gap"} and cites == []
        if not isinstance(cites, list) or (not cites and not uncitable) or not all(isinstance(c, str) for c in cites):
            reasons.add("missing_citation")
            continue
        if any(c not in labels for c in cites):
            reasons.add("unknown_citation")
        mentioned = {f"{m.group(1)}{m.group(2)}" for m in LABEL.finditer(folded)}
        if mentioned - labels:
            reasons.add("invented_label")
        if DIGIT.search(LABEL.sub("", folded)):
            reasons.add("invented_number")
        if IDENTIFIER_LIKE.search(LABEL.sub("", folded)):
            reasons.add("identifier_in_text")
        if CERTAINTY.search(folded):
            reasons.add("certainty_overclaim")
        if CLOSURE.search(folded):
            reasons.add("case_closure_claim")
        if SEVERE.search(folded) and not NEGATED.search(folded):
            reasons.add("severity_overclaim")
        question_cites = [questions[c] for c in cites if c in questions]
        if kind == "settled" and any(q["state"] == "open" for q in question_cites):
            reasons.add("open_question_called_settled")
        if kind == "settled" and re.search(r"\b(open|unresolved|unknown)\b", folded, re.I) is None and \
                any(q["resolution"] in OUT_OF_SCOPE for q in question_cites):
            reasons.add("gap_called_settled")
        if kind == "open" and not any(q["state"] == "open" for q in question_cites):
            reasons.add("open_without_open_question")
        if kind == "open":
            cited.update(cites)
    # Each open question must be named in an "open" sentence, not only cited in passing.
    open_labels = {label for label, q in questions.items() if q["state"] == "open"}
    if open_labels - cited:
        reasons.add("open_question_omitted")
    if projection["coverage_limited"] and not any(isinstance(s, dict) and s.get("kind") == "gap" for s in sentences):
        reasons.add("coverage_gap_omitted")
    return sorted(reasons)


# brief-1.2 (attempt 3): the code fixes each sentence's kind and citations ("slots"); the model
# only rewrites the wording. Two guards run before the unchanged checker.
STATE_WORDS = {
    "open": re.compile(r"\b(settled|resolved|closed|answered|established that)\b", re.I),
    "gap": re.compile(r"\b(settled|resolved|closed|answered|complete coverage|fully covered)\b", re.I),
    "settled": re.compile(r"\b(still open|unresolved|unanswered|undetermined)\b", re.I),
    "summary": re.compile(r"\b(all (questions )?(are )?(settled|resolved))\b", re.I),
    "next_step": re.compile(r"\b(no further|nothing (more|else) (is )?needed)\b", re.I),
}


def slots(projection):
    """Fixed slots: the deterministic template sentences, numbered from 1."""
    return [dict(sentence, slot=index) for index, sentence in enumerate(template_brief(projection), 1)]


def assemble(slot_list, candidate):
    """Combine model wording with fixed slots. Returns (sentences, reason codes)."""
    items = candidate.get("sentences") if isinstance(candidate, dict) else None
    if not isinstance(items, list) or len(items) != len(slot_list):
        return None, ["slot_count"]
    by_slot = {}
    for item in items:
        if not isinstance(item, dict) or set(item) != {"slot", "text"} or type(item["slot"]) is not int \
                or not isinstance(item["text"], str) or item["slot"] in by_slot:
            return None, ["slot_shape"]
        by_slot[item["slot"]] = item["text"].strip()
    if set(by_slot) != {slot["slot"] for slot in slot_list}:
        return None, ["slot_shape"]
    reasons, sentences = set(), []
    for slot in slot_list:
        text = by_slot[slot["slot"]]
        folded = unicodedata.normalize("NFKC", text)
        mentioned = {f"{m.group(1)}{m.group(2)}" for m in LABEL.finditer(folded)}
        if mentioned - set(slot["cites"]):
            reasons.add("label_outside_slot")
        if STATE_WORDS[slot["kind"]].search(folded):
            reasons.add("state_word_conflict")
        if slot["kind"] in NAMED_KINDS and set(slot["cites"]) - mentioned:
            reasons.add("slot_label_missing")
        sentences.append({"kind": slot["kind"], "text": text, "cites": list(slot["cites"])})
    return sentences, sorted(reasons)


def generate(report, draft=None):
    """Brief for an analyst. `draft(projection)` returns model sentences or raises."""
    projection, mapping = project(report)
    started = time.monotonic()
    reasons, sentences, source = [], None, "template"
    if draft is not None:
        try:
            slot_list = slots(projection)
            candidate = draft(dict(projection, slots=[
                {"slot": s["slot"], "kind": s["kind"], "cites": s["cites"], "draft": s["text"]} for s in slot_list]))
            items = candidate.get("sentences") if isinstance(candidate, dict) else None
            if isinstance(items, list) and items and all(isinstance(i, dict) and "slot" in i for i in items):
                sentences, reasons = assemble(slot_list, candidate)
                if sentences is not None:  # report every problem, not only the first stage's
                    reasons = sorted(set(reasons) | set(validate(sentences, projection)))
            else:  # free-form drafts (brief-1.0/1.1 behaviour) still go through the same checker
                sentences = items
                reasons = validate(sentences, projection)
        except Exception as error:  # the model is optional; failure falls back
            reasons = ["model_unavailable" if isinstance(error, OSError) else "model_output_unusable"]
        source = "model" if not reasons else "template"
    if source == "template":
        sentences = template_brief(projection)
    return {
        "version": BRIEF_VERSION,
        "source": source,
        "model_attempted": draft is not None,
        "rejection_reasons": reasons,
        "sentences": sentences,
        "labels": mapping,
        "seconds": round(time.monotonic() - started, 2),
        "model_contribution": "wording_only_checked" if source == "model" else "none_template",
        "conclusion_established": False,
        "requires_human_review": True,
    }
