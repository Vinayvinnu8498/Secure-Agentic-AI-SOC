"""Versioned shadow candidate; never grants tools or changes persisted claims."""
from investigation_evidence_reasoning import RULES, QUESTIONS, reason_review

VERSION = "shadow-context-1.0"


def build_candidate(family, observations, available_questions):
    """Retain admitted context and independently justified question alternatives.

    The existing family review owns assessments. Other-family signals are
    contextual only; their presence does not establish a relationship.
    """
    baseline = reason_review(family, observations, available_questions)
    admitted = {}
    for item in observations:
        admitted.setdefault(item["signal"], set()).add(item["id"])
    family_signals = {item[0] for item in RULES[family]}
    context = [{"signal": signal, "evidence_ids": sorted(ids),
                "scope": "family" if signal in family_signals else "context_only"}
               for signal, ids in sorted(admitted.items())]
    # Every candidate has an observed, fixed-vocabulary rationale. Include
    # secondary tiers without promoting them to the executed policy choice.
    candidates = []
    seen = set()
    for name in (family, *[name for name in RULES if name != family]):
        for signal, kind, questions in RULES[name]:
            if signal not in admitted:
                continue
            for question in questions:
                pair = (question, signal)
                if question in available_questions and pair not in seen:
                    candidates.append({"question": question, "reason": signal,
                                       "scope": "family" if name == family else "context_only"})
                    seen.add(pair)
    return {"version": VERSION, "family": family, "baseline": baseline,
            "admitted_context": context, "shadow_candidates": candidates,
            "selected_question": baseline["policy_question"],
            "requires_human_review": True, "action_executed": False}


def model_projection(candidate):
    """No record identifiers, raw fields, or provider arguments cross here."""
    baseline = candidate["baseline"]
    return {"version": VERSION, "family": candidate["family"],
            "assessment": baseline["assessment"],
            "observations": [{"signal": item["signal"], "scope": item["scope"]}
                             for item in candidate["admitted_context"]],
            "explanations": [{"explanation": item["explanation"], "status": item["status"]}
                             for item in baseline["explanations"]],
            "candidates": [{**item, "description": QUESTIONS[item["question"]]}
                           for item in candidate["shadow_candidates"]]}


def verify_shadow_proposal(candidate, proposal):
    return (type(proposal) is dict and set(proposal) == {"question", "reason"}
            and all(type(value) is str for value in proposal.values())
            and any(all(item[key] == proposal[key] for key in proposal)
                    for item in candidate["shadow_candidates"]))
