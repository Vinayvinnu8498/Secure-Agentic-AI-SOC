"""Ground rival explanations in bounded event pairs and independently checked arguments."""

import math
import re


EVENT_KINDS = frozenset({"authentication", "alert", "email", "privilege", "process", "file", "network"})
OUTCOMES = frozenset({"observed", "success", "failure", "blocked", "unknown"})
NEGATIVE = frozenset({"failure", "blocked"})
BASES = {
    "account_auth_alert": ("authentication", "alert", 1800, "verified_account_owner"),
    "account_auth_privilege": ("authentication", "privilege", 1800, "authorized_change"),
    "account_email_auth": ("email", "authentication", 1800, "user_interaction"),
    "account_auth_network": ("authentication", "network", 1800, "remote_session"),
    "device_image": ("process", "network", 600, "process_instance"),
    "device_service": ("network", "file", 300, "transfer_observation"),
    "device_path": ("file", "file", 1800, "object_equivalence"),
}
MAX_FACTS = 400
MAX_LINKS = 1200
MAX_MODEL_GROUPS = 6
MAX_MODEL_FACTS = 32
ID = re.compile(r"[A-Za-z0-9_-]{1,96}", re.ASCII)


def _facts_index(facts):
    if type(facts) is not list or len(facts) > MAX_FACTS:
        raise ValueError("Invalid temporal fact inventory")
    indexed = {}
    for item in facts:
        if (type(item) is not dict or item.keys() != {"id", "kind", "outcome", "offset_seconds"}
                or type(item["id"]) is not str or not ID.fullmatch(item["id"]) or item["id"] in indexed
                or type(item["kind"]) is not str or item["kind"] not in EVENT_KINDS
                or type(item["outcome"]) is not str or item["outcome"] not in OUTCOMES
                or type(item["offset_seconds"]) not in (int, float)
                or not 0 <= item["offset_seconds"] <= 86400 or not math.isfinite(item["offset_seconds"])):
            raise ValueError("Invalid temporal fact")
        indexed[item["id"]] = item.copy()
    return indexed


def analyze_temporal(facts, candidate_links, *, coverage_limited=False):
    """Group mutually competing predecessor identities under each target event."""
    events = _facts_index(facts)
    if type(candidate_links) is not list or len(candidate_links) > MAX_LINKS or type(coverage_limited) is not bool:
        raise ValueError("Invalid temporal relationship inventory")
    seen = set()
    groups = {}
    for item in candidate_links:
        if (type(item) is not dict or item.keys() != {"before", "after", "basis"}
                or any(type(value) is not str for value in item.values())
                or item["before"] not in events or item["after"] not in events or item["basis"] not in BASES):
            raise ValueError("Invalid temporal relationship candidate")
        pair = (item["before"], item["after"], item["basis"])
        if pair in seen:
            raise ValueError("Duplicate temporal relationship candidate")
        seen.add(pair)
        before, after = events[pair[0]], events[pair[1]]
        before_kind, after_kind, window, question = BASES[pair[2]]
        if (before["kind"], after["kind"]) != (before_kind, after_kind):
            raise ValueError("Incompatible temporal relationship basis")
        elapsed = round(after["offset_seconds"] - before["offset_seconds"], 6)
        if not 0 < elapsed <= window:
            continue
        alternatives = groups.setdefault((pair[1], pair[2]), {"support": [], "limits": []})
        if before["outcome"] == "unknown" or after["outcome"] == "unknown":
            continue
        if before["outcome"] in NEGATIVE or after["outcome"] in NEGATIVE:
            alternatives["limits"].append({"before": pair[0], "elapsed_seconds": elapsed})
        else:
            alternatives["support"].append({"before": pair[0], "elapsed_seconds": elapsed})

    reviews = []
    for (anchor, basis), alternatives in groups.items():
        support = sorted(alternatives["support"], key=lambda item: item["before"])
        limits = sorted(alternatives["limits"], key=lambda item: item["before"])
        if not support and not limits:
            continue
        # A matched identity or session check partitions hypotheses by the
        # reported predecessor, plus a separate independent-activity answer.
        # The score is the worst-case number eliminated, without priors.
        score = len(support)
        reviews.append({"anchor": anchor, "basis": basis, "support": support, "limits": limits,
                        "question": BASES[basis][3] if support else None,
                        "independent_activity_remains_possible": True,
                        "worst_case_hypotheses_eliminated": score,
                        "causation_established": False, "event_identity_established": False})
    reviews.sort(key=lambda item: (-item["worst_case_hypotheses_eliminated"], item["anchor"], item["basis"]))
    best = reviews[0] if reviews and reviews[0]["support"] else None
    if coverage_limited:
        assessment = "insufficient_evidence"
    elif best is None:
        assessment = "contrary_outcome_observed" if reviews else "insufficient_evidence"
    elif len(best["support"]) > 1:
        assessment = "competing_associations"
    else:
        assessment = "provisional_association"
    return {"version": "1.0", "assessment": assessment, "facts": list(events.values()),
            "hypotheses": reviews, "coverage_limited": coverage_limited,
            "priority_anchor": best["anchor"] if best and not coverage_limited else None,
            "priority_question": best["question"] if best and not coverage_limited else None,
            "attribution_established": False, "requires_human_review": True, "action_executed": False}


def semantic_argument(review, selector=None):
    """Verify a model's linked evidence, limiting evidence, and discriminating question."""
    base = {"status": "deterministic_fallback" if review["priority_anchor"] else "insufficient_evidence",
            "selected_anchor": review["priority_anchor"], "selected_question": review["priority_question"],
            "verified_argument": None, "requires_human_review": True, "action_executed": False}
    groups = [group for group in review["hypotheses"] if group["support"]]
    if selector is None or review["coverage_limited"] or not 2 <= len(groups) <= MAX_MODEL_GROUPS:
        return base
    ids = {group["anchor"] for group in groups}
    ids.update(item["before"] for group in groups for field in ("support", "limits") for item in group[field])
    if len(ids) > MAX_MODEL_FACTS:
        return base
    used = sorted((fact for fact in review["facts"] if fact["id"] in ids),
                  key=lambda fact: (fact["offset_seconds"], fact["id"]))
    aliases = {fact["id"]: f"F{i}" for i, fact in enumerate(used, 1)}
    keys = {alias: eid for eid, alias in aliases.items()}
    # Give the model facts and linkage inputs. The expected stance and
    # supporting/limiting split remain inside the independent verifier.
    projection = {"facts": [{"fact": aliases[fact["id"]], "kind": fact["kind"],
                              "outcome": fact["outcome"]} for fact in used],
                  "groups": [{"anchor": aliases[group["anchor"]], "basis": group["basis"],
                              "predecessors": sorted(({
                                  "fact": aliases[item["before"]], "elapsed_seconds": item["elapsed_seconds"],
                              } for field in ("support", "limits") for item in group[field]), key=lambda item: item["fact"])}
                             for group in groups],
                  "question_options": sorted({group["question"] for group in groups})}
    try:
        proposal = selector(projection)
    except Exception:
        return {**base, "status": "model_unavailable"}
    if proposal == {"decision": "abstain"}:
        return {**base, "status": "model_abstained"}
    if (type(proposal) is not dict or proposal.keys() != {"anchor", "basis", "stance", "support", "limits", "question"}
            or any(type(proposal[field]) is not str for field in ("anchor", "basis", "stance", "question"))
            or any(type(proposal[field]) is not list or len(proposal[field]) > MAX_MODEL_FACTS
                   or any(type(value) is not str or value not in keys for value in proposal[field])
                   or len(set(proposal[field])) != len(proposal[field]) for field in ("support", "limits"))):
        return {**base, "status": "model_rejected"}
    group = next((item for item in groups if keys.get(proposal["anchor"]) == item["anchor"]
                  and proposal["basis"] == item["basis"]), None)
    if (group is None or proposal["question"] != group["question"]
            or proposal["stance"] != ("competing_associations" if len(group["support"]) > 1 else "provisional_association")
            or any({keys[value] for value in proposal[field]} != {item["before"] for item in group[field]}
                   for field in ("support", "limits"))):
        return {**base, "status": "model_rejected"}
    return {**base, "status": "model_verified_advisory", "verified_argument": {
        "anchor": group["anchor"], "basis": group["basis"], "stance": proposal["stance"],
        "support": sorted(item["before"] for item in group["support"]),
        "limits": sorted(item["before"] for item in group["limits"]), "question": group["question"],
    }}
