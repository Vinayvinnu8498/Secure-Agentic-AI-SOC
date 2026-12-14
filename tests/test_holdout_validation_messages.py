"""Plain-language format errors for case authors (rehearsal finding 2026-12-12)."""

import copy
import json

from evaluations.diagnostics import verification_investigation_effectiveness as effectiveness


def case(**gold):
    return {"id": "holdout-01", "family": "network", "native_process_links": True,
            "authorized_capabilities": ["endpoint_processes", "network_activity"],
            "events": [{"id": "p1", "kind": "process", "minute": 100, "instance": "a1"},
                       {"id": "n1", "kind": "network", "minute": 103, "instance": "a9"}],
            "gold": {"decisive": [{"anchor": "n1", "resolution": "observed_candidates_excluded_by_provider_report",
                                   "match": None}],
                     "required_capabilities": ["endpoint_processes", "network_activity"],
                     "disposition": "needs_more_evidence", **gold}}


def test_missing_match_gets_a_plain_instruction_instead_of_a_bare_key_error():
    broken = case()
    del broken["gold"]["decisive"][0]["match"]
    result = effectiveness.holdout_readiness({"corpus_role": "independent_holdout", "cases": [broken]}, 1)
    assert result["valid"] is False
    assert result["errors"] == ['case holdout-01, decisive item 1: add "match": null (or the matching process id '
                                'for discriminated_by_provider_report)']


def test_common_author_mistakes_are_named():
    broken = case()
    broken["events"].append({"id": "n1", "kind": "network", "minute": 103})
    broken["authorized_capabilities"].append("dns_logs")
    broken["gold"]["decisive"][0].update(anchor="n7", match="p9", resolution="caused_by")
    problems = effectiveness.explain_case_problems([broken, copy.deepcopy(broken)])
    text = "\n".join(problems)
    for expected in ("two events share an id", "same minute", "unknown source(s) ['dns_logs']",
                     '"anchor" must be the id', '"resolution" must be one of', '"match" must be null',
                     "used twice"):
        assert expected in text, expected


def test_a_correct_case_has_no_format_problems_and_study_readiness_is_reported():
    assert effectiveness.explain_case_problems([case()]) == []
    result = effectiveness.holdout_readiness({"corpus_role": "independent_holdout", "cases": [case()]}, 1)
    assert result["study_ready"] is True and result["study_problems"] == []
    no_disposition = case()
    del no_disposition["gold"]["disposition"]
    result = effectiveness.holdout_readiness({"corpus_role": "independent_holdout", "cases": [no_disposition]}, 1)
    assert result["study_ready"] is False and "disposition" in result["study_problems"][0]


def test_the_template_still_passes_the_format_check():
    from pathlib import Path
    template = json.loads((Path(effectiveness.__file__).resolve().parents[1] / "independent_review"
                           / "holdout_template.json").read_text(encoding="utf-8"))
    assert effectiveness.explain_case_problems(template["cases"]) == []
    assert effectiveness.study_problems(template["cases"]) == []
