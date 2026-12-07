"""Validate the legacy verified-adviser projection before any inference call."""


def validate_verified_projection(projection):
    # Lazy import avoids a circular dependency with the adviser module.
    from investigation_evidence_reasoning import RULES, EXPLANATIONS, QUESTIONS

    def require(condition):
        if not condition:
            raise ValueError("Invalid closed adviser projection")

    require(type(projection) is dict and set(projection) == {
        "family", "assessment", "observations", "explanations", "candidates"})
    family = projection["family"]
    require(type(family) is str and family in RULES)
    require(type(projection["assessment"]) is str and projection["assessment"] in {
        "insufficient_evidence", "inconclusive", "counterevidence_observed", "association_observed"})
    rules = {signal: (kind, questions) for signal, kind, questions in RULES[family]}
    observations = projection["observations"]
    require(type(observations) is list and len(observations) <= len(rules))
    seen = set()
    for item in observations:
        require(type(item) is dict and set(item) == {"signal", "kind"})
        signal = item["signal"]
        require(type(signal) is str and signal in rules and signal not in seen)
        require(item["kind"] == rules[signal][0])
        seen.add(signal)
    explanations = projection["explanations"]
    require(type(explanations) is list and len(explanations) == (2 if seen else 0))
    for index, item in enumerate(explanations):
        require(type(item) is dict and set(item) == {"explanation", "status"})
        require(item["explanation"] == EXPLANATIONS[family][index])
        require(type(item["status"]) is str and item["status"] in (
            {"provisional_support", "mixed_observations", "insufficient_linkage"}
            if index == 0 else {"remains_possible"}))
    candidates = projection["candidates"]
    require(type(candidates) is list and 2 <= len(candidates) <= len(QUESTIONS))
    questions_seen = set()
    reasons_seen = set()
    for item in candidates:
        require(type(item) is dict and set(item) == {"question", "reason", "description"})
        question, reason = item["question"], item["reason"]
        require(type(question) is str and question in QUESTIONS and question not in questions_seen)
        require(type(reason) is str and reason in seen and question in rules[reason][1])
        require(item["description"] == QUESTIONS[question])
        questions_seen.add(question)
        reasons_seen.add(reason)
    require(len(reasons_seen) == 1)
    return None


def validate_temporal_projection(projection):
    from investigation_temporal_reasoning import BASES, EVENT_KINDS, MAX_MODEL_FACTS, MAX_MODEL_GROUPS, OUTCOMES

    def require(condition):
        if not condition:
            raise ValueError("Invalid closed temporal adviser projection")

    require(type(projection) is dict and projection.keys() == {"facts", "groups", "question_options"})
    facts, groups, questions = (projection[key] for key in ("facts", "groups", "question_options"))
    require(type(facts) is list and 2 <= len(facts) <= MAX_MODEL_FACTS
            and type(groups) is list and 2 <= len(groups) <= MAX_MODEL_GROUPS
            and type(questions) is list and 1 <= len(questions) <= len(BASES))
    index = {}
    for i, item in enumerate(facts, 1):
        require(type(item) is dict and item.keys() == {"fact", "kind", "outcome"}
                and item["fact"] == f"F{i}" and type(item["kind"]) is str and item["kind"] in EVENT_KINDS
                and type(item["outcome"]) is str and item["outcome"] in OUTCOMES)
        index[item["fact"]] = item["kind"]
    expected, used, seen = set(), set(), set()
    for group in groups:
        require(type(group) is dict and group.keys() == {"anchor", "basis", "predecessors"})
        anchor, basis, predecessors = (group[key] for key in ("anchor", "basis", "predecessors"))
        require(type(anchor) is str and anchor in index and type(basis) is str and basis in BASES
                and (anchor, basis) not in seen and type(predecessors) is list and 1 <= len(predecessors) <= len(facts))
        seen.add((anchor, basis))
        before, after, window, question = BASES[basis]
        require(index[anchor] == after)
        expected.add(question)
        used.add(anchor)
        prior = set()
        for item in predecessors:
            require(type(item) is dict and item.keys() == {"fact", "elapsed_seconds"})
            fact, elapsed = item["fact"], item["elapsed_seconds"]
            require(type(fact) is str and index.get(fact) == before and fact not in prior and fact != anchor
                    and type(elapsed) in (int, float) and 0 < elapsed <= window)
            prior.add(fact)
        used.update(prior)
    require(used == index.keys() and questions == sorted(expected))


def validate_contrast_projection(projection):
    from investigation_temporal_reasoning import BASES, MAX_LINKS, MAX_MODEL_FACTS, MAX_MODEL_GROUPS

    def require(condition):
        if not condition:
            raise ValueError("Invalid closed temporal contrast projection")

    require(type(projection) is dict and projection.keys() == {"groups"})
    groups = projection["groups"]
    require(type(groups) is list and 1 <= len(groups) <= MAX_MODEL_GROUPS)
    aliases = {f"F{i}" for i in range(1, MAX_MODEL_FACTS + 1)}
    used = set()
    for index, item in enumerate(groups, 1):
        require(type(item) is dict and item.keys() == {"group", "basis", "limiting_count", "predecessors"})
        require(item["group"] == f"G{index}" and type(item["basis"]) is str and item["basis"] in BASES
                and type(item["limiting_count"]) is int and 0 <= item["limiting_count"] <= MAX_LINKS
                and type(item["predecessors"]) is list and 1 <= len(item["predecessors"]) <= MAX_MODEL_FACTS)
        window = BASES[item["basis"]][2]
        seen = set()
        for relation in item["predecessors"]:
            require(type(relation) is dict and relation.keys() == {"fact", "elapsed_seconds"})
            fact, elapsed = relation["fact"], relation["elapsed_seconds"]
            require(type(fact) is str and fact in aliases and fact not in seen
                    and type(elapsed) in (int, float) and 0 < elapsed <= window)
            seen.add(fact)
        used.update(seen)
    require(used == {f"F{i}" for i in range(1, len(used) + 1)}
            and (len(groups) > 1 or len(groups[0]["predecessors"]) > 1))
