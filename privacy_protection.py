
"""Local, model-facing privacy protection for SOC investigations."""

import re
from collections import Counter
from dataclasses import dataclass
from functools import lru_cache
from threading import Lock

from presidio_analyzer import AnalyzerEngine, EntityRecognizer, Pattern, PatternRecognizer, RecognizerResult
from presidio_analyzer.nlp_engine import NlpEngineProvider
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig


POLICY_VERSION = "soc-privacy-v1"
UNTRUSTED_TEXT_POLICY_VERSION = "soc-privacy-v2"

# Entity-specific minimum confidence thresholds.
ENTITY_THRESHOLDS = {
    "EMAIL_ADDRESS": 0.5,
    "PHONE_NUMBER": 0.4,
    "US_SSN": 0.5,
    "CREDIT_CARD": 0.5,
    "SOC_JWT": 1.0,
    "SOC_BEARER_TOKEN": 1.0,
    "SOC_CREDENTIAL": 1.0,
    # Detector set soc-secrets-1 (secret_detection.py): additive, redaction only.
    "SOC_PRIVATE_KEY": 1.0,
    "SOC_CLOUD_CREDENTIAL": 1.0,
    "SOC_ENCODED_SECRET": 1.0,
}

_POLICY_THRESHOLDS = {
    POLICY_VERSION: ENTITY_THRESHOLDS,
    UNTRUSTED_TEXT_POLICY_VERSION: {
        **ENTITY_THRESHOLDS,
        "IP_ADDRESS": 0.6,
        "SOC_RESERVED_DOMAIN_EMAIL": 1.0,
    },
}

_ENGINE_LOCK = Lock()


class _SecretRecognizer(EntityRecognizer):
    """Private keys, cloud credentials and base64/hex/percent-encoded secrets."""

    ENTITIES = ["SOC_PRIVATE_KEY", "SOC_CLOUD_CREDENTIAL", "SOC_ENCODED_SECRET"]

    def __init__(self):
        super().__init__(supported_entities=self.ENTITIES, supported_language="en",
                         name="SocSecretRecognizer")

    def load(self):
        return None

    def analyze(self, text, entities, nlp_artifacts=None):
        from secret_detection import find_secrets

        return [RecognizerResult(entity_type=entity, start=start, end=end, score=1.0)
                for entity, start, end in find_secrets(text) if entity in entities]


class PrivacyProtectionError(ValueError):
    """Privacy processing failed; model execution must not continue."""


@dataclass(frozen=True)
class PrivacyResult:
    text: str
    entity_counts: tuple[tuple[str, int], ...]
    policy_version: str = POLICY_VERSION

    @property
    def redaction_count(self) -> int:
        return sum(count for _, count in self.entity_counts)

    def audit_metadata(self) -> dict:
        """Return metadata without exposing sensitive values."""

        return {
            "policy_version": self.policy_version,
            "redaction_count": self.redaction_count,
            "entity_counts": dict(self.entity_counts),
        }


@lru_cache(maxsize=1)
def _create_engines():
    """Initialize and cache the local privacy engines."""

    provider = NlpEngineProvider(
        nlp_configuration={
            "nlp_engine_name": "spacy",
            "models": [
                {
                    "lang_code": "en",
                    "model_name": "en_core_web_sm",
                }
            ],
        }
    )

    analyzer = AnalyzerEngine(
        nlp_engine=provider.create_engine(),
        supported_languages=["en"],
    )

    # SOC-specific privacy recognizers.
    custom_patterns = {
        "SOC_JWT": (
            r"\beyJ[A-Za-z0-9_-]+\."
            r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"
        ),
        "SOC_BEARER_TOKEN": (
            r"(?i)\bBearer[ \t]+[A-Za-z0-9._~+/=-]{8,}"
        ),
        "SOC_CREDENTIAL": (
            r"""(?i)\b(?:password|passwd|pwd|api[_ -]?key|"""
            r"""client[_ -]?secret|access[_ -]?token|"""
            r"""refresh[_ -]?token)\b["']?\s*[:=]\s*"""
            r"""(?:"[^"\r\n]+"|'[^'\r\n]+'|[^\s,;}\]]+)"""
        ),
        # Presidio's public-suffix recognizer does not cover these address
        # forms. Untrusted free text can still contain private user aliases.
        "SOC_RESERVED_DOMAIN_EMAIL": (
            r"(?<![\w.!#$%&'*+/=?^`{|}~\-])"
            r"[\w!#$%&'*+/=?^`{|}~\-](?:[\w.!#$%&'*+/=?^`{|}~\-]{0,62}"
            r"[\w!#$%&'*+/=?^`{|}~\-])?"
            r"@(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,8}"
            r"(?:test|example|invalid|localhost)(?![\w-]|\.[\w])"
        ),
    }

    for entity_type, expression in custom_patterns.items():
        re.compile(expression)

        analyzer.registry.add_recognizer(
            PatternRecognizer(
                supported_entity=entity_type,
                supported_language="en",
                patterns=[
                    Pattern(
                        name=entity_type.lower(),
                        regex=expression,
                        score=1.0,
                    )
                ],
            )
        )

    analyzer.registry.add_recognizer(_SecretRecognizer())

    # Explicitly labeled SSNs must be protected even when
    # the built-in recognizer rejects a placeholder number.
    #
    # Keep this rule context-specific to avoid indiscriminate
    # redaction of unrelated SOC identifiers.

    labeled_ssn_pattern = (
        r"""(?i)\b(?:ssn|social[ _-]+security"""
        r"""(?:[ _-]+number)?)\b["']?[ \t]*[:=][ \t]*["']?"""
        r"""(?:[0-9]{3}[-. ][0-9]{2}[-. ][0-9]{4}|[0-9]{9})"""
        r"""(?![0-9])"""
    )

    re.compile(labeled_ssn_pattern)

    analyzer.registry.add_recognizer(
        PatternRecognizer(
            name="SocLabeledSsnRecognizer",
            supported_entity="US_SSN",
            supported_language="en",
            patterns=[
                Pattern(
                    name="explicitly_labeled_ssn",
                    regex=labeled_ssn_pattern,
                    score=1.0,
                )
            ],
        )
    )

    return analyzer, AnonymizerEngine()


def protect_text(text: str, *, policy_version: str = POLICY_VERSION) -> PrivacyResult:
    """Sanitize model-facing text without modifying source evidence."""

    if (not isinstance(text, str) or type(policy_version) is not str
            or policy_version not in _POLICY_THRESHOLDS):
        raise PrivacyProtectionError("Invalid privacy input")

    if not text:
        return PrivacyResult(
            text="",
            entity_counts=(),
            policy_version=policy_version,
        )

    # Model-facing text only: fold compatibility forms and drop invisible
    # format characters so zero-width or bidi splits cannot hide a secret.
    from secret_detection import normalize_for_detection

    text = normalize_for_detection(text)

    try:
        with _ENGINE_LOCK:
            analyzer, anonymizer = _create_engines()
            thresholds = _POLICY_THRESHOLDS[policy_version]

            # Collect candidates using the lowest threshold.
            candidates = analyzer.analyze(
                text=text,
                language="en",
                entities=list(thresholds),
                score_threshold=min(thresholds.values()),
            )

            # Apply confidence thresholds independently.
            findings = [
                item
                for item in candidates
                if item.entity_type in thresholds
                and item.score >= thresholds[item.entity_type]
            ]

            # Preserve text when no sensitive information is detected.
            if not findings:
                return PrivacyResult(
                    text=text,
                    entity_counts=(),
                    policy_version=policy_version,
                )

            # Remove detected sensitive information.
            sanitized = anonymizer.anonymize(
                text=text,
                analyzer_results=findings,
                operators={
                    "DEFAULT": OperatorConfig(
                        "replace",
                        {"new_value": "[REDACTED]"},
                    )
                },
            )

            # Record entity types and counts only.
            counts = Counter(
                "EMAIL_ADDRESS" if item.entity_type == "SOC_RESERVED_DOMAIN_EMAIL" else item.entity_type
                for item in sanitized.items
            )

            return PrivacyResult(
                text=sanitized.text,
                entity_counts=tuple(sorted(counts.items())),
                policy_version=policy_version,
            )

    except Exception:
        # Fail closed without exposing original input.
        raise PrivacyProtectionError(
            "Local privacy protection failed"
        ) from None
