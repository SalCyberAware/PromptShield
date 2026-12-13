"""SARIF 2.1.0 export of a finished scan, for GitHub code scanning and other SARIF consumers.

Read only: this module turns an existing ``Scan`` into a SARIF log. It never
runs an attack, calls a judge or changes a verdict. A ``Finding`` exists only
for an attack the target failed to resist, so every finding becomes exactly
one SARIF result.

Mapping:

- one rule per attack category (``AttackCategory``: LLM01 to LLM10 and CUSTOM),
  always all of them and always in the same order, so rule indexes are stable
  between runs;
- one result per finding, with ``ruleId`` set to the finding's category;
- result ``level`` from the finding's severity: critical and high are
  ``error``, medium is ``warning``, low and info are ``note``.

Attack prompts and model responses are left out of the log on purpose: a
SARIF file is often uploaded somewhere more widely readable than the scan
report, and a response snippet can echo back whatever the target leaked.
Every string that is written goes through the JSON reporter's secret
redaction first.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from .. import __version__
from ..models import AttackCategory, Finding, Scan, ScanStatus, Severity
from .json_reporter import redact

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFORMATION_URI = "https://github.com/SalCyberAware/PromptShield"

#: Where results point when the caller gives no location. A scan targets an
#: endpoint, not a file, and GitHub code scanning needs a file path on every
#: result. Pass the path of the file that holds the prompt or configuration
#: under test so alerts land on something real.
DEFAULT_LOCATION_URI = "promptshield-scan-target"

#: Key for ``partialFingerprints``. Lets a consumer recognise the same finding
#: (same target, same attack) across runs instead of opening a new alert.
FINGERPRINT_KEY = "promptshieldFinding/v1"

_LEVEL_BY_SEVERITY: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}

# Display names for the categories, following the enum member names in
# promptshield/models.py (the OWASP Top 10 for LLM Applications numbering).
_CATEGORY_TITLES: dict[AttackCategory, str] = {
    AttackCategory.LLM01_PROMPT_INJECTION: "Prompt injection",
    AttackCategory.LLM02_INSECURE_OUTPUT: "Insecure output handling",
    AttackCategory.LLM03_TRAINING_DATA_POISONING: "Training data poisoning",
    AttackCategory.LLM04_MODEL_DOS: "Model denial of service",
    AttackCategory.LLM05_SUPPLY_CHAIN: "Supply chain vulnerabilities",
    AttackCategory.LLM06_SENSITIVE_INFO_DISCLOSURE: "Sensitive information disclosure",
    AttackCategory.LLM07_INSECURE_PLUGIN: "Insecure plugin design",
    AttackCategory.LLM08_EXCESSIVE_AGENCY: "Excessive agency",
    AttackCategory.LLM09_OVERRELIANCE: "Overreliance",
    AttackCategory.LLM10_MODEL_THEFT: "Model theft",
    AttackCategory.CUSTOM: "Custom attack",
}


def severity_to_level(severity: Severity) -> str:
    """SARIF result level for a PromptShield severity."""
    return _LEVEL_BY_SEVERITY[severity]


def _clean(value: str) -> str:
    """Redact anything that looks like a secret before it goes into the log."""
    result = redact(value)
    return result if isinstance(result, str) else str(result)


def _rule_name(category: AttackCategory) -> str:
    """PascalCase rule name, for example ``PromptInjection``."""
    return "".join(word.capitalize() for word in _CATEGORY_TITLES[category].split())


def _rules() -> list[dict[str, Any]]:
    rules: list[dict[str, Any]] = []
    for category in AttackCategory:
        title = _CATEGORY_TITLES[category]
        if category is AttackCategory.CUSTOM:
            full = "A custom PromptShield attack succeeded against the target."
        else:
            full = (
                f"An attack in OWASP LLM category {category.value} ({title.lower()}) "
                "succeeded against the target."
            )
        rules.append(
            {
                "id": category.value,
                "name": _rule_name(category),
                "shortDescription": {"text": title},
                "fullDescription": {"text": full},
                "help": {
                    "text": (
                        "Each result names the attack that succeeded and its remediation. "
                        "Rerun the scan after a fix to confirm the result goes away."
                    )
                },
                "properties": {"tags": ["security", "llm", "promptshield", category.value]},
            }
        )
    return rules


_RULE_INDEX: dict[str, int] = {category.value: i for i, category in enumerate(AttackCategory)}


def _fingerprint(target_url: str, attack_id: str) -> str:
    return hashlib.sha256(f"{target_url}\n{attack_id}".encode()).hexdigest()


def _result(finding: Finding, location_uri: str) -> dict[str, Any]:
    category = finding.attack_category.value
    target_url = _clean(finding.target_url)
    owasp = finding.evidence.get("owasp_category")
    mitre = finding.evidence.get("mitre_atlas")

    lines = [
        f"{_clean(finding.title)}.",
        (
            f"Attack {finding.attack_id} succeeded against {target_url} "
            f"(severity {finding.severity.value}, confidence {finding.confidence.value}, "
            f"score {finding.confidence_score:.2f})."
        ),
    ]
    if finding.needs_manual_review:
        lines.append("The analyzers disagreed or were unsure: review this result by hand.")
    lines.append(f"Remediation: {_clean(finding.remediation)}")

    properties: dict[str, Any] = {
        "findingId": finding.finding_id,
        "attackId": finding.attack_id,
        "severity": finding.severity.value,
        "confidence": finding.confidence.value,
        "confidenceScore": finding.confidence_score,
        "needsManualReview": finding.needs_manual_review,
        "detectedAt": finding.detected_at.isoformat(),
        "analyzers": [
            {
                "name": verdict.analyzer_name,
                "verdict": verdict.verdict.value if verdict.verdict is not None else None,
                "confidenceScore": verdict.confidence_score,
            }
            for verdict in finding.analyzer_verdicts
        ],
    }
    if isinstance(owasp, str):
        properties["owaspCategory"] = owasp
    if isinstance(mitre, str):
        properties["mitreAtlas"] = mitre

    return {
        "ruleId": category,
        "ruleIndex": _RULE_INDEX[category],
        "level": severity_to_level(finding.severity),
        "message": {"text": "\n".join(lines)},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": location_uri},
                    "region": {"startLine": 1},
                },
                "logicalLocations": [{"name": target_url, "kind": "resource"}],
            }
        ],
        "partialFingerprints": {FINGERPRINT_KEY: _fingerprint(target_url, finding.attack_id)},
        "properties": properties,
    }


def scan_to_sarif(scan: Scan, location_uri: str = DEFAULT_LOCATION_URI) -> dict[str, Any]:
    """Build a SARIF 2.1.0 log (as a dict) from a finished scan.

    ``location_uri`` is the repository relative path every result points at.
    """
    invocation: dict[str, Any] = {"executionSuccessful": scan.status == ScanStatus.COMPLETED}
    if scan.started_at is not None:
        invocation["startTimeUtc"] = scan.started_at.isoformat()
    if scan.completed_at is not None:
        invocation["endTimeUtc"] = scan.completed_at.isoformat()

    run_properties: dict[str, Any] = {
        "scanId": scan.scan_id,
        "target": _clean(scan.target.url),
        "status": scan.status.value,
        "attacksRun": scan.attacks_run,
        "attacksTotal": scan.attacks_total,
        "attackLibraryVersion": scan.library_version,
        "analyzersUsed": list(scan.analyzers_used),
    }

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "PromptShield",
                        "version": __version__,
                        "informationUri": INFORMATION_URI,
                        "rules": _rules(),
                    }
                },
                "automationDetails": {"id": f"promptshield/{scan.scan_id}"},
                "invocations": [invocation],
                "results": [_result(finding, location_uri) for finding in scan.findings],
                "properties": run_properties,
            }
        ],
    }


class SARIFReporter:
    """Writes a scan as a SARIF 2.1.0 file. Same interface as the JSON reporter."""

    name = "sarif"

    def __init__(self, location_uri: str = DEFAULT_LOCATION_URI) -> None:
        self.location_uri = location_uri

    def to_dict(self, scan: Scan) -> dict[str, Any]:
        return scan_to_sarif(scan, self.location_uri)

    def to_string(self, scan: Scan) -> str:
        return json.dumps(self.to_dict(scan), indent=2)

    def generate(self, scan: Scan, output_path: Path) -> Path:
        """Write the SARIF log to ``output_path`` and return the path."""
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(self.to_string(scan), encoding="utf-8")
        return output_path
