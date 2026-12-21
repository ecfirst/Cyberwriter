"""Active Directory Attack Paths as a registered option (CA model spec, section 8.1).

The rubric is the one in :mod:`ghostwriter.rolodex.ad_attack_paths_scoring`,
unchanged. This module only puts it behind the scoring registry, so that on
a project scoped by profile, depth and size its score is stored, shown,
overridden and versioned like every other option scored in code.

One thing differs on those projects: a metric whose file was never uploaded
for a domain is **not assessed**. It is left out of the score and listed as
such. A project scoped by tier keeps its own block of the rebuild, where a
missing file scores 1 as it always has.
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional

from ghostwriter.rolodex.ad_attack_paths_scoring import (
    ATTACK_PATHS_COUNT_FUNCTIONS,
    ATTACK_PATHS_METRIC_KEYS,
    _domain_has_file,
    _domain_key,
    _domain_rows,
    _score_override,
    score_attack_paths,
)
from ghostwriter.rolodex.scoring.types import OptionDefinition, OptionScore

# code-2 (2026-12-21): the four deferred AD checks, and tier-0 operator rows
# scored as any other principal when the group has an enabled member.
VERSION = "code-2"
# Where the rebuild leaves the result it has already worked out, so the
# domains are scored once.
CONTEXT_RESULT_KEY = "attack_paths_result"


def _explanations(result: Mapping[str, Any], area: Mapping[str, Any], artifacts: Mapping[str, Any]) -> Dict[str, str]:
    """Say, per metric, what each domain's file held and what it scored."""

    domain_entries = area.get("domains") if isinstance(area, Mapping) else None
    domain_entries = [entry for entry in (domain_entries or []) if isinstance(entry, Mapping)]
    results = result.get("domains") if isinstance(result.get("domains"), Mapping) else {}
    notes: Dict[str, str] = {}
    for metric_key in ATTACK_PATHS_METRIC_KEYS:
        parts: List[str] = []
        for entry in domain_entries:
            name = str(entry.get("domain") or entry.get("name") or "").strip()
            if not name or name not in results:
                continue
            score = (results[name].get("metric_scores") or {}).get(metric_key)
            key = _domain_key(entry)
            if _score_override(entry, metric_key) is not None:
                parts.append(f"{name}: set to {score} by the assessor")
            elif not _domain_has_file(artifacts, key, metric_key):
                parts.append(f"{name}: no file" if score is None else f"{name}: no file, score {score}")
            else:
                rows = _domain_rows(artifacts, key, metric_key)
                count_fn = ATTACK_PATHS_COUNT_FUNCTIONS.get(metric_key)
                count = count_fn(rows) if count_fn else len(rows)
                parts.append(
                    f"{name}: {count} found, not assessed"
                    if score is None
                    else f"{name}: {count} found, score {score}"
                )
            # How the audit run reported a deferred AD check, when not a plain count (a run-wide value).
            status = entry.get(f"{metric_key}_run_status")
            if isinstance(status, str) and status and not status.isdigit():
                parts[-1] = f"{parts[-1]} (audit run: {status})"
        notes[metric_key] = "; ".join(parts) if parts else "No file was uploaded for any domain."
    return notes


def score(area: Mapping[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]) -> OptionScore:
    """Score Attack Paths for the registry: the worst domain, per metric and overall."""

    attack_path_artifacts = artifacts.get("ad_attack_paths") if isinstance(artifacts, Mapping) else None
    attack_path_artifacts = attack_path_artifacts if isinstance(attack_path_artifacts, Mapping) else {}
    result: Optional[Mapping[str, Any]] = context.get(CONTEXT_RESULT_KEY) if isinstance(context, Mapping) else None
    if not isinstance(result, Mapping):
        result = score_attack_paths(
            attack_path_artifacts,
            area.get("domains") if isinstance(area, Mapping) else None,
            context.get("ad_domains") if isinstance(context, Mapping) else None,
            context=context,
            missing_file_is_not_assessed=True,
        )
    metric_scores = {
        metric_key: (result.get("metric_scores") or {}).get(metric_key) for metric_key in ATTACK_PATHS_METRIC_KEYS
    }
    return OptionScore(
        metric_scores=metric_scores,
        not_assessed=[metric_key for metric_key, value in metric_scores.items() if value is None],
        aggregate=result.get("aggregate"),
        explanations=_explanations(result, area, attack_path_artifacts),
        extra={"domains": dict(result.get("domains") or {}), "rule_version": VERSION},
    )


DEFINITIONS = (
    OptionDefinition(
        area="iam",
        option="ad_attack_paths",
        workbook_key="ad_attack_paths",
        label="AD Attack Paths",
        metric_keys=tuple(ATTACK_PATHS_METRIC_KEYS),
        score=score,
        default_mode="prefill",
        version=VERSION,
        # Its risk words are written per domain by the rebuild itself.
        risk_words=False,
    ),
)
