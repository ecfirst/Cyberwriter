"""Active Directory account hygiene as a registered option (CA model spec, section 9.1).

The scoring itself is in :mod:`ghostwriter.rolodex.ad_hygiene_scoring`. Its
score is advisory until it has been checked against completed projects
(section 8.4): it is shown beside the score the analyst types and changes
nothing the report reads.
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping

from ghostwriter.rolodex.ad_hygiene_scoring import (
    AD_HYGIENE_METRIC_KEYS,
    AD_HYGIENE_METRIC_LABELS,
    VERSION,
    score_ad_hygiene,
    settings_snapshot,
    settings_version,
)
from ghostwriter.rolodex.scoring.types import OptionDefinition, OptionScore


def score(area: Mapping[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]) -> OptionScore:
    """Score every domain; the option's score is the highest domain's."""

    threshold_map = context.get("ad_threshold_map") if isinstance(context, Mapping) else None
    if not isinstance(threshold_map, Mapping):
        from ghostwriter.rolodex.data_parsers import load_ad_threshold_map

        threshold_map = load_ad_threshold_map()
    domains = area.get("domains") if isinstance(area, Mapping) else None
    result = score_ad_hygiene(domains, threshold_map)
    domain_results: Dict[str, Any] = result["domains"]

    explanations: Dict[str, str] = {}
    for metric in AD_HYGIENE_METRIC_KEYS:
        parts: List[str] = []
        for name, domain_result in domain_results.items():
            text = domain_result["explanations"].get(metric) or ""
            # "Domain Admins: 12, band 10 to 19, score 5" reads better per
            # domain without the label said again.
            label = AD_HYGIENE_METRIC_LABELS[metric] + ": "
            parts.append(f"{name}: {text[len(label):] if text.startswith(label) else text}")
        explanations[metric] = "; ".join(parts) if parts else "No domain is recorded."

    metric_scores = dict(result["metric_scores"])
    unrecognised = {
        name: domain_result["unrecognised_level"]
        for name, domain_result in domain_results.items()
        if domain_result.get("unrecognised_level")
    }
    return OptionScore(
        metric_scores=metric_scores,
        not_assessed=[metric for metric, value in metric_scores.items() if value is None],
        aggregate=result["aggregate"],
        explanations=explanations,
        extra={
            "domains": domain_results,
            "unrecognised_levels": unrecognised,
            # The code and a digest of the thresholds, bands and weights in
            # effect, with a copy of them: enough to work this score out
            # again after an administrator has changed a threshold.
            "rule_version": settings_version(threshold_map),
            "settings": settings_snapshot(threshold_map),
            "unweighted_only": sorted(
                name for name, domain_result in domain_results.items() if domain_result.get("unweighted_only")
            ),
        },
    )


DEFINITIONS = (
    OptionDefinition(
        area="iam",
        option="ad",
        workbook_key="ad",
        label="AD account hygiene",
        metric_keys=tuple(AD_HYGIENE_METRIC_KEYS),
        metric_labels=dict(AD_HYGIENE_METRIC_LABELS),
        score=score,
        default_mode="advisory",
        version=VERSION,
        # Its risk words are kept per domain, in the answers the analyst gives.
        risk_words=False,
    ),
)
