"""Scoring of Active Directory account hygiene, per domain (CA model spec, section 9.1).

Ten metrics, each read from the fields already in
``workbook_data["ad"]["domains"]`` and scored from its own bands. The bands
and weights live in ``ADThresholdMapping`` and are the same thresholds CAP
generation reads, so the score and the action plan cannot disagree.

Per domain: score each metric; leave out a metric whose inputs are missing
(it never scores 1); combine with the weighted power mean the areas use,
exponent 3; never more than one point below the higher of Enterprise Admins
and Domain Admins; round to one decimal. The option's score is the highest
domain's.
"""

from __future__ import annotations

import re
from decimal import Decimal
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from ghostwriter.rolodex.ad_thresholds import (
    AD_THRESHOLD_DEFAULTS,
    FUNCTIONAL_LEVELS,
    INACTIVE_DAYS_ALLOWED,
    INACTIVE_DAYS_DEFAULT,
    check_bands,
)

VERSION = "code-1"
HYGIENE_EXPONENT = 3

# metric (the workbook field, or the name used for it), threshold key, label
AD_HYGIENE_METRICS: Tuple[Tuple[str, str, str], ...] = (
    ("ent_admins", "ent_admin_absolute", "Enterprise Admins"),
    ("domain_admins", "domain_admin_absolute", "Domain Admins"),
    ("generic_logins", "generic_logins_pct", "Systems with generic accounts logged in"),
    ("generic_accounts", "generic_accounts_pct", "Generic accounts"),
    ("exp_passwords", "exp_passwords_pct", "Expired passwords"),
    ("passwords_never_exp", "passwords_never_exp_pct", "Passwords that never expire"),
    ("old_passwords", "old_passwords_pct", "Old passwords"),
    ("inactive_accounts", "inactive_accounts_pct", "Potentially inactive accounts"),
    ("functionality_level", "functional_level_min", "Domain functional level"),
    ("disabled_accounts", "min_enabled_ratio", "Disabled accounts"),
)
AD_HYGIENE_METRIC_KEYS: List[str] = [metric for metric, _key, _label in AD_HYGIENE_METRICS]
AD_HYGIENE_METRIC_LABELS: Dict[str, str] = {metric: label for metric, _key, label in AD_HYGIENE_METRICS}
AD_HYGIENE_THRESHOLD_KEYS: Dict[str, str] = {metric: key for metric, key, _label in AD_HYGIENE_METRICS}
# The two whose score sets the floor.
PRIVILEGE_METRICS = ("ent_admins", "domain_admins")

AD_HYGIENE_SCORE_OVERRIDE_FIELDS: List[str] = [f"{metric}_score_override" for metric in AD_HYGIENE_METRIC_KEYS]

# The name each metric's risk word is kept under in
# ``data_responses["ad"]["entries"]`` (``AD_DOMAIN_METRICS``, plus the
# functional level).
AD_RISK_WORD_FIELDS: Dict[str, str] = {
    "ent_admins": "enterprise_admins",
    "domain_admins": "domain_admins",
    "generic_logins": "generic_logins",
    "generic_accounts": "generic_accounts",
    "exp_passwords": "expired_passwords",
    "passwords_never_exp": "passwords_never_expire",
    "old_passwords": "old_passwords",
    "inactive_accounts": "inactive_accounts",
    "functionality_level": "functionality_level",
    "disabled_accounts": "disabled_accounts",
}

_LEVEL_NAMES = {name.lower().replace(" ", ""): level for level, name in FUNCTIONAL_LEVELS}
_LEVEL_TEXT = re.compile(r"(?<!\d)(2000|2003|2008|2012|2016|2025)(?!\d)\s*(r2)?", re.IGNORECASE)


def parse_functional_level(text: Any) -> Optional[float]:
    """Return the functional level ``text`` names, as a number that sorts, or ``None``.

    Reads the level as the directory reports it (``Windows2016Domain``,
    ``Windows2008R2Domain``) and as it is written out ("Windows Server 2012
    R2"). Text that names no level, or more than one, is not recognised:
    the metric is then left out and the analyst is told.
    """

    value = str(text or "").strip()
    if not value:
        return None
    found = {
        (match.group(1) + ("r2" if match.group(2) else "")).lower() for match in _LEVEL_TEXT.finditer(value)
    }
    if len(found) != 1:
        return None
    return _LEVEL_NAMES.get(found.pop())


def functional_level_name(level: Optional[float]) -> str:
    for number, name in FUNCTIONAL_LEVELS:
        if level is not None and abs(number - float(level)) < 1e-9:
            return name
    return ""


def _count(value: Any) -> Optional[int]:
    """Return a stored count, or ``None`` when nothing usable is stored."""

    if isinstance(value, bool) or value in (None, ""):
        return None
    if isinstance(value, (int, float)):
        return int(value) if value >= 0 else None
    try:
        number = int(float(str(value).strip()))
    except (TypeError, ValueError):
        return None
    return number if number >= 0 else None


def threshold_entry(threshold_map: Optional[Mapping[str, Any]], key: str) -> Dict[str, Any]:
    """Return one threshold with every part filled: what is stored, over the default.

    A threshold with no weight or no usable bands stored takes the default
    for that part, so a metric is never dropped from a domain's score for
    want of a row or a column.
    """

    default = dict(AD_THRESHOLD_DEFAULTS.get(key) or {})
    stored = threshold_map.get(key) if isinstance(threshold_map, Mapping) else None
    entry = dict(default)
    if isinstance(stored, Mapping):
        for name in ("label", "issue", "threshold_type"):
            if stored.get(name):
                entry[name] = stored[name]
        try:
            entry["value"] = float(stored.get("value"))
        except (TypeError, ValueError):
            pass
        try:
            weight = float(stored.get("weight"))
            if weight >= 0:
                entry["weight"] = weight
        except (TypeError, ValueError):
            pass
        bands = stored.get("bands")
        if bands and not check_bands(entry.get("threshold_type"), entry.get("value"), bands):
            entry["bands"] = [list(pair) for pair in bands]
    return entry


def metric_value(metric: str, domain_entry: Mapping[str, Any], threshold_type: str) -> Tuple[Optional[float], str]:
    """Return the number a metric's bands are read against, and how to say it.

    ``(None, reason)`` when the inputs are missing.
    """

    if metric == "functionality_level":
        text = str(domain_entry.get("functionality_level") or "").strip()
        if not text:
            return None, "No functional level is recorded."
        level = parse_functional_level(text)
        if level is None:
            return None, f'The functional level "{text[:60]}" was not recognised.'
        return level, functional_level_name(level)

    enabled = _count(domain_entry.get("enabled_accounts"))
    total = _count(domain_entry.get("total_accounts"))
    if metric == "disabled_accounts":
        if enabled is None or not total:
            return None, "Total and enabled accounts are not both recorded."
        disabled = max(total - enabled, 0)
        return disabled / float(total), f"{disabled} of {total} accounts ({_percent(disabled / float(total))})"

    count = _count(domain_entry.get(metric))
    if count is None:
        return None, "No count is recorded."
    if threshold_type == "percent_of_enabled":
        if not enabled:
            return None, "Enabled accounts are not recorded."
        return count / float(enabled), f"{count} of {enabled} enabled accounts ({_percent(count / float(enabled))})"
    return float(count), str(count)


def _percent(share: float) -> str:
    text = f"{share * 100:.1f}".rstrip("0").rstrip(".")
    return f"{text}%"


def score_metric(
    value: Optional[float], bands: Sequence[Sequence[Any]], threshold_type: str = "absolute"
) -> Optional[int]:
    """Return the score of ``value`` from ``bands``; ``None`` when there is no value."""

    if value is None:
        return None
    for limit, score in bands:
        if limit is None:
            return int(score)
        if threshold_type == "level":
            if value >= float(limit) - 1e-9:
                return int(score)
        elif value <= float(limit) + 1e-9:
            return int(score)
    return None


def _band_text(value: float, bands: Sequence[Sequence[Any]], threshold_type: str) -> str:
    """Say which band ``value`` fell in, such as "band 10 to 19"."""

    def shown(limit: float) -> str:
        if threshold_type in ("percent_of_enabled", "min_ratio"):
            return _percent(limit)
        if threshold_type == "level":
            return functional_level_name(limit) or f"{limit:g}"
        return f"{limit:g}"

    previous: Optional[float] = None
    for limit, _score in bands:
        reached = limit is None or (
            value >= float(limit) - 1e-9 if threshold_type == "level" else value <= float(limit) + 1e-9
        )
        if reached:
            if threshold_type == "level":
                if limit is None:
                    return f"band below {shown(previous)}" if previous is not None else "band"
                return f"band {shown(float(limit))} or later" if previous is None else f"band {shown(float(limit))}"
            if limit is None:
                return f"band above {shown(previous)}" if previous is not None else "band"
            if previous is None:
                return f"band up to {shown(float(limit))}"
            if threshold_type == "absolute":
                low = int(previous) + 1
                return f"band {low}" if low == int(limit) else f"band {low} to {int(limit)}"
            return f"band above {shown(previous)}, up to {shown(float(limit))}"
        previous = float(limit)
    return "band"


def _override(domain_entry: Mapping[str, Any], metric: str) -> Optional[int]:
    value = domain_entry.get(f"{metric}_score_override")
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)) and 1 <= value <= 6 and int(value) == value:
        return int(value)
    return None


def inactive_days(domain_entry: Optional[Mapping[str, Any]]) -> int:
    """Return how many days without a logon the domain's inactive counts were collected under.

    What the upload recorded, if it did. Otherwise 30 for a domain whose
    stored counts carry the 30-day bucket (a log from before the change to
    45), and 45 for anything else, counts typed by hand included.
    """

    if not isinstance(domain_entry, Mapping):
        return INACTIVE_DAYS_DEFAULT
    stored = domain_entry.get("inactive_days")
    if not isinstance(stored, bool) and stored in INACTIVE_DAYS_ALLOWED:
        return int(stored)
    counts = domain_entry.get("inactive_account_counts")
    if isinstance(counts, Mapping):
        if _count(counts.get("45_days")) is not None:
            return 45
        if _count(counts.get("30_days")) is not None:
            return 30
    return INACTIVE_DAYS_DEFAULT


def project_inactive_days(domains: Any) -> int:
    """Return the one number a report prints: the domains' common value, or 45 if they differ."""

    values = {inactive_days(entry) for entry in (domains or []) if isinstance(entry, Mapping)}
    return values.pop() if len(values) == 1 else INACTIVE_DAYS_DEFAULT


def score_ad_hygiene_domain(
    domain_entry: Mapping[str, Any], threshold_map: Optional[Mapping[str, Any]] = None
) -> Dict[str, Any]:
    """Score one domain's ten metrics and combine them.

    Returns ``metric_scores`` (``None`` for a metric left out),
    ``explanations``, ``not_assessed``, ``overridden``, ``unrecognised_level``
    (the text, when the functional level could not be read), ``floor`` (the
    floor, when it raised the score) and ``aggregate``.
    """

    from ghostwriter.rolodex.workbook_entry import weighted_power_mean

    metric_scores: Dict[str, Optional[int]] = {}
    explanations: Dict[str, str] = {}
    weights: Dict[str, float] = {}
    overridden: List[str] = []
    unrecognised_level = ""
    for metric, key, label in AD_HYGIENE_METRICS:
        threshold = threshold_entry(threshold_map, key)
        weights[metric] = float(threshold.get("weight") or 0)
        override = _override(domain_entry, metric)
        if override is not None:
            metric_scores[metric] = override
            explanations[metric] = f"{label}: set to {override} by the assessor."
            overridden.append(metric)
            continue
        threshold_type = str(threshold.get("threshold_type") or "absolute")
        value, shown = metric_value(metric, domain_entry, threshold_type)
        if value is None:
            metric_scores[metric] = None
            explanations[metric] = f"{label}: not scored. {shown}"
            if metric == "functionality_level" and str(domain_entry.get("functionality_level") or "").strip():
                unrecognised_level = str(domain_entry.get("functionality_level")).strip()[:120]
            continue
        bands = threshold.get("bands") or []
        score = score_metric(value, bands, threshold_type)
        metric_scores[metric] = score
        explanations[metric] = (
            f"{label}: {shown}, {_band_text(value, bands, threshold_type)}, score {score}"
            if score is not None
            else f"{label}: {shown}, not scored."
        )

    scored = {metric: Decimal(score) for metric, score in metric_scores.items() if score is not None}
    aggregate: Optional[float] = None
    floor: Optional[float] = None
    if scored:
        # Every scored metric carries a weight: one whose weight is 0 or
        # missing would be left out of the mean without a word.
        mean_weights = {metric: weights.get(metric) or 0 for metric in scored}
        mean = weighted_power_mean(scored, mean_weights, HYGIENE_EXPONENT)
        aggregate = float(mean) if mean is not None else None
        privilege = [metric_scores[metric] for metric in PRIVILEGE_METRICS if metric_scores.get(metric) is not None]
        if privilege and aggregate is not None:
            lowest = float(max(privilege)) - 1.0
            if aggregate < lowest:
                aggregate = lowest
                floor = lowest
        if aggregate is not None:
            aggregate = round(aggregate, 1)
    return {
        "metric_scores": metric_scores,
        "explanations": explanations,
        "not_assessed": [metric for metric, score in metric_scores.items() if score is None],
        "overridden": overridden,
        "unrecognised_level": unrecognised_level,
        "floor": floor,
        "aggregate": aggregate,
    }


def score_ad_hygiene(domains: Any, threshold_map: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """Score every domain. The option's score is the highest domain's.

    ``metric_scores`` at the top is the worst score of each metric across
    the domains, for a summary line; ``domains`` holds each domain's own.
    """

    results: Dict[str, Any] = {}
    for entry in domains if isinstance(domains, list) else []:
        if not isinstance(entry, Mapping):
            continue
        name = str(entry.get("domain") or entry.get("name") or "").strip()
        if not name:
            continue
        results[name] = score_ad_hygiene_domain(entry, threshold_map)
    rollup: Dict[str, Optional[int]] = {}
    for metric in AD_HYGIENE_METRIC_KEYS:
        scored = [
            result["metric_scores"][metric]
            for result in results.values()
            if result["metric_scores"][metric] is not None
        ]
        rollup[metric] = max(scored) if scored else None
    aggregates = [result["aggregate"] for result in results.values() if result["aggregate"] is not None]
    return {
        "domains": results,
        "metric_scores": rollup,
        "aggregate": max(aggregates) if aggregates else None,
    }


# ---------------------------------------------------------------------------
# The per-metric risk words
# ---------------------------------------------------------------------------

RISK_WORDS = ("high", "medium", "low")
# Kept on an answer entry: the words this module filled in, by field. A word
# that still equals what was filled in follows the score; any other word is
# the analyst's and is never replaced.
COMPUTED_WORDS_KEY = "computed_words"


def risk_word(score: Any, risk_score_map: Mapping[str, Any]) -> Optional[str]:
    """Return ``high``, ``medium`` or ``low`` for a metric score, from the risk score ranges.

    The first word of the range's label: a score in "Medium-->High" is
    medium, as the analyst would have chosen from the three words.
    """

    from ghostwriter.rolodex.workbook_entry import _as_decimal, _score_to_risk

    label = _score_to_risk(_as_decimal(score), risk_score_map)
    word = str(label or "").split("-->")[0].strip().lower()
    return word if word in RISK_WORDS else None


def prefill_risk_words(
    ad_section: Any, domain_results: Mapping[str, Any], risk_score_map: Mapping[str, Any]
) -> Dict[str, Any]:
    """Return the AD answers with each empty risk word filled from its metric's score.

    Used only while the hygiene score is the option's score (pre-fill), so
    that the words and the numbers cannot disagree. A word the analyst
    chose is never replaced; a word filled in earlier follows the score.
    """

    section: Dict[str, Any] = dict(ad_section) if isinstance(ad_section, Mapping) else {}
    if isinstance(ad_section, list):
        section["entries"] = list(ad_section)
    entries = [dict(entry) if isinstance(entry, Mapping) else entry for entry in section.get("entries") or []]
    for name, result in (domain_results or {}).items():
        scores = result.get("metric_scores") if isinstance(result, Mapping) else None
        if not isinstance(scores, Mapping):
            continue
        entry = next(
            (
                candidate
                for candidate in entries
                if isinstance(candidate, dict)
                and str(candidate.get("domain") or "").strip().lower() == str(name).strip().lower()
            ),
            None,
        )
        if entry is None:
            entry = {"domain": name}
            entries.append(entry)
        computed = dict(entry.get(COMPUTED_WORDS_KEY)) if isinstance(entry.get(COMPUTED_WORDS_KEY), Mapping) else {}
        for metric, field in AD_RISK_WORD_FIELDS.items():
            word = risk_word(scores.get(metric), risk_score_map) if scores.get(metric) is not None else None
            current = str(entry.get(field) or "").strip().lower()
            filled_before = field in computed and current == computed[field]
            if current and not filled_before:
                computed.pop(field, None)
                continue
            if word:
                entry[field] = word
                computed[field] = word
            elif filled_before:
                entry.pop(field, None)
                computed.pop(field, None)
        if computed:
            entry[COMPUTED_WORDS_KEY] = computed
        else:
            entry.pop(COMPUTED_WORDS_KEY, None)
    if entries:
        section["entries"] = entries
    return section
