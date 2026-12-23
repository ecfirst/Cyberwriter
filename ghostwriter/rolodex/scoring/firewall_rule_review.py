"""The firewall rule review (CA collection additions spec, Part B).

At Comprehensive the assessor reviews every rule of each in-scope firewall
and records the result in ``<client>_FW-Rule-Review.csv`` (runbook 9.2): one
row per rule. While a file is uploaded, the three counts the Firewall Rules
card has always typed come from it, with four more and a line per firewall;
without one they are what was typed, as before. What was typed is kept and
comes back when the file is removed.

Nothing here is scored or changes a rule: ``firewall_rules_inputs`` reads
the same three counts it always has. ``StatedReason`` and ``Notes`` are
prose and never reach a report or the client. The client is sent the rules
that are not Justified, as a list to act on, from the columns that are not
prose (``client_rows``, delivered by the supplemental export).
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Tuple

from ghostwriter.rolodex.option_uploads import upload_present, upload_rows
from ghostwriter.rolodex.scoring.common import SOURCE_FILE, norm, prefer_file
from ghostwriter.rolodex.scoring.types import CellRule, UploadSpec

OPTION_ID = "firewall.rules"
SOURCE_KEY = "rule_review_source"
WARNINGS_KEY = "rule_review_warnings"
FIREWALLS_KEY = "rule_review_firewalls"
TYPED_KEYS: Tuple[str, ...] = ("rules_total", "rules_no_reason", "rules_any_any")
# Counted from the file only: there was never a field to type them in.
FILE_ONLY_KEYS: Tuple[str, ...] = (
    "rules_any_any_untrusted",
    "rules_reason_mismatch",
    "rules_too_broad",
    "rules_disabled",
)

JUSTIFIED = "Justified"
NO_REASON = "No reason given"
REASON_MISMATCH = "Reason does not match the rule"
TOO_BROAD = "Broader than the reason needs"
DISABLED = "Disabled or unused"
ASSESSMENTS: Tuple[str, ...] = (JUSTIFIED, NO_REASON, REASON_MISMATCH, TOO_BROAD, DISABLED)
YES_NO: Tuple[str, ...] = ("Yes", "No")
ZONE_CHOICES: Tuple[str, ...] = ("Yes", "No", "Unknown")

NAME_MAX = 120
# Rows or firewalls named in one warning; the rest are counted.
WARNING_EXAMPLES = 5
# What the firewall parser files a finding under when it names no device.
_NO_DEVICE = "unknown device"

# The columns of the list the client is sent, and where each comes from.
CLIENT_COLUMNS: Tuple[Tuple[str, str], ...] = (
    ("Firewall", "Firewall"),
    ("Rule", "Rule"),
    ("Source", "Source"),
    ("Destination", "Destination"),
    ("Service", "Service"),
    ("Action", "Action"),
    ("Assessment", "Assessment"),
    ("Any to any", "AnyToAny"),
)

RULE_REVIEW = UploadSpec(
    key="rule_review",
    label="Firewall rule review",
    artifact_key="firewall_rule_review",
    required_headers=("Firewall", "Rule", "Assessment", "AnyToAny"),
    optional_headers=(
        "Enabled",
        "FromUntrustedZone",
        "Source",
        "Destination",
        "Service",
        "Action",
        "StatedReason",
        "Notes",
    ),
    file_hint="<client>_FW-Rule-Review.csv",
    comprehensive_only=True,
    help_text=(
        "One row per rule of every firewall in scope, completed by the assessor. While it is uploaded the "
        "rule counts come from it, and the typed values are kept."
    ),
    cell_rules={
        "Firewall": CellRule("text", required=True),
        "Rule": CellRule("text", required=True),
        "Assessment": CellRule("choice", ASSESSMENTS, required=True),
        "AnyToAny": CellRule("choice", YES_NO, required=True),
        "Enabled": CellRule("choice", YES_NO),
        "FromUntrustedZone": CellRule("choice", ZONE_CHOICES),
    },
    free_text_headers=("StatedReason", "Notes"),
    # The rows go to the client only as the list of rules to act on (``client_rows``).
    client_export=False,
)


def _clip(value: Any, limit: int = NAME_MAX) -> str:
    return " ".join(str(value or "").split())[:limit]


def _is(row: Mapping[str, Any], column: str, word: str) -> bool:
    return norm(row.get(column)) == norm(word)


def is_any_any(row: Mapping[str, Any]) -> bool:
    """An any-to-any rule that is in force: ``AnyToAny`` is Yes and the rule is not disabled."""

    return _is(row, "AnyToAny", "Yes") and not _is(row, "Enabled", "No")


def firewall_key(name: Any) -> str:
    """A firewall's name for matching: spaces evened out and case ignored."""

    return _clip(name).casefold()


def count_rows(rows: List[Mapping[str, Any]]) -> Dict[str, Any]:
    """The counts of the review, and one line per firewall in the order the file first names it."""

    any_any = [row for row in rows if is_any_any(row)]
    firewalls: Dict[str, Dict[str, Any]] = {}
    for row in rows:
        key = firewall_key(row.get("Firewall"))
        entry = firewalls.setdefault(
            key,
            {"name": _clip(row.get("Firewall")), "rules_total": 0, "rules_no_reason": 0, "rules_any_any": 0},
        )
        entry["rules_total"] += 1
        entry["rules_no_reason"] += 1 if _is(row, "Assessment", NO_REASON) else 0
        entry["rules_any_any"] += 1 if is_any_any(row) else 0
    return {
        "rules_total": len(rows),
        "rules_no_reason": sum(1 for row in rows if _is(row, "Assessment", NO_REASON)),
        "rules_any_any": len(any_any),
        "rules_any_any_untrusted": sum(1 for row in any_any if _is(row, "FromUntrustedZone", "Yes")),
        "rules_reason_mismatch": sum(1 for row in rows if _is(row, "Assessment", REASON_MISMATCH)),
        "rules_too_broad": sum(1 for row in rows if _is(row, "Assessment", TOO_BROAD)),
        "rules_disabled": sum(1 for row in rows if _is(row, "Assessment", DISABLED)),
        FIREWALLS_KEY: list(firewalls.values()),
    }


def audit_devices(artifacts: Mapping[str, Any]) -> List[str]:
    """The firewalls the audit upload names, by the findings filed under each.

    The firewall parser keeps a device only when a finding names it
    (``firewall_metrics.devices``), so a firewall the audit found nothing on
    is not here, nor is any rule count.
    """

    metrics = artifacts.get("firewall_metrics") if isinstance(artifacts, Mapping) else None
    devices = metrics.get("devices") if isinstance(metrics, Mapping) else None
    names: List[str] = []
    for entry in devices if isinstance(devices, list) else []:
        name = _clip(entry.get("device")) if isinstance(entry, Mapping) else ""
        if name and name.casefold() != _NO_DEVICE and name not in names:
            names.append(name)
    return names


def _named(items: List[str]) -> str:
    named = ", ".join(items[:WARNING_EXAMPLES])
    more = len(items) - WARNING_EXAMPLES
    return named + (f" and {more} more" if more > 0 else "")


def review_warnings(
    rows: List[Mapping[str, Any]], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> List[str]:
    """What the card asks the assessor to look at again (spec B.4). Nothing here refuses the file.

    Two of the spec's three checks need what the firewall parser does not
    keep: the audit's full list of firewalls (a firewall in the review that
    the audit does not name may simply have had no findings) and its rule
    count per firewall. Only a firewall with audit findings and no rows in
    the review is told, and only while the audit results are current.
    """

    warnings: List[str] = []
    evidence = context.get("firewall_evidence") if isinstance(context, Mapping) else None
    if isinstance(evidence, Mapping) and evidence.get("state") == "current":
        reviewed = {firewall_key(row.get("Firewall")) for row in rows}
        missing = [name for name in audit_devices(artifacts) if firewall_key(name) not in reviewed]
        if missing:
            warnings.append(
                f"The firewall audit holds findings for {len(missing)} "
                f"{'firewall' if len(missing) == 1 else 'firewalls'} with no rows in the rule review: "
                f"{_named(missing)}."
            )
    unexplained = [
        f"{_clip(row.get('Firewall'))} rule {_clip(row.get('Rule'))}"
        for row in rows
        if not _is(row, "Assessment", JUSTIFIED) and not str(row.get("Notes") or "").strip()
    ]
    if unexplained:
        warnings.append(
            f"{len(unexplained)} {'rule' if len(unexplained) == 1 else 'rules'} of the review "
            f"{'is' if len(unexplained) == 1 else 'are'} not Justified and "
            f"{'has' if len(unexplained) == 1 else 'have'} no note: {_named(unexplained)}."
        )
    return warnings


def review_allowed(context: Mapping[str, Any]) -> bool:
    """The review is Comprehensive only: a file kept from a Comprehensive is not read on an Express."""

    return not (RULE_REVIEW.comprehensive_only and context.get("is_express"))


def derive(area: Mapping[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]) -> Dict[str, Any]:
    """Return the rule counts, from the review file while there is one, and its warnings."""

    present = review_allowed(context) and upload_present(artifacts, RULE_REVIEW)
    rows = upload_rows(artifacts, RULE_REVIEW) if present else []
    counted = count_rows(rows) if present else None
    values = prefer_file(
        area, TYPED_KEYS, {key: counted[key] for key in TYPED_KEYS} if counted else None, SOURCE_KEY
    )
    for key in FILE_ONLY_KEYS:
        values[key] = counted[key] if counted else None
    values[FIREWALLS_KEY] = counted[FIREWALLS_KEY] if counted else []
    values[WARNINGS_KEY] = review_warnings(rows, artifacts, context) if present else []
    return values


def client_rows(artifacts: Mapping[str, Any]) -> List[Dict[str, str]]:
    """The rules that are not Justified, as the client is sent them: never ``StatedReason`` or ``Notes``."""

    if not upload_present(artifacts, RULE_REVIEW):
        return []
    found: List[Dict[str, str]] = []
    for row in upload_rows(artifacts, RULE_REVIEW):
        if _is(row, "Assessment", JUSTIFIED):
            continue
        entry = {header: str(row.get(column) or "") for header, column in CLIENT_COLUMNS}
        entry["Any to any"] = "Yes" if is_any_any(row) else "No"
        found.append(entry)
    return found


CARD_SECTIONS: List[Dict[str, Any]] = [
    {"type": "warnings", "title": "Rule review: to check", "path": WARNINGS_KEY, "comprehensive_only": True},
    {"type": "uploads", "title": "Rule review file", "keys": [RULE_REVIEW.key], "comprehensive_only": True},
    {
        "type": "metrics",
        "title": "Rule review, from the file",
        "comprehensive_only": True,
        "show_if": {"path": SOURCE_KEY, "equals": SOURCE_FILE},
        "items": [
            {"path": "rules_total", "label": "Rules reviewed"},
            {"path": "rules_no_reason", "label": "No stated business reason"},
            {"path": "rules_any_any", "label": "Any-to-any rules in force"},
            {"path": "rules_any_any_untrusted", "label": "Of those, from an untrusted zone"},
            {"path": "rules_reason_mismatch", "label": "Reason does not match the rule"},
            {"path": "rules_too_broad", "label": "Broader than the reason needs"},
            {"path": "rules_disabled", "label": "Disabled or unused"},
        ],
    },
    {
        "type": "table",
        "title": "Rule review by firewall",
        "path": FIREWALLS_KEY,
        "comprehensive_only": True,
        "show_if": {"path": SOURCE_KEY, "equals": SOURCE_FILE},
        "empty": "No rules in the file.",
        "columns": [
            {"key": "name", "label": "Firewall"},
            {"key": "rules_total", "label": "Rules"},
            {"key": "rules_no_reason", "label": "No reason"},
            {"key": "rules_any_any", "label": "Any to any"},
        ],
    },
]
