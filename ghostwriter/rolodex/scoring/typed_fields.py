"""Typed values added to cards that exist already (model spec 7.6 and rows of 5.8).

Data and cards only. Each definition adds a few keys to an area that keeps
its own card, upload and typed score; none of them is scored here.
"""

from __future__ import annotations

from typing import Any, Dict, Mapping, Optional, Tuple

from ghostwriter.rolodex.scoring import firewall_rule_review, validation_results
from ghostwriter.rolodex.scoring.common import SOURCE_FILE, as_int, norm
from ghostwriter.rolodex.scoring.context import option_flag
from ghostwriter.rolodex.scoring.types import OptionDefinition

OSINT_DEPTH_KEYS: Tuple[str, ...] = ("breach_accounts", "breach_with_password", "usernames_enumerated")
VALIDATED_COUNT_KEYS = validation_results.VALIDATED_COUNT_KEYS
VALIDATED_ROWS_KEY = validation_results.VALIDATED_ROWS_KEY
# One row per confirmed vulnerability, as model spec 5.8 words it. The Internal Nexpose
# card (``internal_scan``) keeps the same three fields.
VALIDATED_ROW_FIELDS: Tuple[str, ...] = ("host", "vulnerability", "how_confirmed")
SNMP_WRITE_RESULTS: Tuple[str, ...] = ("Confirmed", "Refused", "Not restored")
FIREWALL_RULE_KEYS = firewall_rule_review.TYPED_KEYS


def _typed(area: Mapping[str, Any], keys: Tuple[str, ...]) -> Dict[str, Any]:
    """Return the typed values as they are, so each key exists even before anything is typed."""

    return {key: area.get(key) for key in keys}


def derive_osint_depth(
    area: Dict[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> Dict[str, Any]:
    return _typed(area, OSINT_DEPTH_KEYS)


# The assessor's ``<client>_Validation.csv`` (CA collection additions spec, Part A).
EXTERNAL_VALIDATION = validation_results.validation_spec("validation_results", "external_validation")


def derive_validated(
    area: Dict[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> Dict[str, Any]:
    """The validation counts and confirmed rows: from the validation file while there is one, else as typed."""

    values, warnings = validation_results.derive(
        area, artifacts, context, EXTERNAL_VALIDATION, "external.nexpose"
    )
    values["warnings"] = warnings
    return values


def derive_snmp_write(
    area: Dict[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> Dict[str, Any]:
    """``write_tested`` follows the scope; ``write_result`` is what the assessor chose."""

    result = area.get("write_result")
    return {
        "write_tested": bool(option_flag(context, "internal.snmp", "write_tested")),
        "write_result": result if result in SNMP_WRITE_RESULTS else None,
    }


def derive_firewall_rules(
    area: Dict[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> Dict[str, Any]:
    """The rule counts: from the rule review file while there is one, else as typed (``firewall_rule_review``)."""

    return firewall_rule_review.derive(area, artifacts, context)


def _is_yes(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return norm(value) == "yes"


def _is_no(value: Any) -> bool:
    if isinstance(value, bool):
        return not value
    return norm(value) == "no"


def password_counts(policies: Any) -> Dict[str, Optional[int]]:
    """Count the domains with an administrator password cracked, and with LANMAN hashes.

    They are read from the per-domain values behind ``admin_cracked_string``
    and ``lanman_list_string``: each policy's ``admin_cracked`` (``confirm``
    and ``count``) and ``lanman_stored``. A count is ``None`` when no domain
    holds an answer for it.

    Only a "No" is a no. An answer that is neither yes nor no, and a "Yes"
    with no number of passwords beside it, is no answer: the domain is left
    out of the count and is not counted as clean.
    """

    admin: Dict[str, bool] = {}
    lanman: Dict[str, bool] = {}
    for policy in policies if isinstance(policies, list) else []:
        if not isinstance(policy, Mapping):
            continue
        domain = str(policy.get("domain_name") or policy.get("domain") or policy.get("name") or "").strip()
        domain = domain or "Unnamed Domain"

        raw_admin = policy.get("admin_cracked")
        if isinstance(raw_admin, Mapping):
            confirm, count = raw_admin.get("confirm"), raw_admin.get("count")
        else:
            confirm, count = policy.get("admin_cracked_confirm"), raw_admin
        if confirm not in (None, ""):
            # The later row of a domain is the one in force, an unreadable one included.
            admin.pop(domain, None)
            if _is_yes(confirm) and as_int(count) > 0:
                admin[domain] = True
            elif _is_no(confirm):
                admin[domain] = False

        stored = policy.get("lanman_stored")
        if stored not in (None, ""):
            lanman.pop(domain, None)
            if _is_yes(stored) or _is_no(stored):
                lanman[domain] = _is_yes(stored)

    return {
        "admin_cracked_count": sum(1 for cracked in admin.values() if cracked) if admin else None,
        "lanman_count": sum(1 for stored in lanman.values() if stored) if lanman else None,
    }


def derive_password_counts(
    area: Dict[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> Dict[str, Any]:
    values = dict(password_counts(area.get("policies")))
    if context.get("is_ca_model"):
        # Whether hash cracking is in scope, for the card and the report to
        # read beside the counts: without it no hashes were extracted or tested.
        values["hashes_cracked"] = bool(option_flag(context, "iam.password", "hashes_cracked"))
        if not values["hashes_cracked"]:
            # Answers kept from an earlier scope are not results of this
            # assessment. Blank, not zero: nothing was tested.
            values["admin_cracked_count"] = None
            values["lanman_count"] = None
    return values


OSINT_CARD: Dict[str, Any] = {
    "sections": [
        {
            "type": "fields",
            "title": "Depth pass",
            "flag": "depth_pass",
            "help": "From the breach data and username enumeration of the depth pass. Counts only.",
            "fields": [
                {"path": "breach_accounts", "label": "Accounts found in breach data", "type": "number"},
                {
                    "path": "breach_with_password",
                    "label": "Of those, with a password or hash",
                    "type": "number",
                },
                {"path": "usernames_enumerated", "label": "Usernames enumerated", "type": "number"},
            ],
        },
    ],
}

VALIDATED_CARD: Dict[str, Any] = {
    "sections": [
        {"type": "warnings", "title": "Warnings", "path": "warnings", "flag": "validation"},
        *validation_results.card_sections("Confirmed exploitable", site_column=False),
    ],
}

SNMP_CARD: Dict[str, Any] = {
    "sections": [
        {
            "type": "fields",
            "title": "Write access test",
            "flag": "write_tested",
            "fields": [
                {
                    "path": "write_result",
                    "label": "Result of the write test",
                    "type": "select",
                    "choices": list(SNMP_WRITE_RESULTS),
                    "help": "Confirmed: a value was changed and restored. Refused: the device did not accept "
                    "the change. Not restored: a value was changed and could not be put back.",
                },
            ],
        },
    ],
}

PASSWORD_CARD: Dict[str, Any] = {
    "sections": [
        {
            "type": "metrics",
            "title": "Across the domains",
            "items": [
                {"path": "admin_cracked_count", "label": "Domains with an administrator password cracked"},
                {"path": "lanman_count", "label": "Domains with LANMAN hashes"},
            ],
        },
    ],
}

FIREWALL_RULES_CARD: Dict[str, Any] = {
    "sections": [
        *firewall_rule_review.CARD_SECTIONS,
        {
            "type": "fields",
            "title": "Rule review",
            "comprehensive_only": True,
            "show_if": {"path": firewall_rule_review.SOURCE_KEY, "not_equals": SOURCE_FILE},
            "fields": [
                {"path": "rules_total", "label": "Rules reviewed", "type": "number"},
                {"path": "rules_no_reason", "label": "Rules with no stated business reason", "type": "number"},
                {"path": "rules_any_any", "label": "Any-to-any rules", "type": "number"},
            ],
        },
    ],
}

EXTERNAL_OSINT = OptionDefinition(
    area="external",
    option="osint",
    workbook_key="osint",
    label="OSINT depth pass",
    card=OSINT_CARD,
    derive=derive_osint_depth,
)

EXTERNAL_NEXPOSE = OptionDefinition(
    area="external",
    option="nexpose",
    workbook_key="external_nexpose",
    label="External vulnerabilities: validation",
    uploads=(EXTERNAL_VALIDATION,),
    card=VALIDATED_CARD,
    derive=derive_validated,
)

INTERNAL_SNMP = OptionDefinition(
    area="internal",
    option="snmp",
    workbook_key="snmp",
    label="SNMP write access test",
    card=SNMP_CARD,
    derive=derive_snmp_write,
)

IAM_PASSWORD = OptionDefinition(
    area="iam",
    option="password",
    workbook_key="password",
    label="Password counts",
    card=PASSWORD_CARD,
    derive=derive_password_counts,
)

FIREWALL_RULES = OptionDefinition(
    area="firewall",
    option="rules",
    workbook_key="firewall",
    label="Firewall rule review",
    uploads=(firewall_rule_review.RULE_REVIEW,),
    card=FIREWALL_RULES_CARD,
    derive=derive_firewall_rules,
)

DEFINITIONS: Tuple[OptionDefinition, ...] = (
    EXTERNAL_OSINT,
    EXTERNAL_NEXPOSE,
    INTERNAL_SNMP,
    IAM_PASSWORD,
    FIREWALL_RULES,
)
