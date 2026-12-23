"""Rubric-based 1-6 risk scoring for the AD Attack Paths (AAP) workbook metrics.

Implements the per-check scoring rules from the "AD Attack-Path Risk Scoring
Rubric" reference document. Each function scores one metric from the raw CSV
rows uploaded for that metric (see ``ATTACK_PATHS_CSV_HEADER_MAP`` in
``ghostwriter/rolodex/views.py`` for the canonical column labels), for a
single domain at a time — mirroring how AD's own risk questionnaire rates
each domain independently rather than combining them. Where the rubric's top
tier requires data this tool doesn't have (e.g. a curated "tier-0 asset"
list, or whether a recovered password still authenticates somewhere),
scoring is capped at the highest tier computable from the CSV's own columns
rather than guessed.

An assessor can override any per-domain, per-metric score directly (see
``score_attack_paths_domain``); the override wins over the auto-computed
value whenever present. The project-wide summary (``score_attack_paths``)
rolls per-domain scores up by taking the worst (maximum) value across
domains, both per metric and for the overall aggregate — consistent with the
rubric's own philosophy that an attacker only needs the single easiest path.

Twenty-four metrics are scored: the twelve of the rubric, six from the
IAM_Audit ACL / identity checks, two from the virtualization and backup
checks and four from the deferred Active Directory checks
(``Docs/AD_Deferred_Checks_Spec.md``). The later twelve read inventory
files, so each has its own count rule
(``ATTACK_PATHS_COUNT_FUNCTIONS``) and an "unknown" count (``unknown_count``)
of the rows that could not be read in full. One of the later twelve whose
file holds rows but no row that could be read is not assessed (``None``): it
never scores 1 on rows that say nothing. ``ATTACK_PATHS_CONTEXT_KEYS`` names
the files that are stored for context and never scored.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence

from ghostwriter.rolodex.numbers import safe_int
from ghostwriter.rolodex.scoring.types import CellRule

_ESC_PATTERN = re.compile(r"ESC\s*(\d+)", re.IGNORECASE)

_HIGH_ESC_CLASSES = {"1", "3", "4", "8", "15"}
_MEDIUM_ESC_CLASSES = {"2"}
_LOW_ESC_CLASSES = {"9", "13"}
_CA_CONFIG_ESC_CLASSES = {"5", "6", "7", "8"}
_CA_CONFIG_HARDENING_ESC_CLASSES = {"10", "11"}


def _text(row: Mapping[str, Any], field: str) -> str:
    """Return a row field as a stripped string, tolerant of missing/None values."""

    value = row.get(field) if isinstance(row, Mapping) else None
    return (value or "").strip()


def _is_yes(row: Mapping[str, Any], field: str) -> bool:
    return _text(row, field).lower() == "yes"


def _safe_number(value: Any) -> Optional[float]:
    if value in (None, ""):
        return None
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        return None


def _parse_esc_classes(text: str) -> set:
    return {match.group(1) for match in _ESC_PATTERN.finditer(text or "")}


def score_kerberoastable(rows: Sequence[Mapping[str, Any]]) -> int:
    """Shared logic for both ``kerberoastable`` and ``asrep_roastable``."""

    if not rows:
        return 1

    privileged_rows = [row for row in rows if _is_yes(row, "Privileged")]
    if privileged_rows:
        for row in privileged_rows:
            days = _safe_number(row.get("Days Since Pwd Set"))
            if days is not None and days > 365:
                return 6
        return 5

    non_privileged_count = len(rows)
    if non_privileged_count <= 3:
        return 2
    if non_privileged_count <= 10:
        return 3
    return 4


# AS-REP Roastable uses the exact same columns and tiers as Kerberoastable.
score_asrep_roastable = score_kerberoastable


def score_unconstrained_delegation(rows: Sequence[Mapping[str, Any]]) -> int:
    if not rows:
        return 1

    user_rows = [row for row in rows if _text(row, "Type").lower() == "user"]
    if len(user_rows) >= 2:
        return 6
    if len(user_rows) >= 1:
        return 5
    # Any other rows (Computer, or an unrecognized/blank Type) land on the
    # lower defined tier rather than being escalated on ambiguous data.
    return 4


def score_constrained_delegation(rows: Sequence[Mapping[str, Any]]) -> int:
    if not rows:
        return 1

    t2a4d_rows = [row for row in rows if _is_yes(row, "ProtocolTransition")]
    t2a4d_count = len(t2a4d_rows)
    standard_count = len(rows) - t2a4d_count

    if t2a4d_count >= 10:
        return 6
    if t2a4d_count >= 3:
        return 5
    if t2a4d_count >= 1 or standard_count >= 21:
        return 4
    if standard_count >= 6:
        return 3
    if standard_count >= 1:
        return 2
    return 1


def score_rbcd(rows: Sequence[Mapping[str, Any]]) -> int:
    if not rows:
        return 1

    count = len(rows)
    has_undecodable = any(
        "unable to decode" in _text(row, "AllowedPrincipal").lower() for row in rows
    )
    # Tier 6 ("target is a DC or tier-0 asset") needs a curated asset list
    # this tool doesn't have, so scoring is capped at 4.
    if count >= 11 or has_undecodable:
        return 4
    if count >= 3:
        return 3
    return 2


def score_shadow_credentials(rows: Sequence[Mapping[str, Any]]) -> int:
    if not rows:
        return 1

    # Tiers 4 ("> 5% of enabled accounts") and 6 ("any on a privileged
    # account") need data this CSV doesn't carry, so scoring is capped at 3.
    if len(rows) <= 3:
        return 2
    return 3


def score_privileged_not_protected(
    rows: Sequence[Mapping[str, Any]], total_privileged: int
) -> int:
    not_protected_count = len(rows)
    if not_protected_count == 0:
        return 1

    if total_privileged and not_protected_count >= total_privileged and total_privileged >= 5:
        return 6

    if total_privileged and total_privileged > 0:
        coverage = 1 - (not_protected_count / total_privileged)
        if coverage >= 0.75:
            return 2
        if coverage >= 0.50:
            return 3
        if coverage >= 0.25:
            return 4
        return 5

    # AD's domain_admins/ent_admins counts weren't available to compute a
    # real percentage; approximate off the raw not-protected count instead.
    if not_protected_count <= 2:
        return 3
    if not_protected_count <= 4:
        return 4
    return 5


_LAPS_SCHEMA_ABSENT_TEXT = "laps schema not found in ad"


def count_laps_not_covered(rows: Sequence[Mapping[str, Any]]) -> int:
    """Count rows where neither LegacyLAPS nor WindowsLAPS is 'Yes' (LAPS not deployed)."""

    return sum(
        1 for row in rows if not (_is_yes(row, "LegacyLAPS") or _is_yes(row, "WindowsLAPS"))
    )


def score_laps_coverage(rows: Sequence[Mapping[str, Any]]) -> int:
    if len(rows) == 1 and _text(rows[0], "Expiration").lower() == _LAPS_SCHEMA_ABSENT_TEXT:
        return 6

    if not rows:
        return 1

    not_covered_ratio = count_laps_not_covered(rows) / len(rows)

    if not_covered_ratio <= 0.10:
        return 1
    if not_covered_ratio <= 0.25:
        return 2
    if not_covered_ratio <= 0.50:
        return 3
    if not_covered_ratio <= 0.75:
        return 4
    return 5


def score_gpp_passwords(rows: Sequence[Mapping[str, Any]]) -> int:
    if not rows:
        return 1
    # Tier 6 ("decrypted password still authenticates somewhere") needs
    # cross-referencing live/active accounts, which this tool doesn't do.
    return 5


def score_ldap_bind_test(rows: Sequence[Mapping[str, Any]]) -> int:
    if not rows:
        return 1

    total = len(rows)
    anonymous_yes = [row for row in rows if _is_yes(row, "AnonymousBind")]
    if anonymous_yes:
        return 6 if len(anonymous_yes) == total else 5

    unsigned_yes = [row for row in rows if _is_yes(row, "UnsignedBind")]
    if unsigned_yes:
        return 4 if len(unsigned_yes) == total else 3

    return 1


def score_adcs_vulnerable_templates(rows: Sequence[Mapping[str, Any]]) -> int:
    if not rows:
        return 1

    per_row_classes = [_parse_esc_classes(_text(row, "ESCFindings")) for row in rows]
    all_classes: set = set()
    for classes in per_row_classes:
        all_classes |= classes
    templates_with_findings = sum(1 for classes in per_row_classes if classes)

    if all_classes & _HIGH_ESC_CLASSES:
        return 6
    if templates_with_findings >= 2 or len(all_classes) >= 2:
        return 6
    if all_classes & _MEDIUM_ESC_CLASSES:
        return 5
    if all_classes & _LOW_ESC_CLASSES:
        return 4
    return 1


def score_adcs_ca_config(rows: Sequence[Mapping[str, Any]]) -> int:
    if not rows:
        return 1

    per_row_classes = [_parse_esc_classes(_text(row, "Findings")) for row in rows]

    # ESC5 write access to NTAuthCertificates lets an attacker publish a
    # rogue CA whose issued certs are trusted for domain authentication -- a
    # domain-compromise primitive on its own, so it scores 6 even alone.
    ntauth_esc5_hit = any(
        "5" in classes and "ntauthcertificates" in _text(row, "Detail").lower()
        for row, classes in zip(rows, per_row_classes)
    )
    if ntauth_esc5_hit:
        return 6

    tier5_classes: set = set()
    tier5_row_count = 0
    for classes in per_row_classes:
        matched = classes & _CA_CONFIG_ESC_CLASSES
        if matched:
            tier5_row_count += 1
            tier5_classes |= matched

    if tier5_row_count >= 2 or len(tier5_classes) >= 2:
        return 6

    # ESC10 is per-DC and doesn't replicate on its own, but a finding
    # present on every DC/CA row indicates a domain-wide policy gap rather
    # than a stray misconfiguration -- escalate it, absent any ESC5/6/7/8.
    esc10_row_count = sum(1 for classes in per_row_classes if "10" in classes)
    if esc10_row_count and esc10_row_count == len(rows) and not tier5_classes:
        return 6

    if tier5_row_count >= 1:
        return 5

    if any(classes & _CA_CONFIG_HARDENING_ESC_CLASSES for classes in per_row_classes):
        return 4

    return 1


# ---------------------------------------------------------------------------
# The IAM_Audit ACL / identity metrics and the virtualization and backup
# metrics (IAM_Audit_ACL_Identity_Scoring_Spec.md Part A and
# Virt_Backup_Layers1-2_Scoring_Spec.md section 4).
#
# Most of these files are inventories, not finding lists: a row is a finding
# only when the rule for its metric says so, and a row the script could not
# read ("Unknown") never scores and is never counted. Each metric therefore
# has its own ``count_<metric>`` beside its scorer, the way ``laps_coverage``
# does, and ``unknown_count`` gives the ``{metric}_unknown`` figure.
#
# Values the scripts write are compared trimmed and ignoring case. Three
# rules hold for every one of these metrics:
#
# * A row whose deciding cell is blank, or holds a word the spec does not
#   list, is read the way an ``Unknown`` row is: it is not a finding and it is
#   not a clean result. It is counted in ``{metric}_unknown``.
# * A row that is a finding but leaves out what sets its tier (an age that is
#   not a number, a trust with no direction) counts as a finding on the lowest
#   tier the metric defines for it, never higher, and is counted in
#   ``{metric}_unknown`` as well, so the gap is shown.
# * A score of 1 needs a row that says so. A file that holds rows, none of
#   them a finding and none of them a readable "no finding", is not assessed:
#   the scorer returns ``None``. An empty file still scores 1, as the specs'
#   tables say ("no rows").
# ---------------------------------------------------------------------------


def _cell(row: Any, field: str) -> str:
    """Return a row field as trimmed text; a missing field, ``None`` or a non-row gives ``""``."""

    value = row.get(field) if isinstance(row, Mapping) else None
    return "" if value is None else str(value).strip()


def _lower(row: Any, field: str) -> str:
    return _cell(row, field).lower()


def _yes(row: Any, field: str) -> bool:
    return _lower(row, field) == "yes"


_YES_NO = {"yes", "no"}
# ``Finding`` in the inventory files: what was read, and of that what is not a finding.
_FINDING_ANSWERS = {"yes", "no", "info"}
_FINDING_CLEAR = {"no", "info"}


def _split_tokens(value: str) -> List[str]:
    """Split a ``; `` joined cell into its trimmed, lower-cased parts."""

    return [part.strip().lower() for part in (value or "").split(";") if part.strip()]


def _number(value: str) -> Optional[float]:
    """Return the number a cell holds, or ``None`` for text such as ``N/A`` or ``Not set``."""

    return _safe_number((value or "").replace(",", ""))


# -- The domain filter ------------------------------------------------------

_DN_DC_PATTERN = re.compile(r"(?:^|,)\s*DC\s*=\s*([^,]+)", re.IGNORECASE)


def dn_to_dns(dn: Any) -> str:
    """Turn a domain distinguished name into a lower-cased DNS name.

    ``DC=corp,DC=example`` gives ``corp.example``. Text with no ``DC=`` part
    (a host name, a blank) is not a distinguished name and gives ``""``.
    """

    parts = [match.group(1).strip() for match in _DN_DC_PATTERN.finditer(str(dn or ""))]
    return ".".join(part for part in parts if part).lower()


def filter_rows_for_domain(
    rows: Optional[Sequence[Mapping[str, Any]]], domain: Any, column: str = "Domain"
) -> List[Mapping[str, Any]]:
    """Keep the rows that belong to ``domain``.

    A row is kept when its ``column`` value is a distinguished name that
    converts to ``domain`` (ignoring case), or when the value is not a
    distinguished name at all (the script falls back to a host name when it
    cannot read the domain, and some files have no such column).
    """

    wanted = str(domain or "").strip().rstrip(".").lower()
    kept: List[Mapping[str, Any]] = []
    for row in rows or []:
        if not isinstance(row, Mapping):
            continue
        converted = dn_to_dns(row.get(column))
        if not converted or converted == wanted:
            kept.append(row)
    return kept


def domains_in_rows(rows: Optional[Sequence[Mapping[str, Any]]], column: str = "Domain") -> List[str]:
    """List the DNS names of the domains a file holds, sorted, for an upload message."""

    found = {dn_to_dns(row.get(column)) for row in rows or [] if isinstance(row, Mapping)}
    found.discard("")
    return sorted(found)


# -- dcsync_rights ----------------------------------------------------------

_ENTRA_CONNECT_NOTE_PREFIX = "entra connect sync account"


def _dcsync_capable_rows(rows: Sequence[Mapping[str, Any]]) -> tuple:
    """Split the DCSync-capable rows into ``(unexpected, Entra Connect sync accounts)``."""

    unexpected: List[Mapping[str, Any]] = []
    sync_accounts: List[Mapping[str, Any]] = []
    for row in rows:
        if not _yes(row, "DCSyncCapable"):
            continue
        if _lower(row, "Note").startswith(_ENTRA_CONNECT_NOTE_PREFIX):
            sync_accounts.append(row)
        else:
            unexpected.append(row)
    return unexpected, sync_accounts


def count_dcsync_rights(rows: Sequence[Mapping[str, Any]]) -> int:
    """Count the unexpected principals that can DCSync; Entra Connect sync accounts are left out."""

    return len(_dcsync_capable_rows(rows)[0])


def unknown_dcsync_rights(rows: Sequence[Mapping[str, Any]]) -> int:
    """Count the rows that do not say whether the principal can DCSync (``DCSyncCapable`` not Yes or No)."""

    return sum(1 for row in rows or [] if _lower(row, "DCSyncCapable") not in _YES_NO)


def score_dcsync_rights(rows: Sequence[Mapping[str, Any]]) -> Optional[int]:
    if not rows:
        return 1

    unexpected, sync_accounts = _dcsync_capable_rows(rows)
    if unexpected:
        return 6
    # Two or more sync accounts usually means accounts left by earlier installs.
    if len(sync_accounts) >= 2:
        return 3
    if unknown_dcsync_rights(rows) >= len(rows):
        # No row says whether its principal can DCSync: 2 and 6 cannot be told apart.
        return None
    return 2


# -- tier0_acl_exposure -----------------------------------------------------

_PRINCIPAL_SID_PATTERN = re.compile(r"\((S-1-[\d-]+)\)$", re.IGNORECASE)
_TIER0_BROAD_SIDS = {
    "S-1-1-0",  # Everyone
    "S-1-5-7",  # Anonymous
    "S-1-5-11",  # Authenticated Users
    "S-1-5-32-545",  # Users
    "S-1-5-32-546",  # Guests
    "S-1-5-32-554",  # Pre-Windows 2000 Compatible Access
}
# Domain Users, Domain Guests and Domain Computers of any domain.
_TIER0_BROAD_DOMAIN_SID = re.compile(r"^S-1-5-21(?:-\d+)+-(?:513|514|515)$")
# Account, Server, Print and Backup Operators.
_TIER0_OPERATOR_SIDS = {"S-1-5-32-548", "S-1-5-32-549", "S-1-5-32-550", "S-1-5-32-551"}
_TIER0_EXCHANGE_NAME = re.compile(r"^(Exchange |Organization Management)", re.IGNORECASE)

_TIER0_ALWAYS_DIRECT_RIGHTS = {"genericall", "genericwrite", "writedacl", "writeowner"}
_TIER0_DIRECT_WRITE_PROPERTIES = {
    "all properties",
    "member",
    "msds-keycredentiallink",
    "msds-allowedtoactonbehalfofotheridentity",
}
_TIER0_DIRECT_EXTENDED_RIGHTS = {"user-force-change-password", "all extended rights"}

_TIER0_ROW_SCORES: Dict[str, Dict[str, int]] = {
    "broad": {"direct": 6, "link": 6, "indirect": 6},
    "other": {"direct": 6, "link": 5, "indirect": 4},
    "exchange": {"direct": 5, "link": 4, "indirect": 4},
    "operators": {"direct": 2, "link": 2, "indirect": 2},
}


# The ``Group`` label the operator group members file uses for each operator SID.
_TIER0_OPERATOR_GROUP_LABELS = {
    "S-1-5-32-548": "account operators",
    "S-1-5-32-549": "server operators",
    "S-1-5-32-550": "print operators",
    "S-1-5-32-551": "backup operators",
}


def _principal_sid(principal: Any) -> str:
    """The SID of a ``name (SID)`` or raw SID principal, upper-cased."""

    text = str(principal or "").strip()
    match = _PRINCIPAL_SID_PATTERN.search(text)
    return (match.group(1) if match else text).upper()


def classify_tier0_principal(principal: Any) -> str:
    """Return ``broad``, ``operators``, ``exchange`` or ``other`` for a ``name (SID)`` or raw SID."""

    text = str(principal or "").strip()
    sid = _principal_sid(text)
    if sid in _TIER0_BROAD_SIDS or _TIER0_BROAD_DOMAIN_SID.match(sid):
        return "broad"
    if sid in _TIER0_OPERATOR_SIDS:
        return "operators"
    if _TIER0_EXCHANGE_NAME.match(text):
        return "exchange"
    return "other"


def classify_tier0_right(right: Any, applies_to: Any = "", target_type: Any = "") -> str:
    """Return ``direct`` (takeover), ``link`` (gPLink) or ``indirect`` for one access right.

    A pairing the rule table does not name is ``indirect``: every row of the
    file is a finding, and an unlisted one takes the lowest class.
    """

    right_key = str(right or "").strip().lower()
    applies_key = str(applies_to or "").strip().lower()
    target_key = str(target_type or "").strip().lower()

    if right_key in _TIER0_ALWAYS_DIRECT_RIGHTS:
        return "direct"
    if right_key == "writeproperty":
        if applies_key in _TIER0_DIRECT_WRITE_PROPERTIES:
            return "direct"
        if applies_key == "gplink":
            return "link"
        return "indirect"
    if right_key == "self":
        return "direct" if applies_key == "member" else "indirect"
    if right_key == "extendedright":
        return "direct" if applies_key in _TIER0_DIRECT_EXTENDED_RIGHTS else "indirect"
    if right_key == "owner":
        # The owner of a privileged user is usually the account that created it.
        return "indirect" if target_key == "privilegeduser" else "direct"
    return "indirect"


_TIER0_RIGHTS = _TIER0_ALWAYS_DIRECT_RIGHTS | {"writeproperty", "self", "extendedright", "createchild", "owner"}
# The rights whose class depends on what they apply to.
_TIER0_RIGHTS_READ_WITH_APPLIES_TO = {"writeproperty", "self", "extendedright"}


def _tier0_row_unread(row: Mapping[str, Any]) -> bool:
    """Say whether a row leaves out what its class is read from.

    Such a row is still a finding (every row of the file is) and is scored
    on the lowest class its principal can have.
    """

    right = _lower(row, "Right")
    if not _cell(row, "Principal") or right not in _TIER0_RIGHTS:
        return True
    if right in _TIER0_RIGHTS_READ_WITH_APPLIES_TO and not _cell(row, "AppliesTo"):
        return True
    return right == "owner" and not _cell(row, "TargetType")


def unknown_tier0_acl_exposure(rows: Sequence[Mapping[str, Any]]) -> int:
    """Count the rows with no principal, or a right the rule table cannot place."""

    return sum(1 for row in rows or [] if _tier0_row_unread(row))


def score_tier0_acl_exposure(
    rows: Sequence[Mapping[str, Any]], operator_rows: Optional[Sequence[Mapping[str, Any]]] = None
) -> int:
    """Score every row by who holds the right and what it allows, then take the worst.

    A right held by an operator group scores 2 while nothing says the group
    holds anyone. ``operator_rows`` is the domain's operator group members
    file (D-3): when it shows an enabled member of that group, the right is
    as good as that member's, and the row is scored as any other principal's.
    Without the file the operator rows score 2, as they always have.
    """

    populated = operator_groups_with_enabled_members(operator_rows)
    best = 1
    for row in rows or []:
        principal_class = classify_tier0_principal(_cell(row, "Principal"))
        if principal_class == "operators":
            if _TIER0_OPERATOR_GROUP_LABELS.get(_principal_sid(_cell(row, "Principal"))) in populated:
                principal_class = "other"
        right_class = classify_tier0_right(
            _cell(row, "Right"), _cell(row, "AppliesTo"), _cell(row, "TargetType")
        )
        best = max(best, _TIER0_ROW_SCORES[principal_class][right_class])
    return best


# -- domain_settings --------------------------------------------------------


def _finding_yes_rows(rows: Sequence[Mapping[str, Any]]) -> List[Mapping[str, Any]]:
    return [row for row in rows or [] if _yes(row, "Finding")]


def _finding_unread(row: Any) -> bool:
    """Say whether ``Finding`` is ``Unknown``, blank or a word the specs do not list."""

    return _lower(row, "Finding") not in _FINDING_ANSWERS


def _finding_clear(row: Any) -> bool:
    """Say whether a row was read and is not a finding (``No`` or ``Info``)."""

    return _lower(row, "Finding") in _FINDING_CLEAR


def _finding_unknown_rows(rows: Sequence[Mapping[str, Any]]) -> int:
    return sum(1 for row in rows or [] if _finding_unread(row))


def count_domain_settings(rows: Sequence[Mapping[str, Any]]) -> int:
    """Count the settings flagged as a finding (``Finding = Yes``)."""

    return len(_finding_yes_rows(rows))


# The settings whose finding has a score, and of those the ones scored on an age in days.
_DOMAIN_SETTINGS_SCORED = {
    "machineaccountquota",
    "krbtgtpasswordagedays",
    "rodckrbtgtpasswordagedays",
    "administratorpasswordagedays",
}
_DOMAIN_SETTINGS_SCORED_ON_AGE = {"krbtgtpasswordagedays", "administratorpasswordagedays"}


def _domain_setting_unread(row: Mapping[str, Any]) -> bool:
    if _finding_unread(row):
        return True
    if not _yes(row, "Finding"):
        return False
    setting = _lower(row, "Setting")
    if setting not in _DOMAIN_SETTINGS_SCORED:
        return True
    return setting in _DOMAIN_SETTINGS_SCORED_ON_AGE and _number(_cell(row, "Value")) is None


def unknown_domain_settings(rows: Sequence[Mapping[str, Any]]) -> int:
    """Count the settings that could not be read.

    That is a row whose ``Finding`` is not Yes, No or Info, and a flagged
    row that does not give what its tier is read from (the setting's name,
    or the age in days).
    """

    return sum(1 for row in rows or [] if _domain_setting_unread(row))


def score_domain_settings(rows: Sequence[Mapping[str, Any]]) -> Optional[int]:
    yes_rows = _finding_yes_rows(rows)
    if not yes_rows:
        if rows and not any(_finding_clear(row) for row in rows):
            return None
        return 1

    # Domains whose built-in Administrator account is enabled.
    admin_enabled_domains = {
        _lower(row, "Domain")
        for row in rows
        if _lower(row, "Setting") == "administratorenabled" and _lower(row, "Value") == "true"
    }

    best = 1
    for row in yes_rows:
        setting = _lower(row, "Setting")
        value = _number(_cell(row, "Value"))
        if setting == "machineaccountquota":
            score = 4
        elif setting == "krbtgtpasswordagedays":
            if value is None or value <= 365:
                score = 3
            elif value <= 1095:
                score = 4
            else:
                score = 5
        elif setting == "administratorpasswordagedays":
            score = 4 if value is not None and value > 1095 else 3
            if _lower(row, "Domain") in admin_enabled_domains:
                score += 1
        else:
            # RODCKrbtgtPasswordAgeDays, and any setting the table does not name.
            score = 3
        best = max(best, score)
    return best


# -- trusts -----------------------------------------------------------------

_TRUST_DIRECTION_TOKENS = {"sid filtering disabled", "forest trust treated as external"}
_TRUST_TGT_DELEGATION_TOKEN = "tgt delegation enabled across the trust"
_TRUST_RC4_TOKEN = "rc4 only"
_TRUST_EXPOSED_DIRECTIONS = {"outbound", "bidirectional"}
_TRUST_DIRECTIONS = _TRUST_EXPOSED_DIRECTIONS | {"inbound"}
_TRUST_FINDING_TOKENS = _TRUST_DIRECTION_TOKENS | {_TRUST_TGT_DELEGATION_TOKEN, _TRUST_RC4_TOKEN}


def _trust_finding_tokens(row: Mapping[str, Any]) -> List[str]:
    """Return a trust row's finding tokens; ``-`` and ``Info:`` tokens are not findings."""

    return [
        token
        for token in _split_tokens(_cell(row, "Findings"))
        if token != "-" and not token.startswith("info:")
    ]


def _trust_row_score(row: Mapping[str, Any]) -> int:
    direction = _lower(row, "Direction")
    best = 1
    for token in _trust_finding_tokens(row):
        if token in _TRUST_DIRECTION_TOKENS:
            # SID filtering protects the trusting side, so the risk lands on
            # this domain only when the trust is outbound or bidirectional.
            score = 5 if direction in _TRUST_EXPOSED_DIRECTIONS else 3
        elif token == _TRUST_TGT_DELEGATION_TOKEN:
            score = 5
        else:
            # "RC4 only", and any finding the table does not name.
            score = 3
        best = max(best, score)
    return best


def count_trusts(rows: Sequence[Mapping[str, Any]]) -> int:
    """Count the trusts with at least one finding that is not informational."""

    return sum(1 for row in rows or [] if _trust_finding_tokens(row))


def _trust_row_unread(row: Mapping[str, Any]) -> bool:
    """Say whether a trust row leaves out its findings, or what a finding's tier is read from.

    The script writes ``-`` for a trust with no finding, so a blank
    ``Findings`` cell says nothing. A finding that depends on the direction
    of the trust needs one of the three directions; a finding the table does
    not name is scored on the lowest tier.
    """

    if not _cell(row, "Findings"):
        return True
    tokens = _trust_finding_tokens(row)
    if any(token not in _TRUST_FINDING_TOKENS for token in tokens):
        return True
    return (
        any(token in _TRUST_DIRECTION_TOKENS for token in tokens)
        and _lower(row, "Direction") not in _TRUST_DIRECTIONS
    )


def unknown_trusts(rows: Sequence[Mapping[str, Any]]) -> int:
    """Count the trusts that could not be read in full."""

    return sum(1 for row in rows or [] if _trust_row_unread(row))


def score_trusts(rows: Sequence[Mapping[str, Any]]) -> Optional[int]:
    row_scores = [_trust_row_score(row) for row in rows or []]
    if not row_scores:
        return 1
    if sum(1 for score in row_scores if score >= 5) >= 2:
        return 6
    best = max(row_scores)
    if best == 1 and not any(_cell(row, "Findings") for row in rows):
        # Every row has a blank Findings cell: no trust was read as free of findings.
        return None
    return best


# -- dc_legacy_protocols ----------------------------------------------------

# (score on some DCs, score on every DC that could be read)
_DC_LEGACY_SOME_ALL_SCORES: Dict[str, tuple] = {
    "ldapchannelbinding": (3, 4),
    "llmnr": (2, 3),
    "netbios-ns": (2, 3),
}
_DC_LEGACY_FIXED_SCORES: Dict[str, int] = {"nolmhash": 5, "printspooler": 4}
_DC_LEGACY_NEVER_SCORED = {"mdns"}
_DC_LEGACY_SETTINGS = (
    {"lmcompatibilitylevel"}
    | set(_DC_LEGACY_SOME_ALL_SCORES)
    | set(_DC_LEGACY_FIXED_SCORES)
    | _DC_LEGACY_NEVER_SCORED
)
_LM_WEAK_LEVELS = {0, 1, 2}


def _dc_legacy_finding_rows(rows: Sequence[Mapping[str, Any]]) -> List[Mapping[str, Any]]:
    return [
        row
        for row in _finding_yes_rows(rows)
        if _lower(row, "Setting") not in _DC_LEGACY_NEVER_SCORED
    ]


def count_dc_legacy_protocols(rows: Sequence[Mapping[str, Any]]) -> int:
    """Count the settings flagged on a domain controller (``Finding = Yes``; mDNS never counts)."""

    return len(_dc_legacy_finding_rows(rows))


def _dc_legacy_row_unread(row: Mapping[str, Any]) -> bool:
    """Say whether a row gives no answer for its setting on its domain controller."""

    if _lower(row, "ReadMethod") == "failed" or _finding_unread(row):
        return True
    # A flagged setting the table does not name is scored on the lowest tier.
    return _yes(row, "Finding") and _lower(row, "Setting") not in _DC_LEGACY_SETTINGS


def unknown_dc_legacy_protocols(rows: Sequence[Mapping[str, Any]]) -> int:
    """Count the domain controllers with a setting that could not be read.

    That is a controller the script could not reach (``ReadMethod = Failed``)
    and one with a row whose ``Finding`` is not Yes, No or Info.
    """

    return len({_lower(row, "DC") for row in rows or [] if _dc_legacy_row_unread(row)})


def score_dc_legacy_protocols(rows: Sequence[Mapping[str, Any]]) -> Optional[int]:
    findings = _dc_legacy_finding_rows(rows)
    if not findings:
        # mDNS is never scored, so a row for it is no evidence for the metric.
        answered = [
            row
            for row in rows or []
            if _finding_clear(row)
            and _lower(row, "ReadMethod") != "failed"
            and _lower(row, "Setting") not in _DC_LEGACY_NEVER_SCORED
        ]
        return None if rows and not answered else 1

    # Per setting, the DCs that gave a readable answer: "all DCs" means these.
    readable: Dict[str, set] = {}
    for row in rows:
        if _finding_unread(row) or _lower(row, "ReadMethod") == "failed":
            continue
        readable.setdefault(_lower(row, "Setting"), set()).add(_lower(row, "DC"))

    by_setting: Dict[str, List[Mapping[str, Any]]] = {}
    for row in findings:
        by_setting.setdefault(_lower(row, "Setting"), []).append(row)

    best = 1
    for setting, setting_rows in by_setting.items():
        if setting == "lmcompatibilitylevel":
            levels = [_number(_cell(row, "Value")) for row in setting_rows]
            score = 5 if any(level in _LM_WEAK_LEVELS for level in levels) else 4
        elif setting in _DC_LEGACY_FIXED_SCORES:
            score = _DC_LEGACY_FIXED_SCORES[setting]
        elif setting in _DC_LEGACY_SOME_ALL_SCORES:
            some_score, all_score = _DC_LEGACY_SOME_ALL_SCORES[setting]
            flagged = {_lower(row, "DC") for row in setting_rows}
            score = all_score if flagged >= (readable.get(setting, set()) | flagged) else some_score
        else:
            score = 2
        best = max(best, score)
    return best


# -- entra_connect_footprint ------------------------------------------------


def count_entra_connect_footprint(rows: Sequence[Mapping[str, Any]]) -> int:
    """Count the rows flagged as a finding; the rest of the file is context."""

    return len(_finding_yes_rows(rows))


_FOOTPRINT_TYPES = {"syncaccount", "seamlesssso", "hybridjoinscp"}


def _footprint_row_unread(row: Mapping[str, Any]) -> bool:
    if _finding_unread(row) or _lower(row, "Type") not in _FOOTPRINT_TYPES:
        return True
    # A flagged Seamless SSO key is scored on its age.
    return (
        _yes(row, "Finding")
        and _lower(row, "Type") == "seamlesssso"
        and _number(_cell(row, "DaysSincePwdSet")) is None
    )


def unknown_entra_connect_footprint(rows: Sequence[Mapping[str, Any]]) -> int:
    """Count the rows that could not be read in full: the finding, the type, or a flagged key's age."""

    return sum(1 for row in rows or [] if _footprint_row_unread(row))


def score_entra_connect_footprint(rows: Sequence[Mapping[str, Any]]) -> Optional[int]:
    yes_rows = _finding_yes_rows(rows)
    if not yes_rows:
        sync_accounts = sum(1 for row in rows or [] if _lower(row, "Type") == "syncaccount")
        if sync_accounts >= 2:
            return 2
        answered = [
            row for row in rows or [] if _finding_clear(row) and _lower(row, "Type") in _FOOTPRINT_TYPES
        ]
        return None if rows and not answered else 1

    for row in yes_rows:
        if _lower(row, "Type") != "seamlesssso":
            continue
        days = _number(_cell(row, "DaysSincePwdSet"))
        if days is not None and days > 365:
            return 4
    return 3


# -- esx_admins_group -------------------------------------------------------

_ESX_ACCOUNT_OPERATORS = "account operators"
_ESX_NO_MEMBERS = {"(no members)", "-", ""}


def _esx_finding_rows(rows: Sequence[Mapping[str, Any]]) -> tuple:
    """Split the ``Finding = Yes`` rows into ``(member rows, missing-group rows)``."""

    member_rows: List[Mapping[str, Any]] = []
    missing_rows: List[Mapping[str, Any]] = []
    for row in _finding_yes_rows(rows):
        # The Account Operators row is context and never a finding.
        if _lower(row, "Group") == _ESX_ACCOUNT_OPERATORS:
            continue
        if _yes(row, "Exists"):
            member_rows.append(row)
        else:
            missing_rows.append(row)
    return member_rows, missing_rows


def _account_operators_has_members(rows: Sequence[Mapping[str, Any]]) -> bool:
    for row in rows or []:
        if _lower(row, "Group") != _ESX_ACCOUNT_OPERATORS:
            continue
        if _lower(row, "Finding") == "unknown":
            continue
        if _lower(row, "Member") not in _ESX_NO_MEMBERS:
            return True
    return False


def _esx_row_unread(row: Mapping[str, Any]) -> bool:
    if _finding_unread(row):
        return True
    if _lower(row, "Group") == _ESX_ACCOUNT_OPERATORS:
        # The row's members decide the tier of a missing group; a blank says nothing.
        return not _cell(row, "Member")
    # A flagged row is a member when the group exists and a missing group when it does not.
    return _yes(row, "Finding") and _lower(row, "Exists") not in _YES_NO


def unknown_esx_admins_group(rows: Sequence[Mapping[str, Any]]) -> int:
    """Count the rows that could not be read in full.

    That is a row whose ``Finding`` is not Yes, No or Info, a flagged row
    that does not say whether the group exists (it is counted as a missing
    group, the lower tier), and an Account Operators row with no members cell.
    """

    return sum(1 for row in rows or [] if _esx_row_unread(row))


def count_esx_admins_group(rows: Sequence[Mapping[str, Any]]) -> int:
    """Count the non-administrator members, plus one when the group is missing and that is a finding.

    The missing-group condition writes up to three rows, one per group name,
    and is one finding.
    """

    member_rows, missing_rows = _esx_finding_rows(rows)
    return len(member_rows) + (1 if missing_rows else 0)


def score_esx_admins_group(
    rows: Sequence[Mapping[str, Any]], vsphere_default_admin_group: bool = False
) -> Optional[int]:
    """Score the AD half of the ESX Admins question.

    ``vsphere_default_admin_group`` is the project's vSphere review saying a
    host uses the default admin group; with it, one non-administrator member
    reaches the top tier.
    """

    member_rows, missing_rows = _esx_finding_rows(rows)
    if member_rows:
        if len(member_rows) >= 10 or vsphere_default_admin_group:
            return 6
        return 5
    if missing_rows:
        # Account Operators members can create the missing group by default.
        return 5 if _account_operators_has_members(rows) else 4
    # The Account Operators row is context: a 1 needs a row about one of the groups.
    answered = [
        row for row in rows or [] if _finding_clear(row) and _lower(row, "Group") != _ESX_ACCOUNT_OPERATORS
    ]
    return None if rows and not answered else 1


# -- backup_account_risks ---------------------------------------------------

_ROASTABLE_FLAGS = {"kerberoastable", "asreproastable"}


def _backup_scored_rows(rows: Sequence[Mapping[str, Any]]) -> List[Mapping[str, Any]]:
    """Disabled accounts are ignored."""

    return [row for row in rows or [] if _lower(row, "Enabled") != "false"]


def _backup_row_score(row: Mapping[str, Any]) -> int:
    """Score one account with the first rule that matches."""

    flags = set(_split_tokens(_cell(row, "Flags")))
    service_account = "serviceaccountmatch" in _split_tokens(_cell(row, "Source"))
    domain_admin = "domainadmin" in flags
    backup_operator = "backupoperator" in flags
    roastable = bool(flags & _ROASTABLE_FLAGS)

    if service_account and domain_admin:
        return 6 if roastable else 5
    if "unconstraineddelegation" in flags:
        return 5
    if backup_operator and not domain_admin:
        return 5 if roastable else 4
    if roastable:
        return 4
    if flags & {"admincount", "oldpassword"}:
        return 3
    if "pwdneverexpires" in flags:
        return 2
    return 1


def count_backup_account_risks(rows: Sequence[Mapping[str, Any]]) -> int:
    """Count the enabled accounts that score 3 or more.

    A password that never expires does not count by itself.
    """

    return sum(1 for row in _backup_scored_rows(rows) if _backup_row_score(row) >= 3)


_BACKUP_SOURCES = {"backupoperators", "serviceaccountmatch"}
_BACKUP_FLAGS = _ROASTABLE_FLAGS | {
    "domainadmin",
    "admincount",
    "pwdneverexpires",
    "oldpassword",
    "unconstraineddelegation",
    "backupoperator",
}


def _backup_row_unread(row: Mapping[str, Any]) -> bool:
    """Say whether an account's row could not be read in full.

    ``Enabled`` must be True or False (the script writes ``Unknown`` for an
    account it could not read), ``Source`` must name where the account came
    from, and every flag must be one the rule table knows. A row with no
    flags at all is a readable row: it is not a finding.
    """

    if _lower(row, "Enabled") not in {"true", "false"}:
        return True
    sources = _split_tokens(_cell(row, "Source"))
    if not sources or any(source not in _BACKUP_SOURCES for source in sources):
        return True
    return any(flag not in _BACKUP_FLAGS for flag in _split_tokens(_cell(row, "Flags")))


def unknown_backup_account_risks(rows: Sequence[Mapping[str, Any]]) -> int:
    """Count the accounts that could not be read in full (``Enabled = Unknown`` among them)."""

    return sum(1 for row in rows or [] if _backup_row_unread(row))


def score_backup_account_risks(rows: Sequence[Mapping[str, Any]]) -> Optional[int]:
    best = max([_backup_row_score(row) for row in _backup_scored_rows(rows)], default=1)
    if best == 1 and rows and all(_backup_row_unread(row) for row in rows):
        # Every account is one that could not be read: no row says "no flags".
        return None
    return best


# -- The deferred Active Directory checks (D-1 to D-5) ---------------------
#
# ``Docs/AD_Deferred_Checks_Spec.md``, Part B. The script writes ``Unknown``
# for what it could not read, ``(none)`` for an empty group, and ``-`` in
# the columns that do not apply. Scores were confirmed by Ben on 2026-12-21.

_PLACEHOLDER_MEMBERS = {"(none)", "-", ""}


def _member_row(row: Any, column: str = "Member") -> bool:
    """Say whether a row names a member, not ``(none)`` or a placeholder in parentheses."""

    member = _lower(row, column)
    return member not in _PLACEHOLDER_MEMBERS and not member.startswith("(")


def _score_of_findings(rows: Sequence[Mapping[str, Any]], best: int) -> Optional[int]:
    """``best``, unless nothing scored and no row says "no finding": then not assessed."""

    if best == 1 and rows and not any(_finding_clear(row) for row in rows):
        return None
    return best


# D-1 Pre-Windows 2000 Compatible Access. The script writes ``Yes`` for
# Anonymous Logon and Everyone only; Authenticated Users is ``Info``.


def pre_win2000_row_coherent(row: Any) -> bool:
    """Say whether a row's Finding and Severity agree: the script writes High with Yes and - otherwise.

    One rule for the upload, the counts, the score, the report state and the
    dSHeuristics pairing (review CW-AD-03). A row that breaks it says
    nothing, whenever it was uploaded: it is unread, never a finding.
    """

    return _yes(row, "Finding") == (_lower(row, "Severity") == "high")


def _pre_win2000_yes_rows(rows: Optional[Sequence[Mapping[str, Any]]]) -> List[Mapping[str, Any]]:
    """The rows that are findings: ``Yes`` with High."""

    return [row for row in rows or [] if _yes(row, "Finding") and pre_win2000_row_coherent(row)]


def count_pre_win2000_access(rows: Sequence[Mapping[str, Any]]) -> int:
    return len(_pre_win2000_yes_rows(rows))


def unknown_pre_win2000_access(rows: Sequence[Mapping[str, Any]]) -> int:
    """The rows that say nothing: a Finding the script does not write, or a Finding and Severity that disagree."""

    return sum(1 for row in rows or [] if _finding_unread(row) or not pre_win2000_row_coherent(row))


def score_pre_win2000_access(rows: Sequence[Mapping[str, Any]]) -> Optional[int]:
    if not rows:
        return 1
    if _pre_win2000_yes_rows(rows):
        return 6
    # A 1 needs a readable "no finding"; rows that only disagree with themselves say nothing.
    if any(_finding_clear(row) and pre_win2000_row_coherent(row) for row in rows):
        return 1
    return None


# D-2 dSHeuristics. Forest-wide: the same one-row file is uploaded under
# each domain of the forest, and paired with that domain's D-1 file.

_DS_ALLOWED = "allowed"
_DS_BLOCKED = "blocked (default)"
_DS_UNKNOWN = "unknown"
# What the script writes in AnonymousOperations, and the Finding it writes with each.
_DS_COHERENT = {(_DS_ALLOWED, "yes"), (_DS_BLOCKED, "no"), (_DS_UNKNOWN, "unknown")}


def ds_heuristics_observation(rows: Optional[Sequence[Mapping[str, Any]]]) -> Optional[str]:
    """The forest's one observation (``allowed``, ``blocked (default)`` or ``unknown``), or ``None``.

    The script writes exactly one row for the forest (review CW-AD-01). A
    file with no row, two rows (two forests, or two answers for one) or a
    row whose AnonymousOperations and Finding disagree observes nothing.
    """

    rows = [row for row in rows or [] if isinstance(row, Mapping)]
    if len(rows) != 1:
        return None
    pair = (_lower(rows[0], "AnonymousOperations"), _lower(rows[0], "Finding"))
    return pair[0] if pair in _DS_COHERENT else None


def count_ds_heuristics(rows: Sequence[Mapping[str, Any]]) -> int:
    """1 when the forest allows anonymous LDAP operations, else 0."""

    return 1 if ds_heuristics_observation(rows) == _DS_ALLOWED else 0


def unknown_ds_heuristics(rows: Sequence[Mapping[str, Any]]) -> int:
    """The rows that observe nothing: all of them unless the file is one clear Allowed or Blocked row."""

    return 0 if ds_heuristics_observation(rows) in {_DS_ALLOWED, _DS_BLOCKED} else len(rows or [])


def score_ds_heuristics(
    rows: Sequence[Mapping[str, Any]], pre_win2000_rows: Optional[Sequence[Mapping[str, Any]]] = None
) -> Optional[int]:
    """5 when anonymous operations are allowed, 6 when the domain's D-1 also lets anonymous users read.

    Not assessed (``None``) unless the file is the forest's one observation,
    Allowed or Blocked: an empty file says nothing, and two rows cannot be
    told apart.
    """

    observation = ds_heuristics_observation(rows)
    if observation == _DS_ALLOWED:
        return 6 if _pre_win2000_yes_rows(pre_win2000_rows) else 5
    if observation == _DS_BLOCKED:
        return 1
    return None


def ds_heuristics_rows_error(rows: Sequence[Mapping[str, Any]]) -> Optional[str]:
    """Why an uploaded dSHeuristics file is refused, or ``None``. Says nothing of the cells' values."""

    count = len([row for row in rows or [] if isinstance(row, Mapping)])
    if count != 1:
        return (
            f"This dSHeuristics file holds {count} rows. The script writes exactly one row, for the forest: "
            "upload the file it wrote, unchanged, for each domain of that forest."
        )
    if ds_heuristics_observation(rows) is None:
        return (
            "AnonymousOperations and Finding do not agree in this dSHeuristics file. The script writes Allowed "
            "with Yes, Blocked (default) with No and Unknown with Unknown."
        )
    return None


def pre_win2000_access_rows_error(rows: Sequence[Mapping[str, Any]]) -> Optional[str]:
    """Why an uploaded Pre-Windows 2000 Access file is refused, or ``None``: Finding and Severity must agree."""

    for index, row in enumerate(rows or [], start=2):
        if not pre_win2000_row_coherent(row):
            return (
                f"Row {index} of this Pre-Windows 2000 Access file has a Finding and a Severity that do not agree. "
                "The script writes High with Yes and - with every other Finding."
            )
    return None


# Checks over the whole file, run on upload after the cell rules: a file that fails is refused.
ATTACK_PATHS_ROW_SET_CHECKS: Dict[str, Callable[[Sequence[Mapping[str, Any]]], Optional[str]]] = {
    "ds_heuristics": ds_heuristics_rows_error,
    "pre_win2000_access": pre_win2000_access_rows_error,
}


# D-3 operator groups, DnsAdmins and Schema Admins. ``Finding = Yes`` is an
# enabled member or a foreign principal, whose state cannot be read.

_OPERATOR_GROUP_SCORES = {
    "print operators": 3,
    "server operators": 3,
    "account operators": 4,
    "backup operators": 4,
    "dnsadmins": 4,
    "schema admins": 5,
}
_SCHEMA_ADMINS = "schema admins"


def _operator_row_score(row: Mapping[str, Any]) -> int:
    group_score = _OPERATOR_GROUP_SCORES.get(_lower(row, "Group"))
    if group_score is None or not _member_row(row):
        return 1
    if _yes(row, "Finding"):
        return group_score
    # Any member of Schema Admins, disabled or not.
    if _lower(row, "Group") == _SCHEMA_ADMINS and _lower(row, "Finding") == "info":
        return group_score
    return 1


def operator_groups_with_enabled_members(rows: Optional[Sequence[Mapping[str, Any]]]) -> set:
    """The lower-cased ``Group`` labels that have a ``Finding = Yes`` member in the file."""

    return {_lower(row, "Group") for row in rows or [] if _yes(row, "Finding") and _member_row(row)}


def count_operator_group_members(rows: Sequence[Mapping[str, Any]]) -> int:
    """Count the member rows that score: enabled members, and any member of Schema Admins."""

    return sum(1 for row in rows or [] if _operator_row_score(row) > 1)


def unknown_operator_group_members(rows: Sequence[Mapping[str, Any]]) -> int:
    return sum(
        1 for row in rows or [] if _finding_unread(row) or _lower(row, "Group") not in _OPERATOR_GROUP_SCORES
    )


def score_operator_group_members(rows: Sequence[Mapping[str, Any]]) -> Optional[int]:
    if not rows:
        return 1
    return _score_of_findings(rows, max([_operator_row_score(row) for row in rows], default=1))


# D-4 orphaned adminCount. ``Yes`` is an enabled user or any group; a
# disabled user is ``Info``.


def count_orphaned_admin_count(rows: Sequence[Mapping[str, Any]]) -> int:
    return len(_finding_yes_rows(rows))


def unknown_orphaned_admin_count(rows: Sequence[Mapping[str, Any]]) -> int:
    return _finding_unknown_rows(rows)


def score_orphaned_admin_count(rows: Sequence[Mapping[str, Any]]) -> Optional[int]:
    if not rows:
        return 1
    return _score_of_findings(rows, 3 if _finding_yes_rows(rows) else 1)


# D-5 ACL principal members: context, never scored. Who the DCSync and
# tier-0 principals stand for; the report says how many enabled accounts
# that are not administrators hold those rights.

ACL_PRINCIPAL_COUNT_KEYS = ("acl_principal_members", "acl_principal_members_dcsync", "acl_principal_members_tier0")


_ACL_DECIDED_ENABLED = {"true", "false", "n/a"}
_ACL_DECIDED_TIER0 = {"yes", "no"}


def _acl_member_decided(row: Mapping[str, Any]) -> bool:
    """Say whether a member row says both whether the account is enabled and whether it is tier 0."""

    return _lower(row, "Enabled") in _ACL_DECIDED_ENABLED and _lower(row, "Tier0") in _ACL_DECIDED_TIER0


def unknown_acl_principal_members(rows: Sequence[Mapping[str, Any]]) -> int:
    """Count the principals not expanded (no SID, lookup failed, not found, cap reached) and the members
    that do not say whether they are enabled or tier 0."""

    unread = 0
    for row in rows or []:
        member = _lower(row, "Member")
        if member.startswith("(not expanded") or member.startswith("(more than"):
            unread += 1
        elif _member_row(row) and not _acl_member_decided(row):
            unread += 1
    return unread


def acl_principal_member_counts(rows: Optional[Sequence[Mapping[str, Any]]]) -> Dict[str, Any]:
    """The distinct enabled members that are not tier 0, over both sources and per source.

    ``None`` for every count while the file has not been uploaded, and when
    it holds no readable evidence: a file of principals none of which could
    be expanded says nothing about who holds the rights (review CW-AD-02).
    A member that does not say whether it is enabled or tier 0 is left out of
    the counts and counted as unknown, so a count beside unknown rows is a
    lower bound. An empty file, or a group expanded to ``(none)``, is a
    readable zero.
    """

    empty = {key: None for key in ACL_PRINCIPAL_COUNT_KEYS}
    if not isinstance(rows, list):
        return dict(empty, acl_principal_members_truncated=None)
    readable = not rows or any(
        _lower(row, "Member") == "(none)" or (_member_row(row) and _acl_member_decided(row)) for row in rows
    )
    truncated = any(_lower(row, "Member").startswith("(more than") for row in rows)
    if not readable:
        return dict(empty, acl_principal_members_truncated=truncated)
    members: Dict[str, set] = {"": set(), "dcsync": set(), "tier0acl": set()}
    for row in rows:
        if not _member_row(row) or _lower(row, "Enabled") != "true" or _lower(row, "Tier0") != "no":
            continue
        name = _lower(row, "Member")
        members[""].add(name)
        source = _lower(row, "Source")
        if source in members:
            members[source].add(name)
    return {
        "acl_principal_members": len(members[""]),
        "acl_principal_members_dcsync": len(members["dcsync"]),
        "acl_principal_members_tier0": len(members["tier0acl"]),
        "acl_principal_members_truncated": truncated,
    }


# What a report may say of each deferred check's count, per domain (review
# CW-AD-02): a count is only a count when the file was uploaded and read in
# full. ``not assessed`` (no file), ``skipped`` (no file, and the audit run
# says it skipped the check), ``not read`` (a file with no row that could be
# read), ``incomplete`` (some rows could not be read, a group was capped, or
# the audit run says the check was incomplete: the count is a lower bound) and
# ``complete``.
DEFERRED_REPORT_METRICS = ("pre_win2000_access", "ds_heuristics", "operator_group_members", "orphaned_admin_count")
STATE_NOT_ASSESSED = "not assessed"
STATE_SKIPPED = "skipped"
STATE_NOT_READ = "not read"
STATE_INCOMPLETE = "incomplete"
STATE_COMPLETE = "complete"
# A count stored with no state that says what it rests on (worked out before states existed),
# or a state that says complete with no count: never taken for a complete count.
STATE_UNVERIFIED = "not verified"
# The stored values were worked out by an earlier version and could not be worked out again
# just now: withheld rather than shown (review CW-AD-02).
STATE_UNAVAILABLE = "not available"
_DEFERRED_SCORERS: Dict[str, Callable[[Sequence[Mapping[str, Any]]], Optional[int]]] = {
    "pre_win2000_access": score_pre_win2000_access,
    "ds_heuristics": score_ds_heuristics,
    "operator_group_members": score_operator_group_members,
    "orphaned_admin_count": score_orphaned_admin_count,
}


def _run_status_incomplete(status: Any) -> bool:
    text = str(status or "").strip().lower()
    return "incomplete" in text or text == "unknown"


def _missing_file_state(status: Any) -> str:
    return STATE_SKIPPED if str(status or "").strip().lower().startswith("skipped") else STATE_NOT_ASSESSED


def deferred_report_states(
    domain_artifacts: Optional[Mapping[str, Any]], run_statuses: Optional[Mapping[str, Any]] = None
) -> Dict[str, str]:
    """``{metric}_state`` for the four deferred metrics and ``acl_principal_members_state``.

    Read from the domain's uploaded rows. The audit run's status (from the
    domain's ``_AD.log``) can only make a state weaker: it says the run was
    incomplete, or that a check with no file was skipped. It never stands in
    for a count, and a status from a log that may not be the run the files
    came from never makes a file look complete.
    """

    artifacts = domain_artifacts if isinstance(domain_artifacts, Mapping) else {}
    statuses = run_statuses if isinstance(run_statuses, Mapping) else {}
    states: Dict[str, str] = {}
    for metric in DEFERRED_REPORT_METRICS:
        rows = artifacts.get(metric)
        status = statuses.get(f"{metric}_run_status")
        if not isinstance(rows, list):
            state = _missing_file_state(status)
        elif _DEFERRED_SCORERS[metric](rows) is None:
            state = STATE_NOT_READ
        elif unknown_count(metric, rows) or _run_status_incomplete(status):
            state = STATE_INCOMPLETE
        else:
            state = STATE_COMPLETE
        states[f"{metric}_state"] = state

    rows = artifacts.get("acl_principal_members")
    status = statuses.get("acl_principal_members_run_status")
    counts = acl_principal_member_counts(rows)
    if not isinstance(rows, list):
        state = _missing_file_state(status)
    elif counts["acl_principal_members"] is None:
        state = STATE_NOT_READ
    elif unknown_acl_principal_members(rows) or counts["acl_principal_members_truncated"]:
        state = STATE_INCOMPLETE
    elif _run_status_incomplete(status):
        state = STATE_INCOMPLETE
    else:
        state = STATE_COMPLETE
    states["acl_principal_members_state"] = state
    return states


# The state each report count of the deferred checks is qualified by.
DEFERRED_REPORT_STATE_KEYS: Dict[str, str] = {
    **{metric: f"{metric}_state" for metric in DEFERRED_REPORT_METRICS},
    **{key: "acl_principal_members_state" for key in ACL_PRINCIPAL_COUNT_KEYS},
}


def deferred_report_state(value: Any, state: Any) -> str:
    """The state a stored count and state come to.

    A count with no state, or a complete or incomplete state with no count,
    is ``not verified``: neither is taken for a count (review CW-AD-02).
    """

    has_count = isinstance(value, (int, float)) and not isinstance(value, bool)
    if not state:
        return STATE_UNVERIFIED if has_count else STATE_NOT_ASSESSED
    if state in (STATE_COMPLETE, STATE_INCOMPLETE) and not has_count:
        return STATE_UNVERIFIED
    return str(state)


def deferred_count_text(value: Any, state: Any) -> str:
    """A deferred check's count as a report may print it: a number only when it is complete."""

    state = deferred_report_state(value, state)
    count = safe_int(value, 0) if isinstance(value, (int, float)) and not isinstance(value, bool) else 0
    if state == STATE_COMPLETE:
        return str(count)
    if state == STATE_INCOMPLETE:
        return f"at least {count}"
    if state in (STATE_SKIPPED, STATE_NOT_READ, STATE_UNVERIFIED, STATE_UNAVAILABLE):
        return str(state)
    return STATE_NOT_ASSESSED


# Which rules the stored attack-path values were worked out by. The rebuild stores it
# beside them; a project whose values come from an earlier version is rebuilt before a
# report or a page reads them, and its deferred values are withheld when that fails.
AAP_PROJECTION_KEY = "ad_attack_paths_projection"
AAP_PROJECTION_VERSION = 2


def attack_paths_projection_current(project: Any) -> bool:
    """Whether the project's stored attack-path values were worked out by the current rules."""

    artifacts = getattr(project, "data_artifacts", None)
    artifacts = artifacts if isinstance(artifacts, Mapping) else {}
    workbook = getattr(project, "workbook_data", None)
    area = workbook.get("ad_attack_paths") if isinstance(workbook, Mapping) else None
    responses = getattr(project, "data_responses", None)
    holds = (
        (isinstance(area, Mapping) and bool(area.get("domains")))
        or bool(artifacts.get("ad_attack_paths"))
        or (isinstance(responses, Mapping) and bool(responses.get("ad_attack_paths")))
    )
    return not holds or artifacts.get(AAP_PROJECTION_KEY) == AAP_PROJECTION_VERSION


# The metrics whose scores the current rules work out differently from earlier ones: the
# deferred checks, and the tier-0 ACL score, which reads the operator groups (D-3).
STALE_PROJECTION_METRICS = (*DEFERRED_REPORT_METRICS, "tier0_acl_exposure")
# The values on a domain entry worked out from the deferred checks' files and the audit log.
_STALE_DOMAIN_VALUE_KEYS = tuple(
    f"{key}{suffix}"
    for key in (*DEFERRED_REPORT_METRICS, "acl_principal_members")
    for suffix in ("_unknown", "_run_status")
) + ("acl_principal_members_truncated",)
# Set on the option's grade entry in a withheld copy: its computed values are not shown.
PROJECTION_WITHHELD_KEY = "projection_withheld"
# Beside it, when the option's score itself was taken out: that it was, and
# which report card grades went with it. The project page follows these, so
# it works out no grade the server left out (review CW-AD-02, round 4).
SCORE_WITHHELD_KEY = "score_withheld"
GRADES_WITHHELD_KEY = "grades_withheld"
_ANALYST_SCORE_SOURCES = ("typed", "override")


def withhold_stale_attack_paths(
    workbook: Any, responses: Any, cap: Any, manual_grades: Optional[Iterable[str]] = None
) -> tuple:
    """Return copies of the workbook data, report responses and CAP with nothing the earlier rules worked out.

    For a request on which attack-path values worked out by earlier rules
    could not be worked out again (review CW-AD-02). One representation for
    every reader (the report, the AI review and the project page), never
    stored:

    * On each domain: the deferred checks' counts and states (``not
      available``), what their files left unread, the audit run's statuses
      and the ACL principal members' counts.
    * On the option's grade: the scores of the deferred checks and of the
      tier-0 ACL exposure (which reads the operator groups), in total and
      per domain, their explanations, and the computed score. The option's
      score and risk go with it unless an analyst gave the score (typed, or
      an override with its reason): that score is kept with where it came
      from. The entry is marked ``projection_withheld``, and also
      ``score_withheld`` when its score was taken out.
    * When the option's score is withheld, the IAM area's total and grade,
      and the report card grades that follow the scores (the IAM grade and
      the overall one, with every older name they are kept under). A grade
      set by hand (``manual_grades``; by default the workbook's own list) is
      kept. Nothing is worked out again from what is left: a total without
      this option would be a total of part of the evidence. The grades
      left out are named in ``grades_withheld`` on the option's entry.
    * In the report responses: those counts, states and risk words.
    * In the CAP: the deferred checks' entries.

    Everything else is left as it is: the other metrics, the other options
    and areas, the stored rows. Nothing stored is changed.
    """

    import copy

    from ghostwriter.rolodex.report_card_grades import OVERALL_KEY, REPORT_CARD_MANUAL_KEY, withhold_grade

    workbook = copy.deepcopy(workbook) if isinstance(workbook, Mapping) else workbook
    responses = copy.deepcopy(responses) if isinstance(responses, Mapping) else responses
    cap = copy.deepcopy(cap) if isinstance(cap, Mapping) else cap

    area = workbook.get("ad_attack_paths") if isinstance(workbook, dict) else None
    for entry in (area.get("domains") or []) if isinstance(area, dict) else []:
        if not isinstance(entry, dict):
            continue
        for key, state_key in DEFERRED_REPORT_STATE_KEYS.items():
            entry[key] = None
            entry[state_key] = STATE_UNAVAILABLE
        for key in _STALE_DOMAIN_VALUE_KEYS:
            if key in entry:
                entry[key] = None

    grades = workbook.get("external_internal_grades") if isinstance(workbook, dict) else None
    iam = grades.get("iam") if isinstance(grades, dict) else None
    grade = iam.get("ad_attack_paths") if isinstance(iam, dict) else None
    if isinstance(grade, dict):
        if isinstance(grade.get("metric_scores"), dict):
            for metric in STALE_PROJECTION_METRICS:
                grade["metric_scores"][metric] = None
        if isinstance(grade.get("explanations"), dict):
            for metric in STALE_PROJECTION_METRICS:
                if metric in grade["explanations"]:
                    grade["explanations"][metric] = STATE_UNAVAILABLE
        details = grade.get("details")
        domain_details = details.get("domains") if isinstance(details, dict) else None
        for domain_result in domain_details.values() if isinstance(domain_details, dict) else []:
            if not isinstance(domain_result, dict):
                continue
            if isinstance(domain_result.get("metric_scores"), dict):
                for metric in STALE_PROJECTION_METRICS:
                    domain_result["metric_scores"][metric] = None
            if "aggregate" in domain_result:
                domain_result["aggregate"] = None
        if "computed_score" in grade:
            grade["computed_score"] = None
        grade[PROJECTION_WITHHELD_KEY] = True
        held_score = grade.get("score")
        if grade.get("score_source") not in _ANALYST_SCORE_SOURCES:
            grade["score"] = None
            grade["risk"] = None
        if held_score not in (None, "") and grade.get("score") is None:
            # The area's total and grade were worked out with the score taken out above.
            grade[SCORE_WITHHELD_KEY] = True
            iam["total"] = None
            iam["grade"] = None
            manual = set(manual_grades) if manual_grades is not None else None
            if manual is None:
                recorded = workbook.get(REPORT_CARD_MANUAL_KEY)
                manual = set(recorded) if isinstance(recorded, list) else set()
            withheld_grades = [key for key in ("iam", OVERALL_KEY) if key not in manual]
            for key in withheld_grades:
                withhold_grade(workbook, key)
            grade[GRADES_WITHHELD_KEY] = withheld_grades

    section = responses.get("ad_attack_paths") if isinstance(responses, dict) else None
    if isinstance(section, dict):
        for key in DEFERRED_REPORT_STATE_KEYS:
            section[f"{key}_string"] = STATE_UNAVAILABLE
            section[f"{key}_count_str"] = STATE_UNAVAILABLE
            section[f"{key}_states"] = []
            section[f"{key}_state_str"] = STATE_UNAVAILABLE
            section[f"{key}_total_complete"] = False
            section[f"total_{key}_count"] = None
            section[f"total_{key}_count_str"] = STATE_UNAVAILABLE
        for metric in STALE_PROJECTION_METRICS:
            section[f"{metric}_risk_string"] = ""
            section.pop(f"{metric}_risk_string_rt", None)

    withheld_keys = (*DEFERRED_REPORT_METRICS, "acl_principal_members")
    issues = {ATTACK_PATHS_NEW_CAP_ENTRIES[key]["issue"] for key in withheld_keys}
    cap_section = cap.get("ad_attack_paths") if isinstance(cap, dict) else None
    cap_map = cap_section.get("ad_attack_paths_cap_map") if isinstance(cap_section, dict) else None
    if isinstance(cap_map, dict):
        for domain, domain_issues in list(cap_map.items()):
            if isinstance(domain_issues, dict):
                cap_map[domain] = {issue: entry for issue, entry in domain_issues.items() if issue not in issues}
    return workbook, responses, cap


# How each check's run went, from the ``Attack Path Counts:`` section of the
# run's ``_AD.log``. The values are for the whole run (every domain of it),
# so they are a status, never a domain's count.
DEFERRED_CHECK_LOG_KEYS: Dict[str, str] = {
    "prewin2000access": "pre_win2000_access",
    "anonymousdsheuristics": "ds_heuristics",
    "operatorgroupmembers": "operator_group_members",
    "orphanedadmincount": "orphaned_admin_count",
    "aclprincipalmembers": "acl_principal_members",
}
_RUN_STATUS_NOT_RUN = "Not Run"
_RUN_STATUS_MAX_CHARS = 60


def deferred_check_run_statuses(log_text: Any) -> Dict[str, Optional[str]]:
    """Return ``{metric}_run_status`` for the five deferred checks.

    ``None`` with no log. A log written before the checks existed has no
    line for them, and each reads ``Not Run``.
    """

    keys = {f"{metric}_run_status": None for metric in DEFERRED_CHECK_LOG_KEYS.values()}
    if not isinstance(log_text, str) or not log_text.strip():
        return keys
    statuses = {key: _RUN_STATUS_NOT_RUN for key in keys}
    in_section = False
    for line in log_text.splitlines():
        stripped = line.strip()
        if stripped.lower().startswith("attack path counts:"):
            in_section = True
            continue
        if not in_section:
            continue
        if not stripped:
            break
        if ":" not in stripped:
            continue
        name, value = stripped.split(":", 1)
        metric = DEFERRED_CHECK_LOG_KEYS.get(name.strip().lower())
        if metric:
            text = " ".join(value.split())[:_RUN_STATUS_MAX_CHARS]
            statuses[f"{metric}_run_status"] = text or _RUN_STATUS_NOT_RUN
    return statuses


# -- virt_backup_inventory (context, never scored) --------------------------

_ESXI_OS_PATTERN = re.compile(r"ESX|VMkernel", re.IGNORECASE)
_INVENTORY_OBJECT_TYPES = {"computer", "user"}
_INVENTORY_CONFIDENCES = {"high", "medium", "low"}


def _inventory_row_unread(row: Mapping[str, Any]) -> bool:
    """Say whether a row leaves out what it is counted by: the object type or the confidence."""

    return (
        _lower(row, "ObjectType") not in _INVENTORY_OBJECT_TYPES
        or _lower(row, "Confidence") not in _INVENTORY_CONFIDENCES
    )


def virt_backup_inventory_counts(rows: Optional[Sequence[Mapping[str, Any]]]) -> Dict[str, Any]:
    """Return the counts kept on the domain entry for the virtualization and backup inventory.

    Low-confidence rows come from a name or description match alone, so they
    are counted apart and never among the computers. A row with no object
    type or confidence the spec lists is counted in ``virt_backup_unknown``
    and nowhere else; when no row could be read the counts are ``None``.
    """

    rows = [row for row in rows or [] if isinstance(row, Mapping)]
    computers = [row for row in rows if _lower(row, "ObjectType") == "computer"]
    confident = [row for row in computers if _lower(row, "Confidence") in {"high", "medium"}]
    unread = [row for row in rows if _inventory_row_unread(row)]
    # With rows and none of them readable there is nothing to count: not 0, not "No".
    nothing_read = bool(rows) and len(unread) == len(rows)
    esxi_joined: Optional[str] = "No"
    if any(_ESXI_OS_PATTERN.search(_cell(row, "OperatingSystem")) for row in computers):
        esxi_joined = "Yes"
    elif any(
        _lower(row, "ObjectType") not in _INVENTORY_OBJECT_TYPES
        and _ESXI_OS_PATTERN.search(_cell(row, "OperatingSystem"))
        for row in rows
    ):
        # An ESXi row that does not say it is a computer: neither answer is supported.
        esxi_joined = None
    elif nothing_read:
        esxi_joined = None
    return {
        "virt_backup_computers": None if nothing_read else len(confident),
        "virt_backup_hypervisors": (
            None if nothing_read else sum(1 for row in confident if _lower(row, "Role") == "hypervisor")
        ),
        "virt_backup_low_confidence": (
            None if nothing_read else sum(1 for row in rows if _lower(row, "Confidence") == "low")
        ),
        "virt_backup_esxi_joined": esxi_joined,
        "virt_backup_unknown": len(unread),
    }


# Metrics that don't need any cross-referenced context beyond their own rows.
_SIMPLE_SCORE_FUNCTIONS: Dict[str, Callable[[Sequence[Mapping[str, Any]]], Optional[int]]] = {
    "kerberoastable": score_kerberoastable,
    "asrep_roastable": score_asrep_roastable,
    "unconstrained_delegation": score_unconstrained_delegation,
    "constrained_delegation": score_constrained_delegation,
    "rbcd": score_rbcd,
    "shadow_credentials": score_shadow_credentials,
    "laps_coverage": score_laps_coverage,
    "gpp_passwords": score_gpp_passwords,
    "ldap_bind_test": score_ldap_bind_test,
    "adcs_vulnerable_templates": score_adcs_vulnerable_templates,
    "adcs_ca_config": score_adcs_ca_config,
    "dcsync_rights": score_dcsync_rights,
    "tier0_acl_exposure": score_tier0_acl_exposure,
    "domain_settings": score_domain_settings,
    "trusts": score_trusts,
    "dc_legacy_protocols": score_dc_legacy_protocols,
    "entra_connect_footprint": score_entra_connect_footprint,
    "backup_account_risks": score_backup_account_risks,
    "pre_win2000_access": score_pre_win2000_access,
    "operator_group_members": score_operator_group_members,
    "orphaned_admin_count": score_orphaned_admin_count,
}

# All 24 metric keys this scorer understands: the rubric's twelve in
# rubric-table order, then the ACL / identity six, the virtualization and
# backup two and the deferred AD four. ``privileged_not_protected``,
# ``esx_admins_group`` and ``ds_heuristics`` need more than their own rows,
# so they are scored outside ``_SIMPLE_SCORE_FUNCTIONS``, and
# ``tier0_acl_exposure`` reads the operator group members file as well.
ATTACK_PATHS_METRIC_KEYS: List[str] = [
    "kerberoastable",
    "asrep_roastable",
    "unconstrained_delegation",
    "constrained_delegation",
    "rbcd",
    "shadow_credentials",
    "privileged_not_protected",
    "laps_coverage",
    "gpp_passwords",
    "ldap_bind_test",
    "adcs_vulnerable_templates",
    "adcs_ca_config",
    "dcsync_rights",
    "tier0_acl_exposure",
    "domain_settings",
    "trusts",
    "dc_legacy_protocols",
    "entra_connect_footprint",
    "esx_admins_group",
    "backup_account_risks",
    "pre_win2000_access",
    "ds_heuristics",
    "operator_group_members",
    "orphaned_admin_count",
]

# Files stored per domain for context: no score and no override. The ACL
# principal members file raises a CAP entry of its own through its derived
# count (``acl_principal_members``); the inventory raises none.
ATTACK_PATHS_CONTEXT_KEYS: List[str] = ["virt_backup_inventory", "acl_principal_members"]

# Metrics whose missing file means "not assessed" (score ``None``, left out of
# the aggregate) instead of the 1 every other metric gives. The DC legacy
# protocol file is not produced for AWS Managed AD. The deferred AD checks are
# written only by runs of the script from 2026-12-21 on: a project whose run
# came before keeps the score it had.
ATTACK_PATHS_NOT_ASSESSED_WITHOUT_FILE = frozenset(
    {"dc_legacy_protocols", "pre_win2000_access", "ds_heuristics", "operator_group_members", "orphaned_admin_count"}
)

# Count rules that are not simply ``len(rows)``, for the upload handler.
ATTACK_PATHS_COUNT_FUNCTIONS: Dict[str, Callable[[Sequence[Mapping[str, Any]]], int]] = {
    "laps_coverage": count_laps_not_covered,
    "dcsync_rights": count_dcsync_rights,
    "domain_settings": count_domain_settings,
    "trusts": count_trusts,
    "dc_legacy_protocols": count_dc_legacy_protocols,
    "entra_connect_footprint": count_entra_connect_footprint,
    "esx_admins_group": count_esx_admins_group,
    "backup_account_risks": count_backup_account_risks,
    "pre_win2000_access": count_pre_win2000_access,
    "ds_heuristics": count_ds_heuristics,
    "operator_group_members": count_operator_group_members,
    "orphaned_admin_count": count_orphaned_admin_count,
}

# The metrics whose file can hold rows that could not be read in full (the
# script's own ``Unknown``, a blank, a word the spec does not list); each gets
# a ``{metric}_unknown`` count beside its count. For ``dc_legacy_protocols``
# the count is of domain controllers, as its spec says; for the rest, of rows.
ATTACK_PATHS_UNKNOWN_COUNT_FUNCTIONS: Dict[str, Callable[[Sequence[Mapping[str, Any]]], int]] = {
    "dcsync_rights": unknown_dcsync_rights,
    "tier0_acl_exposure": unknown_tier0_acl_exposure,
    "domain_settings": unknown_domain_settings,
    "trusts": unknown_trusts,
    "dc_legacy_protocols": unknown_dc_legacy_protocols,
    "entra_connect_footprint": unknown_entra_connect_footprint,
    "esx_admins_group": unknown_esx_admins_group,
    "backup_account_risks": unknown_backup_account_risks,
    "pre_win2000_access": unknown_pre_win2000_access,
    "ds_heuristics": unknown_ds_heuristics,
    "operator_group_members": unknown_operator_group_members,
    "orphaned_admin_count": unknown_orphaned_admin_count,
    "acl_principal_members": unknown_acl_principal_members,
}


def unknown_count(metric: str, rows: Optional[Sequence[Mapping[str, Any]]]) -> int:
    """Return the ``{metric}_unknown`` count: what could not be read in full.

    A row that does not say whether it is a finding never scores and is never
    counted as one. A finding that leaves out what sets its tier is scored on
    the lowest tier and counted here too. One of the twelve rubric metrics
    gives 0: every row of those files is a finding.
    """

    count_fn = ATTACK_PATHS_UNKNOWN_COUNT_FUNCTIONS.get(metric)
    return count_fn(rows or []) if count_fn else 0


# The assessor-override field names, one per metric, stored alongside each
# domain's count fields in workbook_data["ad_attack_paths"]["domains"][i].
ATTACK_PATHS_SCORE_OVERRIDE_FIELDS: List[str] = [
    f"{metric_key}_score_override" for metric_key in ATTACK_PATHS_METRIC_KEYS
]


def _domain_key(entry: Optional[Mapping[str, Any]]) -> str:
    """Return a normalized (lowercased, stripped) domain name for matching."""

    if not isinstance(entry, Mapping):
        return ""
    value = entry.get("domain") or entry.get("name") or ""
    return str(value).strip().lower()


def _domain_rows(
    artifacts: Mapping[str, Any], domain_key: str, metric_key: str
) -> List[Mapping[str, Any]]:
    """Return the uploaded CSV rows for one domain's one metric."""

    domain_entry = artifacts.get(domain_key) if isinstance(artifacts, Mapping) else None
    if not isinstance(domain_entry, Mapping):
        return []
    rows = domain_entry.get(metric_key)
    if not isinstance(rows, list):
        return []
    return [row for row in rows if isinstance(row, Mapping)]


def _domain_privileged_count(ad_domain_entry: Optional[Mapping[str, Any]]) -> int:
    """Sum domain_admins + ent_admins for a single AD domain entry."""

    total = 0
    if not isinstance(ad_domain_entry, Mapping):
        return total
    for field in ("domain_admins", "ent_admins"):
        value = ad_domain_entry.get(field)
        if isinstance(value, bool):
            continue
        if isinstance(value, (int, float)):
            # Never raises: a number with no whole form adds nothing.
            total += safe_int(value, 0)
    return total


def _score_override(domain_entry: Mapping[str, Any], metric_key: str) -> Optional[int]:
    """Return a valid 1-6 assessor override for a metric, or None if not set."""

    if not isinstance(domain_entry, Mapping):
        return None
    value = domain_entry.get(f"{metric_key}_score_override")
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)) and 1 <= value <= 6:
        return int(value)
    return None


def _domain_has_file(artifacts: Mapping[str, Any], domain_key: str, metric_key: str) -> bool:
    """Say whether a file is stored for one domain's one metric (an empty file counts)."""

    domain_entry = artifacts.get(domain_key) if isinstance(artifacts, Mapping) else None
    return isinstance(domain_entry, Mapping) and isinstance(domain_entry.get(metric_key), list)


def _context_flag(context: Optional[Mapping[str, Any]], key: str) -> bool:
    """Read a yes/no fact from ``context``, at the top level or under ``facts``."""

    if not isinstance(context, Mapping):
        return False
    value = context.get(key)
    if value is None and isinstance(context.get("facts"), Mapping):
        value = context["facts"].get(key)
    if isinstance(value, str):
        return value.strip().lower() in {"yes", "true", "1"}
    return bool(value)


def compute_aggregate(metric_scores: Mapping[str, Optional[int]]) -> Optional[float]:
    """Aggregate = max of the per-check scores, +0.5 (capped at 6) if 2+ checks scored >=5."""

    scores = [score for score in metric_scores.values() if isinstance(score, (int, float))]
    if not scores:
        return None

    aggregate = float(max(scores))
    high_count = sum(1 for score in scores if score >= 5)
    if high_count >= 2:
        aggregate = min(aggregate + 0.5, 6.0)
    return aggregate


def score_attack_paths_domain(
    artifacts: Mapping[str, Any],
    domain_entry: Mapping[str, Any],
    ad_domain_entry: Optional[Mapping[str, Any]],
    context: Optional[Mapping[str, Any]] = None,
    missing_file_is_not_assessed: bool = False,
) -> Dict[str, Any]:
    """Score one domain's AD Attack Paths metrics, honoring any assessor overrides.

    ``artifacts`` is ``Project.data_artifacts["ad_attack_paths"]``. ``domain_entry``
    is this domain's entry from ``workbook_data["ad_attack_paths"]["domains"]``
    (carries any ``{metric}_score_override`` values). ``ad_domain_entry`` is the
    matching (by domain name) entry from ``workbook_data["ad"]["domains"]``, used
    only for the Privileged-NotProtected denominator. ``context`` carries facts
    from outside the domain's own files; the one read here is
    ``vsphere_default_admin_group`` (the vSphere review found a host using the
    default admin group), at the top level or under ``facts``.

    A metric in ``ATTACK_PATHS_NOT_ASSESSED_WITHOUT_FILE`` whose file was not
    uploaded scores ``None`` and is left out of the aggregate. So does one of
    the eight later metrics whose file holds rows but none that could be
    read: it is not assessed, and an override is how the assessor scores it.
    """

    domain_key = _domain_key(domain_entry)

    metric_scores: Dict[str, Optional[int]] = {}
    for metric_key in ATTACK_PATHS_METRIC_KEYS:
        override = _score_override(domain_entry, metric_key)
        if override is not None:
            metric_scores[metric_key] = override
            continue
        # With ``missing_file_is_not_assessed`` (a project scoped by profile,
        # depth and size) that holds for every metric: a file nobody uploaded
        # was not checked, and is never a 1. A file with no rows was checked.
        if (
            missing_file_is_not_assessed or metric_key in ATTACK_PATHS_NOT_ASSESSED_WITHOUT_FILE
        ) and not _domain_has_file(artifacts, domain_key, metric_key):
            metric_scores[metric_key] = None
            continue
        rows = _domain_rows(artifacts, domain_key, metric_key)
        if metric_key == "privileged_not_protected":
            total_privileged = _domain_privileged_count(ad_domain_entry)
            metric_scores[metric_key] = score_privileged_not_protected(rows, total_privileged)
        elif metric_key == "esx_admins_group":
            metric_scores[metric_key] = score_esx_admins_group(
                rows, _context_flag(context, "vsphere_default_admin_group")
            )
        elif metric_key == "ds_heuristics":
            metric_scores[metric_key] = score_ds_heuristics(
                rows, _domain_rows(artifacts, domain_key, "pre_win2000_access")
            )
        elif metric_key == "tier0_acl_exposure":
            operator_rows = (
                _domain_rows(artifacts, domain_key, "operator_group_members")
                if _domain_has_file(artifacts, domain_key, "operator_group_members")
                else None
            )
            metric_scores[metric_key] = score_tier0_acl_exposure(rows, operator_rows)
        else:
            metric_scores[metric_key] = _SIMPLE_SCORE_FUNCTIONS[metric_key](rows)

    return {"metric_scores": metric_scores, "aggregate": compute_aggregate(metric_scores)}


def score_attack_paths(
    artifacts: Optional[Mapping[str, Any]],
    attack_paths_domains: Optional[Sequence[Mapping[str, Any]]] = None,
    ad_domains: Optional[Sequence[Mapping[str, Any]]] = None,
    context: Optional[Mapping[str, Any]] = None,
    missing_file_is_not_assessed: bool = False,
) -> Dict[str, Any]:
    """Score every AD Attack Paths domain and roll up a project-wide summary.

    ``artifacts`` is ``Project.data_artifacts["ad_attack_paths"]`` (domain -> metric
    -> parsed CSV rows). ``attack_paths_domains`` is
    ``workbook_data["ad_attack_paths"]["domains"]`` — drives which domains get
    scored and carries any assessor score overrides. ``ad_domains`` is
    ``workbook_data["ad"]["domains"]``, matched by domain name to cross-reference
    the Privileged-NotProtected denominator for that same domain. ``context`` is
    passed to every domain (see ``score_attack_paths_domain``).

    Returns ``{"domains": {name: {"metric_scores": ..., "aggregate": ...}},
    "metric_scores": {...}, "aggregate": ...}`` — the top-level ``metric_scores``/
    ``aggregate`` are project-wide roll-ups (the worst value across domains, per
    metric and overall), kept at the same keys the Scoring card and IAM grading
    already read. A metric no domain could assess rolls up to ``None``.
    """

    artifacts = artifacts if isinstance(artifacts, Mapping) else {}

    ad_domains_by_key: Dict[str, Mapping[str, Any]] = {}
    if isinstance(ad_domains, Sequence):
        for entry in ad_domains:
            if isinstance(entry, Mapping):
                key = _domain_key(entry)
                if key:
                    ad_domains_by_key[key] = entry

    domains_result: Dict[str, Any] = {}
    if isinstance(attack_paths_domains, Sequence):
        for domain_entry in attack_paths_domains:
            if not isinstance(domain_entry, Mapping):
                continue
            domain_name = (domain_entry.get("domain") or domain_entry.get("name") or "").strip()
            if not domain_name:
                continue
            ad_domain_entry = ad_domains_by_key.get(_domain_key(domain_entry))
            domains_result[domain_name] = score_attack_paths_domain(
                artifacts, domain_entry, ad_domain_entry, context, missing_file_is_not_assessed
            )

    if not domains_result and missing_file_is_not_assessed:
        # Nothing was uploaded for any domain: nothing was assessed.
        return {
            "domains": {},
            "metric_scores": {metric_key: None for metric_key in ATTACK_PATHS_METRIC_KEYS},
            "aggregate": None,
        }
    if not domains_result:
        # No domains configured at all: fall back to the same "everything
        # clean" baseline every individual check already returns for 0 rows.
        baseline_scores = {metric_key: 1 for metric_key in ATTACK_PATHS_METRIC_KEYS}
        return {
            "domains": {},
            "metric_scores": baseline_scores,
            "aggregate": compute_aggregate(baseline_scores),
        }

    rollup_metric_scores: Dict[str, Optional[int]] = {}
    for metric_key in ATTACK_PATHS_METRIC_KEYS:
        assessed = [
            result["metric_scores"][metric_key]
            for result in domains_result.values()
            if result["metric_scores"][metric_key] is not None
        ]
        rollup_metric_scores[metric_key] = max(assessed) if assessed else None

    domain_aggregates = [
        result["aggregate"]
        for result in domains_result.values()
        if result["aggregate"] is not None
    ]
    aggregate = max(domain_aggregates) if domain_aggregates else None

    return {
        "domains": domains_result,
        "metric_scores": rollup_metric_scores,
        "aggregate": aggregate,
    }


# ---------------------------------------------------------------------------
# What the upload handler, the labels, the CAP map, the rubric dialog and the
# upload rows need for the eight later metrics and the context file. The
# twelve rubric metrics keep theirs where they already live (``views.py``,
# ``data_parsers.py``).
# ---------------------------------------------------------------------------

# Same shape as ``ATTACK_PATHS_CSV_HEADER_MAP`` in ``views.py``: per file, the
# lower-cased header and the column label the stored rows are keyed by. Every
# column the specs fix is required; they name no optional column.
ATTACK_PATHS_NEW_CSV_HEADER_MAP: Dict[str, Dict[str, str]] = {
    "dcsync_rights": {
        "domain": "Domain",
        "principal": "Principal",
        "getchanges": "GetChanges",
        "getchangesall": "GetChangesAll",
        "getchangesfiltered": "GetChangesFiltered",
        "dcsynccapable": "DCSyncCapable",
        "inherited": "Inherited",
        "note": "Note",
    },
    "tier0_acl_exposure": {
        "domain": "Domain",
        "targettype": "TargetType",
        "target": "Target",
        "principal": "Principal",
        "right": "Right",
        "appliesto": "AppliesTo",
        "inherited": "Inherited",
    },
    "domain_settings": {
        "domain": "Domain",
        "setting": "Setting",
        "value": "Value",
        "finding": "Finding",
        "detail": "Detail",
    },
    "trusts": {
        "domain": "Domain",
        "trustpartner": "TrustPartner",
        "direction": "Direction",
        "trusttype": "TrustType",
        "trustattributes": "TrustAttributes",
        "intraforest": "IntraForest",
        "sidfiltering": "SIDFiltering",
        "selectiveauth": "SelectiveAuth",
        "findings": "Findings",
    },
    "dc_legacy_protocols": {
        "dc": "DC",
        "setting": "Setting",
        "value": "Value",
        "finding": "Finding",
        "detail": "Detail",
        "readmethod": "ReadMethod",
    },
    "entra_connect_footprint": {
        "domain": "Domain",
        "object": "Object",
        "type": "Type",
        "detail": "Detail",
        "passwordlastset": "PasswordLastSet",
        "dayssincepwdset": "DaysSincePwdSet",
        "finding": "Finding",
    },
    "esx_admins_group": {
        "domain": "Domain",
        "group": "Group",
        "exists": "Exists",
        "member": "Member",
        "membertype": "MemberType",
        "finding": "Finding",
        "detail": "Detail",
    },
    "backup_account_risks": {
        "domain": "Domain",
        "account": "Account",
        "source": "Source",
        "enabled": "Enabled",
        "flags": "Flags",
        "dayssincepwdset": "DaysSincePwdSet",
        "lastlogondate": "LastLogonDate",
        "spn": "SPN",
    },
    "pre_win2000_access": {
        "domain": "Domain",
        "member": "Member",
        "membersid": "MemberSID",
        "finding": "Finding",
        "severity": "Severity",
    },
    # Forest-wide: no ``Domain`` column, so not filtered by domain on upload.
    "ds_heuristics": {
        "forest": "Forest",
        "dsheuristics": "dSHeuristics",
        "anonymousoperations": "AnonymousOperations",
        "finding": "Finding",
        "detail": "Detail",
    },
    "operator_group_members": {
        "domain": "Domain",
        "group": "Group",
        "member": "Member",
        "membertype": "MemberType",
        "enabled": "Enabled",
        "via": "Via",
        "dayssincepwdset": "DaysSincePwdSet",
        "lastlogondate": "LastLogonDate",
        "finding": "Finding",
    },
    "orphaned_admin_count": {
        "domain": "Domain",
        "account": "Account",
        "objectclass": "ObjectClass",
        "enabled": "Enabled",
        "inheritanceblocked": "InheritanceBlocked",
        "dayssincepwdset": "DaysSincePwdSet",
        "finding": "Finding",
    },
    "acl_principal_members": {
        "source": "Source",
        "domain": "Domain",
        "principal": "Principal",
        "member": "Member",
        "membertype": "MemberType",
        "enabled": "Enabled",
        "tier0": "Tier0",
    },
    "virt_backup_inventory": {
        "domain": "Domain",
        "object": "Object",
        "objecttype": "ObjectType",
        "role": "Role",
        "signals": "Signals",
        "confidence": "Confidence",
        "operatingsystem": "OperatingSystem",
        "enabled": "Enabled",
        "passwordlastset": "PasswordLastSet",
        "lastlogondate": "LastLogonDate",
    },
}

# What a cell of each file may hold, for the upload handler to enforce the way
# ``option_uploads.read_upload`` enforces ``UploadSpec.cell_rules``: a file
# with a cell that breaks its column's rule is refused whole. Only the columns
# that decide a score, a count or a CAP entry are listed, each with the words
# its spec documents. A column whose values the spec leaves open has no
# choice rule; the scorers above read an unexpected value there as unknown.
#
# Left out on purpose: ``Direction`` of the trusts file (the spec lists three
# words, but the script writes what ``Get-ADTrust`` reports, which can also be
# ``Disabled``) and ``ReadMethod`` of the DC legacy protocols file (only
# ``Failed`` matters, and a row that could not be read has ``Finding =
# Unknown`` as well).
_YES_NO_RULE = CellRule("choice", ("Yes", "No"), required=True)
_FINDING_RULE = CellRule("choice", ("Yes", "No", "Info", "Unknown"), required=True)
_REQUIRED_TEXT = CellRule("text", required=True)
# ``N/A`` for a group, ``-`` on a row that names no member.
_DEFERRED_ENABLED_RULE = CellRule("choice", ("True", "False", "N/A", "Unknown", "-"), required=True)

ATTACK_PATHS_NEW_CELL_RULES: Dict[str, Dict[str, CellRule]] = {
    "dcsync_rights": {
        "Principal": _REQUIRED_TEXT,
        "DCSyncCapable": _YES_NO_RULE,
    },
    "tier0_acl_exposure": {
        "TargetType": CellRule(
            "choice",
            (
                "DomainRoot",
                "AdminSDHolder",
                "DCOU",
                "krbtgt",
                "Administrator",
                "PrivilegedGroup",
                "PrivilegedUser",
                "Tier0GPO",
            ),
            required=True,
        ),
        "Principal": _REQUIRED_TEXT,
        "Right": CellRule(
            "choice",
            (
                "GenericAll",
                "GenericWrite",
                "WriteDacl",
                "WriteOwner",
                "WriteProperty",
                "Self",
                "ExtendedRight",
                "CreateChild",
                "Owner",
            ),
            required=True,
        ),
        # ``-`` when the right applies to nothing in particular.
        "AppliesTo": _REQUIRED_TEXT,
    },
    "domain_settings": {
        "Setting": CellRule(
            "choice",
            (
                "MachineAccountQuota",
                "KrbtgtPasswordAgeDays",
                "RODCKrbtgtPasswordAgeDays",
                "AdministratorEnabled",
                "AdministratorPasswordAgeDays",
            ),
            required=True,
        ),
        "Finding": _FINDING_RULE,
    },
    "trusts": {
        "TrustPartner": _REQUIRED_TEXT,
        # ``-`` for a trust with no finding.
        "Findings": _REQUIRED_TEXT,
    },
    "dc_legacy_protocols": {
        "DC": _REQUIRED_TEXT,
        "Setting": CellRule(
            "choice",
            (
                "LmCompatibilityLevel",
                "NoLMHash",
                "LLMNR",
                "mDNS",
                "NetBIOS-NS",
                "LdapChannelBinding",
                "PrintSpooler",
            ),
            required=True,
        ),
        "Finding": _FINDING_RULE,
    },
    "entra_connect_footprint": {
        "Type": CellRule("choice", ("SyncAccount", "SeamlessSSO", "HybridJoinSCP"), required=True),
        "Finding": _FINDING_RULE,
    },
    "esx_admins_group": {
        "Group": CellRule(
            "choice", ("ESX Admins", "ESXi Admins", "ESX Admin", "Account Operators"), required=True
        ),
        "Exists": CellRule("choice", ("Yes", "No", "Unknown"), required=True),
        # ``-`` when there is none; ``(no members)`` on the Account Operators row.
        "Member": _REQUIRED_TEXT,
        "Finding": _FINDING_RULE,
    },
    "backup_account_risks": {
        "Account": _REQUIRED_TEXT,
        # ``BackupOperators``, ``ServiceAccountMatch`` or both: read token by token above.
        "Source": _REQUIRED_TEXT,
        "Enabled": CellRule("choice", ("True", "False", "Unknown"), required=True),
    },
    "pre_win2000_access": {
        # ``(none)`` for an empty group, ``-`` where the member could not be read.
        "Member": _REQUIRED_TEXT,
        "Finding": _FINDING_RULE,
        "Severity": CellRule("choice", ("High", "-"), required=True),
    },
    "ds_heuristics": {
        "Forest": _REQUIRED_TEXT,
        "AnonymousOperations": CellRule("choice", ("Allowed", "Blocked (default)", "Unknown"), required=True),
        "Finding": CellRule("choice", ("Yes", "No", "Unknown"), required=True),
    },
    "operator_group_members": {
        # A fixed English label whatever the directory's language.
        "Group": CellRule(
            "choice",
            (
                "Account Operators",
                "Server Operators",
                "Backup Operators",
                "Print Operators",
                "DnsAdmins",
                "Schema Admins",
            ),
            required=True,
        ),
        "Member": _REQUIRED_TEXT,
        "Enabled": _DEFERRED_ENABLED_RULE,
        "Finding": _FINDING_RULE,
    },
    "orphaned_admin_count": {
        "Account": _REQUIRED_TEXT,
        "Enabled": _DEFERRED_ENABLED_RULE,
        "InheritanceBlocked": CellRule("choice", ("True", "False", "Unknown", "-"), required=True),
        "Finding": _FINDING_RULE,
    },
    "acl_principal_members": {
        "Source": CellRule("choice", ("DCSync", "Tier0ACL"), required=True),
        "Principal": _REQUIRED_TEXT,
        "Member": _REQUIRED_TEXT,
        "Enabled": _DEFERRED_ENABLED_RULE,
        "Tier0": CellRule("choice", ("Yes", "No", "-"), required=True),
    },
    "virt_backup_inventory": {
        "ObjectType": CellRule("choice", ("Computer", "User"), required=True),
        "Role": CellRule("choice", ("Hypervisor", "VirtMgmt", "Backup", "Unknown"), required=True),
        "Confidence": CellRule("choice", ("High", "Medium", "Low"), required=True),
    },
}

# The columns of each file that hold prose. The handler may cut an over-long
# cell there; anywhere else an over-long cell means the file is not what it
# should be.
ATTACK_PATHS_NEW_FREE_TEXT_HEADERS: Dict[str, tuple] = {
    "dcsync_rights": ("Note",),
    "domain_settings": ("Detail",),
    "dc_legacy_protocols": ("Detail",),
    "entra_connect_footprint": ("Detail",),
    "esx_admins_group": ("Detail",),
    "ds_heuristics": ("Detail",),
    # The nested groups a member was reached through, joined with " > ".
    "operator_group_members": ("Via",),
}

# The files whose ``Domain`` column is a distinguished name and must go
# through ``filter_rows_for_domain`` on upload. ``dc_legacy_protocols`` has a
# ``DC`` column instead and is not filtered.
ATTACK_PATHS_DOMAIN_FILTERED_KEYS: List[str] = [
    key for key, headers in ATTACK_PATHS_NEW_CSV_HEADER_MAP.items() if "domain" in headers
]

ATTACK_PATHS_NEW_METRIC_LABELS: Dict[str, str] = {
    "dcsync_rights": "DCSync Rights",
    "tier0_acl_exposure": "Tier-0 ACL Exposure",
    "domain_settings": "Domain Settings",
    "trusts": "Domain Trusts",
    "dc_legacy_protocols": "DC Legacy Protocols",
    "entra_connect_footprint": "Entra Connect Footprint",
    "esx_admins_group": "ESX Admins Group",
    "backup_account_risks": "Backup Account Risks",
    "pre_win2000_access": "Pre-Windows 2000 Access",
    "ds_heuristics": "dSHeuristics",
    "operator_group_members": "Operator Group Members",
    "orphaned_admin_count": "Orphaned adminCount",
}

# The spec gives the inventory file no title; this one is for its upload row.
ATTACK_PATHS_CONTEXT_LABELS: Dict[str, str] = {
    "virt_backup_inventory": "Virtualization & Backup Infrastructure",
    "acl_principal_members": "ACL Principal Members",
}

# Raised when the domain's count for the metric is greater than 0. Issue text,
# recommendation and score are the specs' own; ``short_action`` is one line of
# at most 140 characters for the Express findings summary.
ATTACK_PATHS_NEW_CAP_ENTRIES: Dict[str, Dict[str, Any]] = {
    "dcsync_rights": {
        "issue": "Non-Administrative Principals Hold Directory Replication (DCSync) Rights",
        "recommendation": (
            "Remove `Replicating Directory Changes` and `Replicating Directory Changes All` from every "
            "principal that is not a domain controller or a documented synchronization account, and "
            "reset the krbtgt password twice if misuse cannot be ruled out."
        ),
        "score": 10,
        "short_action": (
            "Remove directory replication (DCSync) rights from every principal that is not a domain "
            "controller or a documented synchronization account."
        ),
    },
    "tier0_acl_exposure": {
        "issue": "Non-Privileged Principals Hold Control Rights over Tier-0 Active Directory Objects",
        "recommendation": (
            "Remove write, ownership and delegation rights held by non-tier-0 principals on the domain "
            "root, AdminSDHolder, the Domain Controllers OU, privileged groups and accounts, and the "
            "Group Policy Objects linked to them."
        ),
        "score": 9,
        "short_action": (
            "Remove write, ownership and delegation rights held by non-tier-0 principals on tier-0 "
            "Active Directory objects and the GPOs linked to them."
        ),
    },
    "domain_settings": {
        "issue": "Domain Settings Permit Machine Account Creation or Retain Aged Privileged Credentials",
        "recommendation": (
            "Set `ms-DS-MachineAccountQuota` to 0, rotate the krbtgt password twice and then on a "
            "180-day schedule, and rotate the built-in Administrator password at least annually."
        ),
        "score": 6,
        "short_action": (
            "Set ms-DS-MachineAccountQuota to 0, rotate the krbtgt password twice, and rotate the "
            "built-in Administrator password at least annually."
        ),
    },
    "trusts": {
        "issue": "Domain Trusts Are Configured Without SID Filtering or With Delegation Enabled",
        "recommendation": (
            "Enable SID filtering (quarantine) on external trusts, remove the treat-as-external flag "
            "from forest trusts, disable TGT delegation across trust boundaries, and require AES on "
            "every trust."
        ),
        "score": 8,
        "short_action": (
            "Enable SID filtering on external trusts, remove treat-as-external from forest trusts, "
            "disable TGT delegation and require AES on every trust."
        ),
    },
    "dc_legacy_protocols": {
        "issue": "Domain Controllers Permit Legacy Authentication and Name-Resolution Protocols",
        "recommendation": (
            "Set `LmCompatibilityLevel` to 5 and `NoLMHash` to 1, enforce LDAP channel binding, stop "
            "and disable the Print Spooler, and disable LLMNR and NetBIOS over TCP/IP on all domain "
            "controllers."
        ),
        "score": 7,
        "short_action": (
            "Set LmCompatibilityLevel to 5 and NoLMHash to 1, enforce LDAP channel binding, and disable "
            "the Print Spooler, LLMNR and NetBIOS on all DCs."
        ),
    },
    "entra_connect_footprint": {
        "issue": "Entra Seamless SSO Kerberos Key Has Not Been Rotated",
        "recommendation": (
            "Roll over the `AZUREADSSOACC` Kerberos decryption key at least every 30 days and remove "
            "sync accounts left behind by retired Entra Connect servers."
        ),
        "score": 5,
        "short_action": (
            "Roll over the AZUREADSSOACC Kerberos decryption key at least every 30 days and remove "
            "sync accounts left by retired Entra Connect servers."
        ),
    },
    "esx_admins_group": {
        "issue": "Active Directory Group Membership Grants Administrative Control of VMware ESXi Hosts",
        "recommendation": (
            "Remove non-administrative accounts from the ESX Admins group, or stop using Active "
            "Directory for ESXi host administration. Update ESXi to 8.0 U3 or later and set the host "
            "options that control the admin group so that a group cannot be created to gain host access."
        ),
        "score": 9,
        "short_action": (
            "Remove non-administrative accounts from the ESX Admins group, or stop using Active "
            "Directory for ESXi host administration."
        ),
    },
    "backup_account_risks": {
        "issue": (
            "Backup Service Accounts and Backup Operators Members Hold Excessive or Weakly Protected "
            "Privileges"
        ),
        "recommendation": (
            "Remove backup service accounts from Domain Admins and grant only the rights the backup "
            "product documents. Empty the Backup Operators group or limit it to dedicated accounts. "
            "Remove service principal names that are not needed, require Kerberos pre-authentication, "
            "and rotate these passwords at least annually."
        ),
        "score": 8,
        "short_action": (
            "Remove backup service accounts from Domain Admins and grant only the rights the backup "
            "product documents."
        ),
    },
    "pre_win2000_access": {
        "issue": "Anonymous Users Can Read the Directory Through Pre-Windows 2000 Compatible Access",
        "recommendation": (
            "Remove Anonymous Logon and Everyone from the Pre-Windows 2000 Compatible Access group, and remove "
            "Authenticated Users as well where no legacy system depends on it."
        ),
        "score": 8,
        "short_action": (
            "Remove Anonymous Logon and Everyone (and Authenticated Users where nothing needs it) from "
            "Pre-Windows 2000 Compatible Access."
        ),
    },
    "ds_heuristics": {
        "issue": "The Active Directory Forest Permits Anonymous LDAP Operations",
        "recommendation": (
            "Reset the seventh character of the forest's `dSHeuristics` attribute to 0 (or clear the attribute) "
            "so that anonymous LDAP access is limited to the rootDSE."
        ),
        "score": 8,
        "short_action": (
            "Reset the seventh character of the forest's dSHeuristics attribute so anonymous LDAP access stops "
            "at the rootDSE."
        ),
    },
    "operator_group_members": {
        "issue": "Built-In Operator Groups, DnsAdmins or Schema Admins Hold Active Members",
        "recommendation": (
            "Empty Account Operators, Server Operators, Print Operators, Backup Operators, DnsAdmins and Schema "
            "Admins, and delegate only the specific rights each administrative task needs."
        ),
        "score": 7,
        "short_action": (
            "Empty the operator groups, DnsAdmins and Schema Admins, and delegate only the specific rights each "
            "task needs."
        ),
    },
    "orphaned_admin_count": {
        "issue": "Accounts Keep Protected-Account Permissions After Leaving Privileged Groups",
        "recommendation": (
            "Clear `adminCount` and re-enable permission inheritance on the accounts and groups that are no "
            "longer members of a protected group."
        ),
        "score": 5,
        "short_action": (
            "Clear adminCount and re-enable permission inheritance on accounts that have left every protected "
            "group."
        ),
    },
    "acl_principal_members": {
        "issue": "Non-Administrative Accounts Hold Tier-0 Rights Through Group Membership",
        "recommendation": (
            "Remove the accounts that are not administrators from the groups that hold directory replication "
            "(DCSync) or tier-0 control rights, or remove the right from the group."
        ),
        "score": 9,
        "short_action": (
            "Remove non-administrative accounts from groups that hold DCSync or tier-0 rights, or remove the "
            "right from the group."
        ),
    },
}

# One line per tier of each scoring table, lowest first, for the rubric help dialog.
ATTACK_PATHS_NEW_RUBRIC: Dict[str, List[tuple]] = {
    "dcsync_rights": [
        (1, "No rows"),
        (2, "No principal can DCSync (partial replication rights only), or the only one is a single "
            "Entra Connect sync account"),
        (3, "Two or more Entra Connect sync accounts can DCSync"),
        (6, "Any unexpected principal can DCSync"),
    ],
    "tier0_acl_exposure": [
        (1, "No rows"),
        (2, "Only operator groups (Account, Server, Print, Backup Operators) hold rights, and the operator "
            "group members file shows no enabled member of them (or was not uploaded)"),
        (4, "An Exchange group holds a link or indirect right, or another principal an indirect right "
            "(SPN write, create child, owner of a privileged user)"),
        (5, "An Exchange group holds a takeover right, or another principal can link a GPO"),
        (6, "A broad group (Everyone, Authenticated Users, Domain Users and the like) holds any right, "
            "or another principal holds a takeover right. An operator group with an enabled member is scored "
            "as another principal"),
    ],
    "domain_settings": [
        (1, "No setting is flagged"),
        (3, "krbtgt password flagged and up to 365 days old, a read-only DC krbtgt password flagged, "
            "or the Administrator password flagged and up to 1,095 days old"),
        (4, "Machine account quota above 0, krbtgt password 366 to 1,095 days old, or the "
            "Administrator password older than 1,095 days (or flagged with the account enabled)"),
        (5, "krbtgt password older than 1,095 days, or the Administrator password older than 1,095 "
            "days with the account enabled"),
    ],
    "trusts": [
        (1, "No trust has a finding"),
        (3, "RC4 only, or SID filtering relaxed on an inbound-only trust"),
        (5, "SID filtering disabled or a forest trust treated as external on an outbound or "
            "bidirectional trust, or TGT delegation enabled across a trust"),
        (6, "Two or more trusts score 5"),
    ],
    "dc_legacy_protocols": [
        (1, "No setting is flagged"),
        (2, "LLMNR or NetBIOS name resolution enabled on some domain controllers"),
        (3, "LLMNR or NetBIOS enabled on every domain controller, or LDAP channel binding not "
            "enforced on some"),
        (4, "LDAP channel binding not enforced on any domain controller, Print Spooler running, or "
            "LmCompatibilityLevel of 3, 4 or not set"),
        (5, "LmCompatibilityLevel of 0, 1 or 2, or LM hashes stored"),
    ],
    "entra_connect_footprint": [
        (1, "No rows, or nothing flagged and at most one sync account"),
        (2, "Two or more sync accounts and nothing flagged"),
        (3, "Seamless SSO key flagged and up to 365 days old"),
        (4, "Seamless SSO key older than 365 days"),
    ],
    "esx_admins_group": [
        (1, "Nothing flagged"),
        (4, "The group is missing while an ESXi host is domain-joined, and Account Operators has no "
            "members"),
        (5, "The group is missing and Account Operators has members, or the group has one or more "
            "non-administrator members"),
        (6, "Ten or more non-administrator members, or any when the vSphere review shows a host using "
            "the default admin group"),
    ],
    "backup_account_risks": [
        (1, "No flags, or a Domain Admin who is also in Backup Operators"),
        (2, "Password never expires only"),
        (3, "AdminCount set or a password older than 365 days"),
        (4, "A Backup Operators member that is not a Domain Admin, or a roastable account"),
        (5, "A backup service account in Domain Admins, unconstrained delegation, or a roastable "
            "Backup Operators member"),
        (6, "A backup service account in Domain Admins that is also roastable"),
    ],
    "pre_win2000_access": [
        (1, "Nothing flagged (Authenticated Users is the default member and is not a finding)"),
        (6, "Anonymous Logon or Everyone is a member"),
    ],
    "ds_heuristics": [
        (1, "Anonymous LDAP operations blocked (the default)"),
        (5, "Anonymous LDAP operations allowed beyond the rootDSE"),
        (6, "Allowed, and Anonymous Logon or Everyone is in Pre-Windows 2000 Compatible Access"),
    ],
    "operator_group_members": [
        (1, "No enabled member"),
        (3, "An enabled member of Print or Server Operators"),
        (4, "An enabled member of Account or Backup Operators, or of DnsAdmins"),
        (5, "Any member of Schema Admins"),
    ],
    "orphaned_admin_count": [
        (1, "None"),
        (3, "An enabled account, or a group, still carries adminCount=1 outside every protected group"),
    ],
}

# The file name each upload expects, as IAM_Audit.ps1 writes it.
ATTACK_PATHS_NEW_FILE_HINTS: Dict[str, str] = {
    "dcsync_rights": "<client>_AD_DCSync-Rights.csv",
    "tier0_acl_exposure": "<client>_AD_Tier0-ACL-Exposure.csv",
    "domain_settings": "<client>_AD_Domain-Settings.csv",
    "trusts": "<client>_AD_Trusts.csv",
    "dc_legacy_protocols": "<client>_AD_DC-Legacy-Protocols.csv",
    "entra_connect_footprint": "<client>_AD_Entra-Connect-Footprint.csv",
    "esx_admins_group": "<client>_AD_ESX-Admins-Group.csv",
    "backup_account_risks": "<client>_AD_Backup-Account-Risks.csv",
    "virt_backup_inventory": "<client>_AD_Virt-Backup-Infrastructure.csv",
    "pre_win2000_access": "<client>_AD_PreWin2000-Access.csv",
    "ds_heuristics": "<client>_AD_DsHeuristics.csv (forest-wide: upload it under each domain of the forest)",
    "operator_group_members": "<client>_AD_Operator-Group-Members.csv",
    "orphaned_admin_count": "<client>_AD_Orphaned-AdminCount.csv",
    "acl_principal_members": "<client>_AD_ACL-Principal-Members.csv",
}


def derived_domain_values(domain_artifacts: Optional[Mapping[str, Any]]) -> Dict[str, Any]:
    """Return the values kept on a domain entry that come only from its uploaded files.

    The page does not post these, so they are worked out again on every
    rebuild: what each new file left unread (``{metric}_unknown``), the
    counts of the virtualization and backup inventory, and how many rows the
    Entra Connect file holds (any row means the domain is synced to
    Entra ID), and the enabled accounts that are not administrators behind
    the DCSync and tier-0 principals (D-5). A value is ``None`` while its
    file has not been uploaded, and
    an inventory count is ``None`` when the file holds no row that could be
    read.
    """

    artifacts = domain_artifacts if isinstance(domain_artifacts, Mapping) else {}
    values: Dict[str, Any] = {}
    for metric_key in ATTACK_PATHS_UNKNOWN_COUNT_FUNCTIONS:
        rows = artifacts.get(metric_key)
        values[f"{metric_key}_unknown"] = unknown_count(metric_key, rows) if isinstance(rows, list) else None

    inventory = artifacts.get("virt_backup_inventory")
    if isinstance(inventory, list):
        values.update(virt_backup_inventory_counts(inventory))
    else:
        values.update(
            {
                "virt_backup_computers": None,
                "virt_backup_hypervisors": None,
                "virt_backup_low_confidence": None,
                "virt_backup_esxi_joined": None,
                "virt_backup_unknown": None,
            }
        )

    footprint = artifacts.get("entra_connect_footprint")
    values["entra_connect_rows"] = len(footprint) if isinstance(footprint, list) else None

    # Who the DCSync and tier-0 principals stand for (D-5), for the report and the CAP entry.
    values.update(acl_principal_member_counts(artifacts.get("acl_principal_members")))

    # The deferred checks' counts follow the stored rows under the rules of now, so a
    # count kept from an upload under earlier rules (or for a file since removed) is
    # neither reported nor turned into a CAP entry.
    for metric in DEFERRED_REPORT_METRICS:
        rows = artifacts.get(metric)
        values[metric] = ATTACK_PATHS_COUNT_FUNCTIONS[metric](rows) if isinstance(rows, list) else None
    return values


ATTACK_PATHS_DERIVED_DOMAIN_KEYS: List[str] = list(derived_domain_values(None))
