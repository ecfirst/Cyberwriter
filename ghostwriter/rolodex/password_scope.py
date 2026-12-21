"""Hash cracking results, and whether the project's scope includes them.

On a Profile, Depth and Size project hash extraction and cracking is its own
scope item (``iam-hash``). With it out of scope nothing was extracted or
tested, so a count or a finding kept from an earlier scope is not a result of
this assessment: the scores, the report values, the corrective actions and
the AI review inputs all leave it out. Blank, never zero: "none cracked" would
be a claim nobody tested.

Nothing stored is changed here. Every function returns a copy, so the values
are used again as soon as the item is back in scope.
"""

from __future__ import annotations

# Standard Libraries
from typing import Any, Dict, Mapping, Optional, Tuple

OPTION_ID = "iam.password"
FLAG = "hashes_cracked"

# Per-policy answers that only hash extraction and cracking can give.
CRACKING_POLICY_KEYS: Tuple[str, ...] = (
    "passwords_cracked",
    "strong_passwords",
    "admin_cracked",
    "admin_cracked_confirm",
    "lanman_stored",
    "enabled_accounts",
    "password_pattern",
)
# Values of the password area worked out from them.
CRACKING_AREA_KEYS: Tuple[str, ...] = ("admin_cracked_count", "lanman_count", "hashes_tested")
# Report strings and totals of ``data_responses["password"]``.
CRACKING_SUMMARY_TEXT_KEYS: Tuple[str, ...] = (
    "cracked_count_str",
    "cracked_finding_string",
    "cracked_risk_string",
    "cracked_risk_string_rt",
    "enabled_count_string",
    "admin_cracked_string",
    "admin_cracked_doms",
    "lanman_list_string",
)
CRACKING_SUMMARY_NUMBER_KEYS: Tuple[str, ...] = ("total_cracked",)
# Each domain's values, as the corrective action plan reads them.
CRACKING_DOMAIN_KEYS: Tuple[str, ...] = ("passwords_cracked", "enabled_accounts", "admin_cracked", "lanman")
# The analyst's risk for the passwords cracked in a domain.
CRACKING_ENTRY_KEYS: Tuple[str, ...] = ("risk",)
CRACKING_CAP_ISSUES: Tuple[str, ...] = ("Weak passwords in use", "LANMAN password hashing enabled")

_EMPTY_POLICY_VALUES: Dict[str, Any] = {
    "admin_cracked": {"confirm": None, "count": None},
    "password_pattern": {"confirm": None, "passwords": []},
}


def password_cracking_in_scope(project: Any) -> bool:
    """Return whether hash cracking is part of this project's assessment.

    Always on a tier project. On a Profile, Depth and Size project it is read
    from the scope as resolved and stored on the project, never from a value
    the page posts or a marker kept in the workbook.
    """

    if not getattr(project, "is_ca_model", False):
        return True
    resolver = getattr(project, "_ca_resolved", None)
    resolved = resolver() if callable(resolver) else {}
    flags = resolved.get("option_flags") if isinstance(resolved, Mapping) else None
    option = flags.get(OPTION_ID) if isinstance(flags, Mapping) else None
    return bool(option.get(FLAG)) if isinstance(option, Mapping) else False


def context_cracking_in_scope(context: Any) -> bool:
    """The same answer from a scoring context."""

    if not isinstance(context, Mapping) or not context.get("is_ca_model"):
        return True
    flags = context.get("option_flags")
    option = flags.get(OPTION_ID) if isinstance(flags, Mapping) else None
    return bool(option.get(FLAG)) if isinstance(option, Mapping) else False


def scope_password_workbook(workbook_data: Any, in_scope: bool) -> Any:
    """Return the workbook with each policy's cracking answers blank when out of scope."""

    if in_scope or not isinstance(workbook_data, Mapping):
        return workbook_data
    area = workbook_data.get("password")
    if not isinstance(area, Mapping):
        return workbook_data
    scoped_area = dict(area)
    for key in CRACKING_AREA_KEYS:
        if key in scoped_area:
            scoped_area[key] = None
    policies = scoped_area.get("policies")
    if isinstance(policies, list):
        scoped_policies = []
        for policy in policies:
            if not isinstance(policy, Mapping):
                scoped_policies.append(policy)
                continue
            scoped = dict(policy)
            for key in CRACKING_POLICY_KEYS:
                if key in scoped:
                    empty = _EMPTY_POLICY_VALUES.get(key)
                    scoped[key] = dict(empty) if isinstance(empty, dict) else None
            scoped_policies.append(scoped)
        scoped_area["policies"] = scoped_policies
    scoped_workbook = dict(workbook_data)
    scoped_workbook["password"] = scoped_area
    return scoped_workbook


def mark_cracking_scope(workbook_data: Any, in_scope: bool) -> Any:
    """Return the workbook with its scope marker set from the scope, on a copy when it differs.

    The marker a report reads is the scope's answer, never one a page
    posted or an earlier rebuild left.
    """

    area = workbook_data.get("password") if isinstance(workbook_data, Mapping) else None
    if not isinstance(area, Mapping) or area.get(FLAG) is in_scope:
        return workbook_data
    marked = dict(workbook_data)
    marked["password"] = dict(area, **{FLAG: in_scope})
    return marked


def blank_cracking_summary(section: Dict[str, Any]) -> None:
    """Blank the cracking strings and totals of a section being rebuilt, in place."""

    for key in CRACKING_SUMMARY_TEXT_KEYS:
        if key in section:
            section[key] = ""
    for key in CRACKING_SUMMARY_NUMBER_KEYS:
        if key in section:
            section[key] = None


def scope_password_summary(summary: Any, in_scope: bool) -> Any:
    """Return the password answers with the cracking strings and totals blank when out of scope."""

    if in_scope or not isinstance(summary, Mapping):
        return summary
    scoped = dict(summary)
    for key in CRACKING_SUMMARY_TEXT_KEYS:
        if key in scoped:
            scoped[key] = ""
    for key in CRACKING_SUMMARY_NUMBER_KEYS:
        if key in scoped:
            scoped[key] = None
    entries = scoped.get("entries")
    if isinstance(entries, list):
        scoped["entries"] = [
            {key: value for key, value in entry.items() if key not in CRACKING_ENTRY_KEYS}
            if isinstance(entry, Mapping)
            else entry
            for entry in entries
        ]
    return scoped


def scope_password_domain_values(domain_values: Any, in_scope: bool) -> Any:
    """Return each domain's values with the cracking ones blank when out of scope."""

    if in_scope or not isinstance(domain_values, Mapping):
        return domain_values
    scoped: Dict[str, Any] = {}
    for domain, values in domain_values.items():
        if isinstance(values, Mapping):
            scoped[domain] = {key: (None if key in CRACKING_DOMAIN_KEYS else value) for key, value in values.items()}
        else:
            scoped[domain] = values
    return scoped


def scope_password_cap(cap: Any, in_scope: bool) -> Any:
    """Return the corrective action plan without the cracking findings when out of scope."""

    if in_scope or not isinstance(cap, Mapping):
        return cap
    section = cap.get("password")
    if not isinstance(section, Mapping):
        return cap
    scoped_section = dict(section)
    for key, value in section.items():
        scoped_section[key] = _without_cracking_issues(value)
    scoped_cap = dict(cap)
    scoped_cap["password"] = scoped_section
    return scoped_cap


def _without_cracking_issues(value: Any, depth: int = 0) -> Any:
    """Drop the cracking findings from a map of findings, or of domains to findings."""

    if not isinstance(value, Mapping) or depth > 2:
        return value
    kept: Dict[str, Any] = {}
    for key, item in value.items():
        if key in CRACKING_CAP_ISSUES:
            continue
        cleaned = _without_cracking_issues(item, depth + 1)
        if isinstance(item, Mapping) and item and not cleaned and depth == 0:
            # A domain left with no finding is not listed.
            continue
        kept[key] = cleaned
    return kept


# What the extracted hashes were read into: every row of the cracking file
# (hashes and recovered passwords among its columns), the lists made from it
# for each domain, and the counts of those lists.
ARTIFACT_KEY = "password"


def scope_password_artifacts(artifacts: Any, in_scope: bool) -> Any:
    """Return the artifacts without the cracking file's contents when out of scope, on a copy.

    Nothing of it is left for a report template to read: not the rows, not
    the per-domain lists and not their counts. What is stored stays stored.
    """

    if in_scope or not isinstance(artifacts, Mapping) or ARTIFACT_KEY not in artifacts:
        return artifacts
    return {key: value for key, value in artifacts.items() if key != ARTIFACT_KEY}


def scoped_response(
    response: Tuple[Any, Any, Any], in_scope: bool
) -> Tuple[Any, Any, Optional[Any]]:
    """Apply the scope to what ``build_workbook_password_response`` returns."""

    summary, domain_values, domains = response
    return scope_password_summary(summary, in_scope), scope_password_domain_values(domain_values, in_scope), domains


# The ``duplicates`` tab of the password workbook, as ``passwordProcessing.ps1``
# writes it: accounts that share an NTLM hash share a password, cracked or
# not, so reuse is found by hash over every account of the domain.
EMPTY_NT_HASH = "31d6cfe0d16ae931b73c59d7e0c089c0"  # the NTLM hash of an empty password
BLANK_PASSWORD_LABEL = "(blank password)"
NOT_CRACKED_LABEL = "Not Cracked"
DUPLICATES_HEADERS: Tuple[str, ...] = ("NTLM Hash", "NTLM Password", "Count", "Usernames")
USERNAME_SEPARATOR = "; "


def _csv_value(row: Any, key: str) -> str:
    """Read a column of a password CSV row whatever the case of its header."""

    if not isinstance(row, Mapping):
        return ""
    for current_key, value in row.items():
        if str(current_key or "").lower().strip() == key:
            return str(value or "").strip()
    return ""


def password_domain_key(row: Any) -> str:
    """The key the password artifacts file a row's domain under."""

    return _csv_value(row, "domain").lower() or "nodomain"


def build_duplicate_hash_rows(domain_rows: Any) -> list:
    """Return one row for each NTLM hash that two or more of a domain's accounts hold.

    Every account counts: disabled, machine and uncracked ones too. Each row
    has the hash, the recovered password (``(blank password)`` for the empty
    hash, ``Not Cracked`` when no account holding it was cracked), how many
    accounts hold it, and their usernames. Most shared first.
    """

    groups: Dict[str, list] = {}
    for row in domain_rows or []:
        ntlm_hash = _csv_value(row, "ntlm hash").lower()
        if ntlm_hash:
            groups.setdefault(ntlm_hash, []).append(row)

    duplicates = []
    for ntlm_hash, members in groups.items():
        if len(members) < 2:
            continue
        if ntlm_hash == EMPTY_NT_HASH:
            password = BLANK_PASSWORD_LABEL
        else:
            password = next(
                (
                    _csv_value(member, "ntlm password")
                    for member in members
                    if _csv_value(member, "ntlm state").lower() != "not cracked"
                    and _csv_value(member, "ntlm password")
                ),
                NOT_CRACKED_LABEL,
            )
        usernames: Dict[str, str] = {}
        for member in members:
            username = _csv_value(member, "username")
            usernames.setdefault(username.lower(), username)
        duplicates.append(
            {
                "NTLM Hash": ntlm_hash,
                "NTLM Password": password,
                "Count": len(members),
                "Usernames": USERNAME_SEPARATOR.join(usernames[key] for key in sorted(usernames)),
            }
        )
    duplicates.sort(key=lambda entry: (-entry["Count"], entry["NTLM Hash"]))
    return duplicates


def duplicates_table_rows(domain_key: Any, domain_payload: Any, raw_rows: Any) -> list:
    """Return the cells of a domain's ``duplicates`` tab, in ``DUPLICATES_HEADERS`` order.

    Artifacts stored before the tab was grouped by hash hold a count for each
    cracked password instead. Those are worked out again from the stored rows
    of the cracking file, so the tab has one layout whenever it was uploaded.
    """

    stored = domain_payload.get("duplicates") if isinstance(domain_payload, Mapping) else None
    entries = [entry for entry in stored if isinstance(entry, Mapping)] if isinstance(stored, list) else []
    if not isinstance(stored, list) or any("NTLM Hash" not in entry for entry in entries):
        key = str(domain_key or "").strip().lower() or "nodomain"
        entries = build_duplicate_hash_rows(
            [row for row in raw_rows or [] if password_domain_key(row) == key]
        )
    return [[entry.get(header, "") for header in DUPLICATES_HEADERS] for entry in entries]
