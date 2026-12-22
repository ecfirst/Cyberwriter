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
import re
from typing import Any, Dict, List, Mapping, Optional, Tuple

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
#
# Two rules are stricter than the script, and agree with it on a normal
# cracking file (each account once, each with its hash):
#
# * Only a 32-character hexadecimal value is a hash. A blank, ``N/A`` or any
#   other text held by two accounts says nothing about their passwords.
# * Count is the number of distinct accounts (the username, whatever its
#   case), the same set Usernames lists. A row repeated for one account is
#   one account, and an account listed with two different hashes is in no
#   group: the file does not say which is its password.
EMPTY_NT_HASH = "31d6cfe0d16ae931b73c59d7e0c089c0"  # the NTLM hash of an empty password
BLANK_PASSWORD_LABEL = "(blank password)"
NOT_CRACKED_LABEL = "Not Cracked"
# The accounts of a group were cracked to more than one password: one hash
# cannot have two, so the file contradicts itself and neither is reported.
CONFLICTING_PASSWORD_LABEL = "(conflicting values in the file)"
DUPLICATES_HEADERS: Tuple[str, ...] = ("NTLM Hash", "NTLM Password", "Count", "Usernames")
USERNAME_SEPARATOR = "; "
NTLM_HASH_PATTERN = re.compile(r"^[0-9a-f]{32}$")
# Why rows of the cracking file were left out of the ``duplicates`` tab. Counts only, never values.
EXCLUSION_REASONS: Tuple[str, ...] = ("invalid_hash", "no_username", "ambiguous_account")


def _csv_value(row: Any, key: str) -> str:
    """Read a column of a password CSV row whatever the case of its header, trimmed."""

    return csv_exact(row, key).strip()


def csv_exact(row: Any, key: str) -> str:
    """Read a column as it is written. A recovered password's spaces are part of it (review CW-PW-05)."""

    if not isinstance(row, Mapping):
        return ""
    for current_key, value in row.items():
        if str(current_key or "").lower().strip() == key:
            return "" if value is None else str(value)
    return ""


def is_password_column(header: Any) -> bool:
    """Say whether a column holds a recovered password, whose text is kept exactly as written."""

    return "password" in str(header or "").lower()


def password_domain_key(row: Any) -> str:
    """The key the password artifacts file a row's domain under."""

    return _csv_value(row, "domain").lower() or "nodomain"


def rows_by_domain(raw_rows: Any) -> Dict[str, list]:
    """Split the rows of the cracking file by the key their domain is filed under, once."""

    grouped: Dict[str, list] = {}
    for row in raw_rows or []:
        if isinstance(row, Mapping):
            grouped.setdefault(password_domain_key(row), []).append(row)
    return grouped


def group_duplicate_hashes(domain_rows: Any) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
    """Return the hashes two or more of a domain's accounts hold, and the rows that could not be used.

    Each group is ``{"hash", "password", "accounts"}``, ``accounts`` being
    the usernames (first spelling seen) sorted without regard to case. Most
    shared first, then by hash. The second value counts, per reason in
    ``EXCLUSION_REASONS``, the rows left out: no valid hash, no username, or
    an account listed with more than one hash. Disabled, machine and
    uncracked accounts are grouped like any other.
    """

    excluded = {reason: 0 for reason in EXCLUSION_REASONS}
    accounts: Dict[str, Dict[str, Any]] = {}
    for row in domain_rows or []:
        if not isinstance(row, Mapping):
            continue
        ntlm_hash = _csv_value(row, "ntlm hash").lower()
        if not NTLM_HASH_PATTERN.match(ntlm_hash):
            excluded["invalid_hash"] += 1
            continue
        username = _csv_value(row, "username")
        if not username:
            excluded["no_username"] += 1
            continue
        account = accounts.setdefault(username.lower(), {"name": username, "hashes": set(), "rows": []})
        account["hashes"].add(ntlm_hash)
        account["rows"].append(row)

    holders: Dict[str, list] = {}
    for key in sorted(accounts):
        account = accounts[key]
        if len(account["hashes"]) > 1:
            excluded["ambiguous_account"] += len(account["rows"])
            continue
        holders.setdefault(next(iter(account["hashes"])), []).append(account)

    groups: List[Dict[str, Any]] = []
    for ntlm_hash, members in holders.items():
        if len(members) < 2:
            continue
        if ntlm_hash == EMPTY_NT_HASH:
            password = BLANK_PASSWORD_LABEL
        else:
            # Compared as written: " secret " and "secret" are two passwords, and a password
            # of spaces only is a password.
            cracked = {
                csv_exact(row, "ntlm password")
                for member in members
                for row in member["rows"]
                if _csv_value(row, "ntlm state").lower() != "not cracked" and csv_exact(row, "ntlm password") != ""
            }
            if len(cracked) == 1:
                password = next(iter(cracked))
            elif cracked:
                password = CONFLICTING_PASSWORD_LABEL
            else:
                password = NOT_CRACKED_LABEL
        groups.append({"hash": ntlm_hash, "password": password, "accounts": [member["name"] for member in members]})
    groups.sort(key=lambda group: (-len(group["accounts"]), group["hash"]))
    return groups, excluded


def duplicate_entry(group: Mapping[str, Any]) -> Dict[str, Any]:
    """One row of the ``duplicates`` tab, keyed by ``DUPLICATES_HEADERS``, from a group."""

    accounts = list(group.get("accounts") or [])
    return {
        "NTLM Hash": group.get("hash", ""),
        "NTLM Password": group.get("password", ""),
        "Count": len(accounts),
        "Usernames": USERNAME_SEPARATOR.join(accounts),
    }


def build_duplicate_hash_rows(domain_rows: Any) -> list:
    """Return one row for each NTLM hash that two or more of a domain's accounts hold.

    Each row has the hash, the recovered password (``(blank password)`` for
    the empty hash, ``Not Cracked`` when no account holding it was cracked),
    how many accounts hold it, and their usernames. Most shared first. The
    rules are those of :func:`group_duplicate_hashes`.
    """

    return [duplicate_entry(group) for group in group_duplicate_hashes(domain_rows)[0]]


def stored_duplicate_groups(domain_payload: Any) -> List[Dict[str, Any]]:
    """The groups a domain's stored ``duplicates`` list supports, for a domain whose rows are not kept.

    A stored list is a summary worked out earlier, possibly by older rules,
    so it is not taken as it stands (review CW-PW-03). Only entries in the
    current layout are read, and each is held to the rules the rows are:
    a 32-character hex hash, usernames that are not blank, counted without
    regard to case, and two or more distinct accounts. An account listed
    under two hashes is in neither group. Whatever passes is still a
    summary: the workbook marks it as not verified against the rows. An
    older entry (a count per cracked password) or an older empty list says
    nothing about shared hashes and gives no group.
    """

    stored = domain_payload.get("duplicates") if isinstance(domain_payload, Mapping) else None
    candidates: List[Dict[str, Any]] = []
    holders: Dict[str, set] = {}
    for entry in stored if isinstance(stored, list) else []:
        if not isinstance(entry, Mapping) or "NTLM Hash" not in entry:
            continue
        ntlm_hash = str(entry.get("NTLM Hash") or "").strip().lower()
        if not NTLM_HASH_PATTERN.match(ntlm_hash):
            continue
        accounts: Dict[str, str] = {}
        for name in str(entry.get("Usernames") or "").split(USERNAME_SEPARATOR):
            name = name.strip()
            if name:
                accounts.setdefault(name.lower(), name)
        for key in accounts:
            holders.setdefault(key, set()).add(ntlm_hash)
        candidates.append({"hash": ntlm_hash, "password": str(entry.get("NTLM Password") or ""), "accounts": accounts})

    groups: List[Dict[str, Any]] = []
    for candidate in candidates:
        accounts = {
            key: name for key, name in candidate["accounts"].items() if holders.get(key) == {candidate["hash"]}
        }
        if len(accounts) < 2:
            continue
        password = BLANK_PASSWORD_LABEL if candidate["hash"] == EMPTY_NT_HASH else candidate["password"]
        groups.append(
            {"hash": candidate["hash"], "password": password, "accounts": [accounts[key] for key in sorted(accounts)]}
        )
    # One group per hash: two stored entries for the same hash do not say which accounts are right.
    counts: Dict[str, int] = {}
    for group in groups:
        counts[group["hash"]] = counts.get(group["hash"], 0) + 1
    groups = [group for group in groups if counts[group["hash"]] == 1]
    groups.sort(key=lambda group: (-len(group["accounts"]), group["hash"]))
    return groups
