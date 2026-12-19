"""Checking the numbers in a workbook before it is taken into a project.

An imported workbook is a JSON file, so a count in it can be anything: a
fraction, text, ``1e999``. The scorers read such a value as "not known"
(``ghostwriter.rolodex.numbers``), but a file that holds one is a mistake
worth telling the person who uploaded it about, before the project's
workbook is replaced with it.

``COUNT_FIELDS`` names where the workbook holds counts: a path, and the
keys under it. In a path ``[]`` stands for each entry of a list and ``*``
for any key.
"""

from __future__ import annotations

import math
from typing import Any, FrozenSet, List, Mapping, Sequence, Tuple

from ghostwriter.rolodex import numbers

Path = Tuple[str, ...]

_SEVERITY_TOTALS = frozenset({"unique", "unique_high", "unique_med", "unique_low"})

COUNT_FIELDS: Tuple[Tuple[Path, FrozenSet[str]], ...] = (
    (
        ("osint",),
        frozenset(
            {
                "total_domains", "total_hostnames", "total_ips", "total_cloud", "total_buckets",
                "total_squat", "total_leaks", "breach_accounts", "breach_with_password",
                "usernames_enumerated",
            }
        ),
    ),
    (("dns",), frozenset({"unique"})),
    (("dns", "records", "[]"), frozenset({"total"})),
    (
        ("web",),
        frozenset({"combined_unique", "combined_unique_high", "combined_unique_med", "combined_unique_low"}),
    ),
    (("external_nexpose",), frozenset({"validated_tested", "validated_exploitable"})),
    (
        ("internal_nexpose",),
        frozenset(
            {
                "validated_tested", "validated_exploitable", "hosts_scanned", "access_full",
                "access_limited", "access_failed",
            }
        ),
    ),
    (("internal_nexpose", "sample"), frozenset({"hosts_selected"})),
    (("iot_iomt_nexpose",), frozenset({"devices_scanned"})),
    (
        ("firewall",),
        _SEVERITY_TOTALS
        | frozenset(
            {
                "majority_count", "minority_count", "complexity_count", "rules_total", "rules_no_reason",
                "rules_any_any", "os_known_exploited",
            }
        ),
    ),
    (("snmp",), frozenset({"total_strings", "total_systems"})),
    (
        ("sql",),
        frozenset(
            {
                "total_open", "weak_creds", "listeners", "non_default_port", "open_data_stores",
                "unencrypted", "unsupported", "internet_exposed", "not_in_ad", "ad_not_seen",
                "sql_login_allowed", "sql_elevated",
            }
        ),
    ),
    (("sql", "unsupported_dbs"), frozenset({"count"})),
    (("password",), frozenset({"hashes_tested"})),
    (
        ("password", "policies", "[]"),
        frozenset({"passwords_cracked", "enabled_accounts", "min_length", "lockout_threshold", "history"}),
    ),
    (("password", "policies", "[]", "admin_cracked"), frozenset({"count"})),
    (
        ("wireless",),
        frozenset(
            {
                "open_count", "psk_count", "hidden_count", "rogue_count", "open_captive_guest_count",
            }
        ),
    ),
    (
        ("wireless", "facilities", "[]"),
        frozenset({"open_count", "psk_count", "hidden_count", "rogue_count"}),
    ),
    (
        ("endpoint", "domains", "[]"),
        frozenset({"total_computers", "audited_computers", "systems_ood", "open_wifi"}),
    ),
    (("cloud_config", "platforms", "*"), frozenset({"pass", "fail", "manual", "not_assessed"})),
    (("cloud_config",), frozenset({"pass", "fail"})),
    (("iam_cloud_config",), frozenset({"pass", "fail"})),
    (("system_config",), frozenset({"manual", "not_assessed"})),
    (("db_benchmark", "instances", "[]"), frozenset({"pass", "fail", "manual", "not_assessed"})),
    (
        ("ad", "domains", "[]"),
        frozenset(
            {
                "domain_admins", "ent_admins", "exp_passwords", "passwords_never_exp", "inactive_accounts",
                "generic_accounts", "old_passwords", "generic_logins", "enabled_accounts", "total_accounts",
            }
        ),
    ),
    (
        ("ad", "domains", "[]", "old_password_counts"),
        frozenset({"compliant", "30_days", "90_days", "180_days", "1_year", "2_year", "3_year", "never"}),
    ),
    (
        ("ad", "domains", "[]", "inactive_account_counts"),
        frozenset(
            {"active", "30_days", "45_days", "90_days", "180_days", "1_year", "2_year", "3_year", "never"}
        ),
    ),
)

# Numbers that may carry a fraction: averages across the systems reviewed.
MEASURE_FIELDS: Tuple[Tuple[Path, FrozenSet[str]], ...] = (
    (("system_config",), frozenset({"average_pass", "average_fail"})),
)

MAX_PROBLEMS = 12


def _targets(data: Any, path: Sequence[str], shown: str = "") -> List[Tuple[str, Any]]:
    """Return ``(where, value)`` for everything ``path`` leads to in ``data``."""

    if not path:
        return [(shown, data)]
    step, rest = path[0], path[1:]
    if step == "[]":
        if not isinstance(data, list):
            return []
        found: List[Tuple[str, Any]] = []
        for index, item in enumerate(data):
            found.extend(_targets(item, rest, f"{shown}[{index + 1}]"))
        return found
    if not isinstance(data, Mapping):
        return []
    if step == "*":
        found = []
        for key, item in data.items():
            found.extend(_targets(item, rest, f"{shown}.{key}" if shown else str(key)))
        return found
    if step not in data:
        return []
    return _targets(data[step], rest, f"{shown}.{step}" if shown else step)


def _unusable_anywhere(data: Any, shown: str, found: List[Tuple[str, str]]) -> None:
    """Note every number that is not finite, or is too large to mean anything, wherever it is."""

    if len(found) >= MAX_PROBLEMS:
        return
    if isinstance(data, Mapping):
        for key, item in data.items():
            _unusable_anywhere(item, f"{shown}.{key}" if shown else str(key), found)
    elif isinstance(data, list):
        for index, item in enumerate(data):
            _unusable_anywhere(item, f"{shown}[{index + 1}]", found)
    elif isinstance(data, bool) or data is None:
        return
    elif isinstance(data, float) and not math.isfinite(data):
        found.append((shown, "the number is not finite"))
    elif isinstance(data, (int, float)) and abs(data) > numbers.MAX_NUMBER:
        found.append((shown, "the number is too large"))


def invalid_workbook_numbers(workbook: Any) -> List[Tuple[str, str]]:
    """Return ``(where, what is wrong)`` for each number in ``workbook`` that cannot be used.

    A blank is never a problem: a count that is not filled in is simply
    not known. At most :data:`MAX_PROBLEMS` are returned.
    """

    found: List[Tuple[str, str]] = []
    seen = set()
    for path, keys in COUNT_FIELDS:
        for where, holder in _targets(workbook, path):
            if not isinstance(holder, Mapping):
                continue
            for key in sorted(keys):
                if key not in holder:
                    continue
                problem = numbers.whole_number_problem(holder.get(key))
                place = f"{where}.{key}"
                if problem and place not in seen:
                    seen.add(place)
                    found.append((place, problem))
    for path, keys in MEASURE_FIELDS:
        for where, holder in _targets(workbook, path):
            if not isinstance(holder, Mapping):
                continue
            for key in sorted(keys):
                value = holder.get(key)
                if value in (None, "") or isinstance(value, bool):
                    continue
                place = f"{where}.{key}"
                if numbers.finite_number(value, minimum=0, maximum=numbers.MAX_COUNT) is None and place not in seen:
                    seen.add(place)
                    found.append((place, "this is not a number from 0 up"))
    rest: List[Tuple[str, str]] = []
    _unusable_anywhere(workbook, "", rest)
    for place, problem in rest:
        if place not in seen:
            seen.add(place)
            found.append((place, problem))
    return found[:MAX_PROBLEMS]
