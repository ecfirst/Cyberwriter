"""Checking the numbers in a workbook before it is taken into a project.

An imported workbook is a JSON file, so a count in it can be anything: a
fraction, text, ``1e999``. The scorers read such a value as "not known"
(``ghostwriter.rolodex.numbers``), but a file that holds one is a mistake
worth telling the person who uploaded it about, before the project's
workbook is replaced with it.

``COUNT_FIELDS`` names where the workbook holds counts: a path, and the
keys under it. In a path ``[]`` stands for each entry of a list and ``*``
for any key. It covers every count a scorer reads from the workbook,
typed or worked out from an upload: a rebuild works the second kind out
again where the option is in scope, but a file that holds one that is not
a count is still a file with a mistake in it, and the value stays where no
rebuild replaces it. ``tests/test_ca_part_c_round2.py`` reads the scorers'
source and fails when one reads a count that is not listed here.

``PART_OF`` names pairs of counts where one is part of the other, so a
part larger than its whole is a mistake (more captive guest networks than
open networks).
"""

from __future__ import annotations

import math
from typing import Any, FrozenSet, List, Mapping, Sequence, Tuple

from ghostwriter.rolodex import numbers

Path = Tuple[str, ...]

_SEVERITY_TOTALS = frozenset({"unique", "unique_high", "unique_med", "unique_low"})
# Typed on the Nexpose cards or worked out from the validation files, with the typed values kept.
_VALIDATION_COUNTS = frozenset(
    {
        "validated_tested", "validated_exploitable", "validated_tested_typed", "validated_exploitable_typed",
        "validated_not_tested",
    }
)

# Worked out from the Nexpose and Active Directory comparison files.
_AD_COMPARISON_COUNTS = frozenset({"matched", "ad_only_active", "nexpose_only_windows", "no_name"})
# Worked out from a Comprehensive's build selection and summary files.
_FULL_SCAN_COUNTS = frozenset(
    {
        "builds", "workstations_selected", "reference_missing", "unassigned_selected", "hosts_discovered",
        "servers_and_devices",
    }
)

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
    (
        ("external_nexpose",),
        _VALIDATION_COUNTS | frozenset({"total", "total_high", "total_med", "total_low"}),
    ),
    (
        ("internal_nexpose",),
        _VALIDATION_COUNTS
        | frozenset(
            {
                "hosts_scanned", "access_full", "access_limited", "access_failed", "total", "total_high",
                "total_med", "total_low",
            }
        ),
    ),
    (("internal_nexpose", "sample"), frozenset({"hosts_selected"})),
    (("internal_nexpose", "ad_comparison"), _AD_COMPARISON_COUNTS),
    (("internal_nexpose", "full_scan"), _FULL_SCAN_COUNTS),
    (("internal_nexpose", "full_scan", "sites", "[]"), _FULL_SCAN_COUNTS),
    (("internal_nexpose", "ad_comparison", "sites", "[]"), _AD_COMPARISON_COUNTS),
    (("iot_iomt_nexpose",), frozenset({"devices_scanned"})),
    (
        ("firewall",),
        _SEVERITY_TOTALS
        | frozenset(
            {
                "majority_count", "minority_count", "complexity_count", "rules_total", "rules_no_reason",
                "rules_any_any", "os_known_exploited", "rules_total_typed", "rules_no_reason_typed",
                "rules_any_any_typed", "rules_any_any_untrusted", "rules_reason_mismatch", "rules_too_broad",
                "rules_disabled",
            }
        ),
    ),
    (("firewall", "rule_review_firewalls", "[]"), frozenset({"rules_total", "rules_no_reason", "rules_any_any"})),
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
                # Worked out from the wireless uploads where they are in scope.
                "rogue_confirmed", "undeclared_count", "psk_recovered_count",
                # What was typed, kept while the facilities' survey workbooks give the counts.
                "open_count_typed", "psk_count_typed", "hidden_count_typed", "rogue_count_typed",
            }
        ),
    ),
    (
        ("wireless", "facilities", "[]"),
        frozenset(
            {
                "open_count", "psk_count", "hidden_count", "rogue_count",
                "open_count_typed", "psk_count_typed", "hidden_count_typed", "rogue_count_typed",
            }
        ),
    ),
    (
        ("endpoint", "domains", "[]"),
        frozenset({"total_computers", "audited_computers", "systems_ood", "open_wifi"}),
    ),
    (("endpoint", "endpoint_totals"), frozenset({"audited_computers", "systems_ood"})),
    (("endpoint", "cloud"), frozenset({"missing", "protected", "unread"})),
    (("cloud_config", "platforms", "*"), frozenset({"pass", "fail", "manual", "not_assessed"})),
    (("cloud_config",), frozenset({"pass", "fail"})),
    (("iam_cloud_config",), frozenset({"pass", "fail"})),
    (("system_config",), frozenset({"manual", "not_assessed"})),
    (("db_benchmark", "instances", "[]"), frozenset({"pass", "fail", "manual", "not_assessed"})),
    (("db_benchmark",), frozenset({"pass_total", "fail_total"})),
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

# (where, the part, the whole, the part in words, the whole in words).
PART_OF: Tuple[Tuple[Path, str, str, str, str], ...] = (
    (("wireless",), "open_captive_guest_count", "open_count", "captive guest networks", "open networks"),
    (("firewall",), "rules_no_reason", "rules_total", "rules with no stated reason", "rules reviewed"),
    (("firewall",), "rules_any_any", "rules_total", "any-to-any rules", "rules reviewed"),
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


def part_whole_problems(workbook: Any) -> List[Tuple[str, str]]:
    """Return ``(where, what is wrong)`` for each count that is larger than the count it is part of.

    Only where both are there and are counts: a blank on either side says
    nothing, and a value that is not a count is reported as that.
    """

    found: List[Tuple[str, str]] = []
    for path, part_key, whole_key, part_words, whole_words in PART_OF:
        for where, holder in _targets(workbook, path):
            if not isinstance(holder, Mapping):
                continue
            part = numbers.whole_number(holder.get(part_key))
            whole = numbers.whole_number(holder.get(whole_key))
            if part is not None and whole is not None and part > whole:
                found.append(
                    (
                        f"{where}.{part_key}",
                        f"{part_words} ({part}) cannot be more than {whole_words} ({whole})",
                    )
                )
    return found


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
                if value is None or (isinstance(value, str) and not value.strip()):
                    continue
                place = f"{where}.{key}"
                if place in seen:
                    continue
                if isinstance(value, bool):
                    seen.add(place)
                    found.append((place, "a yes or no is not a number"))
                elif numbers.finite_number(value, minimum=0, maximum=numbers.MAX_COUNT) is None:
                    seen.add(place)
                    found.append((place, "this is not a number from 0 up"))
    for place, problem in part_whole_problems(workbook):
        if place not in seen:
            seen.add(place)
            found.append((place, problem))
    rest: List[Tuple[str, str]] = []
    _unusable_anywhere(workbook, "", rest)
    for place, problem in rest:
        if place not in seen:
            seen.add(place)
            found.append((place, problem))
    return found[:MAX_PROBLEMS]
