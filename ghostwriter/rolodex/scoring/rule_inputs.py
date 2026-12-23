"""The options scored from the rule table, and the named values their rules read.

Each option here has one small function that turns what the project holds
into a handful of named values (CA model spec, sections 8.2 and 9). The
rules themselves are data: :mod:`ghostwriter.rolodex.scoring.rule_defaults`
ships the starting set, and the "Scoring rules" screens change them.

What every function keeps to (section 8.3):

* It returns ``None`` when there is nothing to assess, so the option is not
  assessed. It never returns zeros in place of data that is missing.
* A value that is not known is ``None``. A rule that compares it does not
  fire, so an unknown never raises or lowers a score.
* A count that answers a question from several places (several domains,
  several files) is known only when every place is. Part of it can show
  that something was found; it cannot show that nothing was (``_found``).
* A check the project's scope leaves out is not an unknown. Its value is
  ``NOT_IN_SCOPE``: nothing can be found by a check that is not made.
* What is known only by inference is inferred only where it must be so: no
  listener, so no listener with a weak password.
* A value that depends on size is a share: of the hosts scanned, of the
  accounts enabled, of the settings checked.

Most of these options have a definition already (their card, their uploads,
their derived values). The definition is kept as it is and gains ``inputs``;
a few options that had none are defined here. Every one starts in advisory
mode: its computed score is shown beside the score the analyst types.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from ghostwriter.rolodex import numbers
from ghostwriter.rolodex.scoring import (
    benchmarks,
    database,
    endpoint_cloud,
    firewall_rule_review,
    internal_scan,
    typed_fields,
    wireless_extra,
)
from ghostwriter.rolodex.scoring.common import prefer_file
from ghostwriter.rolodex.scoring.context import option_flag
from ghostwriter.rolodex.scoring.rules import KIND_NUMBER, KIND_TEXT, KIND_YES_NO, NOT_IN_SCOPE, NOTES_KEY
from ghostwriter.rolodex.scoring.types import OptionDefinition

Inputs = Optional[Dict[str, Any]]

# What the guest network was found able to reach (Wireless segmentation).
REACH_DC_OR_DATABASE = "dc_or_database"
REACH_INTERNAL = "internal"
REACH_MANAGEMENT = "management"
REACH_ISOLATED = "isolated"
SEGMENTATION_REACH_CHOICES: Tuple[Tuple[str, str], ...] = (
    (REACH_DC_OR_DATABASE, "A domain controller or a database"),
    (REACH_INTERNAL, "Other internal systems"),
    (REACH_MANAGEMENT, "Management interfaces only"),
    (REACH_ISOLATED, "Nothing: the guest network is isolated"),
)


# ---------------------------------------------------------------------------
# Reading values
# ---------------------------------------------------------------------------


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def count(value: Any) -> Optional[int]:
    """Return a stored count, or ``None`` when what is stored is not a count.

    A fraction, a negative number, infinity and text that is not a number
    are not counts (``ghostwriter.rolodex.numbers``). ``None`` is "not
    known": it is never read as 0.
    """

    return numbers.whole_number(value)


def yes_no(value: Any) -> Optional[bool]:
    """Return ``True`` for a yes, ``False`` for a no and ``None`` for anything else."""

    if isinstance(value, bool):
        return value
    text = str(value if value is not None else "").strip().lower()
    if text in ("yes", "y", "true"):
        return True
    if text in ("no", "n", "false"):
        return False
    return None


def share(part: Optional[float], whole: Optional[float]) -> Optional[float]:
    """Return ``part`` as a percentage of ``whole``, to one decimal.

    ``None`` when either is missing, and when ``part`` is more than
    ``whole``: the two do not then describe the same thing.
    """

    return numbers.share(part, whole)


def _share_of(part: Optional[int], whole: Optional[int]) -> Optional[float]:
    """A share, where none of something is 0% of however many there are."""

    return 0.0 if part == 0 else share(part, whole)


def _all_missing(*values: Any) -> bool:
    return all(value is None for value in values)


def _blank(value: Any) -> bool:
    """Whether nothing was recorded: no value, or empty text.

    A count that goes without saying (none of something there is none of)
    is filled in only for a blank. A value that is there and is not a
    count is not a blank: what it was meant to say is not known, and it is
    not read as none.
    """

    return value is None or (isinstance(value, str) and not value.strip())


def _found(values: List[Optional[int]]) -> Tuple[Optional[int], int]:
    """Add up counts that together answer one question, and say how many are missing.

    The total is the sum when every count is known. With some missing, a
    sum above zero is still returned (at least that many were found), but a
    sum of zero is not: none found in part of the evidence is not none
    found. It is ``None`` then.
    """

    known = [value for value in values if value is not None]
    missing = len(values) - len(known)
    if not known:
        return None, missing
    total = sum(known)
    if missing and total == 0:
        return None, missing
    return total, missing


def _note(values: Dict[str, Any], sentence: str) -> None:
    """Add a sentence about the evidence to what the rules are given."""

    values.setdefault(NOTES_KEY, []).append(sentence)


def _is_comprehensive(context: Mapping[str, Any]) -> bool:
    return str(context.get("depth") or "").lower() == "comprehensive" and not context.get("is_express")


def _is_ca_model(context: Mapping[str, Any]) -> bool:
    return bool(_mapping(context).get("is_ca_model"))


def _flag(context: Mapping[str, Any], option_id: str, name: str) -> bool:
    return bool(option_flag(context, option_id, name))


def _scan_summary(artifacts: Mapping[str, Any], key: str) -> Optional[Mapping[str, Any]]:
    """Return the ``summary`` of a scan upload's metrics, or ``None`` when there is no upload."""

    summary = _mapping(_mapping(artifacts).get(key)).get("summary")
    return summary if isinstance(summary, Mapping) and summary else None


def _severity_counts(summary: Mapping[str, Any]) -> Dict[str, Optional[int]]:
    return {
        "unique_high": count(summary.get("unique_high")),
        "unique_medium": count(summary.get("unique_med")),
        "unique_low": count(summary.get("unique_low")),
    }


def _none_found(severities: Mapping[str, Optional[int]]) -> Optional[bool]:
    """``True`` when every severity is known to be zero, ``False`` when one is above zero, else ``None``."""

    values = list(severities.values())
    if any(value is not None and value > 0 for value in values):
        return False
    return True if all(value == 0 for value in values) else None


SEVERITY_NAMES: Dict[str, str] = {
    "unique_high": "Unique High findings",
    "unique_medium": "Unique Medium findings",
    "unique_low": "Unique Low findings",
}


# ---------------------------------------------------------------------------
# External
# ---------------------------------------------------------------------------


def external_nexpose_inputs(
    area: Mapping[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> Inputs:
    summary = _scan_summary(artifacts, "external_nexpose_metrics")
    if summary is None:
        return None
    values: Dict[str, Any] = _severity_counts(summary)
    if _flag(context, "external.nexpose", "validation"):
        validated: Any = count(_mapping(area).get("validated_exploitable"))
        if validated is None and _none_found(values) is True:
            # With nothing found there is nothing to confirm.
            validated = 0
    else:
        # Validation by hand is not part of this project's scope.
        validated = NOT_IN_SCOPE
    values["validated_exploitable"] = validated
    values["is_comprehensive"] = _is_comprehensive(context)
    return values


def external_web_inputs(
    area: Mapping[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> Inputs:
    """The unique findings by severity: from the scan's own summary where there is a scan, else as typed.

    The counts on the card are filled in from an uploaded scan, and can be
    typed where there is none. Where the project holds a scan, its summary
    is what is read, as it was stored: the card's copy went through a
    reader that shows a missing count as 0, and a 0 that stands for "not
    there" must never count as "none found". A summary that is not there,
    or that lacks a count, leaves that count unknown.
    """

    metrics = _mapping(artifacts).get("web_metrics")
    if isinstance(metrics, Mapping):
        summary = metrics.get("summary")
        if not isinstance(summary, Mapping):
            values: Dict[str, Any] = {"unique_high": None, "unique_medium": None, "unique_low": None}
            _note(values, "The stored web scan results hold no summary of their findings. Upload the scan again.")
            return values
        values = dict(_severity_counts(summary))
        missing = [SEVERITY_NAMES[name] for name, value in values.items() if value is None]
        if missing:
            _note(
                values,
                "The stored web scan summary holds no usable count of: "
                + ", ".join(missing)
                + ". Upload the scan again.",
            )
        return values
    area = _mapping(area)
    values = {
        "unique_high": count(area.get("combined_unique_high")),
        "unique_medium": count(area.get("combined_unique_med")),
        "unique_low": count(area.get("combined_unique_low")),
    }
    return None if _all_missing(*values.values()) else values


def _domain_key(value: Any) -> str:
    return str(value or "").strip().strip(".").lower()


def external_dns_inputs(
    area: Mapping[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> Inputs:
    """Zone transfers from the typed records; everything else from the DNS reports.

    The stored findings are failed checks only, so a domain with no finding
    is clean only if its report was read. Which reports were read is known
    from ``dns_findings`` (every row of each report). A domain entered on
    the card with no report behind it leaves the answers open: a finding on
    another domain still counts, and "no findings" is not claimed.
    """

    from ghostwriter.rolodex.dns_groups import RESULT_NOT_FOUND, build_email_records

    records = _mapping(area).get("records")
    records = [row for row in records if isinstance(row, Mapping)] if isinstance(records, list) else []
    transfers = [yes_no(row.get("zone_transfer")) for row in records]
    zone_transfer: Optional[bool] = None
    if any(answer is True for answer in transfers):
        zone_transfer = True
    elif transfers and all(answer is False for answer in transfers):
        zone_transfer = False

    stored = _mapping(artifacts).get("dns_issues")
    stored = stored if isinstance(stored, list) else []
    reports = _mapping(artifacts).get("dns_findings")
    reported = {_domain_key(domain) for domain, rows in _mapping(reports).items() if rows}
    reported |= {_domain_key(_mapping(entry).get("domain")) for entry in stored if isinstance(entry, Mapping)}
    reported.discard("")
    if not reported:
        if zone_transfer is None:
            return None
        return {
            "zone_transfer": zone_transfer,
            "dmarc_missing": None,
            "spf_missing": None,
            "dmarc_none": None,
            "issue_count": None,
            "domains": len(records),
        }
    entered = {_domain_key(row.get("domain")) for row in records} - {""}
    unreported = entered - reported
    email = build_email_records(stored)
    issue_count = 0
    for entry in stored:
        issues = _mapping(entry).get("issues")
        if isinstance(issues, list):
            issue_count += len([issue for issue in issues if isinstance(issue, Mapping)])

    def seen(found: bool) -> Optional[bool]:
        # Not finding it says something only when every domain's report was read.
        return True if found else (None if unreported else False)

    values: Dict[str, Any] = {
        "zone_transfer": zone_transfer,
        "dmarc_missing": seen(any(row.get("dmarc") == RESULT_NOT_FOUND for row in email)),
        "spf_missing": seen(any(row.get("spf") == RESULT_NOT_FOUND for row in email)),
        "dmarc_none": seen(any(row.get("dmarc_policy") == "none" for row in email)),
        "issue_count": issue_count if issue_count or not unreported else None,
        "domains": len(reported),
    }
    if unreported:
        _note(
            values,
            f"No DNS report is stored for {len(unreported)} of the {len(entered)} domain(s) entered, "
            "so what was not found is not known.",
        )
    return values


OSINT_EXPOSURE_KEYS = ("total_ips", "total_cloud", "total_hostnames", "total_domains")


def external_osint_inputs(
    area: Mapping[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> Inputs:
    area = _mapping(area)
    buckets = count(area.get("total_buckets"))
    leaks = count(area.get("total_leaks"))
    # Look-alike domains (total_squat) are left out: they do not score
    # without evidence of impersonation.
    parts = [count(area.get(key)) for key in OSINT_EXPOSURE_KEYS]
    if _all_missing(buckets, leaks, *parts):
        return None
    exposure, missing = _found(parts)
    if _flag(context, "external.osint", "depth_pass"):
        breach: Any = count(area.get("breach_with_password"))
    else:
        # Counted only where the depth pass is in scope.
        breach = NOT_IN_SCOPE
    values: Dict[str, Any] = {
        "open_buckets": buckets,
        "leaks": leaks,
        "exposure_count": exposure,
        "breach_with_password": breach,
        "is_comprehensive": _is_comprehensive(context),
    }
    if missing:
        _note(
            values,
            f"{missing} of the 4 exposure counts (addresses, cloud assets, host names, domains) "
            "are not recorded, so the exposure count is not complete.",
        )
    return values


# ---------------------------------------------------------------------------
# Internal
# ---------------------------------------------------------------------------


def _hosts_with(host_counts: Any, key: str) -> Optional[int]:
    """Count the hosts with a finding of one severity; ``None`` when a host's row cannot be read.

    A row that is not a row, or that holds no usable count for the
    severity, is not a host with none: the count is then not known.
    """

    if not isinstance(host_counts, list):
        return None
    hosts = 0
    for row in host_counts:
        if not isinstance(row, Mapping):
            return None
        found = count(row.get(key))
        if found is None:
            return None
        if found > 0:
            hosts += 1
    return hosts


def internal_nexpose_inputs(
    area: Mapping[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> Inputs:
    """Findings as a share of the hosts scanned.

    The hosts scanned are, in order: on an Express, the sample; the hosts
    the credentialed access report covers (only when all three of its
    counts are recorded); the number typed on the card. A number smaller
    than the hosts that have findings cannot be the hosts scanned and is
    passed over. Without one the shares are unknown and only the rules
    that need no share can fire.
    """

    metrics = _mapping(_mapping(artifacts).get("internal_nexpose_metrics"))
    summary = _scan_summary(artifacts, "internal_nexpose_metrics")
    if summary is None:
        return None
    area = _mapping(area)
    values: Dict[str, Any] = dict(_severity_counts(summary))
    nothing = _none_found(values)
    any_findings: Optional[bool] = None if nothing is None else not nothing

    host_counts = metrics.get("host_counts")
    high_hosts = _hosts_with(host_counts, "high")
    medium_hosts = _hosts_with(host_counts, "med")
    if isinstance(host_counts, list) and host_counts and (high_hosts is None or medium_hosts is None):
        _note(values, "The stored per-host counts cannot all be read. Upload the scan again.")
    if any_findings is False:
        if (high_hosts or 0) > 0 or (medium_hosts or 0) > 0:
            # The summary says nothing was found and the hosts say otherwise.
            any_findings = None
            _note(values, "The scan summary and its per-host counts disagree. Upload the scan again.")
        else:
            high_hosts = 0 if high_hosts is None else high_hosts
            medium_hosts = 0 if medium_hosts is None else medium_hosts

    sample = _mapping(area.get("sample"))
    is_sample = bool(context.get("is_express")) and count(sample.get("hosts_selected")) is not None
    access = [count(area.get(key)) for key in ("access_full", "access_limited", "access_failed")]
    candidates: List[Tuple[Optional[int], str]] = []
    if is_sample:
        candidates.append((count(sample.get("hosts_selected")), "the sample"))
    else:
        if all(value is not None for value in access):
            candidates.append((sum(access), "the credentialed access report"))  # type: ignore[arg-type]
        candidates.append((count(area.get("hosts_scanned")), "typed"))
    least = max(high_hosts or 0, medium_hosts or 0)
    hosts_scanned: Optional[int] = None
    source: Optional[str] = None
    for number, where in candidates:
        if not number:
            continue
        if number < least:
            _note(
                values,
                f"The hosts scanned from {where if where != 'typed' else 'the card'} ({number}) are fewer "
                f"than the hosts with findings ({least}), so that number is not used.",
            )
            continue
        hosts_scanned, source = number, where
        break
    if not hosts_scanned:
        scanned_text = "the number of hosts scanned is not recorded"
    elif is_sample:
        scanned_text = f"a sample of {hosts_scanned} hosts"
    else:
        scanned_text = f"{hosts_scanned} hosts scanned"

    validated: Any = NOT_IN_SCOPE
    on_required: Any = NOT_IN_SCOPE
    if _flag(context, internal_scan.OPTION_ID, "validation"):
        validated = count(area.get("validated_exploitable"))
        on_required = None
        if validated is None and any_findings is False and _blank(area.get("validated_exploitable")):
            # With nothing found there is nothing to confirm.
            validated = 0
        if validated == 0:
            on_required = False
        elif validated:
            buckets = internal_scan.sample_buckets(artifacts)
            rows = area.get(typed_fields.VALIDATED_ROWS_KEY)
            rows = [row for row in rows if isinstance(row, Mapping)] if isinstance(rows, list) else []
            if buckets and rows:
                on_required = any(
                    internal_scan.host_bucket(row.get("host"), buckets) == internal_scan.BUCKETS[0] for row in rows
                )
    values.update(
        {
            "any_findings": any_findings,
            "hosts_scanned": hosts_scanned,
            "hosts_scanned_source": source,
            "scanned_text": scanned_text,
            "is_sample": is_sample,
            "high_hosts": high_hosts,
            "medium_hosts": medium_hosts,
            "high_host_pct": _share_of(high_hosts, hosts_scanned),
            "medium_host_pct": _share_of(medium_hosts, hosts_scanned),
            "validated_exploitable": validated,
            "validated_on_required": on_required,
        }
    )
    return values


def internal_iot_inputs(
    area: Mapping[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> Inputs:
    summary = _scan_summary(artifacts, "iot_iomt_nexpose_metrics")
    if summary is None:
        return None
    values: Dict[str, Any] = _severity_counts(summary)
    values["devices_scanned"] = count(_mapping(area).get("devices_scanned"))
    return values


def internal_endpoint_inputs(
    area: Mapping[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> Inputs:
    """The share of the computers assessed with no current, running protection.

    Cloud-managed devices: those reported missing protection, of those whose
    state is known. Otherwise the audited computers whose protection is out
    of date, added up across the domains, and only when every domain holds
    both numbers: a total short of a domain is not a total.
    """

    area = _mapping(area)
    values: Dict[str, Any] = {"computers_assessed": None, "unprotected": None, "unprotected_pct": None}
    if str(area.get("endpoint_mode") or "").lower() == "cloud":
        cloud = _mapping(area.get("cloud"))
        missing, protected = count(cloud.get("missing")), count(cloud.get("protected"))
        if missing is None or protected is None or missing + protected == 0:
            return None
        assessed, unprotected = missing + protected, missing
        unread = count(cloud.get("unread")) or 0
        if unread:
            _note(
                values,
                f"{unread} row(s) of the device file have no usable scope and are in neither number.",
            )
            if unprotected == 0:
                # None missing among the rows that could be read is not none missing.
                values["computers_assessed"] = assessed
                return values
    else:
        domains = area.get("domains")
        rows = [row for row in domains if isinstance(row, Mapping)] if isinstance(domains, list) else []
        if rows:
            pairs = [(count(row.get("audited_computers")), count(row.get("systems_ood"))) for row in rows]
            if all(audited is None and outdated is None for audited, outdated in pairs):
                return None
            short = sum(1 for audited, outdated in pairs if audited is None or outdated is None)
            if short:
                _note(
                    values,
                    f"{short} of the {len(rows)} domain(s) do not have both the computers audited and "
                    "those out of date, so no share is worked out.",
                )
                return values
            assessed = sum(audited for audited, _outdated in pairs)  # type: ignore[misc]
            unprotected = sum(outdated for _audited, outdated in pairs)  # type: ignore[misc]
        else:
            totals = _mapping(area.get("endpoint_totals"))
            assessed, unprotected = count(totals.get("audited_computers")), count(totals.get("systems_ood"))
            if assessed is None or unprotected is None:
                return None
        if not assessed:
            return None
    values["computers_assessed"] = assessed
    if unprotected > assessed:
        _note(
            values,
            f"More computers are recorded without protection ({unprotected}) than were assessed "
            f"({assessed}), so no share is worked out.",
        )
        return values
    values["unprotected"] = unprotected
    values["unprotected_pct"] = share(unprotected, assessed)
    return values


def internal_snmp_inputs(
    area: Mapping[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> Inputs:
    area = _mapping(area)
    systems, strings = count(area.get("total_systems")), count(area.get("total_strings"))
    read_write = yes_no(area.get("read_write_access"))
    # A write test that changed a value proves write access, whatever was typed.
    if area.get("write_result") in ("Confirmed", "Not restored"):
        read_write = True
    if _all_missing(systems, strings, read_write):
        return None
    if read_write is None and (systems == 0 or strings == 0):
        # No system answered a community string, so none gave write access.
        read_write = False
    if systems is None and strings == 0:
        # No community string was accepted, so no system answered to one.
        systems = 0
    return {"read_write": read_write, "systems": systems, "strings_found": strings}


# What the database review counts about the listeners it found. With no
# listener there is none of any of them.
_SQL_LISTENER_COUNTS = (
    "weak_creds", "internet_exposed", "unsupported", "unencrypted", "sql_login_allowed", "sql_elevated",
)
# The counts only the uploaded review files give. A project scoped by tier
# has no such review: they are not part of what it assessed.
_SQL_REVIEW_COUNTS = ("open_data_stores", "sql_elevated", "internet_exposed", "unencrypted", "sql_login_allowed")


def internal_sql_inputs(
    area: Mapping[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> Inputs:
    area = _mapping(area)
    unsupported = count(area.get("unsupported"))
    if unsupported is None:
        legacy = _mapping(area.get("unsupported_dbs"))
        if yes_no(legacy.get("confirm")) is True:
            unsupported = count(legacy.get("count"))
        elif yes_no(legacy.get("confirm")) is False:
            unsupported = 0
    listeners = count(area.get("listeners"))
    if listeners is None:
        listeners = count(area.get("total_open"))
    values: Dict[str, Any] = {
        "weak_creds": count(area.get("weak_creds")),
        "open_data_stores": count(area.get("open_data_stores")),
        "sql_elevated": count(area.get("sql_elevated")),
        "internet_exposed": count(area.get("internet_exposed")),
        "unsupported": unsupported,
        "unencrypted": count(area.get("unencrypted")),
        "sql_login_allowed": count(area.get("sql_login_allowed")),
        "listeners": listeners,
    }
    if _all_missing(*values.values()):
        return None
    if listeners == 0:
        for key in _SQL_LISTENER_COUNTS:
            # Only a blank goes without saying. A value that is not a count stays unknown.
            if values[key] is None and _blank(area.get(key)):
                values[key] = 0
    if not _is_ca_model(context):
        for key in _SQL_REVIEW_COUNTS:
            if values[key] is None:
                values[key] = NOT_IN_SCOPE
    elif option_flag(context, database.OPTION_ID, "user_access") is False:
        # Access as an ordinary user is not part of this project's scope.
        values["sql_login_allowed"] = values["sql_elevated"] = NOT_IN_SCOPE
    return values


def _pass_fail(passed: Optional[float], failed: Optional[float]) -> Inputs:
    """Pass and fail as shares of the two together. Manual and not-assessed settings are in neither."""

    if passed is None or failed is None or passed + failed <= 0:
        return None
    checked = passed + failed
    return {
        "checked": checked,
        "passed": passed,
        "failed": failed,
        "pass_pct": share(passed, checked),
        "fail_pct": share(failed, checked),
    }


def system_configuration_inputs(
    area: Mapping[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> Inputs:
    # Averages across the systems reviewed, so they may carry a fraction.
    area = _mapping(area)
    return _pass_fail(
        numbers.finite_number(area.get("average_pass"), minimum=0, maximum=numbers.MAX_COUNT),
        numbers.finite_number(area.get("average_fail"), minimum=0, maximum=numbers.MAX_COUNT),
    )


def db_benchmark_inputs(
    area: Mapping[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> Inputs:
    """The fail rate across the instances, once every instance holds both counts.

    The totals on the card leave out an instance with no count. A rate
    worked out from them would be the rate of some of the instances.
    """

    area = _mapping(area)
    instances = area.get("instances")
    rows = [row for row in instances if isinstance(row, Mapping)] if isinstance(instances, list) else []
    if not rows:
        return _pass_fail(count(area.get("pass_total")), count(area.get("fail_total")))
    pairs = [(count(row.get("pass")), count(row.get("fail"))) for row in rows]
    if all(passed is None and failed is None for passed, failed in pairs):
        return None
    short = sum(1 for passed, failed in pairs if passed is None or failed is None)
    if short:
        values: Dict[str, Any] = {"checked": None, "passed": None, "failed": None, "pass_pct": None, "fail_pct": None}
        _note(
            values,
            f"{short} of the {len(rows)} instance(s) do not have both a pass and a fail count, "
            "so no rate is worked out.",
        )
        return values
    return _pass_fail(
        sum(passed for passed, _failed in pairs),  # type: ignore[misc]
        sum(failed for _passed, failed in pairs),  # type: ignore[misc]
    )


def cloud_benchmark_inputs(platform: str) -> Callable[..., Inputs]:
    def inputs(
        area: Mapping[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
    ) -> Inputs:
        entry = _mapping(_mapping(_mapping(area).get("platforms")).get(platform))
        return _pass_fail(count(entry.get("pass")), count(entry.get("fail")))

    return inputs


# ---------------------------------------------------------------------------
# Identity
# ---------------------------------------------------------------------------


def _policy_meets_reference(policies: List[Mapping[str, Any]]) -> Tuple[Optional[bool], int]:
    """Whether every domain's policy passes the password compliance matrix, and the settings not checked.

    ``False`` as soon as one setting fails. ``True`` only when every
    setting of every policy could be checked and passed. ``None`` when
    none failed and some could not be checked: a setting that is not
    recorded has not passed.
    """

    from ghostwriter.rolodex.data_parsers import (
        _coerce_int,
        _evaluate_compliance_rule,
        _normalize_policy_string,
        load_password_compliance_matrix,
    )

    matrix = load_password_compliance_matrix()
    unchecked = 0
    for policy in policies:
        for setting, definition in matrix.items():
            data_type = _mapping(definition).get("data_type", "numeric")
            if data_type == "numeric":
                value: Any = _coerce_int(policy.get(setting))
                if value is None:
                    unchecked += 1
                    continue
            else:
                if policy.get(setting) in (None, ""):
                    unchecked += 1
                    continue
                value = _normalize_policy_string(policy.get(setting))
            if _evaluate_compliance_rule(_mapping(definition).get("rule"), value, data_type):
                return False, unchecked
    if not matrix:
        return None, 0
    return (None if unchecked else True), unchecked


def _privileged_cracked(policies: List[Mapping[str, Any]]) -> Optional[bool]:
    """``True`` when a domain reports an administrator password cracked, ``False`` when every domain says none."""

    counts = typed_fields.password_counts(policies)
    admin = counts.get("admin_cracked_count")
    if admin:
        return True
    for policy in policies:
        raw = policy.get("admin_cracked")
        confirm = raw.get("confirm") if isinstance(raw, Mapping) else policy.get("admin_cracked_confirm")
        if yes_no(confirm) is not False:
            # No answer for this domain, or a yes with no number beside it.
            return None
    return False


def iam_password_inputs(
    area: Mapping[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> Inputs:
    """Cracking results as a share of the hashes tested, and the weakest policy settings.

    Cracking is part of a profile, depth and size project only where the
    scope includes it. The share uses the number of hashes typed on the
    card; where none is typed it uses the enabled accounts of the domains,
    which is what the cracking was run over.

    Every value speaks for all the domains or for none: a domain with a
    setting missing leaves "the shortest minimum length" and "every domain
    locks accounts out" unknown, unless what is recorded already settles it.
    """

    area = _mapping(area)
    policies = area.get("policies")
    policies = [row for row in policies if isinstance(row, Mapping)] if isinstance(policies, list) else []
    if not policies:
        return None
    values: Dict[str, Any] = {}
    cracking = not _is_ca_model(context) or _flag(context, "iam.password", "hashes_cracked")
    if cracking:
        cracked_counts = [count(row.get("passwords_cracked")) for row in policies]
        cracked, missing = _found(cracked_counts)
        tested = count(area.get("hashes_tested"))
        if not tested:
            enabled = [count(row.get("enabled_accounts")) for row in policies]
            tested = sum(enabled) if all(value for value in enabled) else None  # type: ignore[arg-type]
        values.update(
            {
                "privileged_cracked": _privileged_cracked(policies),
                # A total short of a domain is a floor for "any", and no base for a share.
                "cracked": None if missing else cracked,
                "hashes_tested": tested,
                "cracked_pct": None if missing else _share_of(cracked, tested),
                "any_cracked": None if cracked is None else cracked > 0,
            }
        )
        if missing:
            _note(values, f"{missing} of the {len(policies)} domain(s) have no count of passwords cracked.")
        elif cracked is not None and tested is not None and cracked > tested:
            _note(
                values,
                f"More passwords are recorded as cracked ({cracked}) than hashes tested ({tested}), "
                "so no share is worked out.",
            )
    else:
        for key in ("privileged_cracked", "cracked", "hashes_tested", "cracked_pct", "any_cracked"):
            values[key] = NOT_IN_SCOPE

    lengths = [count(row.get("min_length")) for row in policies]
    thresholds = [count(row.get("lockout_threshold")) for row in policies]
    lockout: Optional[bool] = None
    if any(value == 0 for value in thresholds):
        # No lockout in any one domain is no lockout.
        lockout = False
    elif all(value is not None for value in thresholds):
        lockout = True
    meets, unchecked = _policy_meets_reference(policies)
    values.update(
        {
            # Known only when every domain's is.
            "min_length": None if any(value is None for value in lengths) else min(lengths),  # type: ignore[type-var]
            "lockout_set": lockout,
            "policy_meets_reference": meets,
            "domains": len(policies),
        }
    )
    if unchecked and meets is None:
        _note(
            values,
            f"{unchecked} policy setting(s) are not recorded, so the policy cannot be said to meet the reference.",
        )
    return values


# ---------------------------------------------------------------------------
# Wireless
# ---------------------------------------------------------------------------


def wireless_walkthru_inputs(
    area: Mapping[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> Inputs:
    area = _mapping(area)
    open_count, psk_count = count(area.get("open_count")), count(area.get("psk_count"))
    hidden, rogue = count(area.get("hidden_count")), count(area.get("rogue_count"))
    if _all_missing(open_count, psk_count, hidden, rogue):
        return None
    notes: List[str] = []
    # A blank count of captive guest networks counts as none. One that is
    # there and is not a count is not a blank: it is not known.
    guest_raw = area.get("open_captive_guest_count")
    guest: Optional[int] = count(guest_raw)
    if guest is None:
        if _blank(guest_raw):
            guest = 0
        else:
            notes.append(
                "The number of captive guest networks recorded is not a count, so how many open networks "
                "are not guest networks is not known."
            )
    # The open networks that are not guest networks: one count taken from
    # the other, and only where both are known and agree. The same test as
    # the one a typed or imported workbook is held to
    # (workbook_numbers.part_whole_problems), and for every total, none
    # included: guest networks recorded where no open network is are two
    # numbers that do not describe the same survey, and "none" cannot be
    # read out of them.
    not_guest: Optional[int] = None
    if open_count is not None and guest is not None:
        if guest > open_count:
            notes.append(
                f"More captive guest networks ({guest}) are recorded than open networks ({open_count}), "
                "so how many open networks are not guest networks is not known."
            )
        else:
            not_guest = open_count - guest
    weak = yes_no(area.get("weak_psks"))
    if weak is None and psk_count == 0:
        weak = False

    # Confirmed against the client's DHCP leases, and the networks the
    # client did not declare: only where rogue validation is in scope.
    confirmed: Any = NOT_IN_SCOPE
    undeclared: Any = NOT_IN_SCOPE
    if _flag(context, wireless_extra.OPTION_ID, "rogue_validation"):
        confirmed = count(area.get("rogue_confirmed"))
        if confirmed is None and rogue == 0 and _blank(area.get("rogue_confirmed")):
            # With no apparent rogue there is none to confirm.
            confirmed = 0
        elif confirmed is None and not _blank(area.get("rogue_confirmed")):
            notes.append("The number of confirmed rogue access points recorded is not a count, so it is not used.")
        undeclared = count(area.get("undeclared_count"))
    recovered: Any = NOT_IN_SCOPE
    if _flag(context, wireless_extra.OPTION_ID, "psk_crack"):
        recovered = count(area.get("psk_recovered_count"))
        if recovered is None and psk_count == 0 and _blank(area.get("psk_recovered_count")):
            recovered = 0
        elif recovered is None and not _blank(area.get("psk_recovered_count")):
            notes.append("The number of pre-shared keys recovered recorded is not a count, so it is not used.")
    # The apparent rogues that are not confirmed. Where confirmation is
    # not in scope, or its result is not recorded, none of them is.
    unconfirmed: Optional[int] = rogue
    if rogue is not None and isinstance(confirmed, int) and not isinstance(confirmed, bool):
        if confirmed > rogue:
            # A confirmed rogue stands (it is evidence of its own). What
            # is left over cannot be worked out from numbers that disagree.
            unconfirmed = None
            notes.append(
                f"More rogue access points are recorded as confirmed ({confirmed}) than were found ({rogue}), "
                "so how many are not confirmed is not known."
            )
        else:
            unconfirmed = rogue - confirmed
    if isinstance(recovered, int) and psk_count is not None and recovered > psk_count:
        notes.append(
            f"More pre-shared keys are recorded as recovered ({recovered}) than pre-shared key networks "
            f"were found ({psk_count})."
        )
    values: Dict[str, Any] = {
        "open_networks": open_count,
        "open_not_guest": not_guest,
        "psk_networks": psk_count,
        "weak_psk": weak,
        "hidden": hidden,
        "rogue": rogue,
        "rogue_confirmed": confirmed,
        "rogue_unconfirmed": unconfirmed,
        "psk_recovered": recovered,
        "undeclared": undeclared,
    }
    for sentence in notes:
        _note(values, sentence)
    return values


def wireless_segmentation_inputs(
    area: Mapping[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> Inputs:
    # Scored wherever the option is in scope. The test is sold at
    # Comprehensive, and an adjustment can add it to an Express: the item
    # bought decides, not the depth.
    reach = str(_mapping(area).get("segmentation_reach") or "").strip().lower()
    if reach not in {value for value, _label in SEGMENTATION_REACH_CHOICES}:
        return None
    return {"reach": reach}


# ---------------------------------------------------------------------------
# Firewall
# ---------------------------------------------------------------------------

FIREWALL_AUDIT_NAMES: Dict[str, str] = {
    "VULNAUDIT": "vulnerability audit",
    "SECURITYAUDIT": "security audit",
    "COMPLEXITY": "complexity audit",
}
# The types of stored finding each audit writes.
FIREWALL_AUDIT_KINDS: Dict[str, Tuple[str, ...]] = {
    "VULNAUDIT": ("vuln", "vulnerability"),
    "SECURITYAUDIT": ("config", "configuration", "rule", "rules"),
    "COMPLEXITY": ("complexity",),
}


def _firewall_kind(row: Any) -> str:
    return str(_mapping(row).get("Type") or "").strip().lower()


def firewall_audit_evidence(
    artifacts: Mapping[str, Any], context: Mapping[str, Any], audit: str
) -> Tuple[Optional[List[Mapping[str, Any]]], str, bool]:
    """Return the stored findings of one Nipper audit, why there are none to use, and whether any exist.

    ``(rows, "", True)`` when the stored results are current and show that
    the audit was part of the report: ``rows`` is then every finding of
    that audit, and an empty list means the audit found nothing.

    ``(None, reason, exists)`` otherwise. The findings are never counted
    then, not even as zeros, when:

    * the stored results are out of date, or the report could not be read
      (``context["firewall_evidence"]``, from the same checks the project
      uses to decide a firewall report must be read again);
    * the report was read without this audit;
    * nothing shows the audit was in the report. A report read since the
      sections found were recorded says so itself. Results from before
      that, and a report in the format that has no section per audit, show
      it only by holding a finding of that audit: with none, "no findings"
      and "audit not run" look the same.

    ``exists`` is ``False`` only when the project holds no firewall
    results at all, which is "nothing uploaded" and not a gap.
    """

    artifacts = _mapping(artifacts)
    findings = artifacts.get("firewall_findings")
    evidence = _mapping(_mapping(context).get("firewall_evidence"))
    state = str(evidence.get("state") or ("unrecorded" if isinstance(findings, list) else "none"))
    name = FIREWALL_AUDIT_NAMES.get(audit, audit)
    if state == "none":
        return None, "", False
    if state in ("stale", "parse_error"):
        return None, str(evidence.get("reason") or "The stored firewall results are out of date."), True
    read = evidence.get("audits_read")
    if not isinstance(findings, list):
        if state != "current" or not isinstance(read, list):
            return None, "The firewall report holds no results.", True
        # Read, with nothing in it.
        findings = []
    if isinstance(read, list) and audit not in read:
        return None, f"The firewall report was read without the {name}.", True
    kinds = FIREWALL_AUDIT_KINDS.get(audit, ())
    rows = [row for row in findings if isinstance(row, Mapping) and _firewall_kind(row) in kinds]
    found = evidence.get("audits_found")
    if isinstance(found, list):
        if audit in found or rows:
            return rows, "", True
        return (
            None,
            f"The firewall report holds nothing from the {name} (no section and no finding), so whether it "
            "found anything is not known.",
            True,
        )
    if rows:
        return rows, "", True
    return (
        None,
        f"The stored firewall results do not show whether the {name} was run. Upload the report again.",
        True,
    )


def _firewall_severities(rows: List[Mapping[str, Any]], kinds: Tuple[str, ...]) -> Dict[str, int]:
    """Count stored firewall findings of the given types by severity."""

    from ghostwriter.rolodex.data_parsers import _coerce_firewall_score, _risk_bucket_from_score

    counts = {"High": 0, "Medium": 0, "Low": 0}
    for row in rows:
        if _firewall_kind(row) not in kinds:
            continue
        score = _coerce_firewall_score(row.get("Score"))
        if score > 0.0:
            bucket = _risk_bucket_from_score(score)
        else:
            risk = str(row.get("Risk") or "").strip().lower()
            bucket = "High" if risk in ("high", "critical") else "Medium" if risk == "medium" else "Low"
        counts[bucket] += 1
    return counts


def firewall_os_inputs(
    area: Mapping[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> Inputs:
    """CVEs of the running version, from the vulnerability audit of a current firewall report."""

    rows, reason, exists = firewall_audit_evidence(artifacts, context, "VULNAUDIT")
    # Typed: there is no feed of exploited vulnerabilities.
    exploited = count(_mapping(area).get("os_known_exploited"))
    if rows is None:
        if not exists and exploited is None:
            return None
        values: Dict[str, Any] = {
            "known_exploited": exploited, "cve_high": None, "cve_medium": None, "cve_low": None,
        }
        if reason:
            _note(values, reason)
        return values
    counts = _firewall_severities(rows, FIREWALL_AUDIT_KINDS["VULNAUDIT"])
    if exploited is None and not rows:
        # The audit ran and found no CVE, so none is known to be exploited.
        exploited = 0
    return {
        "known_exploited": exploited,
        "cve_high": counts["High"],
        "cve_medium": counts["Medium"],
        "cve_low": counts["Low"],
    }


def firewall_configuration_inputs(
    area: Mapping[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> Inputs:
    """Configuration findings, from the security audit of a current firewall report."""

    rows, reason, exists = firewall_audit_evidence(artifacts, context, "SECURITYAUDIT")
    if rows is None:
        if not exists:
            return None
        values: Dict[str, Any] = {"unique_high": None, "unique_medium": None, "unique_low": None}
        if reason:
            _note(values, reason)
        return values
    counts = _firewall_severities(rows, ("config", "configuration"))
    return {"unique_high": counts["High"], "unique_medium": counts["Medium"], "unique_low": counts["Low"]}


def _complexity_count(
    area: Mapping[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> Tuple[Any, str]:
    """Complexity findings: from a current report that holds the audit, or typed where there is no report."""

    evidence = _mapping(_mapping(context).get("firewall_evidence"))
    expected = evidence.get("audits_expected")
    if isinstance(expected, list) and "COMPLEXITY" not in expected:
        # The rule review is not read at this depth or tier.
        return NOT_IN_SCOPE, ""
    rows, reason, exists = firewall_audit_evidence(artifacts, context, "COMPLEXITY")
    if rows is not None:
        return len(rows), ""
    if not exists and not _is_ca_model(context):
        # A project scoped by tier may hold the count typed, with no report behind it.
        return count(area.get("complexity_count")), ""
    return None, reason


def firewall_rules_inputs(
    area: Mapping[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> Inputs:
    area = _mapping(area)
    total, any_any = count(area.get("rules_total")), count(area.get("rules_any_any"))
    no_reason = count(area.get("rules_no_reason"))
    # The rule review, typed or from its file. Without it there is nothing to score here.
    if _all_missing(total, any_any, no_reason):
        return None
    complexity, reason = _complexity_count(area, artifacts, context)
    values: Dict[str, Any] = {
        "rules_total": total,
        "any_any": any_any,
        "no_reason": no_reason,
        "no_reason_pct": _share_of(no_reason, total),
        "complexity_count": complexity,
    }
    for name in firewall_rule_review.FILE_ONLY_KEYS:
        values[name] = count(area.get(name))
    if reason:
        _note(values, reason)
    if no_reason is not None and total is not None and no_reason > total:
        _note(
            values,
            f"More rules are recorded with no stated reason ({no_reason}) than were reviewed ({total}), "
            "so no share is worked out.",
        )
    return values


# ---------------------------------------------------------------------------
# The names a rule may use
# ---------------------------------------------------------------------------

PASS_FAIL_NAMES: Dict[str, str] = {
    "checked": "Settings checked (pass plus fail)",
    "passed": "Settings passed",
    "failed": "Settings failed",
    "pass_pct": "Share passed, as a percentage of those checked",
    "fail_pct": "Share failed, as a percentage of those checked",
}

INPUT_NAMES: Dict[Tuple[str, str], Dict[str, str]] = {
    ("external", "nexpose"): dict(
        SEVERITY_NAMES,
        validated_exploitable="Vulnerabilities confirmed exploitable by hand (where validation is in scope)",
        is_comprehensive="Whether the project is Comprehensive",
    ),
    ("external", "web"): dict(SEVERITY_NAMES),
    ("external", "dns"): {
        "zone_transfer": "Whether any domain allows a zone transfer",
        "dmarc_missing": "Whether a finding says a domain has no DMARC record",
        "spf_missing": "Whether a finding says a domain has no SPF record",
        "dmarc_none": "Whether a finding says a domain's DMARC policy is p=none",
        "issue_count": "DNS and email findings across the domains",
        "domains": "Domains checked",
    },
    ("external", "osint"): {
        "open_buckets": "Storage buckets found",
        "leaks": "Leaks found",
        "exposure_count": "Addresses, cloud assets, host names and domains found",
        "breach_with_password": "Breach accounts with a password or hash (where the depth pass is in scope)",
        "is_comprehensive": "Whether the project is Comprehensive",
    },
    ("internal", "nexpose"): dict(
        SEVERITY_NAMES,
        any_findings="Whether the scan found anything",
        hosts_scanned="Hosts scanned",
        hosts_scanned_source="Where the number of hosts scanned comes from",
        scanned_text="The hosts scanned, in words; says when they are a sample",
        is_sample="Whether the scan covers a sample (Express)",
        high_hosts="Hosts with a High finding",
        medium_hosts="Hosts with a Medium finding",
        high_host_pct="Hosts with a High finding, as a percentage of those scanned",
        medium_host_pct="Hosts with a Medium finding, as a percentage of those scanned",
        validated_exploitable="Vulnerabilities confirmed exploitable by hand (where validation is in scope)",
        validated_on_required="Whether one was confirmed on a host of the Required bucket",
    ),
    ("internal", "iot_iomt"): dict(SEVERITY_NAMES, devices_scanned="Devices scanned"),
    ("internal", "endpoint"): {
        "computers_assessed": "Computers whose protection state is known",
        "unprotected": "Computers with no current, running protection",
        "unprotected_pct": "Those, as a percentage of the computers assessed",
    },
    ("internal", "snmp"): {
        "read_write": "Whether read-write access was found",
        "systems": "Systems that answered a community string",
        "strings_found": "Community strings found",
    },
    ("internal", "sql"): {
        "weak_creds": "Databases with default or guessed credentials",
        "open_data_stores": "Open data stores",
        "sql_elevated": "Ordinary users with elevated rights",
        "internet_exposed": "Databases reachable from the internet",
        "unsupported": "Databases on an unsupported version",
        "unencrypted": "Databases accepting unencrypted connections",
        "sql_login_allowed": "Databases an ordinary user can log in to",
        "listeners": "Database listeners found",
    },
    ("internal", "system_configuration"): dict(PASS_FAIL_NAMES),
    ("internal", "db_benchmark"): dict(PASS_FAIL_NAMES),
    ("iam", "password"): {
        "privileged_cracked": "Whether a privileged account's password was cracked",
        "cracked": "Passwords cracked",
        "hashes_tested": "Hashes tested (typed, or the enabled accounts of the domains tested)",
        "cracked_pct": "Passwords cracked, as a percentage of the hashes tested",
        "any_cracked": "Whether any password was cracked",
        "min_length": "The shortest minimum password length of any domain",
        "lockout_set": "Whether every domain locks accounts out",
        "policy_meets_reference": "Whether every domain's policy meets the password compliance matrix",
        "domains": "Domains with a policy",
    },
    ("wireless", "walkthru"): {
        "open_networks": "Open networks",
        "open_not_guest": "Open networks that are not captive guest networks",
        "psk_networks": "Pre-shared key networks",
        "weak_psk": "Whether a weak pre-shared key was found",
        "hidden": "Hidden networks",
        "rogue": "Apparent rogue access points",
        "rogue_confirmed": "Rogue access points confirmed on the client's network",
        "rogue_unconfirmed": "Apparent rogue access points not confirmed",
        "psk_recovered": "Pre-shared keys recovered by capture and cracking",
        "undeclared": "Networks on the client's equipment that the client did not declare",
    },
    ("wireless", "segmentation"): {
        "reach": "What the guest network reaches: dc_or_database, internal, management or isolated",
    },
    ("firewall", "os"): {
        "known_exploited": "CVEs of the running version known to be exploited (typed)",
        "cve_high": "Critical or High CVEs",
        "cve_medium": "Medium CVEs",
        "cve_low": "Low CVEs",
    },
    ("firewall", "configuration"): dict(SEVERITY_NAMES),
    ("firewall", "rules"): {
        "rules_total": "Rules reviewed",
        "any_any": "Any-to-any rules",
        "no_reason": "Rules with no stated business reason",
        "no_reason_pct": "Those, as a percentage of the rules reviewed",
        "complexity_count": "Complexity findings",
        # Counted from the rule review file only; no default rule reads them.
        "rules_any_any_untrusted": "Any-to-any rules from an untrusted zone",
        "rules_reason_mismatch": "Rules whose reason does not match the rule",
        "rules_too_broad": "Rules broader than their reason needs",
        "rules_disabled": "Rules disabled or unused",
    },
}
for _platform in benchmarks.PLATFORMS:
    INPUT_NAMES[("cloud", _platform)] = dict(PASS_FAIL_NAMES)

# What each name holds. A name means the same wherever it is used, so the
# two short lists cover every option; every other name is a number. A rule
# that sets one kind beside another could never be decided, and is refused
# when it is saved (scoring/rules.py, ``kind_problems``).
YES_NO_INPUTS = frozenset(
    {
        "is_comprehensive", "zone_transfer", "dmarc_missing", "spf_missing", "dmarc_none", "any_findings",
        "is_sample", "validated_on_required", "read_write", "privileged_cracked", "any_cracked", "lockout_set",
        "policy_meets_reference", "weak_psk",
    }
)
TEXT_INPUTS = frozenset({"hosts_scanned_source", "scanned_text", "reach"})


def input_kind(name: str) -> str:
    if name in YES_NO_INPUTS:
        return KIND_YES_NO
    return KIND_TEXT if name in TEXT_INPUTS else KIND_NUMBER


INPUT_KINDS: Dict[Tuple[str, str], Dict[str, str]] = {
    key: {name: input_kind(name) for name in names} for key, names in INPUT_NAMES.items()
}


# ---------------------------------------------------------------------------
# Cards: the typed values the rules need that nothing else collects
# ---------------------------------------------------------------------------


def _with_sections(card: Mapping[str, Any], *sections: Mapping[str, Any]) -> Dict[str, Any]:
    extended = dict(card)
    extended["sections"] = list(card.get("sections", [])) + [dict(section) for section in sections]
    return extended


HOSTS_SCANNED_SECTION: Dict[str, Any] = {
    "type": "fields",
    "title": "Hosts scanned",
    "help": "Only needed where neither a sample nor the credentialed access report says how many hosts "
    "were scanned.",
    "fields": [{"path": "hosts_scanned", "label": "Hosts scanned", "type": "number"}],
}

CAPTIVE_GUEST_SECTION: Dict[str, Any] = {
    "type": "fields",
    "title": "Open networks",
    "help": "An open network that is a captive guest network is expected. Leave blank if there are none.",
    "fields": [
        {
            "path": "open_captive_guest_count",
            "label": "Of the open networks, captive guest networks",
            "type": "number",
        },
    ],
}

HASHES_TESTED_SECTION: Dict[str, Any] = {
    "type": "fields",
    "title": "Password cracking",
    # Shown where hash cracking is in scope, whatever the depth.
    "flag": "hashes_cracked",
    "help": "Across all domains. Left blank, the enabled accounts of the domains tested are used.",
    "fields": [{"path": "hashes_tested", "label": "Password hashes tested", "type": "number"}],
}

IOT_CARD: Dict[str, Any] = {
    "sections": [
        {
            "type": "fields",
            "title": "Devices",
            "fields": [{"path": "devices_scanned", "label": "Devices scanned", "type": "number"}],
        },
    ],
}

# Segmentation is tested from each facility's guest network (CA collection additions spec D.4).
# While any facility records a reach, the project's is the most severe of them, and what was
# typed for the project is kept apart, to come back when the list is emptied.
SEGMENTATION_FACILITIES_KEY = "segmentation_facilities"
SEGMENTATION_SOURCE_KEY = "segmentation_source"
SEGMENTATION_SOURCE_WORD = "facilities"
SEGMENTATION_WARNINGS_KEY = "segmentation_warnings"
# Most severe first.
SEGMENTATION_REACH_ORDER: Tuple[str, ...] = tuple(value for value, _label in SEGMENTATION_REACH_CHOICES)

SEGMENTATION_CARD: Dict[str, Any] = {
    "sections": [
        {"type": "warnings", "title": "To check", "path": SEGMENTATION_WARNINGS_KEY},
        {
            "type": "list",
            "title": "Segmentation by facility",
            "path": SEGMENTATION_FACILITIES_KEY,
            "add_label": "Add a facility's result",
            "help": (
                "One row per facility whose guest network was tested, named as on the Wireless card. "
                "The project's result is the most sensitive thing any facility's guest network reached."
            ),
            "fields": [
                {"path": "facility", "label": "Facility", "type": "text", "max_length": 120},
                {
                    "path": "reach",
                    "label": "Most sensitive thing reached",
                    "type": "select",
                    "choices": [list(choice) for choice in SEGMENTATION_REACH_CHOICES],
                },
                {"path": "reached", "label": "What was reached", "type": "text", "max_length": 200},
            ],
        },
        {
            "type": "fields",
            "title": "Across the facilities",
            "show_if": {"path": SEGMENTATION_SOURCE_KEY, "equals": SEGMENTATION_SOURCE_WORD},
            "fields": [
                {
                    "path": "segmentation_reach",
                    "label": "The most sensitive thing any facility's guest network reached",
                    "type": "select",
                    "readonly": True,
                    "choices": [list(choice) for choice in SEGMENTATION_REACH_CHOICES],
                },
            ],
        },
        {
            "type": "fields",
            "title": "Guest network segmentation",
            "show_if": {"path": SEGMENTATION_SOURCE_KEY, "not_equals": SEGMENTATION_SOURCE_WORD},
            "fields": [
                {
                    "path": "segmentation_reach",
                    "label": "From the guest network, the most sensitive thing reached",
                    "type": "select",
                    "choices": [list(choice) for choice in SEGMENTATION_REACH_CHOICES],
                },
            ],
        },
    ],
}


def derive_segmentation(
    area: Dict[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> Dict[str, Any]:
    """The project's segmentation reach: the most severe any facility records, else what was typed."""

    from ghostwriter.rolodex.scoring.facilities import facility_index, facility_key

    area = _mapping(area)
    listed = facility_index(area)
    rows: List[Dict[str, Any]] = []
    unlisted: List[str] = []
    for entry in area.get(SEGMENTATION_FACILITIES_KEY) or []:
        if not isinstance(entry, Mapping):
            continue
        row = dict(entry)
        name = str(row.get("facility") or "").strip()
        if name and facility_key(name) not in listed and name not in unlisted:
            unlisted.append(name)
        rows.append(row)
    reaches = [str(row.get("reach") or "") for row in rows]
    reaches = [reach for reach in reaches if reach in SEGMENTATION_REACH_ORDER]
    worst = min(reaches, key=SEGMENTATION_REACH_ORDER.index) if reaches else None
    values = prefer_file(
        area,
        ("segmentation_reach",),
        {"segmentation_reach": worst} if worst else None,
        SEGMENTATION_SOURCE_KEY,
        file_word=SEGMENTATION_SOURCE_WORD,
    )
    values[SEGMENTATION_FACILITIES_KEY] = rows
    values[SEGMENTATION_WARNINGS_KEY] = [
        f"A segmentation result names {name}, which the Wireless card's facility list does not. "
        "It is still counted."
        for name in unlisted
    ]
    return values

FIREWALL_OS_CARD: Dict[str, Any] = {
    "sections": [
        {
            "type": "fields",
            "title": "Firewall operating system",
            "help": "Of the CVEs found for the running version, how many are known to be exploited. "
            "Check each against a current list of exploited vulnerabilities.",
            "fields": [
                {"path": "os_known_exploited", "label": "CVEs known to be exploited", "type": "number"},
            ],
        },
    ],
}


def _db_benchmark_card() -> Dict[str, Any]:
    """The database benchmark card with the two counts that are left out of the fail rate."""

    card = dict(benchmarks.DB_BENCHMARK_CARD)
    sections = []
    for section in card.get("sections", []):
        section = dict(section)
        if section.get("type") == "list" and section.get("path") == "instances":
            section["fields"] = list(section.get("fields", [])) + [
                {"path": "manual", "label": "Manual", "type": "number"},
                {"path": "not_assessed", "label": "Not assessed", "type": "number"},
            ]
        sections.append(section)
    card["sections"] = sections
    return card


# ---------------------------------------------------------------------------
# Definitions
# ---------------------------------------------------------------------------


def _typed_keys(
    keys: Tuple[str, ...], derive: Optional[Callable[..., Any]] = None
) -> Callable[..., Dict[str, Any]]:
    """Return a ``derive`` that keeps what ``derive`` gives and makes each typed key exist.

    A typed value has nothing to derive. The key is written as it stands,
    empty until something is typed, so a report template can read it on any
    project.
    """

    def derived(
        area: Dict[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
    ) -> Dict[str, Any]:
        values = dict(derive(area, artifacts, context) or {}) if derive is not None else {}
        for key in keys:
            values.setdefault(key, _mapping(area).get(key))
        return values

    return derived


def _rule_scored(definition: OptionDefinition, inputs: Callable[..., Inputs], **changes: Any) -> OptionDefinition:
    key = (definition.area, definition.option)
    return replace(
        definition,
        inputs=inputs,
        input_names=INPUT_NAMES[key],
        input_kinds=INPUT_KINDS[key],
        default_mode="advisory",
        **changes,
    )


def _new(area: str, option: str, workbook_key: str, label: str, inputs: Callable[..., Inputs], **values: Any):
    return OptionDefinition(
        area=area,
        option=option,
        workbook_key=workbook_key,
        label=label,
        inputs=inputs,
        input_names=INPUT_NAMES[(area, option)],
        input_kinds=INPUT_KINDS[(area, option)],
        default_mode="advisory",
        **values,
    )


def _existing(module: Any, area: str, option: str) -> OptionDefinition:
    for definition in module.DEFINITIONS:
        if (definition.area, definition.option) == (area, option):
            return definition
    raise LookupError(f"{area}.{option} is not defined in {module.__name__}")


DEFINITIONS: Tuple[OptionDefinition, ...] = (
    _rule_scored(typed_fields.EXTERNAL_NEXPOSE, external_nexpose_inputs),
    _new("external", "web", "web", "Web application findings", external_web_inputs),
    _new("external", "dns", "dns", "DNS and email records", external_dns_inputs),
    _rule_scored(typed_fields.EXTERNAL_OSINT, external_osint_inputs),
    _rule_scored(
        _existing(internal_scan, "internal", "nexpose"),
        internal_nexpose_inputs,
        card=_with_sections(internal_scan.CARD, HOSTS_SCANNED_SECTION),
        derive=_typed_keys(("hosts_scanned",), _existing(internal_scan, "internal", "nexpose").derive),
    ),
    _new(
        "internal", "iot_iomt", "iot_iomt_nexpose", "IoT and IoMT devices", internal_iot_inputs,
        card=IOT_CARD, derive=_typed_keys(("devices_scanned",)),
    ),
    _rule_scored(_existing(endpoint_cloud, "internal", "endpoint"), internal_endpoint_inputs),
    _rule_scored(typed_fields.INTERNAL_SNMP, internal_snmp_inputs),
    _rule_scored(_existing(database, "internal", "sql"), internal_sql_inputs),
    _rule_scored(benchmarks.SYSTEM_CONFIGURATION, system_configuration_inputs),
    _rule_scored(benchmarks.DB_BENCHMARK, db_benchmark_inputs, card=_db_benchmark_card()),
    _rule_scored(
        typed_fields.IAM_PASSWORD,
        iam_password_inputs,
        card=_with_sections(typed_fields.PASSWORD_CARD, HASHES_TESTED_SECTION),
        derive=_typed_keys(("hashes_tested",), typed_fields.IAM_PASSWORD.derive),
    ),
    _rule_scored(
        _existing(wireless_extra, "wireless", "walkthru"),
        wireless_walkthru_inputs,
        card=_with_sections(wireless_extra.CARD, CAPTIVE_GUEST_SECTION),
        derive=_typed_keys(
            ("open_captive_guest_count",), _existing(wireless_extra, "wireless", "walkthru").derive
        ),
    ),
    _new(
        "wireless", "segmentation", "wireless", "Guest network segmentation", wireless_segmentation_inputs,
        card=SEGMENTATION_CARD, derive=_typed_keys(("segmentation_reach",), derive_segmentation),
    ),
    _new(
        "firewall", "os", "firewall", "Firewall operating system", firewall_os_inputs,
        card=FIREWALL_OS_CARD, derive=_typed_keys(("os_known_exploited",)),
    ),
    _new("firewall", "configuration", "firewall", "Firewall configuration", firewall_configuration_inputs),
    _rule_scored(typed_fields.FIREWALL_RULES, firewall_rules_inputs),
) + tuple(
    _rule_scored(_existing(benchmarks, "cloud", platform), cloud_benchmark_inputs(platform))
    for platform in benchmarks.PLATFORMS
)
