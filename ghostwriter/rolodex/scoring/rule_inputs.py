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

from ghostwriter.rolodex.scoring import (
    benchmarks,
    database,
    endpoint_cloud,
    internal_scan,
    typed_fields,
    wireless_extra,
)
from ghostwriter.rolodex.scoring.context import option_flag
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
    """Return a stored count, or ``None`` when nothing usable is stored."""

    if isinstance(value, bool) or value in (None, ""):
        return None
    if isinstance(value, (int, float)):
        return int(value) if value >= 0 and value == value else None
    try:
        number = float(str(value).replace(",", "").strip())
    except (TypeError, ValueError):
        return None
    return int(number) if number >= 0 and number == number else None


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


def share(part: Optional[int], whole: Optional[int]) -> Optional[float]:
    """Return ``part`` as a percentage of ``whole``, to one decimal; ``None`` when either is missing."""

    if part is None or not whole or whole < 0:
        return None
    return round(min(part / float(whole), 1.0) * 100, 1)


def _all_missing(*values: Any) -> bool:
    return all(value is None for value in values)


def _total(values: List[Optional[int]]) -> Optional[int]:
    known = [value for value in values if value is not None]
    return sum(known) if known else None


def _is_comprehensive(context: Mapping[str, Any]) -> bool:
    return str(context.get("depth") or "").lower() == "comprehensive" and not context.get("is_express")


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
    # Typed only where validation by hand is in scope.
    validated = _flag(context, "external.nexpose", "validation")
    values["validated_exploitable"] = count(_mapping(area).get("validated_exploitable")) if validated else None
    values["is_comprehensive"] = _is_comprehensive(context)
    return values


def external_web_inputs(
    area: Mapping[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> Inputs:
    area = _mapping(area)
    values = {
        "unique_high": count(area.get("combined_unique_high")),
        "unique_medium": count(area.get("combined_unique_med")),
        "unique_low": count(area.get("combined_unique_low")),
    }
    return None if _all_missing(*values.values()) else values


def external_dns_inputs(
    area: Mapping[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> Inputs:
    """Zone transfers from the typed records; everything else from the stored DNS findings.

    The stored findings are failed checks only. A domain with no finding
    naming DMARC is not known to have a policy, so ``dmarc_missing`` and
    ``dmarc_none`` say "found" or "not found by a finding", and the score of
    1 rests on there being no finding at all.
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
    if not isinstance(stored, list):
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
    email = build_email_records(stored)
    issue_count = 0
    for entry in stored:
        issues = _mapping(entry).get("issues")
        if isinstance(issues, list):
            issue_count += len([issue for issue in issues if isinstance(issue, Mapping)])
    return {
        "zone_transfer": zone_transfer,
        "dmarc_missing": any(row.get("dmarc") == RESULT_NOT_FOUND for row in email),
        "spf_missing": any(row.get("spf") == RESULT_NOT_FOUND for row in email),
        "dmarc_none": any(row.get("dmarc_policy") == "none" for row in email),
        "issue_count": issue_count,
        "domains": len(email) or len(records),
    }


def external_osint_inputs(
    area: Mapping[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> Inputs:
    area = _mapping(area)
    buckets = count(area.get("total_buckets"))
    leaks = count(area.get("total_leaks"))
    # Look-alike domains (total_squat) are left out: they do not score
    # without evidence of impersonation.
    exposure = _total(
        [count(area.get(key)) for key in ("total_ips", "total_cloud", "total_hostnames", "total_domains")]
    )
    if _all_missing(buckets, leaks, exposure):
        return None
    depth_pass = _flag(context, "external.osint", "depth_pass")
    return {
        "open_buckets": buckets,
        "leaks": leaks,
        "exposure_count": exposure,
        # Counted only where the depth pass is in scope.
        "breach_with_password": count(area.get("breach_with_password")) if depth_pass else None,
        "is_comprehensive": _is_comprehensive(context),
    }


# ---------------------------------------------------------------------------
# Internal
# ---------------------------------------------------------------------------


def _hosts_with(host_counts: Any, key: str) -> Optional[int]:
    if not isinstance(host_counts, list):
        return None
    return sum(1 for row in host_counts if isinstance(row, Mapping) and (count(row.get(key)) or 0) > 0)


def internal_nexpose_inputs(
    area: Mapping[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> Inputs:
    """Findings as a share of the hosts scanned.

    The hosts scanned are, in order: on an Express, the sample; the hosts
    the credentialed access report covers; the number typed on the card.
    Without one of them the shares are unknown and only the rules that need
    no share can fire.
    """

    metrics = _mapping(_mapping(artifacts).get("internal_nexpose_metrics"))
    summary = _scan_summary(artifacts, "internal_nexpose_metrics")
    if summary is None:
        return None
    area = _mapping(area)
    sample = _mapping(area.get("sample"))
    is_sample = bool(context.get("is_express")) and count(sample.get("hosts_selected")) is not None
    reached = _total([count(area.get(key)) for key in ("access_full", "access_limited", "access_failed")])
    if is_sample:
        hosts_scanned, source = count(sample.get("hosts_selected")), "the sample"
    elif reached:
        hosts_scanned, source = reached, "the credentialed access report"
    else:
        hosts_scanned, source = count(area.get("hosts_scanned")), "typed"
    if not hosts_scanned:
        hosts_scanned, scanned_text = None, "the number of hosts scanned is not recorded"
    elif is_sample:
        scanned_text = f"a sample of {hosts_scanned} hosts"
    else:
        scanned_text = f"{hosts_scanned} hosts scanned"

    host_counts = metrics.get("host_counts")
    high_hosts = _hosts_with(host_counts, "high")
    medium_hosts = _hosts_with(host_counts, "med")
    severities = _severity_counts(summary)
    findings = [value for value in severities.values() if value is not None]

    validated: Optional[int] = None
    on_required: Optional[bool] = None
    if _flag(context, internal_scan.OPTION_ID, "validation"):
        validated = count(area.get("validated_exploitable"))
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
    values: Dict[str, Any] = dict(severities)
    values.update(
        {
            "any_findings": (sum(findings) > 0) if findings else None,
            "hosts_scanned": hosts_scanned,
            "hosts_scanned_source": source if hosts_scanned else None,
            "scanned_text": scanned_text,
            "is_sample": is_sample,
            "high_hosts": high_hosts,
            "medium_hosts": medium_hosts,
            "high_host_pct": share(high_hosts, hosts_scanned),
            "medium_host_pct": share(medium_hosts, hosts_scanned),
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
    of date. A device whose state is unknown is in neither number.
    """

    area = _mapping(area)
    if str(area.get("endpoint_mode") or "").lower() == "cloud":
        cloud = _mapping(area.get("cloud"))
        missing, protected = count(cloud.get("missing")), count(cloud.get("protected"))
        assessed = None if missing is None or protected is None else missing + protected
        unprotected = missing
    else:
        totals = _mapping(area.get("endpoint_totals"))
        assessed, unprotected = count(totals.get("audited_computers")), count(totals.get("systems_ood"))
        if assessed is None or unprotected is None:
            domains = area.get("domains")
            domains = [row for row in domains if isinstance(row, Mapping)] if isinstance(domains, list) else []
            complete = [
                row
                for row in domains
                if count(row.get("audited_computers")) is not None and count(row.get("systems_ood")) is not None
            ]
            if complete and len(complete) == len(domains):
                assessed = sum(count(row.get("audited_computers")) or 0 for row in complete)
                unprotected = sum(count(row.get("systems_ood")) or 0 for row in complete)
    if not assessed or unprotected is None:
        return None
    return {
        "computers_assessed": assessed,
        "unprotected": unprotected,
        "unprotected_pct": share(unprotected, assessed),
    }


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
    return {"read_write": read_write, "systems": systems, "strings_found": strings}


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
    values = {
        "weak_creds": count(area.get("weak_creds")),
        "open_data_stores": count(area.get("open_data_stores")),
        "sql_elevated": count(area.get("sql_elevated")),
        "internet_exposed": count(area.get("internet_exposed")),
        "unsupported": unsupported,
        "unencrypted": count(area.get("unencrypted")),
        "sql_login_allowed": count(area.get("sql_login_allowed")),
        "listeners": listeners,
    }
    return None if _all_missing(*values.values()) else values


def _pass_fail(passed: Optional[int], failed: Optional[int]) -> Inputs:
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
    area = _mapping(area)
    return _pass_fail(count(area.get("average_pass")), count(area.get("average_fail")))


def db_benchmark_inputs(
    area: Mapping[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> Inputs:
    area = _mapping(area)
    return _pass_fail(count(area.get("pass_total")), count(area.get("fail_total")))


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


def _policy_meets_reference(policies: List[Mapping[str, Any]]) -> Optional[bool]:
    """Whether every domain's policy passes the password compliance matrix.

    ``None`` when no setting of any policy could be checked.
    """

    from ghostwriter.rolodex.data_parsers import (
        _coerce_int,
        _evaluate_compliance_rule,
        _normalize_policy_string,
        load_password_compliance_matrix,
    )

    matrix = load_password_compliance_matrix()
    checked = 0
    for policy in policies:
        for setting, definition in matrix.items():
            data_type = _mapping(definition).get("data_type", "numeric")
            if data_type == "numeric":
                value: Any = _coerce_int(policy.get(setting))
                if value is None:
                    continue
            else:
                if policy.get(setting) in (None, ""):
                    continue
                value = _normalize_policy_string(policy.get(setting))
            checked += 1
            if _evaluate_compliance_rule(_mapping(definition).get("rule"), value, data_type):
                return False
    return True if checked else None


def iam_password_inputs(
    area: Mapping[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> Inputs:
    """Cracking results as a share of the hashes tested, and the weakest policy settings.

    The share uses the number of hashes typed on the card. Where none is
    typed it uses the enabled accounts of the domains that have a cracked
    count, which is what the cracking was run over.
    """

    area = _mapping(area)
    policies = area.get("policies")
    policies = [row for row in policies if isinstance(row, Mapping)] if isinstance(policies, list) else []
    if not policies:
        return None
    counts = typed_fields.password_counts(policies)
    admin = counts.get("admin_cracked_count")
    privileged = None if admin is None else admin > 0

    with_cracked = [row for row in policies if count(row.get("passwords_cracked")) is not None]
    cracked = _total([count(row.get("passwords_cracked")) for row in with_cracked])
    tested = count(area.get("hashes_tested"))
    if not tested:
        enabled = [count(row.get("enabled_accounts")) for row in with_cracked]
        tested = sum(enabled) if enabled and all(value for value in enabled) else None

    lengths = [count(row.get("min_length")) for row in policies]
    lengths = [value for value in lengths if value is not None]
    thresholds = [count(row.get("lockout_threshold")) for row in policies]
    thresholds = [value for value in thresholds if value is not None]
    return {
        "privileged_cracked": privileged,
        "cracked": cracked,
        "hashes_tested": tested,
        "cracked_pct": share(cracked, tested),
        "any_cracked": None if cracked is None else cracked > 0,
        "min_length": min(lengths) if lengths else None,
        # No lockout in any one domain is no lockout.
        "lockout_set": all(value > 0 for value in thresholds) if thresholds else None,
        "policy_meets_reference": _policy_meets_reference(policies),
        "domains": len(policies),
    }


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
    # A blank count of captive guest networks counts as none.
    guest = count(area.get("open_captive_guest_count")) or 0
    confirmed = count(area.get("rogue_confirmed"))
    weak = yes_no(area.get("weak_psks"))
    if weak is None and psk_count == 0:
        weak = False
    return {
        "open_networks": open_count,
        "open_not_guest": None if open_count is None else max(open_count - guest, 0),
        "psk_networks": psk_count,
        "weak_psk": weak,
        "hidden": hidden,
        "rogue": rogue,
        # Confirmed against the client's DHCP leases (Comprehensive, with
        # Active Directory). Unknown anywhere else.
        "rogue_confirmed": confirmed,
        "rogue_unconfirmed": None if rogue is None else max(rogue - (confirmed or 0), 0),
        "psk_recovered": count(area.get("psk_recovered_count")),
        "undeclared": count(area.get("undeclared_count")),
    }


def wireless_segmentation_inputs(
    area: Mapping[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> Inputs:
    # Tested at Comprehensive only.
    if context.get("is_ca_model") and not _is_comprehensive(context):
        return None
    reach = str(_mapping(area).get("segmentation_reach") or "").strip().lower()
    if reach not in {value for value, _label in SEGMENTATION_REACH_CHOICES}:
        return None
    return {"reach": reach}


# ---------------------------------------------------------------------------
# Firewall
# ---------------------------------------------------------------------------


def _firewall_rows(artifacts: Mapping[str, Any], kinds: Tuple[str, ...]) -> Optional[Dict[str, int]]:
    """Count the stored firewall findings of the given types by severity; ``None`` with no upload."""

    from ghostwriter.rolodex.data_parsers import _coerce_firewall_score, _risk_bucket_from_score

    findings = _mapping(artifacts).get("firewall_findings")
    if not isinstance(findings, list):
        return None
    counts = {"High": 0, "Medium": 0, "Low": 0}
    for row in findings:
        if not isinstance(row, Mapping) or str(row.get("Type") or "").strip().lower() not in kinds:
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
    counts = _firewall_rows(artifacts, ("vuln", "vulnerability"))
    if counts is None:
        return None
    return {
        # Typed: there is no feed of exploited vulnerabilities.
        "known_exploited": count(_mapping(area).get("os_known_exploited")),
        "cve_high": counts["High"],
        "cve_medium": counts["Medium"],
        "cve_low": counts["Low"],
    }


def firewall_configuration_inputs(
    area: Mapping[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> Inputs:
    counts = _firewall_rows(artifacts, ("config", "configuration"))
    if counts is None:
        return None
    return {"unique_high": counts["High"], "unique_medium": counts["Medium"], "unique_low": counts["Low"]}


def firewall_rules_inputs(
    area: Mapping[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> Inputs:
    area = _mapping(area)
    total, any_any = count(area.get("rules_total")), count(area.get("rules_any_any"))
    no_reason = count(area.get("rules_no_reason"))
    # The rule review is typed. Without it there is nothing to score here.
    if _all_missing(total, any_any, no_reason):
        return None
    return {
        "rules_total": total,
        "any_any": any_any,
        "no_reason": no_reason,
        "no_reason_pct": share(no_reason, total),
        "complexity_count": count(area.get("complexity_count")),
    }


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
    },
}
for _platform in benchmarks.PLATFORMS:
    INPUT_NAMES[("cloud", _platform)] = dict(PASS_FAIL_NAMES)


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
    "comprehensive_only": True,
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

SEGMENTATION_CARD: Dict[str, Any] = {
    "sections": [
        {
            "type": "fields",
            "title": "Guest network segmentation",
            "comprehensive_only": True,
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
        definition, inputs=inputs, input_names=INPUT_NAMES[key], default_mode="advisory", **changes
    )


def _new(area: str, option: str, workbook_key: str, label: str, inputs: Callable[..., Inputs], **values: Any):
    return OptionDefinition(
        area=area,
        option=option,
        workbook_key=workbook_key,
        label=label,
        inputs=inputs,
        input_names=INPUT_NAMES[(area, option)],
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
        card=SEGMENTATION_CARD, derive=_typed_keys(("segmentation_reach",)),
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
