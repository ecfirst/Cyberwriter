"""Sample values for the report template linter (``modules/linting_utils.py``).

A template is linted against a sample context before it is used. Every key an
option definition writes has to be in that sample, or the linter reports a
template that reads it as broken. The keys are taken from the definitions
themselves (each ``derive`` run on nothing), so a key added to a definition is
in the sample without being listed here; ``SAMPLE_VALUES`` then gives the keys
a report prints a value a template author can recognise.
"""

from __future__ import annotations

import logging
from copy import deepcopy
from typing import Any, Dict, Mapping, MutableMapping

from ghostwriter.rolodex.option_cards import deep_merge
from ghostwriter.rolodex.scoring import registry

logger = logging.getLogger(__name__)

SAMPLE_RISK = "Medium"
SAMPLE_SCORE = 3.0
SAMPLE_BUCKETS = ("required", "risk_flagged", "random")

# The scope the sample is derived for: a Comprehensive Hybrid assessment, so
# nothing a deeper scope adds is missing from the sample.
SAMPLE_CONTEXT: Dict[str, Any] = {
    "is_ca_model": True,
    "depth": "comprehensive",
    "is_express": False,
    "band": "M",
    "users": 600,
    "option_flags": {
        "external.nexpose": {"validation": True},
        "external.osint": {"depth_pass": True},
        "internal.nexpose": {"validation": True, "selection": "sample", "sample_size": 64},
        "internal.endpoint": {"endpoint_mode": "cloud"},
        "internal.snmp": {"write_tested": True},
        "internal.sql": {"user_access": True},
        "internal.shares": {"content_sampling": True},
        "internal.virt_backup": {"virtualization": True, "platform_review": True, "backup_evidence": "reviewed"},
        "iam.password": {"hashes_cracked": True},
        "wireless.walkthru": {"rogue_validation": True, "client_networks": True, "psk_crack": True},
        "cloud.m365": {"cis_level": "1"},
        "cloud.azure": {"cis_level": "1+2"},
    },
    "scoping": {
        "cloud": {"selected": True, "m365": True, "azure": True, "aws": True, "oci": True, "gcp": True},
    },
    "package_answers": {},
    "facts": {
        "has_ad": True,
        "has_m365": True,
        "gpp_passwords_raised": False,
        "gpp_passwords_cap_domains": [],
        "virt_backup_in_ad": 3,
        "entra_connect_found": True,
        "vsphere_default_admin_group": False,
        "m365_failed_cis_refs": [],
    },
}

# Values for the keys the report prints (spec 5.8 and the scoring specs), by
# workbook area. They are laid over what the definitions derive.
SAMPLE_VALUES: Dict[str, Dict[str, Any]] = {
    "dns": {
        "dns_issues": {
            "count": 1,
            "rows": [
                {
                    "issue": "Some nameservers return version numbers",
                    "finding": "information leakage by nameservers",
                    "impact": "An attacker can match the version to known weaknesses.",
                    "recommendation": "Configure the nameservers to withhold their version.",
                    "domains": ["example.com"],
                }
            ],
        },
        "email_issues": {
            "count": 1,
            "rows": [
                {
                    "issue": "The domain does not have an SPF record",
                    "finding": "email delivery for the domain",
                    "impact": "Anyone can send mail that appears to come from the domain.",
                    "recommendation": "Publish an SPF record that lists the permitted senders.",
                    "domains": ["example.com", "example.org"],
                }
            ],
        },
        "email_records": [
            {
                "domain": "example.com",
                "spf": "Not found",
                "dkim": "Pass",
                "dmarc": "Fail",
                "dmarc_policy": "none",
                "mta_sts": "Not found",
                "tls_rpt": "Not found",
                "bimi": "Not found",
            }
        ],
    },
    "osint": {"breach_accounts": 42, "breach_with_password": 17, "usernames_enumerated": 310},
    "iot_iomt_nexpose": {"devices_scanned": 24},
    "external_nexpose": {
        "validated_tested": 6,
        "validated_exploitable": 2,
        "validated_not_tested": 1,
        "validation_source": "file",
        "validated_exploitable_rows": [
            {
                "host": "203.0.113.10",
                "host_name": "vpn.example.test",
                "vulnerability": "Outdated VPN appliance",
                "how_confirmed": "Manual check",
            }
        ],
    },
    "internal_nexpose": {
        "hosts_scanned": 60,
        "sample": {
            "sites": [
                {
                    "site": "HQ",
                    "hosts_discovered": 412,
                    "hosts_eligible": 380,
                    "hosts_selected": 60,
                    "required": 12,
                    "risk_flagged": 18,
                    "random": 30,
                    "exclusions": [{"host": "10.20.4.15", "reason": "Fragile medical device"}],
                    "seed": "ENG-2026-041",
                }
            ],
            "hosts_discovered": 412,
            "hosts_eligible": 380,
            "hosts_selected": 60,
            "required": 12,
            "risk_flagged": 18,
            "random": 30,
            "exclusions": [{"site": "HQ", "host": "10.20.4.15", "reason": "Fragile medical device", "type": "Host"}],
        },
        "access_full": 48,
        "access_limited": 7,
        "access_failed": 5,
        "access_not_assessed": 352,
        "validated_tested": 10,
        "validated_exploitable": 3,
        "validated_not_tested": 2,
        "validation_source": "file",
        "validated_exploitable_rows": [
            {
                "site": "HQ",
                "host": "10.20.1.5",
                "host_name": "fs01.example.test",
                "vulnerability": "SMB signing not required",
                "how_confirmed": "Exploit module",
            }
        ],
    },
    "endpoint": {
        "endpoint_mode": "cloud",
        "cloud": {
            "devices_total": 240,
            "protected": 221,
            "missing": 12,
            "unknown": 7,
            "sources": {"intune": 240, "compliance": 236, "defender": 229},
        },
        "endpoint_totals": {"total_computers": 240, "audited_computers": 233, "systems_ood": 12, "open_wifi": 0},
    },
    "sql": {
        "listeners": 14,
        "non_default_port": 2,
        "open_data_stores": 1,
        "unencrypted": 5,
        "unsupported": 2,
        "internet_exposed": 0,
        "not_in_ad": 3,
        "ad_not_seen": 1,
        "sql_login_allowed": 4,
        "sql_elevated": 1,
        "unsupported_versions": ["MySQL 5.5", "MSSQL 2012"],
    },
    "snmp": {"write_tested": True, "write_result": "Confirmed"},
    "password": {"admin_cracked_count": 1, "lanman_count": 0, "hashes_tested": 245},
    "firewall": {
        "rules_total": 420,
        "rules_no_reason": 37,
        "rules_any_any": 2,
        "os_known_exploited": 1,
        "rules_any_any_untrusted": 1,
        "rules_reason_mismatch": 6,
        "rules_too_broad": 11,
        "rules_disabled": 14,
        "rule_review_source": "file",
        "rule_review_firewalls": [
            {"name": "FW-EDGE-01", "rules_total": 300, "rules_no_reason": 25, "rules_any_any": 2},
            {"name": "FW-CORE-01", "rules_total": 120, "rules_no_reason": 12, "rules_any_any": 0},
        ],
    },
    "wireless": {
        "open_captive_guest_count": 1,
        "segmentation_reach": "management",
        "segmentation_reach_typed": None,
        "segmentation_source": "facilities",
        "segmentation_facilities": [
            {"facility": "Main Campus", "reach": "management", "reached": "Switch management page"}
        ],
        "segmentation_warnings": [],
        "rogue_validation": "performed",
        "rogue_confirmed": 1,
        "rogue_probable": 1,
        "rogue_not_found": 4,
        "rogue_confirmed_rows": [
            {
                "ssid": "linksys",
                "bssid": "AA:BB:CC:00:11:22",
                "address": "10.1.4.77",
                "host_name": "AP-UNKNOWN",
                "scope": "10.1.4.0/24",
                "raised": False,
                "facility": "Main Campus",
            }
        ],
        "rogue_probable_rows": [
            {
                "ssid": "NETGEAR-5G",
                "bssid": "AA:BB:CC:00:33:44",
                "address": "",
                "host_name": "",
                "scope": "",
                "match_rule": "",
                "facility": "Main Campus",
            }
        ],
        "undeclared_count": 1,
        "undeclared_networks": [{"name": "Clinic-Guest-2", "facility": "Main Campus"}],
        "client_networks": True,
        "facilities": [
            {
                "name": "Main Campus",
                "address": "100 Example Way",
                "open_count": 1,
                "psk_count": 2,
                "hidden_count": 0,
                "rogue_count": 6,
                "open_count_typed": None,
                "psk_count_typed": None,
                "hidden_count_typed": None,
                "rogue_count_typed": None,
                "survey_file": "main-campus.xlsx",
                "rogue_not_windows_dhcp": False,
                "rogue_validation": "performed",
            }
        ],
        "facility_counts_source": "facilities",
        "open_count_typed": None,
        "psk_count_typed": None,
        "hidden_count_typed": None,
        "rogue_count_typed": None,
        "psk_networks": [
            {
                "ssid": "Corp-Staff",
                "crypt": "WPA2-PSK",
                "psk_captured": "handshake",
                "psk_method": "listen",
                "psk_cracked": "Resisted",
                "psk_tier": "2",
                "psk_tier_label": "a published list of common wireless keys",
                "psk_seconds": 3600,
                "psk_candidates_tried": 1200000000,
                "psk_tiers_run": "1,2,3",
                "psk_tiers_skipped": "4",
                "psk_disconnected": False,
                "psk_disconnect_excluded": False,
                "facility": "Main Campus",
            }
        ],
    },
    "cloud_config": {
        "benchmarks": [
            {
                "platform": "m365",
                "cis_level": "1",
                "cis_level_label": "Level 1",
                "benchmark": "CIS Microsoft 365 Foundations Benchmark v7.0.0",
                "pass": 84,
                "fail": 22,
                "manual": 9,
                "not_assessed": 3,
                "not_applicable": 6,
                "checked": 106,
                "failed_cis_refs": ["1.1.3", "5.2.2.1"],
                "source": "files",
                "unresolved": 12,
                "provisional": True,
            },
            {
                "platform": "azure",
                "cis_level": "1+2",
                "cis_level_label": "Levels 1 and 2",
                "benchmark": "CIS Microsoft Azure Foundations Benchmark v6.0.0",
                "pass": 120,
                "fail": 41,
                "manual": 15,
                "not_assessed": 0,
                "not_applicable": None,
                "checked": 161,
                "failed_cis_refs": [],
                "source": "typed",
                "unresolved": None,
                "provisional": False,
            },
        ],
        "checked": 267,
        "provisional_platforms": ["Microsoft 365"],
    },
    "system_config": {
        "cis_level": "1",
        "cis_level_label": "Level 1",
        "manual": 4,
        "not_assessed": 2,
        "checked": 310,
    },
    "db_benchmark": {
        "instances": [
            {
                "engine": "PostgreSQL",
                "version": "15",
                "benchmark": "CIS PostgreSQL 15",
                "pass": 61,
                "fail": 12,
                "manual": 5,
                "not_assessed": 2,
            }
        ],
        "instance_count": 1,
        "pass_total": 61,
        "fail_total": 12,
        "checked": 73,
    },
    "entra_identity": {
        "baseline_not_compliant": 4,
        "privileged_synced_accounts": 2,
        "high_priv_apps": 3,
        "not_mfa_capable": 18,
        "checks": [
            {
                "id": "EB-03",
                "key": "mfa_admins",
                "check": "MFA is enforced for administrative roles",
                "status": "Not-Compliant",
                "cis_ref": "-",
            }
        ],
        "check_status": {"mfa_admins": "Not-Compliant"},
        "hygiene": [{"metric": "Inactive accounts", "count": 4, "risk": "Low"}],
        "password_policy": [{"setting": "Password expiry", "best_practice": "Never", "current": "90 days"}],
    },
    "shares": {
        "report_rows": [
            {
                "reference": "FS-0001",
                "host": "fs01",
                "share": "Finance",
                "path": "Payroll\\S***_W2_2024.pdf",
                "category": "Personal information",
                "what_matched": "Social Security number",
                "matched_on": "File content",
                "modified": "2024-02-11",
                "count": 1,
                "references": ["FS-0001"],
                "more": False,
                "text": "",
            },
            {
                "reference": "",
                "references": [],
                "host": "fs01",
                "share": "Finance",
                "path": "",
                "category": "",
                "what_matched": "",
                "matched_on": "",
                "modified": "",
                "count": 3,
                "more": True,
                "text": "and 3 more in this share",
            },
        ],
    },
    "virt_backup": {
        "mgmt_plane": {
            "signed_off": True,
            "signed_off_by": "A. Assessor",
            "signed_off_date": "2026-01-15",
            "sign_off_given": "Yes",
            "inventory_uploaded": "Yes",
            "assets_classified": 9,
            "assets_low_confidence": 1,
            "hypervisors": 4,
            "virt_mgmt": 1,
            "backup": 2,
            "backup_storage": 1,
            "storage": 1,
            "out_of_band": 0,
            "rows": [
                {"system": "vcenter01", "roles": "Virtualization management", "exposed": "Yes", "kev_count": 1},
                {"system": "veeam01", "roles": "Backup server", "exposed": "No", "kev_count": 0},
            ],
            "rows_total": 2,
            "rows_omitted": 0,
            "backup_domain_joined": 1,
            "virt_mgmt_domain_joined": 1,
            "kev_assets": 1,
            "obsolete_assets": 1,
            "exposed_assets": 2,
        },
        "vsphere": {
            "vsphere_uploaded": "Yes",
            "vsphere_mode": "Audit",
            "vsphere_not_compliant": 3,
            "esxi_hosts": 4,
            "esxi_hosts_joined": 4,
            "esxi_hosts_unsupported": 1,
            "vc_admin_assignments": 5,
            "vc_broad_principals": 1,
            "checks": [{"id": "VS-A2", "check": "ESX Admins group is not trusted by default", "status": "Compliant"}],
        },
        "hyperv": {
            "hyperv_uploaded": "Yes",
            "hyperv_hosts_attempted": 2,
            "hyperv_hosts_assessed": 2,
            "hyperv_not_compliant_hosts": 1,
            "hyperv_vms": 14,
            "hyperv_vms_gen1": 3,
            "checks": [
                {"id": "HV-02", "check": "Host runs only the Hyper-V role", "status": "Not-Compliant", "hosts": 1}
            ],
        },
        "backup": {
            "product": "Sample Backup 12",
            "product_family": "Other",
            "backup_evidence": "reviewed",
            "bk_02_outcome": "Does not meet",
            "bk_02_note": "No immutable or offline copy.",
            "bk_08_outcome": "Does not meet",
            "backup_controls_met": 9,
            "backup_controls_not_met": 2,
            "backup_controls_not_sure": 1,
            "backup_controls_not_assessed": 3,
            "backup_controls_na": 1,
            "controls": [
                {
                    "id": "BK-02",
                    "key": "bk_02",
                    "control": "A copy of critical backups is immutable or offline",
                    "outcome": "Does not meet",
                    "source": "Assessor",
                    "evidence_date": "2026-01-14",
                    "supplied_by": "IT Manager",
                    "note": "No immutable or offline copy.",
                }
            ],
            "questionnaire": {
                "source": "package",
                "context": [{"question": "BKQ-02", "label": "Microsoft 365", "value": "Not backed up"}],
                "client_outcomes": {"bk_02": "Does not meet"},
            },
        },
        "coverage": {"esxi_cis_status": "Snapshot only", "snapshot_label": "host configuration snapshot"},
        "blocks_with_data": ["Management plane", "vSphere", "Hyper-V", "Backup"],
        "blocks_without_data": [],
        "coverage_flags": [],
    },
}


def _derived_area(definition: Any) -> Dict[str, Any]:
    """Return what the definition derives for a project with nothing uploaded."""

    area: Dict[str, Any] = {}
    for function in (definition.derive, definition.late_derive):
        if function is None:
            continue
        try:
            updates = function(deepcopy(area), {}, deepcopy(SAMPLE_CONTEXT))
        except Exception:  # pylint: disable=broad-except
            # A sample is a convenience: a definition that cannot derive from
            # nothing still gets the values listed above.
            logger.exception("Could not derive lint sample values for %s", definition.option_id)
            continue
        if isinstance(updates, Mapping):
            area.update(updates)
    return area


def _tag_sample_buckets(project_sample: MutableMapping[str, Any]) -> None:
    """Give each internal host row a sample bucket, as an Express with a selection file has."""

    workbook = project_sample.get("workbook_data")
    artifacts = project_sample.get("data_artifacts")
    areas = [
        workbook.get("internal_nexpose") if isinstance(workbook, Mapping) else None,
        artifacts.get("internal_nexpose_metrics") if isinstance(artifacts, Mapping) else None,
    ]
    for area in areas:
        if not isinstance(area, Mapping):
            continue
        for key in ("top_hosts", "host_counts"):
            rows = area.get(key)
            for position, row in enumerate(rows if isinstance(rows, list) else []):
                if isinstance(row, dict):
                    row.setdefault("bucket", SAMPLE_BUCKETS[position % len(SAMPLE_BUCKETS)])


def apply_option_lint_samples(project_sample: MutableMapping[str, Any]) -> None:
    """Add the option definitions' keys to the linter's sample ``project``."""

    workbook = project_sample.setdefault("workbook_data", {})
    responses = project_sample.setdefault("data_responses", {})
    risks = project_sample.setdefault("risks", {})
    cap = project_sample.setdefault("cap", {})
    scoping = project_sample.setdefault("scoping", {})
    grades = workbook.setdefault("external_internal_grades", {})

    for definition in registry.all_definitions():
        existing = workbook.get(definition.workbook_key)
        derived = _derived_area(definition)
        # What the sample already holds for an older area wins over a
        # derived "nothing uploaded" value.
        area = deep_merge(derived, existing if isinstance(existing, Mapping) else {})
        workbook[definition.workbook_key] = area

        area_scope = scoping.setdefault(definition.area, {})
        if isinstance(area_scope, dict):
            area_scope.setdefault("selected", True)
            area_scope.setdefault(definition.option, True)

        if not definition.has_scorer:
            continue
        # An option scored from the rule table has the one metric, "score".
        metrics = definition.metric_keys or ("score",)
        area_grades = grades.setdefault(definition.area, {})
        grade = area_grades.setdefault(definition.option, {})
        if isinstance(grade, dict):
            # What the sample already holds for the option stays; the keys a
            # computed score adds are filled in beside it.
            for key, value in {
                "risk": SAMPLE_RISK,
                "risk_rt": SAMPLE_RISK,
                "score": SAMPLE_SCORE,
                "computed_score": SAMPLE_SCORE,
                "score_source": "computed" if definition.default_mode == "prefill" else "typed",
                "score_mode": definition.default_mode,
                "rule_version": definition.version if definition.score is not None else "rules-1",
                "metric_scores": {metric: 3 for metric in metrics},
                "not_assessed": [],
                "not_scored": [],
                "explanations": {metric: "Sample explanation." for metric in metrics},
                "details": {},
            }.items():
                grade.setdefault(key, value)
        risks.setdefault(definition.option, SAMPLE_RISK)
        risks.setdefault(f"{definition.option}_rt", SAMPLE_RISK)
        section = responses.setdefault(definition.response_key or definition.workbook_key, {})
        if isinstance(section, dict) and definition.score is not None and definition.risk_words:
            for metric in definition.metric_keys:
                section.setdefault(f"{metric}_risk_string", SAMPLE_RISK)
                section.setdefault(f"{metric}_risk_string_rt", SAMPLE_RISK)
        if definition.cap_section and definition.cap_defaults:
            cap_section = cap.setdefault(definition.cap_section, {})
            if isinstance(cap_section, dict):
                issue, entry = next(iter(definition.cap_defaults.items()))
                cap_section.setdefault(
                    f"{definition.cap_section}_cap_map",
                    {issue: {"recommendation": entry.get("recommendation"), "score": entry.get("score")}},
                )

    for workbook_key, values in SAMPLE_VALUES.items():
        existing = workbook.get(workbook_key)
        workbook[workbook_key] = deep_merge(existing if isinstance(existing, Mapping) else {}, values)

    _tag_sample_buckets(project_sample)

    ad_responses = responses.setdefault("ad", {})
    if isinstance(ad_responses, dict):
        for key in ("old_passwords", "disabled_accounts", "functionality_level"):
            ad_responses.setdefault(f"{key}_risk_string", SAMPLE_RISK)
            ad_responses.setdefault(f"{key}_risk_string_rt", SAMPLE_RISK)
