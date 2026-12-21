"""Helpers for capturing workbook data via inline entry forms."""

from __future__ import annotations

from collections import OrderedDict
from copy import deepcopy
from decimal import ROUND_HALF_UP, Decimal
import math
from typing import Any, Dict, Iterable, List, Mapping, MutableMapping, Optional, Sequence, Tuple

from django.apps import apps
from django.utils import timezone

from ghostwriter.reporting.models import RiskScoreRangeMapping
from ghostwriter.rolodex import numbers, report_card_grades
from ghostwriter.rolodex.ad_attack_paths_scoring import ATTACK_PATHS_SCORE_OVERRIDE_FIELDS
from ghostwriter.rolodex.models import normalize_project_scoping
from ghostwriter.rolodex.option_cards import deep_merge, normalize_option_area_payload
from ghostwriter.rolodex.scoring import registry as option_registry
from ghostwriter.rolodex.scoring.overrides import (
    OVERRIDE_HISTORY_KEY,
    ConfirmationError,
    OverrideError,
    StaleScoreError,
    clean_reason,
    extend_history,
    history_entry,
    user_label,
)
from ghostwriter.rolodex.scoring.rules import MODE_ADVISORY, load_scoring_modes, option_mode, prefill_options
from ghostwriter.rolodex.workbook_defaults import normalize_workbook_payload
from ghostwriter.rolodex.workbook_numbers import part_whole_problems


_SCORE_PRECISION = Decimal("0.1")
_SCORE_MIN = Decimal("0.0")
_SCORE_MAX = Decimal("6.0")

GENERAL_FIELDS = {
    "external_start",
    "external_end",
    "internal_start",
    "internal_end",
    "cloud_start",
    "cloud_end",
    "wireless",
    "firewall",
    "internal_subnets",
    "cloud_provider",
}

OSINT_FIELDS = {
    "total_domains",
    "total_hostnames",
    "total_ips",
    "total_cloud",
    "total_buckets",
    "total_squat",
    "total_leaks",
}

FIREWALL_SUMMARY_FIELDS = {
    "unique",
    "unique_high",
    "unique_med",
    "unique_low",
    "majority_type",
    "majority_count",
    "minority_type",
    "minority_count",
    "complexity_count",
}

AREA_FIELDS = {
    "osint": OSINT_FIELDS,
    "firewall": FIREWALL_SUMMARY_FIELDS,
    "cloud_config": {"pass", "fail"},
    "iam_cloud_config": {"pass", "fail"},
    "system_config": {"average_pass", "average_fail", "unique_pass", "unique_fail"},
}

# Typed numbers that are averages, not counts.
MEASURE_FIELDS = {"average_pass", "average_fail"}

AD_DOMAIN_COUNT_FIELDS = {
    "domain_admins",
    "ent_admins",
    "exp_passwords",
    "passwords_never_exp",
    "inactive_accounts",
    "generic_accounts",
    "old_passwords",
    "generic_logins",
    "enabled_accounts",
    "total_accounts",
}

ATTACK_PATHS_DOMAIN_COUNT_FIELDS = {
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
}

AD_OLD_PASSWORD_COUNT_FIELDS = {
    "compliant",
    "30_days",
    "90_days",
    "180_days",
    "1_year",
    "2_year",
    "3_year",
    "never",
}

AD_INACTIVE_ACCOUNT_COUNT_FIELDS = {
    "active",
    "30_days",
    "45_days",
    "90_days",
    "180_days",
    "1_year",
    "2_year",
    "3_year",
    "never",
}


def _as_decimal(value: Any) -> Optional[Decimal]:
    if value in (None, ""):
        return None
    try:
        decimal_value = Decimal(str(value))
        if not decimal_value.is_finite():
            return None
        decimal_value = decimal_value.quantize(_SCORE_PRECISION)
    except Exception:
        return None
    if decimal_value < _SCORE_MIN:
        return _SCORE_MIN
    if decimal_value > _SCORE_MAX:
        return _SCORE_MAX
    return decimal_value


def _score_to_risk(score: Optional[Decimal], score_map: Mapping[str, Any]) -> Optional[str]:
    if score is None:
        return None
    for risk, bounds in score_map.items():
        lower, upper = bounds
        if lower is None or upper is None:
            continue
        if lower <= score <= upper:
            return risk
    return None


def _as_int(value: Any) -> Optional[int]:
    """Return a typed count, or ``None`` when what was typed is not one.

    A fraction is not cut down to a whole number, and a value with no
    whole form (infinity, a figure too large to be a count, a negative
    number) is not a count. Neither is a yes or no: ``false`` posted for a
    count is not "none found". ``None`` leaves the field empty: it is then
    not assessed, never a 0.
    """

    return numbers.whole_number(value)


def _as_measure(value: Any) -> Optional[Any]:
    """Return a typed number that may carry a fraction (an average), whole when it is whole."""

    if isinstance(value, bool):
        return None
    number = numbers.finite_number(value, minimum=0, maximum=numbers.MAX_COUNT)
    if number is None:
        return None
    return int(number) if number == int(number) else round(number, 2)


def _normalize_general_payload(payload: Optional[Mapping[str, Any]]) -> Dict[str, Any]:
    normalized: Dict[str, Any] = {}
    if not isinstance(payload, Mapping):
        return normalized
    for field in GENERAL_FIELDS:
        value = payload.get(field)
        if value in (None, ""):
            normalized[field] = None
        else:
            normalized[field] = str(value)
    return normalized


def _normalize_area_payload(area: str, payload: Optional[Mapping[str, Any]]) -> Dict[str, Any]:
    normalized: Dict[str, Any] = {}

    def _normalize_yes_no(value: Any) -> Optional[str]:
        if value is None:
            return None
        if isinstance(value, bool):
            return "Yes" if value else "No"
        text = str(value).strip().lower()
        if not text:
            return None
        return "Yes" if text in {"yes", "y", "true", "1"} else "No"

    if area == "web":
        if isinstance(payload, Mapping):
            sites: list[dict[str, Any]] = []
            raw_sites = payload.get("sites")
            if isinstance(raw_sites, list):
                for site_payload in raw_sites:
                    if not isinstance(site_payload, Mapping):
                        continue
                    site_entry: dict[str, Any] = {}
                    url_value = str(site_payload.get("url") or "").strip()
                    if url_value:
                        site_entry["url"] = url_value
                    for field in ("unique_high", "unique_med", "unique_low"):
                        if field in site_payload:
                            site_entry[field] = _as_int(site_payload.get(field))
                    if site_entry:
                        sites.append(site_entry)
            normalized["sites"] = sites
            for field in (
                "combined_unique",
                "combined_unique_high",
                "combined_unique_med",
                "combined_unique_low",
            ):
                if field in payload:
                    normalized[field] = _as_int(payload.get(field))
        return normalized
    if area == "firewall" and isinstance(payload, Mapping):
        normalized_devices: list[dict[str, Any]] = []
        raw_devices = payload.get("devices")
        if isinstance(raw_devices, list):
            for device_payload in raw_devices:
                if not isinstance(device_payload, Mapping):
                    continue
                device_entry: dict[str, Any] = {}
                name_value = (
                    device_payload.get("device")
                    or device_payload.get("name")
                    or device_payload.get("hostname")
                    or ""
                )
                name_text = str(name_value).strip()
                if name_text:
                    device_entry["device"] = name_text
                for field in ("total_high", "total_med", "total_low"):
                    if field in device_payload:
                        device_entry[field] = _as_int(device_payload.get(field))
                if "ood" in device_payload:
                    ood_value = device_payload.get("ood")
                    if isinstance(ood_value, bool):
                        device_entry["ood"] = "yes" if ood_value else "no"
                    else:
                        ood_text = str(ood_value).strip().lower()
                        if ood_text in {"yes", "true", "1", "y"}:
                            device_entry["ood"] = "yes"
                        elif ood_text in {"no", "false", "0", "n", ""}:
                            device_entry["ood"] = "no"
                if device_entry:
                    normalized_devices.append(device_entry)
        if normalized_devices:
            normalized["devices"] = normalized_devices
        for field in FIREWALL_SUMMARY_FIELDS:
            if field in payload:
                if field.endswith("_type"):
                    normalized[field] = (
                        str(payload.get(field)).strip()
                        if payload.get(field) not in (None, "")
                        else None
                    )
                else:
                    normalized[field] = _as_int(payload.get(field))
        return normalized
    if area == "ad" and isinstance(payload, Mapping):
        raw_domains = payload.get("domains")
        normalized_domains: list[dict[str, Any]] = []
        if isinstance(raw_domains, list):
            for domain_payload in raw_domains:
                if not isinstance(domain_payload, Mapping):
                    continue
                domain_entry: dict[str, Any] = {}
                domain_value = (
                    domain_payload.get("domain")
                    or domain_payload.get("name")
                    or ""
                )
                domain_text = str(domain_value).strip()
                if domain_text:
                    domain_entry["domain"] = domain_text
                if "functionality_level" in domain_payload:
                    level_value = str(domain_payload.get("functionality_level") or "").strip()
                    domain_entry["functionality_level"] = level_value or None
                for field in AD_DOMAIN_COUNT_FIELDS:
                    if field in domain_payload:
                        domain_entry[field] = _as_int(domain_payload.get(field))

                raw_old_counts = domain_payload.get("old_password_counts")
                if isinstance(raw_old_counts, Mapping):
                    old_counts: dict[str, Any] = {}
                    for field in AD_OLD_PASSWORD_COUNT_FIELDS:
                        if field in raw_old_counts:
                            old_counts[field] = _as_int(raw_old_counts.get(field))
                    domain_entry["old_password_counts"] = old_counts

                raw_inactive_counts = domain_payload.get("inactive_account_counts")
                if isinstance(raw_inactive_counts, Mapping):
                    inactive_counts: dict[str, Any] = {}
                    for field in AD_INACTIVE_ACCOUNT_COUNT_FIELDS:
                        if field in raw_inactive_counts:
                            inactive_counts[field] = _as_int(
                                raw_inactive_counts.get(field)
                            )
                    domain_entry["inactive_account_counts"] = inactive_counts

                if domain_entry:
                    normalized_domains.append(domain_entry)
            normalized["domains"] = normalized_domains
        return normalized
    if area == "ad_attack_paths" and isinstance(payload, Mapping):
        raw_domains = payload.get("domains")
        normalized_domains: list[dict[str, Any]] = []
        if isinstance(raw_domains, list):
            for domain_payload in raw_domains:
                if not isinstance(domain_payload, Mapping):
                    continue
                domain_entry: dict[str, Any] = {}
                domain_value = (
                    domain_payload.get("domain")
                    or domain_payload.get("name")
                    or ""
                )
                domain_text = str(domain_value).strip()
                if domain_text:
                    domain_entry["domain"] = domain_text
                for field in ATTACK_PATHS_DOMAIN_COUNT_FIELDS:
                    if field in domain_payload:
                        domain_entry[field] = _as_int(domain_payload.get(field))
                for field in ATTACK_PATHS_SCORE_OVERRIDE_FIELDS:
                    if field in domain_payload:
                        override_value = _as_int(domain_payload.get(field))
                        domain_entry[field] = (
                            override_value
                            if isinstance(override_value, int) and 1 <= override_value <= 6
                            else None
                        )

                if domain_entry:
                    normalized_domains.append(domain_entry)
            normalized["domains"] = normalized_domains
        return normalized
    if area == "password" and isinstance(payload, Mapping):
        raw_policies = payload.get("policies")
        removed_domains_raw = payload.get("removed_ad_domains")

        removed_domains: list[str] = []
        if isinstance(removed_domains_raw, list):
            for entry in removed_domains_raw:
                name = (entry or "").strip()
                if name:
                    removed_domains.append(name)

        def _normalize_bool_string(value: Any) -> Optional[str]:
            if isinstance(value, bool):
                return "TRUE" if value else "FALSE"
            text = str(value).strip().upper()
            if text in {"TRUE", "FALSE"}:
                return text
            return None

        def _normalize_password_pattern(pattern_payload: Mapping[str, Any]) -> dict[str, Any]:
            normalized_pattern: dict[str, Any] = {}
            confirm_value = _normalize_yes_no(pattern_payload.get("confirm"))
            if confirm_value:
                normalized_pattern["confirm"] = confirm_value
            passwords_value = pattern_payload.get("passwords")
            if confirm_value == "Yes" and isinstance(passwords_value, list):
                passwords: list[dict[str, Any]] = []
                for entry in passwords_value:
                    if not isinstance(entry, Mapping):
                        continue
                    password_value = (entry.get("password") or "").strip()
                    count_value = _as_int(entry.get("count")) if "count" in entry else None
                    if password_value or count_value is not None:
                        passwords.append({"password": password_value, "count": count_value})
                normalized_pattern["passwords"] = passwords
            return normalized_pattern

        def _normalize_fgpp_entries(entries: Any) -> list[dict[str, Any]]:
            normalized_fgpp: list[dict[str, Any]] = []
            if not isinstance(entries, list):
                return normalized_fgpp
            for entry in entries:
                if not isinstance(entry, Mapping):
                    continue
                fgpp_entry: dict[str, Any] = {}
                name_value = (entry.get("fgpp_name") or "").strip()
                if name_value:
                    fgpp_entry["fgpp_name"] = name_value
                for field in (
                    "max_age",
                    "min_age",
                    "min_length",
                    "history",
                    "lockout_threshold",
                    "lockout_reset",
                    "lockout_duration",
                ):
                    if field in entry:
                        fgpp_entry[field] = _as_int(entry.get(field))
                if "complexity_enabled" in entry:
                    fgpp_entry["complexity_enabled"] = _normalize_bool_string(
                        entry.get("complexity_enabled")
                    )
                if fgpp_entry:
                    normalized_fgpp.append(fgpp_entry)
            return normalized_fgpp

        def _policy_has_values(policy_entry: Mapping[str, Any], fgpp_entries: list[dict[str, Any]]) -> bool:
            if fgpp_entries:
                return True

            if not isinstance(policy_entry, Mapping):
                return False

            for field in (
                "max_age",
                "min_age",
                "min_length",
                "history",
                "lockout_threshold",
                "lockout_reset",
                "lockout_duration",
                "complexity_enabled",
                "mfa_required",
                "passwords_cracked",
                "admin_cracked",
                "lanman_stored",
                "enabled_accounts",
                "password_pattern",
            ):
                if field not in policy_entry:
                    continue

                if field == "admin_cracked":
                    admin_entry = policy_entry.get("admin_cracked")
                    if isinstance(admin_entry, Mapping) and admin_entry:
                        return True
                    continue

                if field == "password_pattern":
                    pattern_entry = policy_entry.get("password_pattern")
                    if isinstance(pattern_entry, Mapping) and pattern_entry:
                        return True
                    continue

                if policy_entry.get(field) not in (None, "", []):
                    return True

            if policy_entry.get("policy_file_name"):
                return True

            if policy_entry.get("fgpp_file_name"):
                return True

            return False

        normalized_policies: list[dict[str, Any]] = []
        if isinstance(raw_policies, list):
            for policy in raw_policies:
                if not isinstance(policy, Mapping):
                    continue
                normalized_policy: dict[str, Any] = {}
                domain_value = (policy.get("domain_name") or "").strip()
                if domain_value:
                    normalized_policy["domain_name"] = domain_value

                for field in (
                    "max_age",
                    "min_age",
                    "min_length",
                    "history",
                    "lockout_threshold",
                    "lockout_reset",
                    "lockout_duration",
                    "passwords_cracked",
                    "strong_passwords",
                    "enabled_accounts",
                ):
                    if field in policy:
                        normalized_policy[field] = _as_int(policy.get(field))

                if "complexity_enabled" in policy:
                    normalized_policy["complexity_enabled"] = _normalize_bool_string(
                        policy.get("complexity_enabled")
                    )
                if "mfa_required" in policy:
                    normalized_policy["mfa_required"] = _normalize_bool_string(
                        policy.get("mfa_required")
                    )

                if "lanman_stored" in policy:
                    normalized_policy["lanman_stored"] = _normalize_yes_no(
                        policy.get("lanman_stored")
                    )

                admin_payload = policy.get("admin_cracked")
                if isinstance(admin_payload, Mapping):
                    admin_confirm = _normalize_yes_no(admin_payload.get("confirm"))
                    admin_entry: dict[str, Any] = {}
                    if admin_confirm:
                        admin_entry["confirm"] = admin_confirm
                        admin_entry["count"] = (
                            _as_int(admin_payload.get("count"))
                            if admin_confirm == "Yes"
                            else 0
                        )
                    if admin_entry:
                        normalized_policy["admin_cracked"] = admin_entry

                pattern_payload = policy.get("password_pattern")
                if isinstance(pattern_payload, Mapping):
                    pattern_entry = _normalize_password_pattern(pattern_payload)
                    if pattern_entry:
                        normalized_policy["password_pattern"] = pattern_entry

                fgpp_entries = _normalize_fgpp_entries(policy.get("fgpp"))

                policy_file_name = (policy.get("policy_file_name") or "").strip()
                if policy_file_name:
                    normalized_policy["policy_file_name"] = policy_file_name

                fgpp_file_name = (policy.get("fgpp_file_name") or "").strip()
                if fgpp_file_name:
                    normalized_policy["fgpp_file_name"] = fgpp_file_name

                if _policy_has_values(normalized_policy, fgpp_entries):
                    normalized_policy["fgpp"] = fgpp_entries
                    normalized_policies.append(normalized_policy)

        if removed_domains:
            normalized["removed_ad_domains"] = removed_domains

        if normalized_policies:
            normalized["policies"] = normalized_policies
        return normalized
    if area == "endpoint" and isinstance(payload, Mapping):
        raw_domains = payload.get("domains")
        normalized_domains: list[dict[str, Any]] = []
        raw_domains_provided = isinstance(raw_domains, list)
        if raw_domains_provided:
            for domain_payload in raw_domains:
                if not isinstance(domain_payload, Mapping):
                    continue
                domain_entry: dict[str, Any] = {}
                domain_value = domain_payload.get("domain") or domain_payload.get("name")
                domain_text = str(domain_value).strip() if domain_value not in (None, "") else ""
                if domain_text:
                    domain_entry["domain"] = domain_text
                for field in ("csv_file_name", "log_file_name"):
                    if field in domain_payload:
                        text = (
                            str(domain_payload.get(field)).strip()
                            if domain_payload.get(field) not in (None, "")
                            else ""
                        )
                        if text:
                            domain_entry[field] = text
                for field in (
                    "total_computers",
                    "audited_computers",
                    "systems_ood",
                    "open_wifi",
                ):
                    if field in domain_payload:
                        domain_entry[field] = _as_int(domain_payload.get(field))

                total_computers = domain_entry.get("total_computers")
                audited_computers = domain_entry.get("audited_computers")
                if isinstance(total_computers, int) and total_computers > 0:
                    if isinstance(audited_computers, int) and audited_computers >= 0:
                        percentage = (audited_computers / total_computers) * 100
                        domain_entry["access_pct"] = f"{percentage:.2f}%"

                if "usb_control_indication" in domain_payload:
                    usb_value = _normalize_yes_no(domain_payload.get("usb_control_indication"))
                    if usb_value:
                        domain_entry["usb_control_indication"] = usb_value

                has_metrics = any(
                    domain_entry.get(key) not in (None, "")
                    for key in (
                        "total_computers",
                        "audited_computers",
                        "systems_ood",
                        "open_wifi",
                        "usb_control_indication",
                    )
                )

                if domain_entry and (domain_entry.get("domain") or has_metrics) and has_metrics:
                    normalized_domains.append(domain_entry)

        removed_domains_raw = payload.get("removed_ad_domains")
        removed_domains: list[str] = []
        removed_domains_provided = isinstance(removed_domains_raw, list)
        if removed_domains_provided:
            for entry in removed_domains_raw:
                name = (entry or "").strip()
                if name:
                    removed_domains.append(name)

        if raw_domains_provided:
            normalized["domains"] = normalized_domains
        if removed_domains_provided:
            normalized["removed_ad_domains"] = removed_domains
        return normalized
    if area in {"external_nexpose", "internal_nexpose", "iot_iomt_nexpose"} and isinstance(
        payload, Mapping
    ):
        numeric_fields = {
            "total",
            "total_high",
            "total_med",
            "total_low",
            "unique",
            "unique_high_med",
            "unique_majority",
            "unique_majority_sub",
            "unique_minority",
        }
        text_fields = {"majority_type", "unique_majority_sub_info", "minority_type"}

        for field in numeric_fields:
            if field in payload:
                value = payload.get(field)
                normalized[field] = None if value in (None, "") else _as_int(value)

        for field in text_fields:
            if field in payload:
                value = payload.get(field)
                text_value = str(value).strip() if value not in (None, "") else ""
                normalized[field] = text_value or None
        return normalized
    if area == "snmp" and isinstance(payload, Mapping):
        for field in ("total_strings", "total_systems"):
            if field in payload:
                value = payload.get(field)
                normalized[field] = None if value in (None, "") else _as_int(value)

        if "read_write_access" in payload:
            normalized["read_write_access"] = _normalize_yes_no(
                payload.get("read_write_access")
            )
        return normalized
    if area == "sql" and isinstance(payload, Mapping):
        for field in ("total_open", "weak_creds"):
            if field in payload:
                normalized[field] = _as_int(payload.get(field))

        db_types_value = payload.get("db_types")
        if db_types_value is not None:
            db_types_text = str(db_types_value).strip()
            normalized["db_types"] = db_types_text or None

        subnets_value = payload.get("subnets")
        if subnets_value is not None:
            subnets_text = str(subnets_value).strip()
            normalized["subnets"] = subnets_text or None

        unsupported_payload = payload.get("unsupported_dbs")
        if not isinstance(unsupported_payload, Mapping):
            unsupported_payload = {}

        confirm_value = payload.get("unsupported_confirm")
        if confirm_value is None:
            confirm_value = unsupported_payload.get("confirm")
        confirm_normalized = _normalize_yes_no(confirm_value)

        count_value = payload.get("unsupported_count")
        if count_value is None:
            count_value = unsupported_payload.get("count")

        if confirm_normalized != "Yes":
            unsupported_count = 0
        else:
            unsupported_count = _as_int(count_value)

        normalized["unsupported_dbs"] = {
            "confirm": confirm_normalized,
            "count": unsupported_count,
        }

        return normalized
    if area == "wireless" and isinstance(payload, Mapping):
        for field in ("open_count", "psk_count", "hidden_count", "rogue_count"):
            if field in payload:
                normalized[field] = _as_int(payload.get(field))

        for field in ("rogue_signals", "weak_psks", "802_1x_used", "internal_access"):
            if field in payload:
                normalized[field] = _normalize_yes_no(payload.get(field))

        wep_payload = payload.get("wep_inuse") if isinstance(payload.get("wep_inuse"), Mapping) else {}
        confirm_value = payload.get("wep_confirm")
        if confirm_value is None:
            confirm_value = payload.get("wep_inuse_confirm")
        if confirm_value is None:
            confirm_value = wep_payload.get("confirm")

        key_cracked_value = payload.get("wep_key_cracked")
        if key_cracked_value is None:
            key_cracked_value = payload.get("wep_inuse_key_cracked")
        if key_cracked_value is None:
            key_cracked_value = wep_payload.get("key_cracked")

        if confirm_value is not None or key_cracked_value is not None or wep_payload:
            confirm_normalized = _normalize_yes_no(confirm_value)
            key_cracked_normalized = (
                _normalize_yes_no(key_cracked_value) if confirm_normalized == "Yes" else None
            )

            normalized["wep_inuse"] = {
                "confirm": confirm_normalized,
                "key_cracked": key_cracked_normalized,
            }

        return normalized
    allowed_fields = AREA_FIELDS.get(area, set())
    if not allowed_fields or not isinstance(payload, Mapping):
        return normalized
    for field in allowed_fields:
        if field in payload:
            # An average across the systems reviewed may carry a fraction.
            reader = _as_measure if field in MEASURE_FIELDS else _as_int
            normalized[field] = reader(payload.get(field))
    return normalized


def _normalize_dns_payload(payload: Optional[Mapping[str, Any]]) -> Dict[str, Any]:
    normalized: Dict[str, Any] = {}
    if not isinstance(payload, Mapping):
        return normalized

    def _normalize_zone_transfer(value: Any) -> Optional[str]:
        if value in (None, ""):
            return None
        if isinstance(value, bool):
            return "yes" if value else "no"
        text = str(value).strip().lower()
        if not text:
            return None
        return "yes" if text in {"yes", "y", "true", "1"} else "no"

    records_value = payload.get("records")
    if isinstance(records_value, list):
        normalized_records: list[dict[str, Any]] = []
        for record in records_value:
            if not isinstance(record, Mapping):
                continue
            domain_value = record.get("domain")
            domain = str(domain_value).strip() if domain_value not in (None, "") else None
            normalized_record: dict[str, Any] = {
                "domain": domain,
                "total": _as_int(record.get("total")),
                "zone_transfer": _normalize_zone_transfer(record.get("zone_transfer")),
            }
            csv_file = (record.get("csv_file_name") or "").strip()
            if csv_file:
                normalized_record["csv_file_name"] = csv_file
            xml_file = (record.get("xml_file_name") or "").strip()
            if xml_file:
                normalized_record["xml_file_name"] = xml_file
            normalized_records.append(normalized_record)
        normalized["records"] = normalized_records

    if "unique" in payload:
        normalized["unique"] = _as_int(payload.get("unique"))

    return normalized


def _normalize_area_updates(
    updates: Optional[Mapping[str, Any]]
) -> Dict[str, Dict[str, Dict[str, bool]]]:
    normalized: Dict[str, Dict[str, Dict[str, bool]]] = {}
    if not isinstance(updates, Mapping):
        return normalized

    for area_key, area_payload in updates.items():
        if not isinstance(area_payload, Mapping):
            continue
        area_entry: Dict[str, Dict[str, bool]] = {}
        for subkey, sub_payload in area_payload.items():
            if not isinstance(sub_payload, Mapping):
                continue
            needs_update = bool(sub_payload.get("needs_update"))
            updated_flag = bool(sub_payload.get("updated")) if needs_update else False
            area_entry[subkey] = {
                "needs_update": needs_update,
                "updated": updated_flag,
            }
        normalized[area_key] = area_entry

    return normalized


def load_scoring_settings():
    """Return the admin-configured scoring parameters (power-mean exponents, wireless weight).

    Resolved lazily through the app registry so this module does not import
    ``commandcenter.models`` at import time.
    """

    ScoringConfiguration = apps.get_model("commandcenter", "ScoringConfiguration")
    return ScoringConfiguration.get_values()


def weighted_power_mean(
    scores: Mapping[str, Optional[Decimal]],
    weights: Mapping[str, Any],
    exponent: Any = 1,
) -> Optional[Decimal]:
    """Return ``(sum(w_i * s_i ** p)) ** (1 / p)`` over the provided scores, rounded to 0.1.

    ``weights`` names everything that counts (every option in scope, or every
    metric), scored yet or not.

    * Options whose score is ``None`` (not yet entered) are excluded and the remaining
      weights are renormalized, so a blank never counts as a 0.
    * A weight of 0 means "does not move the total". So when something in
      ``weights`` carries a weight and none of the weighted ones has a score
      yet, there is no total: the result is ``None``, however many
      zero-weight scores there are. A zero-weight score never stands in for
      the weighted ones that are still to come.
    * When ``weights`` is empty, or every weight in it is 0, there is nothing
      to say one counts more than another: every kept score gets an equal
      share.
    * ``p = 1`` is the plain weighted average. Larger ``p`` lets high scores dominate while
      keeping the result between the lowest and highest input score.
    """

    provided = OrderedDict((key, value) for key, value in scores.items() if value is not None)
    if not provided:
        return None

    entries: list[tuple[Decimal, Decimal]] = []
    any_weighted = False
    if weights:
        for option, weight in weights.items():
            try:
                weight_value = Decimal(str(weight))
                if not weight_value.is_finite():
                    weight_value = Decimal("0")
            except Exception:
                weight_value = Decimal("0")
            weight_value = max(weight_value, Decimal("0"))
            if weight_value > 0:
                any_weighted = True
            if option in provided:
                entries.append((provided[option], weight_value))
    else:
        entries = [(value, Decimal("1")) for value in provided.values()]

    if not entries:
        return None

    weight_sum = sum((weight for _, weight in entries), Decimal("0"))
    if weight_sum <= 0:
        if any_weighted:
            # Only zero-weight scores so far; the weighted ones are not scored yet.
            return None
        entries = [(score, Decimal("1")) for score, _ in entries]
        weight_sum = Decimal(len(entries))

    try:
        power = float(exponent)
    except (TypeError, ValueError):
        power = 1.0
    if not math.isfinite(power) or power < 1.0:
        power = 1.0

    total_weight = float(weight_sum)
    accumulated = 0.0
    for score, weight in entries:
        normalized_weight = float(weight) / total_weight
        clamped_score = min(max(float(score), float(_SCORE_MIN)), float(_SCORE_MAX))
        accumulated += normalized_weight * (clamped_score ** power)

    mean_value = accumulated ** (1.0 / power)
    result = Decimal(repr(round(mean_value, 6))).quantize(_SCORE_PRECISION, rounding=ROUND_HALF_UP)
    if result < _SCORE_MIN:
        return _SCORE_MIN
    if result > _SCORE_MAX:
        return _SCORE_MAX
    return result


def compute_category_score_summary(
    *,
    scores: Mapping[str, Optional[Decimal]],
    weights: Mapping[str, Decimal],
    risk_score_map: Mapping[str, Any],
    exponent: Any = None,
) -> Dict[str, Any]:
    """Return a scoring category's weighted total (Decimal) and derived risk/grade label.

    Shared by ``build_workbook_entry_payload`` (analyst-typed scores) and
    ``Project.rebuild_data_artifacts`` (auto-computed scores, e.g. AD Attack Paths),
    so both paths recompute a category's total/grade identically. ``exponent`` defaults
    to the admin-configured area score exponent (see ``ScoringConfiguration``).
    """

    if exponent is None:
        exponent = load_scoring_settings().area_score_exponent
    total = _calculate_category_total(scores=scores, weights=weights, exponent=exponent)
    return {"total": total, "grade": _score_to_risk(total, risk_score_map)}


def _calculate_category_total(
    *, scores: Mapping[str, Optional[Decimal]], weights: Mapping[str, Decimal], exponent: Any = 1
) -> Optional[Decimal]:
    if not scores:
        return None
    return weighted_power_mean(scores, weights, exponent)


def build_overall_area_weights(
    categories: Iterable[str], wireless_weight: Any = Decimal("0.9")
) -> "OrderedDict[str, Decimal]":
    """Return normalized per-area weights for the overall grade.

    Every in-scope area gets an equal share, except Wireless, which carries
    ``wireless_weight`` of its share (wireless exploitation requires physical proximity).
    The withheld remainder is spread evenly across the other in-scope areas so the
    weights still sum to 1.
    """

    ordered = list(OrderedDict.fromkeys(categories))
    count = len(ordered)
    if count == 0:
        return OrderedDict()

    try:
        wireless_share = Decimal(str(wireless_weight))
    except Exception:
        wireless_share = Decimal("0.9")
    wireless_share = min(max(wireless_share, Decimal("0")), Decimal("1"))

    equal_share = Decimal("1") / Decimal(count)
    if "wireless" not in ordered or count == 1:
        return OrderedDict((category, equal_share) for category in ordered)

    redistributed = (Decimal("1") - wireless_share) / Decimal(count - 1)
    return OrderedDict(
        (
            category,
            equal_share * (wireless_share if category == "wireless" else Decimal("1") + redistributed),
        )
        for category in ordered
    )


def _normalize_score_map(score_map: Mapping[str, Mapping[str, Any]]) -> OrderedDict[str, tuple[Decimal, Decimal]]:
    normalized: "OrderedDict[str, tuple[Decimal, Decimal]]" = OrderedDict()
    for risk, bounds in score_map.items():
        try:
            lower, upper = bounds
        except Exception:
            continue
        try:
            normalized[risk] = (Decimal(lower), Decimal(upper))
        except Exception:
            continue
    return normalized


def _compute_overall_grade(
    *,
    category_scores: Mapping[str, Optional[Decimal]],
    risk_score_map: Mapping[str, Any],
    scoping: Mapping[str, Mapping[str, Any]],
    exponent: Any = None,
    wireless_weight: Any = None,
) -> Optional[str]:
    """Roll in-scope area totals up into the overall risk label.

    Uses the same weighted power mean as the area totals (default exponent from
    ``ScoringConfiguration.overall_score_exponent``) with per-area weights from
    ``build_overall_area_weights`` so Wireless is discounted and the remainder is
    redistributed rather than simply lowering the average.
    """

    totals: "OrderedDict[str, Decimal]" = OrderedDict()
    for category, score in category_scores.items():
        if score is None:
            continue
        scope_state = scoping.get(category, {})
        if not scope_state.get("selected"):
            continue
        totals[category] = score
    if not totals:
        return None

    if exponent is None or wireless_weight is None:
        settings = load_scoring_settings()
        if exponent is None:
            exponent = settings.overall_score_exponent
        if wireless_weight is None:
            wireless_weight = settings.wireless_overall_weight

    weights = build_overall_area_weights(totals.keys(), wireless_weight)
    average = weighted_power_mean(totals, weights, exponent)
    return _score_to_risk(average, risk_score_map)


# The report card grades the analyst set by hand, by key ("overall" or an
# area). Every other grade follows the scores. (Defined with the rest of
# the report card's rules; named here for the modules that import it.)
REPORT_CARD_MANUAL_KEY = report_card_grades.REPORT_CARD_MANUAL_KEY


def manual_report_card_grades(
    workbook: Mapping[str, Any],
    risk_score_map: Mapping[str, Any],
    scopings: Sequence[Optional[Mapping[str, Any]]],
) -> Tuple[set, bool]:
    """Return the report card grades set by hand, and whether the workbook itself records them.

    A workbook that holds a ``report_card_manual`` list is believed as it
    stands: the list is written whenever grades are saved or worked out
    again, and an empty one means that no grade was set by hand.

    A workbook saved before that list existed says nothing either way, so
    each of its grades is compared with what its own stored scores gave. An
    area's grade is set by hand when it differs from the grade stored with
    the area's total. The overall grade is set by hand when it differs from
    the overall grade the stored totals give under every scope it could
    have been worked out for: each of ``scopings`` (the scope as it was
    before a change, where the caller knows it, and the scope now) and the
    areas that hold a total, which is what the scope was when the totals
    were last saved. A grade that matches any of those was worked out, not
    typed, and follows the scores from here on.

    Only the report card's own entries are judged. A grade kept under an
    older name (``overall_grade``, a nested ``grades`` dictionary) is never
    a grade set by hand because it differs from the scores: where the
    entry itself is empty the caller writes it in first
    (``report_card_grades.adopt_legacy_grades``), and otherwise it is not a
    grade at all.
    """

    recorded = workbook.get(REPORT_CARD_MANUAL_KEY)
    if isinstance(recorded, list):
        return {str(key) for key in recorded}, True
    report_card = workbook.get("report_card")
    if not isinstance(report_card, Mapping):
        return set(), False
    stored = workbook.get("external_internal_grades")
    stored = stored if isinstance(stored, Mapping) else {}
    totals = {
        str(key): _as_decimal(value.get("total")) for key, value in stored.items() if isinstance(value, Mapping)
    }
    candidates: List[Mapping[str, Any]] = [scoping for scoping in scopings if isinstance(scoping, Mapping)]
    candidates.append({key: {"selected": True} for key, total in totals.items() if total is not None})
    worked_out_overall = set()
    for scoping in candidates:
        label = _compute_overall_grade(category_scores=totals, risk_score_map=risk_score_map, scoping=scoping)
        if label:
            worked_out_overall.add(str(label))

    manual = set()
    for key, value in report_card.items():
        if value in (None, "") or not report_card_grades.is_grade_key(workbook, key):
            continue
        if isinstance(value, (Mapping, list)):
            continue
        if key == "overall":
            worked_out = worked_out_overall
        else:
            entry = stored.get(key)
            grade = entry.get("grade") if isinstance(entry, Mapping) else None
            worked_out = {str(grade)} if grade not in (None, "") else set()
        if str(value) not in worked_out:
            manual.add(str(key))
    return manual, False


def _option_names(selection: Optional[Mapping[str, Any]], category: str) -> set:
    names = selection.get(category) if isinstance(selection, Mapping) else None
    return {str(name) for name in names} if isinstance(names, (list, tuple, set)) else set()


def _option_note(notes: Optional[Mapping[str, Any]], category: str, option_key: str) -> Any:
    """Return the reason posted for an option score override, or ``_NO_NOTE`` when none was posted."""

    category_notes = notes.get(category) if isinstance(notes, Mapping) else None
    if isinstance(category_notes, Mapping) and option_key in category_notes:
        return category_notes[option_key]
    return _NO_NOTE


_NO_NOTE = object()
# No confirmation was posted for the option.
_NO_CONFIRMATION = object()
OPTION_SCORE_MIN = Decimal("1")
OPTION_SCORE_MAX = Decimal("6")


def _carry_ad_domain_extras(
    normalized_area: Dict[str, Any], payload: Any, existing_area: Any, user: Any
) -> Dict[str, Any]:
    """Give each saved AD domain what the page does not post back in full.

    The page posts every domain's counts, and the list replaces what is
    stored. Two things would be lost that way:

    * ``inactive_days``, the rule the inactive counts were collected under
      (45, or 30 for a log from before the change). It is taken from the
      post when it names one of the two, and otherwise kept as stored.
    * The assessor's override of a hygiene metric's score, with its reason,
      who made it and when. An override in the post is checked like any
      other (a new or changed one needs a reason, or
      :class:`OverrideError` is raised and nothing is saved); one the post
      does not mention is kept as stored.
    """

    from ghostwriter.rolodex.ad_hygiene_scoring import AD_HYGIENE_METRIC_KEYS, AD_HYGIENE_METRIC_LABELS
    from ghostwriter.rolodex.ad_thresholds import INACTIVE_DAYS_ALLOWED
    from ghostwriter.rolodex.scoring.overrides import (
        OVERRIDE_AT_SUFFIX,
        OVERRIDE_BY_SUFFIX,
        OVERRIDE_NOTE_SUFFIX,
        OVERRIDE_SUFFIX,
        read_override_payload,
    )

    domains = normalized_area.get("domains")
    if not isinstance(domains, list):
        return normalized_area
    posted_by_name: Dict[str, Mapping[str, Any]] = {}
    for entry in (payload.get("domains") if isinstance(payload, Mapping) else None) or []:
        if isinstance(entry, Mapping):
            name = str(entry.get("domain") or entry.get("name") or "").strip().lower()
            if name:
                posted_by_name.setdefault(name, entry)
    stored_by_name: Dict[str, Mapping[str, Any]] = {}
    for entry in (existing_area.get("domains") if isinstance(existing_area, Mapping) else None) or []:
        if isinstance(entry, Mapping):
            name = str(entry.get("domain") or entry.get("name") or "").strip().lower()
            if name:
                stored_by_name.setdefault(name, entry)

    suffixes = (OVERRIDE_SUFFIX, OVERRIDE_NOTE_SUFFIX, OVERRIDE_BY_SUFFIX, OVERRIDE_AT_SUFFIX)
    for domain_entry in domains:
        name = str(domain_entry.get("domain") or "").strip().lower()
        posted = posted_by_name.get(name, {})
        stored = stored_by_name.get(name, {})

        days = posted.get("inactive_days")
        if isinstance(days, bool) or days not in INACTIVE_DAYS_ALLOWED:
            days = stored.get("inactive_days")
        if not isinstance(days, bool) and days in INACTIVE_DAYS_ALLOWED:
            domain_entry["inactive_days"] = int(days)

        for metric in AD_HYGIENE_METRIC_KEYS:
            for suffix in suffixes:
                if stored.get(f"{metric}{suffix}") is not None:
                    domain_entry[f"{metric}{suffix}"] = stored.get(f"{metric}{suffix}")
        if stored.get(OVERRIDE_HISTORY_KEY):
            domain_entry[OVERRIDE_HISTORY_KEY] = stored.get(OVERRIDE_HISTORY_KEY)
        labels = {
            metric: f"{label} ({domain_entry.get('domain')})" for metric, label in AD_HYGIENE_METRIC_LABELS.items()
        }
        changes = read_override_payload(AD_HYGIENE_METRIC_KEYS, posted, stored, user, labels)
        for key, value in changes.items():
            if value is None:
                domain_entry.pop(key, None)
            else:
                domain_entry[key] = value
    return normalized_area


def _apply_computed_option_score(
    category_entry: MutableMapping[str, Any],
    option_key: str,
    posted: Optional[Decimal],
    *,
    overridden: bool,
    reset: bool,
    risk_score_map: Mapping[str, Any],
    user: Any = None,
    note: Any = _NO_NOTE,
    category: str = "",
    raw: Any = None,
    confirmation: Any = _NO_CONFIRMATION,
) -> Optional[Decimal]:
    """Set the score of an option that is scored in code and return it.

    The posted value is taken only when the analyst typed it
    (``overridden``), and then only with a reason: a new or changed override
    without one raises :class:`OverrideError` and nothing is changed. Who
    and when are stamped here. ``reset`` hands the score back to the
    computed value. Otherwise the stored score stands, whatever the page
    posted. Each set, change and reset is added to the entry's history.

    ``confirmation`` is the score an analyst says is theirs, for a typed
    score that is kept here and that nobody is on record as having
    decided. It is checked against the score stored now
    (:func:`_check_confirmation`), never against ``posted``: what the page
    posts for such an option is not what is stored. One that cannot stand
    raises :class:`ConfirmationError` and nothing is changed.
    """

    from ghostwriter.rolodex.scoring.provenance import stored_source  # pylint: disable=import-outside-toplevel

    entry = category_entry.get(option_key)
    entry = dict(entry) if isinstance(entry, Mapping) else {"score": None, "risk": None}
    confirm = False
    if confirmation is not _NO_CONFIRMATION:
        # Before anything is changed. A reset, or an override to another
        # score, changes the score being confirmed.
        changing = reset or (overridden and posted != _as_decimal(entry.get("score")))
        confirm = _check_confirmation(
            entry, confirmation, user, category=category, option_key=option_key, changing=changing
        )
    field = f"score_override_notes.{category}.{option_key}"
    label = f"the {option_key.replace('_', ' ')} score"
    was_override = entry.get("score_source") == "override"
    # Typed while the option's computed score was advisory (scoring/apply.py):
    # it stands as typed until it is changed, which is an override, or reset.
    # A score saved before sources were kept is read by the one rule that
    # reads them everywhere (``stored_source``), with the option's own
    # definition: typed where the option had no scorer then, computed where
    # it has always been scored in code.
    definition = option_registry.get_definition(category, option_key) if category else None
    if definition is not None:
        typed_before = stored_source(entry, definition) == "typed"
    else:
        typed_before = entry.get("score_source") == "typed"
    previous = _as_decimal(entry.get("score")) if was_override else None
    previous_note = str(entry.get("score_override_note") or "").strip()
    now = timezone.now().isoformat(timespec="seconds")
    if overridden and not reset:
        # ``posted`` was brought into range on the way here. An override is
        # taken as typed or not at all: a value that is not a score from 1
        # to 6 is refused, not rounded into one and not read as a reset.
        posted = _strict_override_score(raw, label, f"scores.{category}.{option_key}")
    if reset or (overridden and posted is None):
        score = _as_decimal(entry.get("computed_score"))
        entry["score_source"] = "computed"
        entry.pop("score_override_by", None)
        entry.pop("score_override_at", None)
        entry.pop("score_override_note", None)
        entry.pop("score_typed_by", None)
        entry.pop("score_typed_at", None)
        if was_override:
            entry[OVERRIDE_HISTORY_KEY] = extend_history(
                entry.get(OVERRIDE_HISTORY_KEY),
                [history_entry("option", "reset", _plain_score(previous), None, None, user, now)],
            )
    elif overridden:
        note_unchanged = note is _NO_NOTE or note is None or (
            isinstance(note, str) and note.replace("\x00", "").strip() == previous_note
        )
        if was_override and previous == posted and note_unchanged:
            # Nothing new was decided: the stored override stands as it is.
            score = previous
        elif typed_before and posted is not None and posted == _as_decimal(entry.get("score")):
            # The typed score was posted back unchanged: it is still only typed.
            score = posted
        else:
            reason = clean_reason(None if note is _NO_NOTE else note, field, label)
            score = posted
            entry["score_source"] = "override"
            entry.pop("score_typed_by", None)
            entry.pop("score_typed_at", None)
            entry["score_override_note"] = reason
            entry["score_override_by"] = user_label(user) or None
            entry["score_override_at"] = now
            entry[OVERRIDE_HISTORY_KEY] = extend_history(
                entry.get(OVERRIDE_HISTORY_KEY),
                [
                    history_entry(
                        "option",
                        "changed" if was_override else "set",
                        _plain_score(previous),
                        _plain_score(posted),
                        reason,
                        user,
                        now,
                    )
                ],
            )
    else:
        score = _as_decimal(entry.get("score"))
    if confirm:
        # The typed score stands, and someone now says it is theirs.
        _record_confirmation(entry, score, user, category=category, option_key=option_key)
    entry["score"] = None if score is None else float(score)
    entry["risk"] = _score_to_risk(score, risk_score_map)
    category_entry[option_key] = entry
    return score


def _exact_score(raw: Any) -> Optional[Decimal]:
    """Return ``raw`` when it is exactly a score from 1 to 6, to one decimal place. ``None`` otherwise.

    Nothing is brought into range and nothing is rounded: 6.04 is not 6,
    7 is not 6, and a yes or no is not a number. A confirmation says which
    score it is for, and a score that had to be bent into shape first is
    not the one that was looked at.
    """

    if isinstance(raw, bool) or not isinstance(raw, (int, float, str, Decimal)):
        return None
    try:
        value = Decimal(str(raw).strip())
    except Exception:
        return None
    if not value.is_finite() or value < OPTION_SCORE_MIN or value > OPTION_SCORE_MAX:
        return None
    if value != value.quantize(_SCORE_PRECISION):
        return None
    return value.quantize(_SCORE_PRECISION)


RELOAD_TO_CONFIRM = "Nothing was saved. Reload the page and confirm the score you see."


def _check_confirmation(
    entry: Mapping[str, Any],
    confirmation: Any,
    user: Any,
    *,
    category: str,
    option_key: str,
    changing: bool = False,
) -> bool:
    """Say whether the confirmation posted for an option's score is to be recorded now.

    ``confirmation`` is the score the analyst confirmed, as the page
    showed it. It is recorded only when all of this holds, checked under
    the project's data lock against what is stored now:

    * it is exactly a score from 1 to 6 (:func:`_exact_score`);
    * it is the score stored for the option;
    * the same save does not also change that score (``changing``);
    * the stored score is still a typed score nobody is on record as
      having decided, and someone is signed in.

    Whether a stored score is that is decided by the rule calibration and
    the review list use (``scoring/provenance.py``), with the option's own
    registered definition (:func:`_scored_definition`): a score a rebuild
    computed is never confirmed into an analyst's, including one saved
    before sources were kept on an option that has always been scored in
    code.

    Anything else raises :class:`ConfirmationError`, which refuses the
    whole save: a score other than the one looked at is never marked as
    confirmed, and a confirmation that was not recorded is never reported
    as saved. The one exception is the same confirmation sent twice (the
    score is already confirmed by this user at this value): there is
    nothing more to record, so ``False`` is returned and nothing changes.
    """

    from ghostwriter.rolodex.scoring.provenance import TYPED_VIA_CONFIRMED, needs_confirming

    field = f"score_confirmations.{category}.{option_key}"
    label = f"the {option_key.replace('_', ' ')} score"
    definition = _scored_definition(category, option_key)
    expected = _exact_score(confirmation)
    if expected is None:
        raise ConfirmationError(
            f"The confirmation of {label} does not name a score from 1 to 6. {RELOAD_TO_CONFIRM}", field
        )
    stored = _exact_score(entry.get("score"))
    if stored is None:
        raise ConfirmationError(
            f"No score from 1 to 6 is stored for {label} now, so there is none to confirm. {RELOAD_TO_CONFIRM}",
            field,
            stale=True,
        )
    if stored != expected:
        raise ConfirmationError(
            f"The confirmation of {label} was for {expected}, and the score stored now is {stored}. "
            f"{RELOAD_TO_CONFIRM}",
            field,
            stale=True,
        )
    if changing:
        raise ConfirmationError(
            f"A save cannot both confirm {label} and change it. Nothing was saved. Confirm the score as it "
            "stands, or type the score it should be.",
            field,
        )
    by = user_label(user)
    if not by:
        raise ConfirmationError(f"Nobody is signed in to confirm {label}. Nothing was saved.", field)
    if (
        entry.get("score_source") == "typed"
        and entry.get("score_typed_via") == TYPED_VIA_CONFIRMED
        and entry.get("score_typed_by") == by
    ):
        # Sent twice: it is already confirmed by this user at this score.
        return False
    if not needs_confirming(entry, definition):
        raise ConfirmationError(
            f"As it is stored now, {label} is not a typed score waiting to be confirmed. {RELOAD_TO_CONFIRM}",
            field,
            stale=True,
        )
    return True


def _scored_definition(category: str, option_key: str) -> Any:
    """Return the registered definition of an option whose score can be confirmed, or raise.

    A confirmation changes what a stored score is taken to be, so it is
    judged with the option's own definition and never without one: only an
    option with a scorer keeps a record of who typed its score.
    """

    definition = option_registry.get_definition(category, option_key)
    if definition is None or not definition.has_scorer:
        raise ConfirmationError(
            f"Who typed the {option_key.replace('_', ' ')} score is not recorded for this option, so there is "
            "nothing to confirm. Nothing was saved.",
            f"score_confirmations.{category}.{option_key}",
        )
    return definition


def _record_confirmation(
    entry: MutableMapping[str, Any], score: Optional[Decimal], user: Any, *, category: str, option_key: str
) -> None:
    """Record a confirmation that :func:`_check_confirmation` accepted, or refuse the save.

    A confirmation that was accepted and then not recorded would be
    reported as saved, so that raises instead.
    """

    if not _confirm_typed_score(entry, score, user, _scored_definition(category, option_key)):
        raise ConfirmationError(
            f"As it is stored now, the {option_key.replace('_', ' ')} score is not a typed score waiting to be "
            f"confirmed. {RELOAD_TO_CONFIRM}",
            f"score_confirmations.{category}.{option_key}",
            stale=True,
        )


def _score_confirmations(payload: Any) -> Dict[Tuple[str, str], Any]:
    """Return the confirmations posted with a save, as ``{(category, option): the score confirmed}``.

    The page posts ``{category: {option: score}}``: each confirmation
    names the score it is for. Anything else that claims to confirm
    something (the bare list of option names an earlier page posted, say)
    raises :class:`ConfirmationError`, since it does not say which score
    was looked at. Nothing posted, and a category with nothing in it, is
    no confirmation.
    """

    if payload is None or payload == {} or payload == []:
        return {}
    unreadable = (
        "The score confirmations sent with this save do not say which score each is for. "
        f"{RELOAD_TO_CONFIRM}"
    )
    if not isinstance(payload, Mapping):
        raise ConfirmationError(unreadable, "score_confirmations")
    found: Dict[Tuple[str, str], Any] = {}
    for category, options in payload.items():
        if options is None or options == {} or options == []:
            continue
        if not isinstance(options, Mapping):
            raise ConfirmationError(unreadable, f"score_confirmations.{category}")
        for option_key, score in options.items():
            found[(str(category), str(option_key))] = score
    return found


def _confirm_typed_score(
    entry: MutableMapping[str, Any], score: Optional[Decimal], user: Any, definition: Any
) -> bool:
    """Record that ``user`` confirms a typed score nobody is on record as having decided.

    For a score stored as typed with no typist, or one that came in with
    an imported workbook, as ``scoring/provenance.py`` reads it with the
    option's ``definition``. There is no reading without one: with none,
    nothing is recorded. The score does not change. Who confirmed it and when are stored as that, marked
    ``confirmed`` and added to the option's history: it is not recorded as
    having been typed by them, and nothing is said about who typed it
    first. A score that is already someone's is left as it is.
    """

    from ghostwriter.rolodex.scoring.provenance import TYPED_VIA_CONFIRMED, needs_confirming

    if definition is None or score is None or not needs_confirming(entry, definition) or not user_label(user):
        return False
    now = timezone.now().isoformat(timespec="seconds")
    entry["score_source"] = "typed"
    entry["score_typed_by"] = user_label(user)
    entry["score_typed_at"] = now
    entry["score_typed_via"] = TYPED_VIA_CONFIRMED
    entry[OVERRIDE_HISTORY_KEY] = extend_history(
        entry.get(OVERRIDE_HISTORY_KEY),
        [history_entry("option", "confirmed", _plain_score(score), _plain_score(score), None, user, now)],
    )
    return True


def _apply_typed_option_score(
    category_entry: MutableMapping[str, Any],
    option_key: str,
    posted: Optional[Decimal],
    *,
    risk_score_map: Mapping[str, Any],
    user: Any = None,
    confirmation: Any = _NO_CONFIRMATION,
    category: str = "",
) -> Optional[Decimal]:
    """Set the score of an option whose computed score is advisory, and return it.

    The score of such an option is whatever an analyst types. This is the
    one place a score becomes ``typed``: when the value posted differs
    from the one stored, it is recorded as typed, with who typed it and
    when. A value posted back unchanged changes nothing, so a page that
    sends every score back does not make any of them "typed".

    A stored override that is typed over stops being an override: its
    reason no longer describes the score. The change is added to the
    option's history, and the earlier entries stay.

    ``confirmation`` is the score an analyst says is theirs, for a score
    nobody is on record as having decided (:func:`_confirm_typed_score`).
    It is checked against the score stored now
    (:func:`_check_confirmation`), and a save that confirms a score and
    posts another for it is refused: a score is either confirmed as it
    stands or typed, and which one was meant is not guessed. A
    confirmation that cannot stand raises :class:`ConfirmationError`.
    """

    entry = category_entry.get(option_key)
    entry = dict(entry) if isinstance(entry, Mapping) else {"score": None, "risk": None}
    stored = _as_decimal(entry.get("score"))
    if confirmation is not _NO_CONFIRMATION and _check_confirmation(
        entry, confirmation, user, category=category, option_key=option_key, changing=posted != stored
    ):
        _record_confirmation(entry, stored, user, category=category, option_key=option_key)
    if posted != stored:
        now = timezone.now().isoformat(timespec="seconds")
        if entry.get("score_source") == "override":
            entry[OVERRIDE_HISTORY_KEY] = extend_history(
                entry.get(OVERRIDE_HISTORY_KEY),
                [history_entry("option", "typed", _plain_score(stored), _plain_score(posted), None, user, now)],
            )
        for key in ("score_override_note", "score_override_by", "score_override_at"):
            entry.pop(key, None)
        entry["score_source"] = "typed"
        entry.pop("score_typed_via", None)
        if posted is None:
            entry.pop("score_typed_by", None)
            entry.pop("score_typed_at", None)
        else:
            entry["score_typed_by"] = user_label(user) or None
            entry["score_typed_at"] = now
        stored = posted
    entry["score"] = None if stored is None else float(stored)
    entry["risk"] = _score_to_risk(stored, risk_score_map)
    category_entry[option_key] = entry
    return stored


def _scores_shown(payload: Any) -> Dict[Tuple[str, str], Optional[Decimal]]:
    """Return what the page showed for each score it posts, as ``{(category, option): score or None}``.

    The page posts ``{category: {option: score}}`` beside ``scores``: the
    score each box held when the page was drawn, ``None`` for an empty
    box. It is read the way a posted score is read (``_as_decimal``), so
    a box that was not touched compares equal to itself. Nothing posted is
    an empty answer: such a save is taken as it always was. Anything that
    cannot be read raises :class:`StaleScoreError`, since a guard that
    quietly switched itself off would not be one.
    """

    if payload is None:
        return {}
    unreadable = "This save does not say what each score showed in a form that can be read. Nothing was saved."
    if not isinstance(payload, Mapping):
        raise StaleScoreError(unreadable, "scores_shown", malformed=True)
    shown: Dict[Tuple[str, str], Optional[Decimal]] = {}
    for category, options in payload.items():
        if options is None:
            continue
        if not isinstance(options, Mapping):
            raise StaleScoreError(unreadable, f"scores_shown.{category}", malformed=True)
        for option_key, value in options.items():
            field = f"scores_shown.{category}.{option_key}"
            if value is None or (isinstance(value, str) and not value.strip()):
                shown[(str(category), str(option_key))] = None
                continue
            if isinstance(value, bool) or not isinstance(value, (int, float, str, Decimal)):
                raise StaleScoreError(unreadable, field, malformed=True)
            score = _as_decimal(value.strip() if isinstance(value, str) else value)
            if score is None:
                raise StaleScoreError(unreadable, field, malformed=True)
            shown[(str(category), str(option_key))] = score
    return shown


def _typed_score_to_take(
    stored: Optional[Decimal],
    posted: Optional[Decimal],
    shown: Optional[Decimal],
    *,
    category: str,
    option_key: str,
) -> Optional[Decimal]:
    """Return the score a typed option is to hold after this save, given what its box showed.

    The page posts every score back, changed or not, so a posted score
    that differs from the stored one is not by itself a change someone
    made: the page may simply be older than the stored score.

    * The box still holds what it showed: nobody changed it. The stored
      score stands, whatever it is now.
    * The box was changed and showed the score stored now: a change, taken.
    * The box was changed to what is stored now: nothing to do.
    * The box was changed and showed something else: the score was changed
      by someone else after the page was drawn. :class:`StaleScoreError`,
      and nothing of the save is kept.
    """

    if posted == shown or posted == stored:
        return stored
    if shown != stored:

        def words(value: Optional[Decimal]) -> str:
            return "no score" if value is None else str(value)

        raise StaleScoreError(
            f"The {option_key.replace('_', ' ')} score was changed after this page was opened: the page showed "
            f"{words(shown)} and {words(stored)} is stored now. Nothing was saved. Reload the page and make "
            "the change again.",
            f"scores.{category}.{option_key}",
        )
    return posted


def _confirmable_option(category: str, option_key: str, scoping_state: Any, tracked: set) -> None:
    """Raise :class:`ConfirmationError` unless a score of this option can be confirmed on this project.

    Only an option with a scorer, on a project scoped by the CA model,
    keeps a record of who typed its score (``tracked``), and only an
    option in the project's scope has a score at all.
    """

    from ghostwriter.rolodex.workbook import scoping_option_selected  # pylint: disable=import-outside-toplevel

    field = f"score_confirmations.{category}.{option_key}"
    label = f"the {option_key.replace('_', ' ')} score"
    if (category, option_key) not in tracked:
        raise ConfirmationError(
            f"Who typed {label} is not recorded for this option, so there is nothing to confirm. "
            "Nothing was saved.",
            field,
        )
    if not scoping_option_selected(scoping_state, category, option_key):
        raise ConfirmationError(
            f"The option is outside the project's scope, so {label} cannot be confirmed. {RELOAD_TO_CONFIRM}",
            field,
            stale=True,
        )


def _strict_override_score(raw: Any, label: str, field: str) -> Optional[Decimal]:
    """Return the override typed for an option, ``None`` for an emptied box, or raise."""

    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return None
    problem = OverrideError(f"An override of {label} must be a number from 1 to 6.", field)
    if isinstance(raw, bool) or not isinstance(raw, (int, float, str, Decimal)):
        raise problem
    try:
        value = Decimal(str(raw).strip())
    except Exception as exc:
        raise problem from exc
    if not value.is_finite() or value < OPTION_SCORE_MIN or value > OPTION_SCORE_MAX:
        raise problem
    return value.quantize(_SCORE_PRECISION)


def _plain_score(value: Optional[Decimal]) -> Optional[float]:
    return None if value is None else float(value)


def build_workbook_entry_payload(
    *,
    project,
    general: Optional[Mapping[str, Any]] = None,
    scores: Optional[Mapping[str, Any]] = None,
    grades: Optional[Mapping[str, Any]] = None,
    areas: Optional[Mapping[str, Any]] = None,
    dns: Optional[Mapping[str, Any]] = None,
    area_updates: Optional[Mapping[str, Any]] = None,
    score_overrides: Optional[Mapping[str, Any]] = None,
    score_resets: Optional[Mapping[str, Any]] = None,
    score_override_notes: Optional[Mapping[str, Any]] = None,
    score_confirmations: Optional[Mapping[str, Any]] = None,
    scores_shown: Optional[Mapping[str, Any]] = None,
    grades_edited: Any = None,
    user: Any = None,
) -> Dict[str, Any]:
    """Return updated workbook data for inline workbook entry.

    ``grades`` holds the report card grades the page shows. The page posts
    every one of them, so ``grades_edited`` names the ones the analyst
    actually changed: only those can become, or stop being, a grade set by
    hand. A grade posted without being named there is what the page was
    showing, which may be older than what is stored, and never overrides a
    grade worked out from the scores. Without ``grades_edited`` every
    posted grade counts as changed, as it did before the page sent the list.

    ``score_overrides`` and ``score_resets`` name, per area, the options
    scored in code (``rolodex/scoring``) whose score the analyst typed over
    or handed back to the computed value. The page posts every score box on
    every save, so for those options a posted score counts only when the
    option is named in ``score_overrides``. ``score_override_notes`` holds,
    per area and option, the reason for each override; a new or changed
    override without one raises
    :class:`~ghostwriter.rolodex.scoring.overrides.OverrideError`, as does a
    metric override posted in ``areas`` without its reason. Nothing is
    stored when that happens: the project is not touched by this function.

    ``score_confirmations`` holds, per area and option, the typed score an
    analyst confirmed as it stands (a score that was typed with no record
    of who typed it, or that came in with an imported workbook):
    ``{area: {option: score}}``. Each names the score it is for, and is
    recorded only when that is the score stored now and the same save does
    not change it. One that cannot be recorded raises
    :class:`~ghostwriter.rolodex.scoring.overrides.ConfirmationError` and
    nothing is stored: a confirmation is never dropped without saying so.

    ``scores_shown`` holds, per area and option, the score each box held
    when the page was drawn. With it, a typed score (one that is not
    computed) changes only where its box was changed, and a change made
    on a page that showed a score other than the one stored now raises
    :class:`~ghostwriter.rolodex.scoring.overrides.StaleScoreError`
    (:func:`_typed_score_to_take`). A score posted without it is taken as
    it always was: a posted score that differs from the stored one is a
    change. A computed score needs none of this: it changes only where
    the page names an override or a reset.

    A count typed as larger than the count it is part of (more captive
    guest networks than open networks) refuses the save the same way.
    """

    from ghostwriter.rolodex.workbook import scoping_option_selected  # pylint: disable=import-outside-toplevel

    normalized_workbook = normalize_workbook_payload(getattr(project, "workbook_data", {}))
    scoping_state = normalize_project_scoping(getattr(project, "scoping", {}))
    risk_score_map = _normalize_score_map(RiskScoreRangeMapping.get_risk_score_map())
    # Which grades were set by hand, read from the workbook as it is stored,
    # before anything below changes its scores or grades. A grade an older
    # workbook holds only under another name is judged with the rest, and
    # is written into the report card if this save records the list (a
    # save that records nothing leaves the workbook's grades as they are).
    judged = dict(normalized_workbook)
    adopted_grades: Dict[str, Any] = {}
    if report_card_grades.adopt_legacy_grades(judged):
        held = normalized_workbook.get("report_card")
        held = held if isinstance(held, Mapping) else {}
        adopted_grades = {
            key: value for key, value in judged["report_card"].items() if held.get(key) != value
        }
    manual_grades, manual_recorded = manual_report_card_grades(judged, risk_score_map, [scoping_state])

    if general:
        normalized_general = _normalize_general_payload(general)
        normalized_workbook.setdefault("general", {}).update(normalized_general)

    if dns:
        normalized_dns = _normalize_dns_payload(dns)
        if normalized_dns:
            existing_dns = normalized_workbook.get("dns")
            if not isinstance(existing_dns, dict):
                existing_dns = {}
            existing_dns.update(normalized_dns)
            normalized_workbook["dns"] = existing_dns

    card_values_by_area: Dict[str, Dict[str, Any]] = {}
    if isinstance(areas, Mapping):
        for area_key, area_payload in areas.items():
            normalized_area = _normalize_area_payload(area_key, area_payload)
            # Values of an option card (rolodex/option_cards.py). They are laid
            # over the area once the fields above have been merged.
            card_values = normalize_option_area_payload(
                project, area_key, area_payload, normalized_workbook.get(area_key), user
            )
            if card_values:
                card_values_by_area[area_key] = card_values
            if not normalized_area:
                continue

            if area_key == "password":
                existing_password = (
                    normalized_workbook.get("password")
                    if isinstance(normalized_workbook.get("password"), dict)
                    else {}
                )
                updated_password = dict(existing_password)

                removed_domains = normalized_area.get("removed_ad_domains")
                removed_set: set[str] = set()
                merged_removed: list[str] = []
                if isinstance(removed_domains, list):
                    for entry in removed_domains:
                        name = (entry or "").strip()
                        if not name:
                            continue
                        lowered = name.lower()
                        if lowered not in removed_set:
                            removed_set.add(lowered)
                            merged_removed.append(name)

                existing_removed = (
                    existing_password.get("removed_ad_domains")
                    if isinstance(existing_password.get("removed_ad_domains"), list)
                    else []
                )
                seen_removed = set(removed_set)
                for entry in existing_removed:
                    name = (entry or "").strip()
                    if not name:
                        continue
                    lowered = name.lower()
                    if lowered in seen_removed:
                        continue
                    seen_removed.add(lowered)
                    merged_removed.insert(0, name)

                base_policies = (
                    normalized_area["policies"]
                    if "policies" in normalized_area
                    else existing_password.get("policies")
                )
                if not isinstance(base_policies, list):
                    base_policies = []

                blocked_domains = seen_removed
                filtered_policies: list[dict[str, Any]] = []
                for policy in base_policies:
                    if not isinstance(policy, Mapping):
                        continue
                    domain_value = (policy.get("domain_name") or "").strip()
                    if domain_value and domain_value.lower() in blocked_domains:
                        continue
                    filtered_policies.append(policy)

                updated_password["policies"] = filtered_policies

                if merged_removed:
                    updated_password["removed_ad_domains"] = merged_removed
                elif "removed_ad_domains" in updated_password:
                    updated_password.pop("removed_ad_domains", None)

                normalized_workbook["password"] = updated_password
                continue

            if area_key == "ad":
                normalized_area = _carry_ad_domain_extras(
                    normalized_area, area_payload, normalized_workbook.get("ad"), user
                )

            if area_key == "endpoint":
                normalized_workbook["endpoint"] = dict(normalized_area)
                continue

            existing_area = (
                dict(normalized_workbook.get(area_key))
                if isinstance(normalized_workbook.get(area_key), Mapping)
                else {}
            )
            existing_area.update(normalized_area)
            normalized_workbook[area_key] = existing_area

    for area_key, card_values in card_values_by_area.items():
        normalized_workbook[area_key] = deep_merge(normalized_workbook.get(area_key), card_values)

    if area_updates is not None:
        normalized_updates = _normalize_area_updates(area_updates)
        existing_updates = (
            normalized_workbook.get("area_updates")
            if isinstance(normalized_workbook.get("area_updates"), Mapping)
            else {}
        )
        merged_updates: Dict[str, Dict[str, Dict[str, bool]]] = dict(existing_updates)
        for area_key, area_payload in normalized_updates.items():
            merged_updates[area_key] = area_payload
        normalized_workbook["area_updates"] = merged_updates

    ad_domains: set[str] = set()
    ad_state = (
        normalized_workbook.get("ad")
        if isinstance(normalized_workbook.get("ad"), Mapping)
        else {}
    )
    if isinstance(ad_state, Mapping):
        domain_entries = (
            ad_state.get("domains") if isinstance(ad_state.get("domains"), list) else []
        )
        if isinstance(domain_entries, list):
            for entry in domain_entries:
                if not isinstance(entry, Mapping):
                    continue
                domain_name = (entry.get("domain") or entry.get("name") or "").strip()
                if domain_name:
                    ad_domains.add(domain_name.lower())

    password_state = (
        normalized_workbook.get("password")
        if isinstance(normalized_workbook.get("password"), Mapping)
        else None
    )
    if isinstance(password_state, Mapping):
        removed_domains = password_state.get("removed_ad_domains")
        if isinstance(removed_domains, list):
            filtered_removed: list[str] = []
            seen_removed: set[str] = set()
            for entry in removed_domains:
                name = (entry or "").strip()
                lowered = name.lower()
                if not name or lowered in seen_removed:
                    continue
                seen_removed.add(lowered)
                if lowered in ad_domains:
                    filtered_removed.append(name)
            if filtered_removed:
                password_state["removed_ad_domains"] = filtered_removed
            elif "removed_ad_domains" in password_state:
                password_state.pop("removed_ad_domains", None)

    endpoint_state = (
        normalized_workbook.get("endpoint")
        if isinstance(normalized_workbook.get("endpoint"), Mapping)
        else None
    )
    if isinstance(endpoint_state, Mapping):
        removed_domains = endpoint_state.get("removed_ad_domains")
        if isinstance(removed_domains, list):
            filtered_removed: list[str] = []
            seen_removed: set[str] = set()
            for entry in removed_domains:
                name = (entry or "").strip()
                lowered = name.lower()
                if not name or lowered in seen_removed:
                    continue
                seen_removed.add(lowered)
                filtered_removed.append(name)
            if filtered_removed:
                endpoint_state["removed_ad_domains"] = filtered_removed
            elif "removed_ad_domains" in endpoint_state:
                endpoint_state.pop("removed_ad_domains", None)

    score_updates: MutableMapping[str, MutableMapping[str, Any]] = {}
    category_scores: Dict[str, Optional[Decimal]] = {}
    # What the save confirms, each with the score it is for. Each is taken
    # with its option's posted score below; one whose option posts no score
    # is taken alone after that. None is left unanswered: it is recorded,
    # or the save is refused.
    confirmations = _score_confirmations(score_confirmations)
    # What each score's box showed when the page was drawn, where the page says.
    shown_scores = _scores_shown(scores_shown)
    # The options whose computed score is their score. An advisory option's
    # score is typed, like that of an option with no scorer at all.
    computed_options: set = set()
    advisory_options: set = set()
    if getattr(project, "is_ca_model", False):
        scoring_modes = load_scoring_modes()
        computed_options = prefill_options(scoring_modes)
        advisory_options = {
            (definition.area, definition.option)
            for definition in option_registry.all_definitions()
            if option_mode(definition, scoring_modes) == MODE_ADVISORY
        }
    if isinstance(scores, Mapping):
        score_updates = deepcopy(normalized_workbook.get("external_internal_grades", {}))
        scoping_weights = getattr(project, "scoping_weights", {}) or {}
        for category, option_payload in scores.items():
            if not isinstance(option_payload, Mapping):
                continue
            category_entry = score_updates.setdefault(category, {})
            option_scores: Dict[str, Optional[Decimal]] = {}
            overridden_options = _option_names(score_overrides, category)
            reset_options = _option_names(score_resets, category)
            for option_key, value in option_payload.items():
                score_value = _as_decimal(value)
                confirmation = confirmations.pop((category, option_key), _NO_CONFIRMATION)
                if confirmation is not _NO_CONFIRMATION:
                    _confirmable_option(
                        category, option_key, scoping_state, computed_options | advisory_options
                    )
                if (category, option_key) in computed_options:
                    # An option outside the project's scope has no score to
                    # set: whatever was posted for it is left out.
                    in_scope = scoping_option_selected(scoping_state, category, option_key)
                    option_scores[option_key] = _apply_computed_option_score(
                        category_entry,
                        option_key,
                        score_value,
                        overridden=in_scope and option_key in overridden_options,
                        reset=in_scope and option_key in reset_options,
                        risk_score_map=risk_score_map,
                        user=user,
                        note=_option_note(score_override_notes, category, option_key),
                        category=category,
                        raw=value,
                        confirmation=confirmation,
                    )
                    if not in_scope:
                        option_scores.pop(option_key, None)
                    continue
                # A typed score from here on. Where the page says what the
                # box showed, only a change made there is a change.
                if (category, option_key) in shown_scores:
                    existing = category_entry.get(option_key)
                    score_value = _typed_score_to_take(
                        _as_decimal(existing.get("score")) if isinstance(existing, Mapping) else None,
                        score_value,
                        shown_scores[(category, option_key)],
                        category=category,
                        option_key=option_key,
                    )
                if (category, option_key) in advisory_options:
                    # Typed by the analyst, and recorded as that. An option
                    # outside the project's scope has no score to set.
                    if scoping_option_selected(scoping_state, category, option_key):
                        option_scores[option_key] = _apply_typed_option_score(
                            category_entry,
                            option_key,
                            score_value,
                            risk_score_map=risk_score_map,
                            user=user,
                            confirmation=confirmation,
                            category=category,
                        )
                    continue
                option_scores[option_key] = score_value
                if isinstance(category_entry.get(option_key), Mapping):
                    category_entry[option_key]["score"] = None if score_value is None else float(score_value)
                    category_entry[option_key]["risk"] = _score_to_risk(score_value, risk_score_map)
                else:
                    category_entry[option_key] = {
                        "score": None if score_value is None else float(score_value),
                        "risk": _score_to_risk(score_value, risk_score_map),
                    }
            weights = scoping_weights.get(category, {}) or {}
            summary = compute_category_score_summary(
                scores=option_scores, weights=weights, risk_score_map=risk_score_map
            )
            total = summary["total"]
            category_scores[category] = total
            category_entry["total"] = None if total is None else float(total)
            category_entry["grade"] = summary["grade"]
        normalized_workbook["external_internal_grades"] = score_updates

    if confirmations:
        # Confirmed with no score posted for the option: the stored score
        # is the only one there is, and nothing else about it changes.
        stored_grades = normalized_workbook.get("external_internal_grades")
        confirmed_grades = deepcopy(dict(stored_grades)) if isinstance(stored_grades, Mapping) else {}
        for (category, option_key), confirmation in confirmations.items():
            _confirmable_option(category, option_key, scoping_state, computed_options | advisory_options)
            category_entry = confirmed_grades.get(category)
            category_entry = category_entry if isinstance(category_entry, MutableMapping) else {}
            entry = category_entry.get(option_key)
            entry = dict(entry) if isinstance(entry, Mapping) else {"score": None, "risk": None}
            if _check_confirmation(entry, confirmation, user, category=category, option_key=option_key):
                _record_confirmation(
                    entry, _as_decimal(entry.get("score")), user, category=category, option_key=option_key
                )
                category_entry[option_key] = entry
                confirmed_grades[category] = category_entry
        normalized_workbook["external_internal_grades"] = confirmed_grades

    # Which report card grades the analyst set by hand is recorded beside
    # them (``report_card_manual``). A rebuild keeps those and follows the
    # scores for every other grade (scoring/apply.py). Saving grades marks
    # each changed one that differs from what the scores give; saving scores
    # puts the grades back to what the scores give, as it always has.
    edited_grades = {str(key) for key in grades_edited} if isinstance(grades_edited, (list, tuple, set)) else None
    grade_updates: Dict[str, Any] = {}
    grades_posted = False
    if isinstance(grades, Mapping):
        stored_grades = normalized_workbook.get("external_internal_grades")
        stored_grades = stored_grades if isinstance(stored_grades, Mapping) else {}
        totals = {
            key: _as_decimal(value.get("total")) for key, value in stored_grades.items() if isinstance(value, Mapping)
        }
        for key, value in grades.items():
            if value in (None, ""):
                continue
            key = str(key)
            grades_posted = True
            if key == "overall":
                computed_grade = _compute_overall_grade(
                    category_scores=totals, risk_score_map=risk_score_map, scoping=scoping_state
                )
            else:
                area_entry = stored_grades.get(key)
                computed_grade = area_entry.get("grade") if isinstance(area_entry, Mapping) else None
            if edited_grades is not None and key not in edited_grades:
                # Shown by the page, not changed by the analyst. A grade set
                # by hand stays as it is stored; any other follows the scores.
                if key in manual_grades:
                    continue
                grade_updates[key] = computed_grade if computed_grade else str(value)
                continue
            grade_updates[key] = str(value)
            if str(value) != str(computed_grade or ""):
                manual_grades.add(key)
            else:
                manual_grades.discard(key)

    if category_scores and not grades_posted:
        grade_updates = {category: details.get("grade") for category, details in score_updates.items()}
        # Nothing assessed gives no overall grade: the grade stored before
        # must not stand in for it.
        grade_updates["overall"] = _compute_overall_grade(
            category_scores=category_scores,
            risk_score_map=risk_score_map,
            scoping=scoping_state,
        )
        manual_grades -= set(grade_updates)
    elif category_scores:
        overall_grade = _compute_overall_grade(
            category_scores=category_scores,
            risk_score_map=risk_score_map,
            scoping=scoping_state,
        )
        if overall_grade:
            grade_updates.setdefault("overall", overall_grade)

    if grade_updates:
        normalized_workbook.setdefault("report_card", {}).update(grade_updates)

    if manual_recorded or grades_posted or category_scores:
        report_card = normalized_workbook.setdefault("report_card", {})
        for key, value in adopted_grades.items():
            if key not in grade_updates:
                report_card[key] = value
        normalized_workbook[REPORT_CARD_MANUAL_KEY] = sorted(manual_grades)
        # From here the report card is the grade: an older name the
        # workbook still carries for one says what the report card says.
        report_card_grades.sync_grade_aliases(normalized_workbook)

    # A count this save made larger than the count it is part of. One that
    # was already stored that way is not this save's to refuse: the scorer
    # leaves it out and says so.
    stored_problems = set(part_whole_problems(getattr(project, "workbook_data", None)))
    for place, problem in part_whole_problems(normalized_workbook):
        if (place, problem) not in stored_problems:
            raise OverrideError(f"{problem[:1].upper()}{problem[1:]}. Correct one of the two.", f"areas.{place}")

    return normalized_workbook
