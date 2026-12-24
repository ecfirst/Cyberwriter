"""What a scorer may know about the project besides its own option's data."""

from __future__ import annotations

import re

from typing import Any, Dict, Mapping

from ghostwriter.rolodex.scoring.common import as_int


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def option_flag(context: Mapping[str, Any], option_id: str, name: str, default: Any = None) -> Any:
    """Return a depth or add-on flag of an option, as the scope resolved it."""

    flags = _mapping(_mapping(context.get("option_flags")).get(option_id))
    return flags.get(name, default)


def build_scoring_context(project: Any, workbook: Any, artifacts: Any) -> Dict[str, Any]:
    """Return the context handed to every ``derive``, ``score`` and ``cap`` function."""

    from ghostwriter.rolodex.models import normalize_project_scoping

    is_ca_model = bool(getattr(project, "is_ca_model", False))
    resolved: Mapping[str, Any] = {}
    resolver = getattr(project, "_ca_resolved", None)
    if is_ca_model and callable(resolver):
        resolved = _mapping(resolver())
    context: Dict[str, Any] = {
        "is_ca_model": is_ca_model,
        "depth": getattr(project, "ca_depth", None) if is_ca_model else None,
        "is_express": bool(getattr(project, "ca_is_express", False)) if is_ca_model else False,
        "band": getattr(project, "ca_band", None) if is_ca_model else None,
        "users": getattr(project, "ca_users", None) if is_ca_model else None,
        "option_flags": dict(_mapping(resolved.get("option_flags"))),
        "scoping": normalize_project_scoping(getattr(project, "scoping", {})),
        "package_answers": dict(_mapping(_mapping(getattr(project, "ca_scope", None)).get("package_answers"))),
        "facts": {},
        "firewall_evidence": firewall_evidence(project, artifacts),
    }
    # Worked out from the scoping as it stands, so it holds for a project
    # whose scope was resolved before the flag existed. Entra account
    # hygiene and password policy are reported from the tenant only when no
    # Active Directory audit reports them.
    iam = _mapping(context["scoping"].get("iam"))
    entra_flags = dict(_mapping(context["option_flags"].get("iam.entra_identity")))
    entra_flags["account_hygiene"] = bool(is_ca_model and iam.get("entra_identity") and not iam.get("ad"))
    context["option_flags"]["iam.entra_identity"] = entra_flags
    # Whether the client has Active Directory, for the Internal Nexpose card's comparison of discovery
    # with the domain (CA collection additions spec C.2). Worked out as the Entra flag above is.
    from ghostwriter.rolodex.workbook import scoping_option_selected

    nexpose_flags = dict(_mapping(context["option_flags"].get("internal.nexpose")))
    nexpose_flags["ad_in_scope"] = bool(is_ca_model and scoping_option_selected(context["scoping"], "iam", "ad"))
    # The build selection is the full scan's (review CW-CC-03): taken while the scan covers every host.
    nexpose_flags["full_selection"] = bool(is_ca_model and nexpose_flags.get("selection") == "full")
    context["option_flags"]["internal.nexpose"] = nexpose_flags
    # How many facilities the scope says have wireless to survey, read from the scope's counts so it
    # holds for a project scoped before it was read (CA collection additions spec D.5).
    if is_ca_model:
        wireless_flags = dict(_mapping(context["option_flags"].get("wireless.walkthru")))
        wifi_sites = _mapping(_mapping(getattr(project, "ca_scope", None)).get("counts")).get("wifiSites")
        wireless_flags["wifi_sites"] = wifi_sites if isinstance(wifi_sites, int) and wifi_sites >= 0 else None
        context["option_flags"]["wireless.walkthru"] = wireless_flags
    # Whether a cloud platform's benchmark results were uploaded as the
    # scripts' own files. With them the counts are worked out, not typed.
    if is_ca_model:
        from ghostwriter.rolodex.benchmark_catalog import PLATFORMS as BENCHMARK_PLATFORMS
        from ghostwriter.rolodex.benchmark_catalog import platform_summary

        for platform in BENCHMARK_PLATFORMS:
            flags = dict(_mapping(context["option_flags"].get(f"cloud.{platform}")))
            uploaded = platform_summary(artifacts, platform) is not None
            flags["results_uploaded"] = uploaded
            flags["results_typed"] = not uploaded
            context["option_flags"][f"cloud.{platform}"] = flags
    refresh_cross_option_facts(context, workbook, artifacts)
    return context


FIREWALL_STALE_REASON = (
    "The stored firewall results are out of date: the report has changed or is gone, or it was read "
    "under a different scope. They are not scored until the report is read again."
)


def firewall_evidence(project: Any, artifacts: Any) -> Dict[str, Any]:
    """Say what the stored firewall results can be relied on for.

    ``state`` is one of:

    * ``none``: the project holds no firewall results.
    * ``parse_error``: the uploaded report could not be read. Whatever is
      stored is what an earlier read gave, kept for reference.
    * ``stale``: the results are not what the uploaded report gives now
      (``Project.firewall_artifacts_stale_for``, the check that decides a
      report must be read again): the report was replaced or removed, or
      the scope or type reads other audits now.
    * ``unrecorded``: results from before the audits read were recorded,
      on a project nothing has changed about. They say nothing about which
      audits were run.
    * ``current``: read from the report as it is, under the audits that
      apply now.

    ``audits_read`` are the audits the report was read under,
    ``audits_found`` the ones the report itself was found to hold (``None``
    for results stored before that was recorded), and ``audits_expected``
    the ones the project's scope or type reads now.
    """

    from ghostwriter.rolodex.constants import (
        FIREWALL_AUDITS_FOUND_KEY,
        FIREWALL_AUDITS_KEY,
        FIREWALL_PARSE_ERROR_KEY,
        FIREWALL_POLICY_CHANGED_KEY,
    )

    artifacts = _mapping(artifacts)
    recorded = artifacts.get(FIREWALL_AUDITS_KEY)
    found = artifacts.get(FIREWALL_AUDITS_FOUND_KEY)
    error = artifacts.get(FIREWALL_PARSE_ERROR_KEY)
    try:
        expected = getattr(project, "effective_firewall_audits", None)
    except Exception:  # pylint: disable=broad-except
        expected = None
    evidence: Dict[str, Any] = {
        "state": "current",
        "reason": "",
        "audits_read": [str(ref) for ref in recorded] if isinstance(recorded, list) else None,
        "audits_found": [str(ref) for ref in found] if isinstance(found, list) else None,
        "audits_expected": [str(ref) for ref in expected] if isinstance(expected, list) else None,
    }
    if error:
        message = str(_mapping(error).get("message") or "").strip().rstrip(".")
        evidence["state"] = "parse_error"
        evidence["reason"] = (
            "The firewall report could not be read"
            + (f" ({message})" if message else "")
            + ". Results kept from an earlier read, if there are any, are not scored."
        )
        return evidence
    if not isinstance(artifacts.get("firewall_findings"), list) and not isinstance(recorded, list):
        evidence["state"] = "none"
        return evidence
    check = getattr(project, "firewall_artifacts_stale_for", None)
    if callable(check):
        view = dict(artifacts)
        stored = _mapping(getattr(project, "data_artifacts", None))
        if FIREWALL_POLICY_CHANGED_KEY not in view and stored.get(FIREWALL_POLICY_CHANGED_KEY):
            # Noted on the stored results; a rebuild's fresh copy does not carry it yet.
            view[FIREWALL_POLICY_CHANGED_KEY] = stored[FIREWALL_POLICY_CHANGED_KEY]
        if check(view):
            evidence["state"] = "stale"
            evidence["reason"] = FIREWALL_STALE_REASON
            return evidence
    if not isinstance(recorded, list):
        evidence["state"] = "unrecorded"
    return evidence


GPP_PASSWORDS_METRIC = "gpp_passwords"


def set_attack_path_cap_facts(context: Dict[str, Any], cap_map: Any) -> None:
    """Record which domains have the Group Policy password entry in the report's action plan.

    ``cap_map`` is the Active Directory Attack Paths action plan as it was
    just built (domain to issue to entry). File Shares leaves its own
    credential entry out only for a finding this entry already covers, so
    the fact has to say what the reader of the report will see: the entry
    exists for that domain, and Attack Paths is in the project's scope.
    Attack-path values kept from an earlier scope raise nothing in the
    report, so they must not hide the one entry that would.
    """

    from ghostwriter.rolodex.data_parsers import ATTACK_PATHS_CAP_ISSUES
    from ghostwriter.rolodex.workbook import scoping_option_selected

    facts: Dict[str, Any] = dict(_mapping(context.get("facts")))
    issue = ATTACK_PATHS_CAP_ISSUES.get(GPP_PASSWORDS_METRIC)
    domains = []
    if issue and scoping_option_selected(_mapping(context.get("scoping")), "iam", "ad_attack_paths"):
        for domain, issues in _mapping(cap_map).items():
            if isinstance(_mapping(issues).get(issue), Mapping) and str(domain).strip():
                domains.append(str(domain).strip().lower())
    facts["gpp_passwords_cap_domains"] = sorted(set(domains))
    facts["gpp_passwords_raised"] = bool(domains)
    context["facts"] = facts


def refresh_cross_option_facts(context: Dict[str, Any], workbook: Any, artifacts: Any) -> None:
    """Work out the facts one option's rules need about another option.

    A fact about another option says something only while that option is in
    the project's scope: values kept from an option that has since left it
    are not evidence of anything the report will show.
    """

    from ghostwriter.rolodex.workbook import scoping_option_selected

    workbook = _mapping(workbook)
    scoping = _mapping(context.get("scoping"))
    facts: Dict[str, Any] = dict(_mapping(context.get("facts")))

    ad_domains = _mapping(workbook.get("ad")).get("domains")
    # Attack Paths reads each domain's privileged accounts from here.
    context["ad_domains"] = ad_domains if isinstance(ad_domains, list) else []
    facts["has_ad"] = scoping_option_selected(scoping, "iam", "ad") or bool(
        isinstance(ad_domains, list) and ad_domains
    )
    facts["has_m365"] = scoping_option_selected(scoping, "cloud", "m365")

    attack_path_domains = _mapping(workbook.get("ad_attack_paths")).get("domains")
    attack_path_domains = attack_path_domains if isinstance(attack_path_domains, list) else []
    attack_paths_in_scope = scoping_option_selected(scoping, "iam", "ad_attack_paths")
    # Which domains have the Group Policy password entry in the action plan.
    # The rebuild replaces this with what the action plan really holds
    # (set_attack_path_cap_facts); until then nothing is claimed, so File
    # Shares keeps its own credential entry.
    facts.setdefault("gpp_passwords_cap_domains", [])
    facts["gpp_passwords_raised"] = bool(attack_paths_in_scope and facts["gpp_passwords_cap_domains"])
    facts["virt_backup_in_ad"] = sum(
        as_int(_mapping(entry).get("virt_backup_computers")) for entry in attack_path_domains
    )
    # Any row in the Entra Connect file means the domain is synced, whether
    # or not the row is a finding.
    facts["entra_connect_found"] = any(
        as_int(_mapping(entry).get("entra_connect_rows")) > 0
        or as_int(_mapping(entry).get("entra_connect_footprint")) > 0
        for entry in attack_path_domains
    )

    vsphere = _mapping(_mapping(workbook.get("virt_backup")).get("vsphere"))
    facts["vsphere_default_admin_group"] = bool(
        scoping_option_selected(scoping, "internal", "virt_backup") and vsphere.get("default_admin_group")
    )

    platforms = _mapping(_mapping(workbook.get("cloud_config")).get("platforms"))
    # The card stores the failed CIS item numbers as typed: a list, or text
    # separated by commas, semicolons or new lines.
    refs = _mapping(platforms.get("m365")).get("failed_cis_refs")
    if isinstance(refs, str):
        refs = re.split(r"[,;\n]+", refs)
    # The Entra entry is left out only for an item the Microsoft 365
    # benchmark reports, so the benchmark has to be in scope.
    facts["m365_failed_cis_refs"] = (
        [str(ref).strip() for ref in refs if str(ref).strip()]
        if isinstance(refs, list) and facts["has_m365"]
        else []
    )

    context["facts"] = facts
