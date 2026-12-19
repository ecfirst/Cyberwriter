"""Endpoint figures for cloud-managed devices, and the totals across domains.

Master spec section 7.4 and the ``endpoint_mode`` and ``endpoint_totals``
keys of 5.8. The file is ``<tenant>-endpoint-cloud.csv`` from
``EndpointAssessment.ps1`` in its Entra ID and Intune mode
(``EndpointAssessment_Cloud_Spec.md``, sections 8 and 9.2). Nothing here is
scored: the option's score stays typed by the analyst.

The Endpoint values are replaced whole when their card is saved, so every
value here is worked out again on each rebuild. Only ``endpoint_mode`` is
typed; the card posts it back.
"""

from __future__ import annotations

from typing import Any, Dict, Mapping, Optional

from ghostwriter.rolodex.option_uploads import upload_present, upload_rows
from ghostwriter.rolodex.scoring.common import as_int, norm
from ghostwriter.rolodex.scoring.context import option_flag
from ghostwriter.rolodex.scoring.types import CellRule, OptionDefinition, UploadSpec

OPTION_ID = "internal.endpoint"
WORKBOOK_KEY = "endpoint"

MODE_AD = "ad"
MODE_CLOUD = "cloud"
MODES = (MODE_AD, MODE_CLOUD)

# The numeric figures each Endpoint domain entry holds (rolodex/workbook_entry.py).
DOMAIN_FIGURES = ("total_computers", "audited_computers", "systems_ood", "open_wifi")

# ``Sources`` joins the sources that answered for a device with ``+``.
SOURCE_KEYS = ("intune", "compliance", "defender")
_ASSESSED_SCOPE = "assessed"
# The five scopes of the spec (section 8.1). Only ``Assessed`` devices are counted.
SCOPES = ("Assessed", "Inactive", "Unmanaged-Registered", "Other-Platform", "Disabled")
_SCOPE_WORDS = {norm(scope) for scope in SCOPES}
# The three verdicts of the spec (section 8.3), and what the script writes for a device
# that is not in the ``Assessed`` scope.
VERDICTS = ("Protected", "Missing", "Unknown", "Not Assessed")
_VERDICT_KEYS = {"protected": "protected", "missing": "missing", "unknown": "unknown"}

ENDPOINT_CLOUD = UploadSpec(
    key="endpoint_cloud",
    label="Cloud-managed devices",
    artifact_key="endpoint_cloud",
    required_headers=("Scope", "Verdict", "Sources"),
    file_hint="<tenant>-endpoint-cloud.csv",
    help_text="From EndpointAssessment.ps1 in its Entra ID and Intune mode. Read in cloud mode only.",
    cell_rules={
        "Scope": CellRule("choice", SCOPES, required=True),
        "Verdict": CellRule("choice", VERDICTS),
    },
)


WIFI_SUMMARY_KEYS = ("wifi_count_str", "wifi_risk_string", "wifi_risk_string_rt")
WIFI_ENTRY_KEYS = ("open_wifi", "open_wifi_risk", "wifi_risk")


def endpoint_wifi_assessed(workbook_data: Any) -> bool:
    """Return whether open wireless network history was collected for this project.

    It is read from domain-joined computers only. In cloud mode nothing was
    collected, so a count or a risk for it, old ones included, is not a result.
    """

    area = workbook_data.get("endpoint") if isinstance(workbook_data, Mapping) else None
    mode = area.get("endpoint_mode") if isinstance(area, Mapping) else None
    return str(mode or "").strip().lower() != MODE_CLOUD


def scope_endpoint_summary(summary: Any, workbook_data: Any) -> Any:
    """Return the endpoint answers as the report may show them, on a copy.

    Where open wireless history was not collected, its count and risk are
    blank and each domain's entry loses its rating: blank, never "0" or
    "Low". What is stored is left as it is, so the values return with the mode.
    """

    if not isinstance(summary, Mapping) or endpoint_wifi_assessed(workbook_data):
        return summary
    scoped = dict(summary)
    for key in WIFI_SUMMARY_KEYS:
        if key in scoped:
            scoped[key] = ""
    entries = scoped.get("entries")
    if isinstance(entries, list):
        scoped["entries"] = [
            {key: value for key, value in entry.items() if key not in WIFI_ENTRY_KEYS}
            if isinstance(entry, Mapping)
            else entry
            for entry in entries
        ]
    return scoped


def endpoint_mode(area: Any, context: Mapping[str, Any]) -> Optional[str]:
    """Return the mode typed on the card, or the scope's mode while nothing is typed."""

    typed = area.get("endpoint_mode") if isinstance(area, Mapping) else None
    if typed in MODES:
        return typed
    scoped = option_flag(context, OPTION_ID, "endpoint_mode")
    return scoped if scoped in MODES else None


def empty_cloud() -> Dict[str, Any]:
    """The ``cloud`` block when there is nothing to count."""

    return {
        "devices_total": None,
        "protected": None,
        "missing": None,
        "unknown": None,
        "unread": None,
        "sources": {key: None for key in SOURCE_KEYS},
    }


def build_cloud(artifacts: Any, mode: Optional[str]) -> Dict[str, Any]:
    """Count the assessed devices by verdict, and the devices each source answered for.

    Only devices whose ``Scope`` is ``Assessed`` are counted. A device that
    is not Protected or Missing is Unknown; it is never counted as Missing,
    and it is never counted as Protected either: a blank verdict is Unknown.

    A row whose ``Scope`` is none of the five the tool writes cannot be said
    to be in or out of the count. It is counted in ``unread`` and nowhere
    else. When no row of the file has a scope, nothing can be counted and
    the figures are ``None``, not 0.
    """

    if mode != MODE_CLOUD or not upload_present(artifacts, ENDPOINT_CLOUD):
        return empty_cloud()
    rows = upload_rows(artifacts, ENDPOINT_CLOUD)
    unread = sum(1 for row in rows if norm(row.get("Scope")) not in _SCOPE_WORDS)
    if rows and unread == len(rows):
        nothing = empty_cloud()
        nothing["unread"] = unread
        return nothing
    cloud: Dict[str, Any] = {"devices_total": 0, "protected": 0, "missing": 0, "unknown": 0, "unread": unread}
    sources = {key: 0 for key in SOURCE_KEYS}
    for row in rows:
        if norm(row.get("Scope")) != _ASSESSED_SCOPE:
            continue
        cloud["devices_total"] += 1
        cloud[_VERDICT_KEYS.get(norm(row.get("Verdict")), "unknown")] += 1
        answered = {norm(part) for part in str(row.get("Sources") or "").split("+")}
        for key in SOURCE_KEYS:
            if key in answered:
                sources[key] += 1
    cloud["sources"] = sources
    return cloud


def build_totals(area: Any) -> Dict[str, Optional[int]]:
    """Add each per-domain figure up across the domains. An empty figure counts as 0.

    With no domain entered there is nothing to add up and every total is
    ``None``. So is the total of a figure no domain holds: nothing entered is
    not a total of 0.
    """

    domains = area.get("domains") if isinstance(area, Mapping) else None
    entries = [entry for entry in domains if isinstance(entry, Mapping)] if isinstance(domains, list) else []
    totals: Dict[str, Optional[int]] = {}
    for figure in DOMAIN_FIGURES:
        entered = [as_int(entry.get(figure), None) for entry in entries]
        entered = [number for number in entered if number is not None]
        totals[figure] = sum(entered) if entered else None
    return totals


def derive(area: Dict[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]) -> Dict[str, Any]:
    """Return ``endpoint_mode``, the ``cloud`` block and ``endpoint_totals``."""

    mode = endpoint_mode(area, context)
    return {
        "endpoint_mode": mode,
        "cloud": build_cloud(artifacts, mode),
        "endpoint_totals": build_totals(area),
    }


_IN_CLOUD_MODE = {"path": "endpoint_mode", "equals": MODE_CLOUD}

CARD: Dict[str, Any] = {
    "sections": [
        {
            "type": "fields",
            "title": "How the endpoints were assessed",
            "fields": [
                {
                    "path": "endpoint_mode",
                    "label": "Mode",
                    "type": "select",
                    "choices": [[MODE_AD, "Active Directory"], [MODE_CLOUD, "Entra ID and Intune (cloud)"]],
                    "help": "Filled from the project's scope until one is chosen here.",
                },
            ],
        },
        {
            "type": "notice",
            "text": "Open wireless network history is not collected in cloud mode.",
            "show_if": _IN_CLOUD_MODE,
        },
        {
            "type": "uploads",
            "title": "Cloud-managed devices",
            "keys": ["endpoint_cloud"],
            "show_if": _IN_CLOUD_MODE,
        },
        {
            "type": "metrics",
            "title": "Assessed devices",
            "show_if": _IN_CLOUD_MODE,
            "items": [
                {"path": "cloud.devices_total", "label": "Devices assessed"},
                {"path": "cloud.protected", "label": "Protected"},
                {"path": "cloud.missing", "label": "Missing enabled, up-to-date security software"},
                {"path": "cloud.unknown", "label": "Unknown"},
                {"path": "cloud.unread", "label": "Rows with no scope the file uses (not counted)"},
                {"path": "cloud.sources.intune", "label": "Devices Intune answered for"},
                {"path": "cloud.sources.compliance", "label": "Devices compliance answered for"},
                {"path": "cloud.sources.defender", "label": "Devices Defender for Endpoint answered for"},
            ],
        },
    ],
}

DEFINITIONS = (
    OptionDefinition(
        area="internal",
        option="endpoint",
        workbook_key=WORKBOOK_KEY,
        label="Endpoint",
        uploads=(ENDPOINT_CLOUD,),
        card=CARD,
        derive=derive,
    ),
)
