"""This contains all the views used by the Rolodex application."""

# Standard Libraries
import base64
import binascii
import zipfile
import copy
import csv
from concurrent.futures import ThreadPoolExecutor, as_completed
import datetime
import io
import json
import logging
import math
import re
import resource
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Set, Tuple
from xml.etree import ElementTree
from urllib.parse import urlparse

# Django Imports
from django import forms
from django.contrib import messages
from django.contrib.auth import get_user_model
from django.contrib.auth.decorators import login_required
from django.db import IntegrityError, transaction
from django.db.models import Prefetch, Q
from django.core.files.base import ContentFile
from django.http import FileResponse, Http404, HttpRequest, HttpResponse, HttpResponseRedirect, JsonResponse
from django.shortcuts import get_object_or_404, redirect
from django.template.loader import render_to_string
from django.urls import reverse, reverse_lazy
from django.utils import timezone
from django.utils.html import escape
from django.utils.translation import gettext_lazy as _
from django.views.generic import ListView
from django.views.generic.detail import DetailView, SingleObjectMixin
from django.views.generic.edit import CreateView, DeleteView, UpdateView, View

# 3rd Party Libraries
from django_q.tasks import async_task
from openpyxl import load_workbook
from openpyxl.utils.exceptions import InvalidFileException
from taggit.models import Tag
from xlsxwriter.workbook import Workbook
from xlsxwriter.worksheet import Worksheet

# Ghostwriter Libraries
from ghostwriter.api.utils import (
    ForbiddenJsonResponse,
    RoleBasedAccessControlMixin,
    get_client_list,
    get_project_list,
    verify_user_is_privileged,
)
from ghostwriter.commandcenter.models import (
    AIReviewPromptTemplate,
    BloodHoundConfiguration,
    ExtraFieldSpec,
    ReportConfiguration,
    ScoringConfiguration,
)
from ghostwriter.commandcenter.views import CollabModelUpdate
from ghostwriter.modules import codenames
from ghostwriter.modules.openai_client import submit_prompt_to_assistant
from ghostwriter.modules.model_utils import to_dict
from ghostwriter.modules.reportwriter.base import ReportExportTemplateError
from ghostwriter.modules.reportwriter.project.json import ExportProjectJson
from ghostwriter.modules.shared import add_content_disposition_header
from ghostwriter.reporting.models import ReportTemplate
from ghostwriter.rolodex.filters import ClientFilter, ProjectFilter
from ghostwriter.rolodex.forms_client import ClientContactFormSet, ClientForm, ClientNoteForm
from ghostwriter.rolodex.forms_project import (
    DeconflictionForm,
    ProjectAssignmentFormSet,
    ProjectComponentForm,
    ProjectContactFormSet,
    ProjectForm,
    ProjectNoteForm,
    ProjectObjectiveFormSet,
    ProjectScopeFormSet,
    ProjectTargetFormSet,
    WhiteCardFormSet,
)
from ghostwriter.rolodex.forms_workbook import (
    _flatten_grouped_initial,
    ProjectDataFileForm,
    ProjectDataResponsesForm,
    ProjectIPArtifactForm,
    ProjectWorkbookForm,
)
from ghostwriter.rolodex.models import (
    PROJECT_SCOPING_CONFIGURATION,
    Client,
    ClientContact,
    ClientInvite,
    ClientNote,
    Deconfliction,
    FirewallArtifactsError,
    ObjectivePriority,
    ObjectiveStatus,
    Project,
    ProjectArtifactFile,
    ProjectBusyError,
    ProjectDataFile,
    ProjectAssignment,
    ProjectContact,
    ProjectInvite,
    ProjectNote,
    ProjectObjective,
    ProjectScope,
    ProjectSubTask,
    ProjectTarget,
    ShareFindingsExportLog,
    normalize_project_scoping,
)

from ghostwriter.shepherd.external.bloodhound.client import APIClient as BhAPIClient, Credentials as BhCredentials, APIException as BhAPIException

from ghostwriter.rolodex import ca_scope as ca_scope_rules
from ghostwriter.rolodex.ip_artifacts import IP_ARTIFACT_DEFINITIONS, IP_ARTIFACT_ORDER
from ghostwriter.rolodex.matrix_text import neutralize_csv_cell
from ghostwriter.rolodex.ad_attack_paths_scoring import (
    ATTACK_PATHS_CONTEXT_KEYS,
    ATTACK_PATHS_COUNT_FUNCTIONS,
    ATTACK_PATHS_DOMAIN_FILTERED_KEYS,
    ATTACK_PATHS_CONTEXT_LABELS,
    ATTACK_PATHS_NEW_CELL_RULES,
    ATTACK_PATHS_NEW_CSV_HEADER_MAP,
    ATTACK_PATHS_ROW_SET_CHECKS,
    DEFERRED_CHECK_LOG_KEYS,
    DEFERRED_REPORT_STATE_KEYS,
    STATE_NOT_ASSESSED,
    deferred_count_text,
    deferred_report_state,
    ATTACK_PATHS_NEW_FREE_TEXT_HEADERS,
    ATTACK_PATHS_NEW_FILE_HINTS,
    ATTACK_PATHS_NEW_METRIC_LABELS,
    ATTACK_PATHS_NEW_RUBRIC,
    ATTACK_PATHS_UNKNOWN_COUNT_FUNCTIONS,
    domains_in_rows,
    filter_rows_for_domain,
)
from ghostwriter.rolodex.ai_review_prompts import (  # noqa: F401 - re-exported for callers/tests
    AI_REVIEW_SECTION_LABELS,
    AI_REVIEW_SECTIONS,
    PASSWORD_NIST_PROMPT_GUIDANCE,
    render_prompt_footer,
    render_prompt_text,
)
from ghostwriter.rolodex.data_parsers import (
    MISSING_SCANNER_WORKBOOK_MESSAGE,
    PENDING_SCANNER_WORKBOOK_MESSAGE,
    SCANNER_WORKBOOK_MISSING,
    SCANNER_WORKBOOK_PENDING,
    SCANNER_WORKBOOK_STALE,
    STALE_SCANNER_WORKBOOK_MESSAGE,
    scanner_workbook_problem,
    scanner_workbook_stale,
)
from ghostwriter.rolodex.data_parsers import (
    NEXPOSE_CATEGORY_LABELS,
    NEXPOSE_METRICS_KEY_MAP,
    NEXPOSE_METRICS_LABELS,
    NEXPOSE_UPLOAD_REQUIREMENTS,
    NEXPOSE_UPLOAD_REQUIREMENTS_BY_SLUG,
    build_nexpose_highest_rated_issues,
    load_password_compliance_matrix,
    load_ad_threshold_map,
    load_vulnerability_matrix,
    normalize_nexpose_artifacts_map,
    resolve_nexpose_requirement_artifact_key,
    summarize_nexpose_matrix_gaps,
    summarize_web_issue_matrix_gaps,
    _write_literal_cell,
)
from ghostwriter.rolodex.constants import (
    BURP_XML_FILE_NAME_KEY,
    CLOUD_MANAGEMENT_FILE_NAME_KEY,
    FIREWALL_XML_FILE_NAME_KEY,
    IAM_MANAGEMENT_FILE_NAME_KEY,
    SYSTEM_CONFIGURATION_FILE_NAME_KEY,
    SQL_DATA_FILE_NAME_KEY,
    WIRELESS_DATA_FILE_NAME_KEY,
)
from ghostwriter.rolodex.workbook import (
    SECTION_ENTRY_FIELD_MAP,
    build_data_configuration,
    build_scope_summary,
    build_workbook_sections,
    SCOPE_OPTION_ORDER,
    prepare_data_responses_initial,
    CLOUD_MANAGEMENT_REQUIREMENT_LABEL,
    CLOUD_MANAGEMENT_REQUIREMENT_SLUG,
    IAM_MANAGEMENT_REQUIREMENT_LABEL,
    IAM_MANAGEMENT_REQUIREMENT_SLUG,
    SYSTEM_CONFIGURATION_REQUIREMENT_LABEL,
    SYSTEM_CONFIGURATION_REQUIREMENT_SLUG,
    SQL_DATA_REQUIREMENT_LABEL,
    SQL_DATA_REQUIREMENT_SLUG,
    WIRELESS_DATA_REQUIREMENT_LABEL,
    WIRELESS_DATA_REQUIREMENT_SLUG,
)
from ghostwriter.rolodex.workbook_defaults import (
    WORKBOOK_DEFAULTS,
    WORKBOOK_META_KEY,
    WORKBOOK_META_SECTIONS_KEY,
    ensure_data_responses_defaults,
    normalize_workbook_payload,
)
from ghostwriter.rolodex.workbook import _slugify_identifier, scoping_option_selected
from ghostwriter.rolodex.workbook_entry import OSINT_FIELDS, build_workbook_entry_payload
from ghostwriter.rolodex.option_cards import (
    adapt_stored_workbook,
    build_option_cards,
    build_option_scoring,
    upload_allowed,
)
from ghostwriter.rolodex.option_uploads import (
    MAX_DOMAIN_CHARS,
    MAX_LEGACY_BYTES,
    UploadError,
    attack_paths_domain_key,
    check_attack_paths_budget,
    clean_scope,
    decode_upload_bytes,
    parse_delimited_text,
    read_bounded,
    read_upload,
    remove_upload,
    store_upload,
)
from ghostwriter.rolodex.scoring import registry as option_registry
from ghostwriter.rolodex.scoring.overrides import OverrideError
from ghostwriter.rolodex.scoring.apply import (
    definitions_in_scope,
    drop_imported_overrides,
    ensure_report_card_provenance,
)
from ghostwriter.rolodex.scoring.context import build_scoring_context
from ghostwriter.rolodex import artifact_storage, benchmark_results
from ghostwriter.rolodex.scoring.benchmarks import (
    STALE_COUNTS_WARNING,
    platforms_of_project,
    scope_cloud_config,
)
from ghostwriter.rolodex.scoring.endpoint_cloud import (
    endpoint_wifi_assessed,
    WIFI_ASSESSED,
    WIFI_UNVERIFIED,
    project_wifi_assessed,
    project_wifi_state,
    scope_endpoint_metrics,
)
from ghostwriter.rolodex.password_scope import (
    CRACKING_AREA_KEYS,
    CRACKING_POLICY_KEYS,
    EXCLUSION_REASONS,
    duplicate_entry,
    group_duplicate_hashes,
    is_password_column,
    password_cracking_in_scope,
    scope_password_summary,
    scope_password_workbook,
)
from ghostwriter.rolodex.password_workbook import _SheetNames, fit_cell_text, render_password_workbook
from ghostwriter.rolodex.scoring.types import UploadSpec
from ghostwriter.shepherd.models import History, ServerHistory, TransientServer
from ghostwriter.reporting.models import RiskScoreRangeMapping
from ghostwriter.rolodex.risk import build_project_risk_summary

# Using __name__ resolves to ghostwriter.rolodex.views
logger = logging.getLogger(__name__)

def _build_ai_review_sections(scoping_state: Mapping[str, Any], ai_review_payload: Any):
    """Return a list of AI review sections based on ``scoping_state``."""

    ai_payload = _normalize_ai_review_payload(ai_review_payload)
    sections = []
    normalized_scoping = scoping_state if isinstance(scoping_state, Mapping) else {}

    for key, label, scoping_category, scoping_key in AI_REVIEW_SECTIONS:
        if scoping_option_selected(normalized_scoping, scoping_category, scoping_key):
            sections.append(
                {
                    "key": key,
                    "label": label,
                    "content": ai_payload.get(key, ""),
                }
            )
    return sections


def _normalize_ai_review_payload(ai_review_payload: Any) -> Dict[str, Any]:
    """Normalize stored AI review payloads, handling legacy keys."""

    if not isinstance(ai_review_payload, Mapping):
        return {}

    key_aliases = {
        "osint": "osint_rt",
        "dns": "dns_rt",
        "external_nexpose": "external_nexpose_rt",
        "nexpose": "external_nexpose_rt",
        "internal_nexpose": "internal_nexpose_rt",
        "iot_iomt_nexpose": "iot_iomt_nexpose_rt",
        "iot_iomt": "iot_iomt_nexpose_rt",
        "endpoint": "endpoint_rt",
        "snmp": "snmp_rt",
        "sql": "sql_rt",
        "firewall": "firewall_rt",
        "wireless": "wireless_rt",
        "web": "web_rt",
        "ad": "ad_rt",
        "ad_attack_paths": "ad_attack_paths_rt",
        "password": "password_rt",
        "cloud_management": "cloud_management_rt",
        "iam_management": "iam_management_rt",
        "system_configuration": "system_configuration_rt",
        "entra_identity": "entra_identity_rt",
        "shares": "shares_rt",
        "virt_backup": "virt_backup_rt",
        "m365": "m365_rt",
        "azure": "azure_rt",
        "aws": "aws_rt",
        "oci": "oci_rt",
        "gcp": "gcp_rt",
    }

    normalized_payload: Dict[str, Any] = {}
    for key, value in ai_review_payload.items():
        normalized_key = key_aliases.get(key, key)
        if normalized_key in normalized_payload and normalized_key != key:
            continue
        normalized_payload[normalized_key] = value

    return normalized_payload


def _normalize_ai_response(response_text: Optional[str]) -> str:
    """Convert AI response text into HTML suitable for rich text editors."""

    if not response_text:
        return ""
    safe_text = escape(response_text).replace("\n\n", "</p><p>").replace("\n", "<br />")
    if not safe_text.strip():
        return ""
    return f"<p>{safe_text}</p>"


def _summarize_dns_findings(findings: Mapping[str, Any]) -> Dict[str, Any]:
    if not isinstance(findings, Mapping):
        return {}
    summary = {}
    for domain, rows in findings.items():
        if not isinstance(rows, list):
            continue
        normalized_rows = []
        for row in rows:
            if not isinstance(row, Mapping):
                continue
            normalized_rows.append({k: (v or "").strip() for k, v in row.items()})
        summary[domain] = normalized_rows
    return summary


# Generated-workbook keys stored on each Endpoint metrics entry that are
# never sent with AI review prompts.
ENDPOINT_PROMPT_EXCLUDED_KEYS = frozenset({"xlsx_base64", "xlsx_filename", "xlsx", "xlsx_renderer"})
# The version of the endpoint workbook renderer that writes every cell literally
# (review finding CW-EP-01). A cached endpoint workbook with an older or no mark
# is never delivered as it is when the computers it was made from are kept.
ENDPOINT_WORKBOOK_RENDERER = 2


def _build_nexpose_prompt_payload(
    artifacts: Mapping[str, Any],
    metrics_key: str,
    vulnerabilities_key: str,
    vulnerability_matrix: Optional[Mapping[str, Mapping[str, str]]] = None,
) -> Dict[str, Any]:
    """Return the JSON-ready Nexpose context sent with an AI review prompt.

    Shared by the External, Internal and IoT/IoMT Nexpose sections. Alongside
    the metrics ``summary`` and the most-frequent ``items`` per High/Medium
    bucket, the payload carries the majority/minority category labels and the
    highest-severity issues per bucket (``highest_rated``), derived from the
    metrics artifact's ``unique_issues``.
    """

    nexpose_metrics = artifacts.get(metrics_key, {}) if isinstance(artifacts, Mapping) else {}
    if not isinstance(nexpose_metrics, Mapping):
        nexpose_metrics = {}
    summary_source = nexpose_metrics.get("summary")
    summary: Dict[str, Any] = dict(summary_source) if isinstance(summary_source, Mapping) else {}

    for type_key, label_key in (
        ("majority_type", "majority_label"),
        ("minority_type", "minority_label"),
    ):
        raw_type = nexpose_metrics.get(type_key)
        type_code = str(raw_type).strip() if isinstance(raw_type, str) else ""
        if not type_code:
            continue
        summary[type_key] = type_code
        summary[label_key] = NEXPOSE_CATEGORY_LABELS.get(type_code.upper(), type_code)

    highest_rated = build_nexpose_highest_rated_issues(
        nexpose_metrics.get("unique_issues"),
        vulnerability_matrix=vulnerability_matrix,
    )

    vulnerabilities = artifacts.get(vulnerabilities_key, {}) if isinstance(artifacts, Mapping) else {}
    if not isinstance(vulnerabilities, Mapping):
        vulnerabilities = {}

    def _bucket(severity_key: str) -> Dict[str, Any]:
        group = vulnerabilities.get(severity_key)
        group = group if isinstance(group, Mapping) else {}
        items = group.get("items", [])
        return {
            "total_unique": group.get("total_unique", 0),
            "items": list(items) if isinstance(items, list) else [],
            "highest_rated": highest_rated.get(severity_key, []),
        }

    return {
        "summary": summary,
        "high": _bucket("high"),
        "medium": _bucket("med"),
    }


def _option_ai_review_payload(section_key: str, workbook: Any) -> Optional[Dict[str, Any]]:
    """Return the prompt data for an option described in ``rolodex/scoring``, or ``None``.

    Only the option's scores, the reason for each and its single-value
    metrics are sent. Uploaded rows are never sent, so no host name, file
    path or account name leaves the application this way.
    """

    definition = next(
        (
            candidate
            for candidate in option_registry.all_definitions()
            if candidate.option == section_key and f"{section_key}_rt" in AI_REVIEW_SECTION_LABELS
        ),
        None,
    )
    if definition is None or not isinstance(workbook, Mapping):
        return None
    grades = workbook.get("external_internal_grades")
    grade = {}
    if isinstance(grades, Mapping) and isinstance(grades.get(definition.area), Mapping):
        grade = grades[definition.area].get(definition.option) or {}
    area_values = workbook.get(definition.workbook_key)
    metrics = {
        key: value
        for key, value in (area_values.items() if isinstance(area_values, Mapping) else [])
        if isinstance(value, (int, float, bool)) and not key.endswith("_score_override")
    }
    scores = []
    if isinstance(grade, Mapping):
        metric_scores = grade.get("metric_scores") if isinstance(grade.get("metric_scores"), Mapping) else {}
        explanations = grade.get("explanations") if isinstance(grade.get("explanations"), Mapping) else {}
        for metric_key in definition.metric_keys:
            if metric_scores.get(metric_key) is None:
                continue
            scores.append(
                {
                    "check": definition.metric_labels.get(metric_key, metric_key),
                    "score": metric_scores.get(metric_key),
                    "reason": explanations.get(metric_key, ""),
                }
            )
    if not metrics and not scores:
        return {"note": f"No {definition.label} results available."}
    return {
        "score": grade.get("score") if isinstance(grade, Mapping) else None,
        "checks": scores,
        "metrics": metrics,
    }


class AiReviewRisksUnavailable(Exception):
    """The project's current risks could not be worked out, so a prompt for a review was not built."""


def _build_ai_review_prompt(
    section_key: str,
    project: Project,
    workbook: Mapping[str, Any],
    artifacts: Mapping[str, Any],
    prompt_texts: Optional[Mapping[str, Mapping[str, str]]] = None,
) -> str:
    """Craft a prompt for the requested AI review ``section_key``.

    ``prompt_texts`` is the ``AIReviewPromptTemplate.get_prompt_texts()`` mapping;
    pass it when building several prompts to avoid repeated lookups.

    Raises :class:`AiReviewRisksUnavailable` when the project's current
    risks cannot be worked out: a prompt never carries a risk from anywhere
    else.
    """

    normalized_key = section_key[:-3] if section_key.endswith("_rt") else section_key
    template_key = f"{normalized_key}_rt"
    if prompt_texts is not None and template_key in prompt_texts:
        prompt_text = prompt_texts[template_key]
    else:
        prompt_text = AIReviewPromptTemplate.get_prompt_text(template_key)

    # The risk a prompt carries is worked out here, the way the project's
    # stored risks are: its scope says which results are current and the
    # report card gives the grades. The stored ``risks`` is never read, in
    # any case: it is what an earlier save worked out, and could bring back
    # a rating the project no longer has. When the risks cannot be worked
    # out there is no prompt, and the caller reports the section as failed.
    workbook_risks: Any = {}
    if isinstance(workbook, Mapping):
        summarize = getattr(project, "build_risk_summary", None)
        try:
            workbook_risks = summarize(workbook) if callable(summarize) else build_project_risk_summary(workbook)
        except Exception as exc:
            # The kind of failure only: nothing from the workbook is logged.
            logger.warning(
                "The current risks of project %s could not be worked out for an AI review prompt (%s)",
                getattr(project, "pk", None),
                type(exc).__name__,
            )
            raise AiReviewRisksUnavailable(
                "The project's current risks could not be worked out, so no prompt was built."
            ) from exc
        if not isinstance(workbook_risks, Mapping):
            raise AiReviewRisksUnavailable(
                "The project's current risks could not be worked out, so no prompt was built."
            )

    risk_lookup: dict[str, str] = {str(k): str(v) for k, v in workbook_risks.items() if v not in (None, "")}

    risk_value = risk_lookup.get(normalized_key)



    def _attach_risk(payload: Any) -> Any:
        if risk_value is None:
            return payload
        if isinstance(payload, Mapping):
            updated = dict(payload)
            updated.setdefault("risk", risk_value)
            return updated
        return {"details": payload, "risk": risk_value}

    if normalized_key == "osint":
        metrics = workbook.get("osint") if isinstance(workbook, Mapping) else {}
        osint_labels = {
            "total_domains": "Total Domains",
            "total_hostnames": "Total Hostnames",
            "total_ips": "Total IPs",
            "total_cloud": "Cloud Assets",
            "total_buckets": "Storage Buckets",
            "total_squat": "Potential Squat Domains",
            "total_leaks": "Credential Leaks",
        }
        metric_lines = []
        if isinstance(metrics, Mapping):
            for metric_key, label in osint_labels.items():
                value = metrics.get(metric_key)
                if value not in (None, ""):
                    metric_lines.append(f"- {label}: {value}")
        payload = {"metrics": metric_lines} if metric_lines else {"note": "No OSINT metrics available."}
        details = json.dumps(_attach_risk(payload), indent=2, default=str)
    elif normalized_key == "dns":
        findings = _summarize_dns_findings(artifacts.get("dns_findings", {}))
        payload = {"findings": findings} if findings else {"note": "No DNS findings provided."}
        details = json.dumps(_attach_risk(payload), indent=2, default=str)
    elif normalized_key in ("external_nexpose", "internal_nexpose", "iot_iomt_nexpose"):
        relevant = _build_nexpose_prompt_payload(
            artifacts,
            f"{normalized_key}_metrics",
            f"{normalized_key}_vulnerabilities",
            load_vulnerability_matrix(),
        )
        details = json.dumps(_attach_risk(relevant), indent=2, default=str)
    elif normalized_key == "endpoint":
        endpoint_data = artifacts.get("endpoint", {})
        metrics = endpoint_data.get("metrics") if isinstance(endpoint_data, Mapping) else {}
        if isinstance(metrics, Mapping):
            # ``metrics`` is keyed by domain; each entry carries the generated
            # workbook (``xlsx_base64``/``xlsx_filename``), which must never be
            # sent to OpenAI. The top-level keys are stripped as well for any
            # legacy flat payload.
            metrics = {
                domain_key: (
                    {k: v for k, v in entry.items() if k not in ENDPOINT_PROMPT_EXCLUDED_KEYS}
                    if isinstance(entry, Mapping)
                    else entry
                )
                for domain_key, entry in metrics.items()
                if domain_key not in ENDPOINT_PROMPT_EXCLUDED_KEYS
            }
        # Open wireless history is read from domain-joined computers only.
        # In cloud mode a count kept from an earlier mode is not sent, and
        # the request says so, so no conclusion is drawn about it.
        wifi_state = project_wifi_state(project, workbook)
        wifi_assessed = wifi_state == WIFI_ASSESSED
        if not wifi_assessed:
            metrics = scope_endpoint_metrics(metrics, False)
        payload: Any = (
            dict(metrics) if isinstance(metrics, Mapping) and metrics else {"note": "No endpoint metrics provided."}
        )
        if not wifi_assessed:
            payload["open_wifi_note"] = (
                "Whether open wireless network history was collected for this assessment could not be "
                "established, so no figure for it is given. Say nothing about it."
                if wifi_state == WIFI_UNVERIFIED
                else "Open wireless network history was not collected for this assessment. Say nothing about it."
            )
        details = json.dumps(_attach_risk(payload), indent=2, default=str)
    elif normalized_key == "snmp":
        snmp_data = workbook.get("snmp") if isinstance(workbook, Mapping) else {}
        payload = snmp_data if isinstance(snmp_data, (Mapping, list)) and snmp_data else {"note": "No SNMP data provided."}
        details = json.dumps(_attach_risk(payload), indent=2, default=str)
    elif normalized_key == "sql":
        sql_data = workbook.get("sql") if isinstance(workbook, Mapping) else {}
        payload = sql_data if isinstance(sql_data, (Mapping, list)) and sql_data else {"note": "No SQL data provided."}
        details = json.dumps(_attach_risk(payload), indent=2, default=str)
    elif normalized_key == "firewall":
        firewall_data = workbook.get("firewall") if isinstance(workbook, Mapping) else {}
        firewall_metrics = artifacts.get("firewall_metrics") if isinstance(artifacts, Mapping) else {}
        summary = (
            firewall_metrics.get("summary") if isinstance(firewall_metrics, Mapping) else {}
        )
        details_map = {
            "workbook_firewall": firewall_data if isinstance(firewall_data, Mapping) else {},
            "firewall_metrics_summary": summary if isinstance(summary, Mapping) else {},
        }
        payload = details_map if any(details_map.values()) else {"note": "No firewall workbook data or metrics summary provided."}
        details = json.dumps(_attach_risk(payload), indent=2, default=str)
    elif normalized_key == "wireless":
        wireless_data = workbook.get("wireless") if isinstance(workbook, Mapping) else {}
        wireless_metrics: dict[str, Any] = {}
        if isinstance(wireless_data, Mapping):
            for key, label in (
                ("open_count", "Open Networks"),
                ("psk_count", "PSK Networks"),
                ("hidden_count", "Hidden Networks"),
                ("rogue_count", "Rogue Networks"),
                ("rogue_signals", "Rogue Signals Detected"),
                ("weak_psks", "Weak PSKs Present"),
                ("internal_access", "Internal Network Accessible"),
                ("802_1x_used", "802.1x In Use"),
            ):
                value = wireless_data.get(key)
                if value not in (None, ""):
                    wireless_metrics[label] = value

            wep_inuse = wireless_data.get("wep_inuse")
            if isinstance(wep_inuse, Mapping):
                wep_labels = {}
                for key, label in (
                    ("confirm", "WEP In Use"),
                    ("key_cracked", "WEP Key Cracked"),
                ):
                    value = wep_inuse.get(key)
                    if value not in (None, ""):
                        wep_labels[label] = value
                if wep_labels:
                    wireless_metrics["WEP Findings"] = wep_labels

        wireless_responses = (
            project.data_responses.get("wireless") if isinstance(project.data_responses, Mapping) else {}
        )
        wireless_followup: dict[str, Any] = {}
        if isinstance(wireless_responses, Mapping):
            for key, label in (
                ("open_risk", "Open Network Risk"),
                ("psk_risk", "PSK Network Risk"),
                ("hidden_risk", "Hidden Network Risk"),
                ("rogue_risk", "Rogue Network Risk"),
                ("psk_rotation_concern", "PSK Rotation Concern"),
                ("psk_weak_reasons", "Weak PSK Reasons"),
                ("psk_masterpass", "Master PSK Present"),
                ("segmentation_tested", "Segmentation Tested"),
                ("wep_crack_minutes", "WEP Crack Minutes"),
            ):
                value = wireless_responses.get(key)
                if value not in (None, ""):
                    wireless_followup[label] = value

            for key, label in (
                ("psk_masterpass_ssids", "Master PSK SSIDs"),
                ("segmentation_ssids", "Segmentation SSIDs"),
                ("wep_ssids", "WEP SSIDs"),
            ):
                value = wireless_responses.get(key)
                if isinstance(value, list) and value:
                    wireless_followup[label] = value

        details_map = {
            "wireless_metrics": wireless_metrics,
            "wireless_responses": wireless_followup,
        }
        payload = details_map if wireless_metrics or wireless_followup else {"note": "No wireless workbook metrics or responses provided."}
        details = json.dumps(_attach_risk(payload), indent=2, default=str)
    elif normalized_key == "iam_management":
        iam_cloud_config = workbook.get("iam_cloud_config") if isinstance(workbook, Mapping) else {}
        grades = workbook.get("external_internal_grades") if isinstance(workbook, Mapping) else {}
        cloud_section = grades.get("cloud") if isinstance(grades, Mapping) else {}
        iam_grade = cloud_section.get("iam_management") if isinstance(cloud_section, Mapping) else {}

        payload: dict[str, Any] = {}
        if iam_cloud_config not in (None, ""):
            payload["iam_cloud_config"] = iam_cloud_config
        if iam_grade not in (None, ""):
            payload["iam_management_grade"] = iam_grade

        if not payload:
            payload = {"note": "No IAM management workbook data or grades provided."}

        details = json.dumps(_attach_risk(payload), indent=2, default=str)
    elif normalized_key == "cloud_management":
        cloud_provider = None
        if isinstance(workbook, Mapping):
            general_section = workbook.get("general") if isinstance(workbook.get("general"), Mapping) else {}
            cloud_provider = general_section.get("cloud_provider")

        cloud_config = workbook.get("cloud_config") if isinstance(workbook, Mapping) else {}
        if getattr(project, "is_ca_model", False) and isinstance(cloud_config, Mapping):
            # Counts of the platforms in scope only: no platform that was
            # taken out of scope, no tenant's or file's name, no analyst's.
            cloud_config = scope_cloud_config(
                cloud_config,
                platforms_of_project(project),
                counts_only=True,
                stale=bool(getattr(project, "benchmark_counts_stale", False)),
                held=getattr(project, "benchmark_platforms_held", ()),
            )
        grades = workbook.get("external_internal_grades") if isinstance(workbook, Mapping) else {}
        cloud_section = grades.get("cloud") if isinstance(grades, Mapping) else {}
        cloud_grade = cloud_section.get("cloud_management") if isinstance(cloud_section, Mapping) else {}

        payload: dict[str, Any] = {}
        if cloud_provider not in (None, ""):
            payload["cloud_provider"] = cloud_provider
        if cloud_config not in (None, ""):
            payload["cloud_config"] = cloud_config
        if cloud_grade not in (None, ""):
            payload["cloud_management_grade"] = cloud_grade

        if not payload:
            payload = {"note": "No cloud management workbook data or grades provided."}

        details = json.dumps(_attach_risk(payload), indent=2, default=str)
    elif normalized_key == "system_configuration":
        system_config = workbook.get("system_config") if isinstance(workbook, Mapping) else {}
        grades = workbook.get("external_internal_grades") if isinstance(workbook, Mapping) else {}
        cloud_section = grades.get("cloud") if isinstance(grades, Mapping) else {}
        system_grade = (
            cloud_section.get("system_configuration") if isinstance(cloud_section, Mapping) else {}
        )

        payload: dict[str, Any] = {}
        if system_config not in (None, ""):
            payload["system_config"] = system_config
        if system_grade not in (None, ""):
            payload["system_configuration_grade"] = system_grade

        if not payload:
            payload = {"note": "No system configuration workbook data or grades provided."}

        details = json.dumps(_attach_risk(payload), indent=2, default=str)
    elif normalized_key == "web":
        web_metrics = artifacts.get("web_metrics", {})
        summary = web_metrics.get("summary") if isinstance(web_metrics, Mapping) else {}
        issues = artifacts.get("web_issues", {}) if isinstance(artifacts, Mapping) else {}
        relevant = {
            "summary": summary if isinstance(summary, Mapping) else {},
            "high": issues.get("high") if isinstance(issues, Mapping) else {},
            "medium": issues.get("med") if isinstance(issues, Mapping) else {},
        }
        details = json.dumps(_attach_risk(relevant), indent=2)
    elif normalized_key == "ad":
        ad_data = workbook.get("ad") if isinstance(workbook, Mapping) else {}
        domains = ad_data.get("domains") if isinstance(ad_data, Mapping) else []
        domain_metrics: list[dict[str, Any]] = []
        if isinstance(domains, list):
            for entry in domains:
                if not isinstance(entry, Mapping):
                    continue
                domain_name = (entry.get("domain") or entry.get("name") or "").strip() or "Unknown Domain"
                labeled_entry: dict[str, Any] = {"Domain": domain_name}
                for field, label in (
                    ("functionality_level", "Functional Level"),
                    ("total_accounts", "Total Accounts"),
                    ("enabled_accounts", "Enabled Accounts"),
                    ("old_passwords", "Old Passwords"),
                    ("inactive_accounts", "Inactive Accounts"),
                    ("domain_admins", "Domain Admins"),
                    ("ent_admins", "Enterprise Admins"),
                    ("exp_passwords", "Expired Passwords"),
                    ("passwords_never_exp", "Passwords Never Expire"),
                    ("generic_accounts", "Generic Accounts"),
                    ("generic_logins", "Generic Logins"),
                ):
                    value = entry.get(field)
                    if value not in (None, ""):
                        labeled_entry[label] = value
                domain_metrics.append(labeled_entry)

        ad_responses = (
            project.data_responses.get("ad") if isinstance(project.data_responses, Mapping) else {}
        )
        ad_entries = (
            ad_responses.get("entries") if isinstance(ad_responses, Mapping) else []
        )
        if isinstance(ad_entries, list):
            ad_entries = [entry for entry in ad_entries if isinstance(entry, Mapping)]
        else:
            ad_entries = []

        details_map = {
            "domains": domain_metrics,
            "ad_entries": ad_entries,
        }
        payload = details_map if domain_metrics or ad_entries else {"note": "No Active Directory metrics or entries provided."}
        details = json.dumps(_attach_risk(payload), indent=2, default=str)
    elif normalized_key == "ad_attack_paths":
        attack_paths_data = workbook.get("ad_attack_paths") if isinstance(workbook, Mapping) else {}
        attack_paths_domains = (
            attack_paths_data.get("domains") if isinstance(attack_paths_data, Mapping) else []
        )
        attack_paths_metric_labels = (
            ("kerberoastable", "Kerberoastable Accounts"),
            ("asrep_roastable", "ASREP Roastable"),
            ("unconstrained_delegation", "Unconstrained Delegation"),
            ("constrained_delegation", "Constrained Delegation"),
            ("rbcd", "RBCD"),
            ("shadow_credentials", "Shadow Credentials"),
            ("privileged_not_protected", "Privileged Not Protected"),
            ("laps_coverage", "LAPS Coverage"),
            ("gpp_passwords", "GPP Passwords"),
            ("ldap_bind_test", "LDAP Bind Test"),
            ("adcs_vulnerable_templates", "ADCS Vulnerable Templates"),
            ("adcs_ca_config", "ADCS CA Config"),
        ) + tuple(ATTACK_PATHS_NEW_METRIC_LABELS.items())
        attack_paths_domain_metrics: list[dict[str, Any]] = []
        if isinstance(attack_paths_domains, list):
            for entry in attack_paths_domains:
                if not isinstance(entry, Mapping):
                    continue
                domain_name = (entry.get("domain") or entry.get("name") or "").strip() or "Unknown Domain"
                labeled_entry: dict[str, Any] = {"Domain": domain_name}
                for field, label in attack_paths_metric_labels:
                    value = entry.get(field)
                    state_key = DEFERRED_REPORT_STATE_KEYS.get(field)
                    if state_key:
                        # A deferred check's count goes with what it rests on: "at least 2",
                        # "not read", never a bare number that is not complete (review CW-AD-02).
                        state = deferred_report_state(value, entry.get(state_key))
                        if state != STATE_NOT_ASSESSED:
                            labeled_entry[label] = deferred_count_text(value, state)
                        continue
                    if value not in (None, ""):
                        labeled_entry[label] = value
                attack_paths_domain_metrics.append(labeled_entry)

        grades_section = workbook.get("external_internal_grades") if isinstance(workbook, Mapping) else {}
        iam_grades = grades_section.get("iam") if isinstance(grades_section, Mapping) else {}
        attack_paths_grades = iam_grades.get("ad_attack_paths") if isinstance(iam_grades, Mapping) else {}
        metric_scores = (
            attack_paths_grades.get("metric_scores")
            if isinstance(attack_paths_grades, Mapping)
            else {}
        )
        metric_scores = metric_scores if isinstance(metric_scores, Mapping) else {}

        details_map = {
            "domains": attack_paths_domain_metrics,
            "rubric_scores": metric_scores,
        }
        payload = (
            details_map
            if attack_paths_domain_metrics or metric_scores
            else {"note": "No AD Attack Paths metrics provided."}
        )
        details = json.dumps(_attach_risk(payload), indent=2, default=str)
    elif normalized_key == "password":
        # With hash cracking out of scope the prompt carries no cracking
        # result: none is a finding of this assessment.
        cracking_in_scope = password_cracking_in_scope(project)
        workbook = scope_password_workbook(workbook, cracking_in_scope)
        withheld_fields = () if cracking_in_scope else CRACKING_POLICY_KEYS + CRACKING_AREA_KEYS
        password_data = workbook.get("password") if isinstance(workbook, Mapping) else {}
        policies = password_data.get("policies") if isinstance(password_data, Mapping) else []
        normalized_policies: list[dict[str, Any]] = []
        if isinstance(policies, list):
            for policy in policies:
                if not isinstance(policy, Mapping):
                    continue
                labeled_policy: dict[str, Any] = {}
                used_fields: set[str] = set()
                for field, label in (
                    ("domain", "Domain"),
                    ("name", "Policy Name"),
                    ("policy_name", "Policy Name"),
                    ("description", "Description"),
                    ("passwords_cracked", "Passwords Cracked"),
                    ("admin_cracked", "Admin Passwords Cracked"),
                    ("enabled_accounts", "Enabled Accounts"),
                ):
                    if field in withheld_fields:
                        continue
                    value = policy.get(field)
                    if value not in (None, ""):
                        labeled_policy[label] = value
                        used_fields.add(field)
                policy_controls = {
                    key: value
                    for key, value in policy.items()
                    if key not in used_fields and key not in withheld_fields and value not in (None, "")
                }
                if policy_controls:
                    labeled_policy["Policy Controls"] = policy_controls
                if labeled_policy:
                    normalized_policies.append(labeled_policy)

        password_responses = (
            project.data_responses.get("password")
            if isinstance(project.data_responses, Mapping)
            else {}
        )
        password_responses = scope_password_summary(password_responses, cracking_in_scope)
        password_entries = (
            password_responses.get("entries") if isinstance(password_responses, Mapping) else []
        )
        if isinstance(password_entries, list):
            password_entries = [entry for entry in password_entries if isinstance(entry, Mapping)]
        else:
            password_entries = []

        summary_fields = {}
        if isinstance(password_responses, Mapping):
            for key in (
                "total_cracked",
                "bad_pass_count",
                "admin_cracked_string",
                "cracked_count_str",
                "admin_cracked_doms",
            ):
                value = password_responses.get(key)
                if value not in (None, ""):
                    summary_fields[key] = value

        details_map = {
            "password_policies": normalized_policies,
            "password_entries": password_entries,
            "summary": summary_fields,
        }
        payload = details_map if normalized_policies or password_entries or summary_fields else {"note": "No password policy or cracking data provided."}
        details = json.dumps(_attach_risk(payload), indent=2, default=str)
    else:
        details = json.dumps(
            _attach_risk(_option_ai_review_payload(normalized_key, workbook) or {}),
            indent=2,
            default=str,
        )

    instruction = render_prompt_text(prompt_text.get("instruction"), risk_value)
    footer = render_prompt_footer(prompt_text.get("footer"), risk_value)

    prompt = f"{instruction}\n\n{details}"
    if footer:
        prompt += f"\n\n{footer}"
    return prompt

AD_CSV_HEADER_MAP: dict[str, dict[str, str]] = {
    "domain_admins": {"account": "Account", "password last set": "Password Last Set"},
    "ent_admins": {"account": "Account", "password last set": "Password Last Set"},
    "exp_passwords": {"account": "Account", "password last set": "Password Last Set"},
    "passwords_never_exp": {"account": "Account", "password last set": "Password Last Set"},
    "inactive_accounts": {
        "account": "Account",
        "last login": "Last Login",
        "creation date": "Creation Date",
        "days past": "Days Past",
    },
    "generic_accounts": {
        "account": "Account",
        "creation date": "Creation Date",
    },
    "old_passwords": {
        "account": "Account",
        "password last set date": "Password Last Set Date",
        "days past due": "Days Past Due",
    },
    "generic_logins": {"computer": "Computer", "username": "Username"},
}

ATTACK_PATHS_CSV_HEADER_MAP: dict[str, dict[str, str]] = {
    "kerberoastable": {
        "account": "Account",
        "spn": "SPN",
        "passwordlastset": "Password Last Set",
        "lastlogondate": "Last Logon Date",
        "dayssincepwdset": "Days Since Pwd Set",
        "privileged": "Privileged",
    },
    "asrep_roastable": {
        "account": "Account",
        "passwordlastset": "Password Last Set",
        "lastlogondate": "Last Logon Date",
        "dayssincepwdset": "Days Since Pwd Set",
        "privileged": "Privileged",
    },
    "unconstrained_delegation": {
        "account": "Account",
        "type": "Type",
        "os": "OS",
    },
    "constrained_delegation": {
        "account": "Account",
        "type": "Type",
        "delegatesto": "DelegatesTo",
        "protocoltransition": "ProtocolTransition",
    },
    "rbcd": {
        "target": "Target",
        "type": "Type",
        "allowedprincipal": "AllowedPrincipal",
    },
    "shadow_credentials": {
        "account": "Account",
        "type": "Type",
        "keycount": "KeyCount",
        "lastchanged": "LastChanged",
    },
    "privileged_not_protected": {
        "account": "Account",
        "role (da/ea/both)": "Role",
    },
    "laps_coverage": {
        "computer": "Computer",
        "legacylaps": "LegacyLAPS",
        "windowslaps": "WindowsLAPS",
        "expiration": "Expiration",
    },
    "gpp_passwords": {
        "policyguid": "PolicyGUID",
        "xmlfile": "XMLFile",
        "username": "UserName",
        "cpassword": "CPassword",
        "decryptedpassword": "DecryptedPassword",
    },
    "ldap_bind_test": {
        "dc": "DC",
        "anonymousbind": "AnonymousBind",
        "unsignedbind": "UnsignedBind",
    },
    "adcs_vulnerable_templates": {
        "template": "Template",
        "escfindings": "ESCFindings",
        "enrollmentprincipals": "EnrollmentPrincipals",
        "ca": "CA",
        "publishedto": "PublishedTo",
        "ekus": "EKUs",
    },
    "adcs_ca_config": {
        "ca name": "CA",
        "ca host": "CA Host",
        "findings": "Findings",
        "detail": "Detail",
    },
}


def _is_empty_response(value: Any) -> bool:
    if value in (None, "", (), []):
        return True
    if isinstance(value, dict):
        return not value
    return False


def _coerce_selection_set(selection: Any) -> Set[str]:
    if isinstance(selection, str):
        return {selection}
    if isinstance(selection, (list, tuple, set)):
        return {str(value) for value in selection if value}
    return set()


def _is_question_visible(
    question_definition: Mapping[str, Any], flattened_responses: Mapping[str, Any]
) -> bool:
    key = question_definition.get("key")

    if key == "wireless_segmentation_ssids":
        return bool(flattened_responses.get("wireless_segmentation_tested"))

    if key == "wireless_psk_masterpass_ssids":
        return flattened_responses.get("wireless_psk_masterpass") == "yes"

    if key == "assessment_scope_cloud_on_prem":
        scope_selection = _coerce_selection_set(flattened_responses.get("assessment_scope"))
        return "cloud" in scope_selection

    if key == "hashes_obtained":
        scope_selection = _coerce_selection_set(flattened_responses.get("assessment_scope"))
        return bool(scope_selection.intersection({"cloud", "internal"}))

    if key == "general_scope_changed":
        return flattened_responses.get("general_first_ca") == "no"

    return True


def _count_pending_question_sections(
    question_definitions: List[Dict[str, Any]],
    grouped_responses: Mapping[str, Any],
) -> int:
    """Return the number of sections that have unanswered questions."""

    if not question_definitions:
        return 0

    flattened_responses = _flatten_grouped_initial(
        ensure_data_responses_defaults(grouped_responses), question_definitions
    )
    pending_sections: Set[str] = set()

    for definition in question_definitions:
        key = definition.get("key")
        section = definition.get("section")
        if not key or not section:
            continue

        if not _is_question_visible(definition, flattened_responses):
            continue

        value = flattened_responses.get(key)
        if _is_empty_response(value):
            pending_sections.add(section)

    return len(pending_sections)


def _log_memory_checkpoint(label: str) -> None:
    """Log current and peak resident memory for this worker process.

    Temporary diagnostic instrumentation for tracking down which step in
    project-page rendering causes a worker's memory to balloon (some
    projects have driven a single worker to 1-3GB+ RSS, exhausting a
    memory-constrained host). ru_maxrss is the process's peak RSS so far
    (monotonic, in KB on Linux) -- useful for spotting which checkpoint a
    jump happens at. VmRSS from /proc/self/status is the CURRENT RSS,
    useful for seeing whether memory is freed again afterward or stays
    elevated. Remove this once the culprit is identified and fixed.
    """
    peak_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    current_kb = None
    try:
        with open("/proc/self/status") as fh:
            for line in fh:
                if line.startswith("VmRSS:"):
                    current_kb = int(line.split()[1])
                    break
    except OSError:
        pass
    logger.warning(
        "MEMORY CHECKPOINT [%s]: current_rss=%sMB peak_rss=%sMB",
        label,
        f"{current_kb / 1024:.1f}" if current_kb is not None else "?",
        f"{peak_kb / 1024:.1f}",
    )


# The ACL, identity and virtualization and backup files added with the
# Profile, Depth and Size model: eight more metrics and one context file
# (rolodex/ad_attack_paths_scoring.py holds their columns and scorers).
ATTACK_PATHS_CSV_HEADER_MAP.update(ATTACK_PATHS_NEW_CSV_HEADER_MAP)

# AD Attack Paths keeps the raw uploaded CSV rows per domain/metric in
# data_artifacts["ad_attack_paths"][domain][metric] as an audit trail (the
# scores/counts client JS actually needs live in the much smaller
# workbook_data instead -- confirmed via pg_column_size: 4KB vs 13.8MB for a
# data-heavy project). Client JS only ever reads the sibling
# f"{metric}_file_name" string (project_detail.html's getMetricFileName),
# never these arrays directly -- see ATTACK_PATHS_CSV_HEADER_MAP for the
# canonical metric list.
_AD_ATTACK_PATHS_RAW_ROW_KEYS = frozenset(ATTACK_PATHS_CSV_HEADER_MAP.keys())

# _build_nexpose_metrics_payload / _build_firewall_metrics_payload /
# _build_web_metrics_payload (data_parsers.py) all build far more than a
# "summary" despite their docstrings: each embeds the *entire* finding set
# redundantly multiple times over (e.g. nexpose's all_issues + high/med/low
# split; firewall additionally splits by rule/config/complexity/vuln type
# too), every entry carrying full free-text fields (details/evidence/
# remediation). Confirmed via pg_column_size on a real project:
# internal_nexpose_metrics alone was 96.5MB (larger than the *_findings key
# holding the same underlying data just once, at 52MB) -- and confirmed via
# grep across project_detail.html and supplemental_export.py that nothing,
# client-side or server-side, ever reads anything from these payloads beyond
# "summary" (used by _build_processed_cards) and "xlsx_base64" (the download
# views). Keep only those two for the rendered page; everything else here is
# transient, only ever needed once, at upload time, to build the workbook
# bytes that already got captured into xlsx_base64.
_METRICS_KEYS_SUMMARY_ONLY = frozenset(NEXPOSE_METRICS_LABELS.keys()) | {
    "firewall_metrics",
    "web_metrics",
}


PROJECT_BUSY_MESSAGE = (
    "Another change to this project's data is still being saved. Nothing was changed; try again in a moment."
)


def _lock_project_data(project) -> bool:
    """Lock ``project``'s data for this request and reload it as stored now.

    Returns ``False`` when another request holds the lock for too long. See
    :meth:`Project.lock_for_data_update` for why every change to the
    project's uploaded data or workbook values starts here.
    """

    try:
        project.lock_for_data_update()
    except ProjectBusyError:
        return False
    return True


LOCK_OK = "ok"
LOCK_BUSY = "busy"
LOCK_DENIED = "denied"


def _current_user(user):
    """Return the account behind a request as it is stored now, or ``None`` when it may not act.

    The user object on a request was loaded when the request began. Its
    role and whether it is active are read again here, so a check made
    after waiting does not rest on what was true before the wait.
    """

    if user is None or not getattr(user, "is_authenticated", False) or getattr(user, "pk", None) is None:
        return None
    return get_user_model()._default_manager.filter(pk=user.pk, is_active=True).first()


def _lock_project_for_user(project, user, *, privileged: bool = False) -> str:
    """Lock ``project``'s data for a request and check again that ``user`` may change it.

    A view checks access before it gets here, but the lock may then be
    waited for, and an assignment or invitation can be withdrawn during
    that wait. Access is therefore decided again once the lock is held,
    from what is stored at that moment: the account (its role, and that it
    is still active) and its assignments and invitations. Every web request
    that changes a project's data starts here; only the background rebuild,
    which acts for nobody, takes the lock directly.

    Returns ``LOCK_OK``, ``LOCK_BUSY`` (another request held the lock too
    long; nothing was read or changed) or ``LOCK_DENIED``. With
    ``privileged`` the user must hold a manager or administrator role, as
    the project form requires; otherwise they must be able to edit the
    project. A project deleted during the wait is a 404.
    """

    try:
        if not _lock_project_data(project):
            return LOCK_BUSY
    except Project.DoesNotExist as exc:
        raise Http404("The project no longer exists.") from exc
    current = _current_user(user)
    if current is None:
        return LOCK_DENIED
    allowed = verify_user_is_privileged(current) if privileged else project.user_can_edit(current)
    return LOCK_OK if allowed else LOCK_DENIED



# The keys of a workbook save that set or keep a score or a report card grade.
_SCORE_OR_GRADE_KEYS = (
    "scores",
    "scores_shown",
    "grades",
    "grades_edited",
    "score_overrides",
    "score_override_notes",
    "score_resets",
    "score_confirmations",
)


#: Uploads refused, before their file is read, when no domain is given. Each handler says so first.
_UPLOADS_NEEDING_A_DOMAIN = frozenset({"ad_csv", "ad_admin_users", "ad_log", "attack_paths_csv", "endpoint_csv"})
DOMAIN_REQUIRED_MESSAGE = "A domain name is required for this upload."


def _upload_refused_before_refresh(request, project=None):
    """The refusal an upload of one file meets before its handler reads anything, or ``None``.

    Decided before the projections are worked out again, so such a request
    does no work at all. Its handler would answer the same.
    """

    if len(request.FILES) != 1:
        return None
    (field,) = request.FILES.keys()
    if field in _UPLOADS_NEEDING_A_DOMAIN and not (request.POST.get("domain") or "").strip():
        return JsonResponse({"error": DOMAIN_REQUIRED_MESSAGE}, status=400)
    if (
        field == "wireless_xlsx"
        and getattr(project, "is_ca_model", False)
        and not (request.POST.get("facility") or "").strip()
    ):
        return JsonResponse({"error": WIRELESS_FACILITY_REQUIRED_MESSAGE}, status=400)
    return None


FACILITY_UNKNOWN_MESSAGE = (
    "No facility of that name is listed. Add the facility on the Wireless card first, then upload its file."
)
OPTION_FILE_CHANGED_MESSAGE = "That file has changed since the page was loaded. Reload the page and try again."


def _facility_area(project) -> Dict[str, Any]:
    workbook = project.workbook_data if isinstance(project.workbook_data, dict) else {}
    area = workbook.get("wireless")
    return area if isinstance(area, dict) else {}


def _listed_facility(project, named) -> Optional[str]:
    """The facility of the Wireless card's list that ``named`` names, as its files are stored, or ``None``."""

    from ghostwriter.rolodex.scoring.facilities import resolve_facility

    return resolve_facility(_facility_area(project), named)


def _held_facility(artifacts, spec, named) -> str:
    """The key a facility's file is held under, matched without regard to case; ``named`` cleaned if none is."""

    from ghostwriter.rolodex.option_uploads import stored_upload
    from ghostwriter.rolodex.scoring.facilities import facility_key

    held = stored_upload(artifacts, spec)
    wanted = facility_key(named)
    if isinstance(held, Mapping):
        for key in held:
            if str(key).casefold() == wanted:
                return str(key)
    return clean_scope(named)


def _held_legacy_facility(project, artifacts, spec) -> Optional[str]:
    """Where a file from before files were kept per facility was moved to, when a file is held there."""

    from ghostwriter.rolodex.option_uploads import stored_upload
    from ghostwriter.rolodex.scoring.facilities import legacy_scope

    held = stored_upload(artifacts, spec)
    where = _held_facility(artifacts, spec, legacy_scope(_facility_area(project)))
    return where if isinstance(held, Mapping) and where in held else None


def _settle_facility_files(project, artifacts, option_id, spec, facility) -> Optional[str]:
    """Ready a facility-scoped file's storage for a change, and return where a file from before now lies.

    A file stored before files were kept per facility is moved under the
    only facility, or under "not stated". With ``facility``, a file held for
    the same facility under another spelling of its name is dropped, so the
    new file replaces it rather than standing beside it.
    """

    from ghostwriter.rolodex.scoring.facilities import adopt_unscoped, legacy_scope

    where = legacy_scope(_facility_area(project))
    adopted = where if adopt_unscoped(artifacts, option_id, spec, where) else None
    if facility is not None:
        held = _held_facility(artifacts, spec, facility)
        if held != facility:
            remove_upload(artifacts, option_id, spec, scope=held)
    return adopted


WIRELESS_SURVEY_SHEETS = frozenset({"Client", "Rogue", "Open", "PSKs", "Hidden", "802.1x"})
# Where the survey workbooks of a project with a scope are held (scoring/wireless_extra.py).
WIRELESS_SURVEY_KEY = "wireless_survey"
WIRELESS_SURVEY_FILES_KEY = "wireless_data_files"
WIRELESS_COUNTS_KEPT_FOR_SURVEYS = (
    "open_count_typed",
    "psk_count_typed",
    "hidden_count_typed",
    "rogue_count_typed",
    "facility_counts_source",
)
WIRELESS_FACILITY_REQUIRED_MESSAGE = "Choose the facility this survey workbook is for."
WIRELESS_FACILITY_UNKNOWN_MESSAGE = (
    "No facility of that name is listed. Add the facility on the Wireless card first, then upload its "
    "survey workbook."
)


def _read_wireless_survey(upload) -> Tuple[Optional[Dict[str, int]], Optional[str]]:
    """The four counts of a survey workbook, or why it cannot be taken.

    A count is the rows with data on its sheet (Open, PSKs, Hidden, Rogue),
    one per access point. The workbook must hold every sheet
    process-wireless writes. Leaves the upload at its start.
    """

    if not (upload.name or "").strip().lower().endswith(".xlsx"):
        return None, "Wireless data file must be an .xlsx file."
    try:
        workbook = load_workbook(io.BytesIO(upload.read()), read_only=True)
    except (InvalidFileException, zipfile.BadZipFile, KeyError, ValueError, OSError):
        return None, "Wireless data file could not be read as an .xlsx workbook."
    try:
        missing_sheets = WIRELESS_SURVEY_SHEETS.difference(workbook.sheetnames)
        if missing_sheets:
            return None, (
                f"Wireless data file is missing required worksheets: {', '.join(sorted(missing_sheets))}."
            )

        def _row_has_data(row: tuple) -> bool:
            return any(cell.strip() if isinstance(cell, str) else cell is not None for cell in row)

        def _count_data_rows(sheet_name: str) -> int:
            return sum(1 for row in workbook[sheet_name].iter_rows(min_row=2, values_only=True) if _row_has_data(row))

        return {
            "open_count": _count_data_rows("Open"),
            "psk_count": _count_data_rows("PSKs"),
            "hidden_count": _count_data_rows("Hidden"),
            "rogue_count": _count_data_rows("Rogue"),
        }, None
    finally:
        workbook.close()
        upload.seek(0)


def _decides_scores_or_grades(request) -> bool:
    """Whether a workbook save sets or keeps a score or a report card grade. Uploads do not."""

    if request.FILES:
        return False
    try:
        payload = json.loads(request.body.decode("utf-8")) if request.body else {}
    except (UnicodeDecodeError, json.JSONDecodeError):
        # Refused as invalid further on.
        return False
    return isinstance(payload, dict) and any(payload.get(key) for key in _SCORE_OR_GRADE_KEYS)


def _workbook_answer(project, answer: Dict[str, Any], projections) -> Dict[str, Any]:
    """Return ``answer`` with its workbook data and artifacts as the project page shows them.

    The read contract of the project page (``ProjectDetailView.get_context_data``),
    for every answer the page draws its workbook state from: where the
    benchmark counts or the attack-path values are not current
    (``projections``), copies without them, carrying the marks that say so.
    ``attack_paths_current`` says which the answer is, so the page does not
    take a missing mark for values worked out again. The cards' areas are
    as the page draws them (``option_cards.adapt_stored_workbook``). Nothing
    stored is changed.
    """

    answer = dict(answer)
    workbook, artifacts = answer.get("workbook_data"), answer.get("data_artifacts")
    if not projections.benchmark:
        workbook, artifacts = benchmark_results.withheld_projection(project, workbook, artifacts)
    if not projections.attack_paths and isinstance(workbook, Mapping):
        workbook = benchmark_results.withheld_attack_paths(project, workbook, {}, {})[0]
    # The cards' areas as the page draws them (review CW-CC-04-R1, CW-CC-06-R1): in the cards'
    # present shape, each facility row with its identity, and the values a read works out again.
    answer["workbook_data"] = adapt_stored_workbook(project, workbook)
    if "data_artifacts" in answer:
        answer["data_artifacts"] = artifacts
    answer["attack_paths_current"] = bool(projections.attack_paths)
    return answer


def _answer_by_read_contract(project, response):
    """Return a workbook update's answer held to the project page's read contract (:func:`_workbook_answer`).

    Every successful answer that carries the workbook state replaces what the
    page holds, whichever handler made it: an upload that changes one area
    answers with the whole workbook. Whether the projections are current is
    read from ``project`` as the handler left it, which is as it is stored.
    """

    if not isinstance(response, JsonResponse) or not 200 <= response.status_code < 300:
        return response
    try:
        answer = json.loads(response.content)
    except ValueError:
        return response
    if not isinstance(answer, dict) or not isinstance(answer.get("workbook_data"), Mapping):
        return response
    projections = benchmark_results.projection_status(project)
    return JsonResponse(_workbook_answer(project, answer, projections), status=response.status_code)


_ATTACK_PATHS_UPLOAD_SPECS: Dict[str, UploadSpec] = {}


def _attack_paths_upload_spec(metric: str) -> UploadSpec:
    """Describe one of the newer Active Directory Attack Paths files as an option upload."""

    spec = _ATTACK_PATHS_UPLOAD_SPECS.get(metric)
    if spec is None:
        spec = UploadSpec(
            key=metric,
            label=metric,
            artifact_key="ad_attack_paths",
            required_headers=tuple(ATTACK_PATHS_NEW_CSV_HEADER_MAP[metric].values()),
            cell_rules=ATTACK_PATHS_NEW_CELL_RULES.get(metric, {}),
            free_text_headers=ATTACK_PATHS_NEW_FREE_TEXT_HEADERS.get(metric, ()),
        )
        _ATTACK_PATHS_UPLOAD_SPECS[metric] = spec
    return spec


def _save_processed_cards(project, required_file_lookup, processed_cards, user=None):
    """Store what building the processed-data cards added to the project's artifacts.

    Building the cards can fill in artifacts that were missing. This runs
    while a page is being drawn, from a copy of the project read earlier, so
    saving that copy could undo an upload made since. The project's data is
    locked and reloaded instead, and the cards are built again from what is
    stored now. When the lock is not free the page is drawn from the copy it
    has and nothing is saved; the next page load tries again. The same
    goes for a user whose access was withdrawn while the lock was waited for.
    """

    if _lock_project_for_user(project, user) != LOCK_OK:
        return processed_cards
    artifacts = normalize_nexpose_artifacts_map(project.data_artifacts or {})
    project.data_artifacts = artifacts
    processed_cards, artifacts_updated = _build_processed_cards(project, artifacts, required_file_lookup)
    if artifacts_updated:
        project.save(update_fields=["data_artifacts"])
    return processed_cards


def _strip_large_unused_artifacts(
    value: Any,
    *,
    depth: int = 0,
    top_level_key: Optional[str] = None,
    strip_xlsx_base64: bool = True,
) -> Any:
    """Deep-copy ``value``, omitting keys never read by the page's client-side JS.

    Drops 'xlsx_base64' at any nesting depth, when ``strip_xlsx_base64`` is
    true (compact per-artifact blobs, only needed by the dedicated download
    views, which re-read them from the database -- pass ``False`` for a
    single upload's JSON response, where a handful of these blobs is not the
    payload-size problem and some callers/tests expect the just-uploaded
    artifact's blob to be present); at the top level only, any key ending in '_findings' (raw
    per-finding lists -- one entry per host/port/vulnerability triple, each
    with several free-text fields -- that scale with finding count and are
    never read by client-side JS; only their already-summarized
    *_metrics/*_vulnerabilities siblings are); the top-level '_file_parse_cache'
    key entirely (build_project_artifacts' cache of raw per-file parse
    results, used only by the *next* rebuild_data_artifacts call to skip
    re-parsing unchanged files -- never needed by anything else, and holds
    the same kind of large raw finding data as the '_findings' keys above);
    at the top level, every key in _METRICS_KEYS_SUMMARY_ONLY is reduced to
    just its 'summary' field (see that constant for why); and, specifically
    inside each domain entry of the top-level 'ad_attack_paths' key, the raw
    CSV row arrays for each AAP metric (see _AD_ATTACK_PATHS_RAW_ROW_KEYS
    above).

    Embedding any of this in the rendered page is pure waste: it inflates
    ``json_script`` serialization and page size for no benefit, and for a
    project with a large/messy upload, can hold the GIL long enough during a
    single request that uvicorn's multiprocess worker-healthcheck supervisor
    (see ``compose/production/django/start``) mistakes a merely-slow worker
    for a hung one and kills it mid-response.
    """
    if isinstance(value, dict):
        result = {}
        for key, inner in value.items():
            if strip_xlsx_base64 and key == "xlsx_base64":
                continue
            if depth == 0 and key == "_file_parse_cache":
                continue
            if depth == 0 and isinstance(key, str) and key.endswith("_findings"):
                continue
            # Rows uploaded through an option card. The page reads what was
            # uploaded from the top-level 'option_upload_files' key and the
            # values worked out from the rows from workbook_data, never the
            # rows themselves (which for file shares hold full file paths).
            if depth == 0 and key in option_registry.upload_artifact_keys():
                continue
            if depth == 0 and key in _METRICS_KEYS_SUMMARY_ONLY and isinstance(inner, dict):
                result[key] = {
                    "summary": _strip_large_unused_artifacts(
                        inner.get("summary"),
                        depth=depth + 2,
                        top_level_key=key,
                        strip_xlsx_base64=strip_xlsx_base64,
                    )
                }
                continue
            if (
                depth == 2
                and top_level_key == "ad_attack_paths"
                and key in _AD_ATTACK_PATHS_RAW_ROW_KEYS
            ):
                continue
            next_top_level_key = key if depth == 0 else top_level_key
            result[key] = _strip_large_unused_artifacts(
                inner,
                depth=depth + 1,
                top_level_key=next_top_level_key,
                strip_xlsx_base64=strip_xlsx_base64,
            )
        return result
    if isinstance(value, list):
        return [
            _strip_large_unused_artifacts(
                item, depth=depth + 1, top_level_key=top_level_key, strip_xlsx_base64=strip_xlsx_base64
            )
            for item in value
        ]
    return value


# What a processed scanner card says in place of its download when the workbook
# cannot be delivered (scanner_workbook_problem): the same words the download
# gives, so the way to make it again is on the card (review CW-SC-01, round 4).
_SCANNER_CARD_NOTES = {
    SCANNER_WORKBOOK_STALE: STALE_SCANNER_WORKBOOK_MESSAGE,
    SCANNER_WORKBOOK_PENDING: PENDING_SCANNER_WORKBOOK_MESSAGE,
    SCANNER_WORKBOOK_MISSING: MISSING_SCANNER_WORKBOOK_MESSAGE,
}


def _scanner_card_workbook(project: Project, payload: Mapping[str, Any], label: str) -> Dict[str, Any]:
    """Say whether a processed scanner card offers its workbook, and if not why and what to do.

    Nothing is made or parsed here: one query and a storage check at most.
    """

    problem = scanner_workbook_problem(project, payload)
    has_file = problem is None and bool(payload.get("xlsx") or payload.get("xlsx_base64"))
    note = _SCANNER_CARD_NOTES[problem].format(label=label) if problem in _SCANNER_CARD_NOTES else None
    return {"has_file": has_file, "workbook_problem": problem, "workbook_note": note}


def _build_processed_cards(
    project: Project,
    artifacts: Mapping[str, Any],
    required_file_lookup: Mapping[str, Any],
):
    """Generate processed data cards for a project and flag if artifacts were updated."""

    processed_cards: list[dict[str, Any]] = []
    artifacts_updated = False

    for metrics_key, label in NEXPOSE_METRICS_LABELS.items():
        payload = artifacts.get(metrics_key)
        if not isinstance(payload, dict):
            continue
        summary = payload.get("summary") if isinstance(payload.get("summary"), dict) else {}
        upload_meta = NEXPOSE_UPLOAD_REQUIREMENTS.get(metrics_key)
        upload_file = (
            required_file_lookup.get(upload_meta["slug"], None)
            if upload_meta and upload_meta.get("slug")
            else None
        )
        upload_file_url = None
        if upload_file and upload_file.file:
            try:
                upload_file_url = upload_file.file.url
            except ValueError:
                upload_file_url = None
        processed_cards.append(
            {
                "label": label,
                "metrics_key": metrics_key,
                "summary": summary,
                **_scanner_card_workbook(project, payload, "Nexpose"),
                "type": "nexpose",
                "upload": upload_meta,
                "upload_filename": upload_file.filename if upload_file else None,
                "upload_file": upload_file,
                "upload_file_url": upload_file_url,
            }
        )

    web_metrics = artifacts.get("web_metrics")
    if isinstance(web_metrics, dict):
        summary = (
            web_metrics.get("summary") if isinstance(web_metrics.get("summary"), dict) else {}
        )
        processed_cards.append(
            {
                "label": "Web Findings",
                "metrics_key": "web_metrics",
                "summary": summary,
                **_scanner_card_workbook(project, web_metrics, "web application"),
                "type": "web",
            }
        )

    firewall_metrics = artifacts.get("firewall_metrics")
    if isinstance(firewall_metrics, dict):
        summary = _coerce_firewall_summary(
            firewall_metrics.get("summary")
            if isinstance(firewall_metrics.get("summary"), dict)
            else {}
        )
        processed_cards.append(
            {
                "label": "Firewall Findings",
                "metrics_key": "firewall_metrics",
                "summary": summary,
                "devices": firewall_metrics.get("devices", []),
                **_scanner_card_workbook(project, firewall_metrics, "firewall"),
                "type": "firewall",
            }
        )

    password_artifacts = artifacts.get("password") if isinstance(artifacts, dict) else None
    if isinstance(password_artifacts, dict):
        domains_payload = (
            password_artifacts.get("domains")
            if isinstance(password_artifacts.get("domains"), dict)
            else {}
        )
        metrics_map = (
            password_artifacts.get("metrics")
            if isinstance(password_artifacts.get("metrics"), dict)
            else {}
        )
        domain_entries: list[dict[str, Any]] = []
        for domain_key, domain_payload in domains_payload.items():
            if not isinstance(domain_payload, dict):
                continue
            domain_name = (
                (domain_payload.get("domain") or domain_key or "NoDomain").strip()
                or "NoDomain"
            )
            normalized_key = str(domain_key or domain_name).strip().lower() or "nodomain"
            metrics = metrics_map.get(normalized_key) if isinstance(metrics_map, dict) else None
            if not isinstance(metrics, dict):
                metrics = {
                    "domain_name": domain_name,
                    "passwords_cracked": len(domain_payload.get("cracked", []) or []),
                    "admin_count": len(domain_payload.get("admin", []) or []),
                    "lanman_stored": "Yes" if domain_payload.get("lanman") else "No",
                    "enabled_accounts": len(domain_payload.get("enabled", []) or []),
                }
                metrics_map = dict(metrics_map)
                metrics_map[normalized_key] = metrics
                password_artifacts["metrics"] = metrics_map
                artifacts["password"] = password_artifacts
                artifacts_updated = True

            admin_count = metrics.get("admin_count") or 0
            domain_entries.append(
                {
                    "domain": domain_name,
                    "metrics": {
                        "passwords_cracked": metrics.get("passwords_cracked", 0),
                        "admin_confirm": "Yes" if admin_count > 0 else "No",
                        "admin_count": admin_count if admin_count > 0 else None,
                        "lanman_stored": metrics.get("lanman_stored", "No"),
                        "enabled_accounts": metrics.get("enabled_accounts", 0),
                    },
                }
            )

        if domain_entries:
            domain_entries = sorted(domain_entries, key=lambda entry: entry.get("domain", "").lower())

        processed_cards.append(
            {
                "label": "Password",
                "domains": domain_entries,
                "has_file": bool(password_artifacts.get("xlsx_base64")),
                "file_name": password_artifacts.get("file_name"),
                "type": "password",
            }
        )

    # One card for every domain an endpoint workbook is owed for, from the same list and the
    # same status as the report checklist, the download and the client's bundle (review
    # CW-EP-01, round 4). A domain whose workbook is not cached offers the download all the
    # same: the download builds it from the stored computers, an empty list included. Nothing
    # is built or stored here, and no workbook is made to decide what the card says.
    endpoint_artifacts = artifacts.get("endpoint")
    for domain_key, domain_label, cached in endpoint_workbook_domains(endpoint_artifacts):
        status, _content, _record = endpoint_workbook_status(endpoint_artifacts, domain_key, cached)
        # Each count on its own: one the cache does not hold is worked out from the kept
        # computers, or said to be not available, never shown as 0 (review CW-EP-01, round 5).
        summary = endpoint_card_summary(endpoint_artifacts, domain_key, domain_label, cached)
        note = None
        if status == "stored":
            note = ENDPOINT_STORED_ONLY_MESSAGE
        elif status == "unavailable":
            note = ENDPOINT_UNAVAILABLE_MESSAGE
        processed_cards.append(
            {
                "label": f"Endpoint Data - {domain_label}",
                "metrics_key": domain_key,
                "summary": summary,
                "summary_unavailable": summary["unavailable"],
                "has_file": status in ("current", "rebuildable"),
                "workbook_problem": None if note is None else status,
                "workbook_note": note,
                "type": "endpoint",
                "domain": domain_label,
            }
        )

    return processed_cards, artifacts_updated


def _build_grouped_data_responses(
    responses: Dict[str, Any],
    question_definitions: List[Dict[str, Any]],
    existing_grouped: Optional[Dict[str, Any]] = None,
    workbook_data: Optional[Dict[str, Any]] = None,
    wifi_assessed: Optional[bool] = None,
) -> Dict[str, Any]:
    normalized = dict(responses or {})
    wireless_values = normalized.pop("wireless", None)
    scope_count = normalized.pop("scope_count", None)
    scope_string = normalized.pop("scope_string", None)

    definition_map = {definition["key"]: definition for definition in question_definitions}
    grouped: Dict[str, Any] = copy.deepcopy(existing_grouped or {})

    for key, value in normalized.items():
        definition = definition_map.get(key)
        if not definition:
            if not _is_empty_response(value):
                grouped[key] = value
            continue

        section_key = definition.get("section_key") or key
        subheading = definition.get("subheading")
        if _is_empty_response(value):
            section = grouped.get(section_key)
            if isinstance(section, dict):
                if subheading:
                    entry_slug = definition.get("entry_slug") or key
                    field_key = definition.get("entry_field_key") or key
                    identifier_field = SECTION_ENTRY_FIELD_MAP.get(section_key, "name")
                    entries = section.get("entries")
                    if isinstance(entries, list):
                        to_remove = None
                        for item in entries:
                            if not isinstance(item, dict):
                                continue
                            slug_value = item.get("slug") or item.get("_slug")
                            if slug_value == entry_slug or item.get(identifier_field) == subheading:
                                item.pop(field_key, None)
                                significant_keys = {
                                    key_name
                                    for key_name in item.keys()
                                    if key_name not in {identifier_field, "_slug", "slug"}
                                }
                                if not significant_keys:
                                    to_remove = item
                                break
                        if to_remove is not None:
                            entries.remove(to_remove)
                            if not entries:
                                section.pop("entries", None)
                else:
                    storage_key = definition.get("storage_key") or key
                    if section_key == "overall_risk" and storage_key == "overall_risk_major_issues":
                        storage_key = "major_issues"
                    section.pop(storage_key, None)
                    if not section:
                        grouped.pop(section_key, None)
            continue

        if subheading:
            section = grouped.setdefault(section_key, {})
            entries = section.setdefault("entries", [])
            entry_slug = definition.get("entry_slug") or key
            field_key = definition.get("entry_field_key") or key
            identifier_field = SECTION_ENTRY_FIELD_MAP.get(section_key, "name")
            identifier_value = subheading

            existing = None
            for item in entries:
                if not isinstance(item, dict):
                    continue
                slug_value = item.get("slug") or item.get("_slug")
                if slug_value == entry_slug or item.get(identifier_field) == identifier_value:
                    existing = item
                    break
            if existing is None:
                existing = {"slug": entry_slug}
                existing[identifier_field] = identifier_value
                entries.append(existing)
            existing[field_key] = value
        else:
            section = grouped.setdefault(section_key, {})
            storage_key = definition.get("storage_key") or key
            if section_key == "overall_risk" and storage_key == "overall_risk_major_issues":
                storage_key = "major_issues"
            section[storage_key] = value

    if isinstance(wireless_values, dict) and wireless_values:
        grouped["wireless"] = wireless_values

    if scope_count is not None or scope_string is not None:
        general_section = grouped.setdefault("general", {})
        if scope_count is not None:
            general_section["scope_count"] = scope_count
        if scope_string is not None and not _is_empty_response(scope_string):
            general_section["scope_string"] = scope_string

    # Remove slug metadata before returning while preserving ability to rehydrate during form initialisation.
    for section_key, section_value in list(grouped.items()):
        if not isinstance(section_value, dict):
            continue
        entries = section_value.get("entries")
        if not isinstance(entries, list):
            continue
        cleaned_entries = []
        for item in entries:
            if not isinstance(item, dict):
                continue
            cleaned = dict(item)
            slug_value = cleaned.pop("slug", None)
            # Preserve slug metadata internally for form hydration
            if slug_value:
                cleaned["_slug"] = slug_value
            cleaned_entries.append(cleaned)
        if cleaned_entries:
            section_value["entries"] = cleaned_entries
        else:
            section_value.pop("entries", None)

    if isinstance(workbook_data, dict):
        endpoint_section = grouped.get("endpoint")
        if isinstance(endpoint_section, dict):
            _merge_endpoint_summary(endpoint_section, workbook_data, wifi_assessed)

    return grouped


def _get_pending_area_updates(project: Project) -> List[Tuple[str, str]]:
    """Return (area, subkey) pairs with Updates Needed that are not marked updated."""

    workbook = normalize_workbook_payload(getattr(project, "workbook_data", {}))
    area_updates = (
        workbook.get("area_updates") if isinstance(workbook.get("area_updates"), dict) else {}
    )
    scoping_state = normalize_project_scoping(getattr(project, "scoping", {}))

    pending: List[Tuple[str, str]] = []
    for area_key, scope in scoping_state.items():
        if not scope.get("selected"):
            continue
        subkeys = [key for key, enabled in scope.items() if key != "selected" and enabled]
        area_state = area_updates.get(area_key)
        if not isinstance(area_state, dict):
            continue
        for subkey in subkeys:
            update_state = area_state.get(subkey)
            if not isinstance(update_state, dict):
                continue
            if bool(update_state.get("needs_update")) and not bool(update_state.get("updated")):
                pending.append((area_key, subkey))

    return pending


def _format_area_update_label(area_key: str, subkey: str) -> str:
    area_config = PROJECT_SCOPING_CONFIGURATION.get(area_key, {})
    area_label = area_config.get("label") or area_key.replace("_", " ").title()
    option_map = area_config.get("options") or {}
    sub_label = option_map.get(subkey) if isinstance(option_map, dict) else None
    if not sub_label:
        sub_label = subkey.replace("_", " ").title()
    return f"{area_label} - {sub_label}"


def _coerce_firewall_summary(summary: Dict[str, Any]) -> Dict[str, Any]:
    """Ensure firewall summaries include legacy aliases and default counters."""

    if not isinstance(summary, dict):
        return {}

    hydrated = dict(summary)

    hydrated.setdefault("unique", hydrated.get("total", 0))
    hydrated.setdefault("unique_high", hydrated.get("total_high", 0))
    hydrated.setdefault("unique_med", hydrated.get("total_med", 0))
    hydrated.setdefault("unique_low", hydrated.get("total_low", 0))

    hydrated.setdefault("total", hydrated.get("unique", 0))
    hydrated.setdefault("total_high", hydrated.get("unique_high", 0))
    hydrated.setdefault("total_med", hydrated.get("unique_med", 0))
    hydrated.setdefault("total_low", hydrated.get("unique_low", 0))

    hydrated.setdefault("rule_count", 0)
    hydrated.setdefault("config_count", 0)
    hydrated.setdefault("complexity_count", 0)
    hydrated.setdefault("vuln_count", 0)

    hydrated.setdefault("majority_type", "Even")
    hydrated.setdefault("minority_type", "Even")
    hydrated.setdefault("majority_count", 0)
    hydrated.setdefault("minority_count", 0)

    return hydrated


def _merge_endpoint_summary(
    section: Dict[str, Any], workbook_data: Dict[str, Any], wifi_assessed: Optional[bool] = None
) -> None:
    """Write the endpoint answers' summary strings.

    ``wifi_assessed`` is whether open wireless history is a result of the
    project's assessment (:func:`project_wifi_assessed`). Callers that hold
    the project pass it; without it only the workbook's own mode is asked.
    """

    if wifi_assessed is None:
        wifi_assessed = endpoint_wifi_assessed(workbook_data)
    summary_keys = {
        "domains_str",
        "ood_count_str",
        "wifi_count_str",
        "ood_risk_string",
        "wifi_risk_string",
    }

    entries = section.get("entries")
    if not isinstance(entries, list) or not entries:
        for key in summary_keys:
            section.pop(key, None)
        return

    endpoint_data = workbook_data.get("endpoint", {})
    domain_records = endpoint_data.get("domains") if isinstance(endpoint_data, dict) else None
    domain_lookup: Dict[str, Dict[str, Any]] = {}

    if isinstance(domain_records, list):
        for record in domain_records:
            if not isinstance(record, dict):
                continue
            domain_value = record.get("domain") or record.get("name")
            domain_text = str(domain_value).strip() if domain_value else ""
            if domain_text:
                domain_lookup[domain_text] = record

    domains: List[str] = []
    ood_counts: List[str] = []
    wifi_counts: List[str] = []
    ood_risks: List[str] = []
    wifi_risks: List[str] = []
    cleaned_entries: List[Dict[str, Any]] = []

    def _format_count(value: Any) -> str:
        if value in (None, ""):
            return "0"
        return str(value)

    def _format_risk(value: Any) -> str:
        if value is None:
            return ""
        text = str(value).strip()
        return text.capitalize() if text else ""

    for raw_entry in entries:
        if not isinstance(raw_entry, dict):
            continue
        domain_value = raw_entry.get("domain") or raw_entry.get("name")
        domain_text = str(domain_value).strip() if domain_value else ""
        if not domain_text:
            continue
        entry = dict(raw_entry)
        entry["domain"] = domain_text
        cleaned_entries.append(entry)

        domains.append(domain_text)
        details = domain_lookup.get(domain_text, {})

        if isinstance(details, dict):
            systems_ood = details.get("systems_ood")
            open_wifi = details.get("open_wifi")
        else:
            systems_ood = None
            open_wifi = None

        ood_counts.append(_format_count(systems_ood))
        wifi_counts.append(_format_count(open_wifi))
        ood_risks.append(_format_risk(entry.get("av_gap")))
        wifi_risks.append(_format_risk(entry.get("open_wifi")))

    if not cleaned_entries:
        for key in summary_keys:
            section.pop(key, None)
        section.pop("entries", None)
        return

    section["entries"] = cleaned_entries
    section["domains_str"] = "/".join(domains)
    section["ood_count_str"] = "/".join(ood_counts)
    section["ood_risk_string"] = "/".join(ood_risks)
    if wifi_assessed:
        section["wifi_count_str"] = "/".join(wifi_counts)
        section["wifi_risk_string"] = "/".join(wifi_risks)
    else:
        # Not collected in cloud mode, or not known to have been: blank, not a row of zeros. The
        # answers held on each entry are kept for a return to the other mode.
        section["wifi_count_str"] = ""
        section["wifi_risk_string"] = ""


##################
#   AJAX Views   #
##################


@login_required
def update_project_badges(request, pk):
    """
    Return an updated version of the template following a delete action related to
    an individual :model:`rolodex.Project`.

    **Template**

    :template:`snippets/project_nav_tabs.html`
    """
    project_instance = get_object_or_404(Project, pk=pk)

    if not project_instance.user_can_edit(request.user):
        return ForbiddenJsonResponse()

    project_type_name = getattr(
        getattr(project_instance, "project_type", None), "project_type", None
    )
    scoping_state = normalize_project_scoping(project_instance.scoping)
    questions, _ = build_data_configuration(
        project_instance.workbook_data,
        project_type_name,
        data_artifacts=project_instance.data_artifacts,
        project_risks=project_instance.current_risks(),
        scoping=scoping_state,
    )
    normalized_responses = prepare_data_responses_initial(
        project_instance.data_responses,
        project_type_name,
    )
    pending_question_sections_count = _count_pending_question_sections(
        questions, normalized_responses
    )
    data_files = project_instance.data_files.all()
    required_file_lookup = {
        data_file.requirement_slug: data_file
        for data_file in data_files
        if data_file.requirement_slug
    }
    artifacts = normalize_nexpose_artifacts_map(project_instance.data_artifacts or {})
    project_instance.data_artifacts = artifacts
    processed_cards, artifacts_updated = _build_processed_cards(
        project_instance, artifacts, required_file_lookup
    )
    if artifacts_updated:
        processed_cards = _save_processed_cards(
            project_instance, required_file_lookup, processed_cards, request.user
        )

    html = render_to_string(
        "snippets/project_nav_tabs.html",
        {
            "project": project_instance,
            "pending_question_sections_count": pending_question_sections_count,
            "processed_data_cards": processed_cards,
        },
    )
    return HttpResponse(html)


@login_required
def update_client_badges(request, pk):
    """
    Return an updated version of the template following a delete action related to
    an individual :model:`rolodex.Client`.

    **Template**

    :template:`snippets/client_nav_tabs.html`
    """
    client_instance = get_object_or_404(Client, pk=pk)

    if not client_instance.user_can_edit(request.user):
        return ForbiddenJsonResponse()

    html = render_to_string(
        "snippets/client_nav_tabs.html",
        {"client": client_instance, "request": request},
    )
    return HttpResponse(html)


@login_required
def update_project_contacts(request, pk):
    """
    Return an updated version of the template following the addition of a new
    :model:`rolodex.ProjectContact` entry.

    **Template**

    :template:`snippets/project_contacts_table.html`
    """
    project_instance = get_object_or_404(Project, pk=pk)

    if not project_instance.user_can_edit(request.user):
        return ForbiddenJsonResponse()

    contacts = ClientContact.objects.filter(client=project_instance.client)
    for contact in contacts:
        if (
            ProjectContact.objects.filter(
                name=contact.name,
                email=contact.email,
                phone=contact.phone,
                project=project_instance,
            ).count()
            > 0
        ):
            contacts = contacts.exclude(id=contact.id)

    html = render_to_string(
        "snippets/project_contacts_table.html",
        {"project": project_instance, "client_contacts": contacts},
    )
    return HttpResponse(html)


@login_required
def roll_codename(request):
    """Fetch a unique codename for use with a model."""
    try:
        codename_verified = False
        new_codename = None
        while not codename_verified:
            new_codename = codenames.codename(uppercase=True)
            if (
                not Project.objects.filter(codename__iexact=new_codename).exists()
                and not Client.objects.filter(codename__iexact=new_codename).exists()
            ):
                codename_verified = True
        data = {
            "result": "success",
            "message": "Codename successfully generated",
            "codename": new_codename,
        }
        logger.info(
            "Generated new codename at request of %s",
            request.user,
        )
    except Exception as exception:  # pragma: no cover
        template = "An exception of type {0} occurred. Arguments:\n{1!r}"
        log_message = template.format(type(exception).__name__, exception.args)
        logger.error(log_message)
        data = {"result": "error", "message": "Could not generate a codename"}

    return JsonResponse(data)


@login_required
def ajax_update_project_objectives(request):
    """
    Update the ``position`` and ``status`` fields of all :model:`rolodex.ProjectObjective`
    entries attached to an individual :model:`rolodex.Project`.
    """
    if request.method == "POST":
        data = request.POST.get("positions")
        project_id = request.POST.get("project")
        priority_class = request.POST.get("priority").replace("_priority", "")
        order = json.loads(data)

        project_instance = get_object_or_404(Project, id=project_id)
        if not project_instance.user_can_edit(request.user):
            return ForbiddenJsonResponse()

        logger.info(
            "Received AJAX POST to update project %s's %s objectives in this order: %s",
            project_id,
            priority_class,
            ", ".join(order),
        )

        try:
            priority = ObjectivePriority.objects.get(priority__iexact=priority_class)
        except ObjectivePriority.DoesNotExist:
            priority = None

        data = {"result": "success"}

        if priority:
            ignore = ["placeholder", "ignore"]
            counter = 1
            for objective_id in order:
                if not any(name in objective_id for name in ignore):
                    obj_instance = ProjectObjective.objects.get(id=objective_id)
                    if obj_instance:
                        obj_instance.priority = priority
                        obj_instance.position = counter
                        obj_instance.save()
                        counter += 1
                    else:
                        logger.error(
                            "Received an objective ID, %s, that did not match an existing objective",
                            objective_id,
                        )
                else:
                    logger.info("Ignored data-id value %s", objective_id)
        else:
            data = {"result": "specified priority, {}, is invalid".format(priority_class)}
    else:
        data = {"result": "error"}
    return JsonResponse(data)


class GenerateProjectReport(RoleBasedAccessControlMixin, SingleObjectMixin, View):
    """Generates a project report"""

    model = Project

    def test_func(self):
        return self.get_object().user_can_view(self.request.user)

    def handle_no_permission(self):
        return ForbiddenJsonResponse()

    def get(self, *args, **kwargs):
        project = self.get_object()

        type_or_template_id = self.kwargs["type_or_template_id"]
        try:
            type_or_template_id = int(type_or_template_id)
        except ValueError:
            pass

        report_config = ReportConfiguration.get_solo()

        try:
            if type_or_template_id == "json":
                exporter = ExportProjectJson(project)
                filename = exporter.render_filename(report_config.project_filename)
                out = exporter.run()
                mime = exporter.mime_type()
            else:
                template = (
                    ReportTemplate.objects.filter(
                        Q(doc_type__doc_type__iexact="project_docx") | Q(doc_type__doc_type__iexact="pptx")
                    )
                    .filter(Q(client=project.client) | Q(client__isnull=True))
                    .select_related("doc_type")
                    .get(pk=type_or_template_id)
                )
                pending_updates = _get_pending_area_updates(project)
                if (
                    template.doc_type.extension.lower() == "docx"
                    and pending_updates
                ):
                    labels = ", ".join(
                        _format_area_update_label(area_key, subkey)
                        for area_key, subkey in pending_updates
                    )
                    message = (
                        "Please mark Updates Needed items as Updated before generating a DOCX report."
                    )
                    if labels:
                        message = f"{message} Pending: {labels}."
                    messages.error(
                        self.request,
                        message,
                        extra_tags="alert-danger",
                    )
                    return HttpResponseRedirect(
                        reverse("rolodex:project_detail", kwargs={"pk": project.id})
                        + "#documents"
                    )
                exporter = template.exporter(project)
                filename = exporter.render_filename(template.filename_override or report_config.project_filename)
                out = exporter.run()
                mime = exporter.mime_type()
        except ReportExportTemplateError as error:
            logger.error("Project report failed for project %s and user %s: %s", project.id, self.request.user, error)
            messages.error(
                self.request,
                f"Error: {error}",
                extra_tags="alert-danger",
            )
            return HttpResponseRedirect(reverse("rolodex:project_detail", kwargs={"pk": project.id}) + "#documents")
        response = HttpResponse(out.getvalue(), content_type=mime)
        add_content_disposition_header(response, filename)
        return response


class ProjectAiReviewGenerate(RoleBasedAccessControlMixin, SingleObjectMixin, View):
    """Generate AI review summaries for in-scope project areas."""

    model = Project

    def test_func(self):
        return self.get_object().user_can_edit(self.request.user)

    def handle_no_permission(self):
        return ForbiddenJsonResponse()

    def post(self, *args, **kwargs):
        project = self.get_object()
        try:
            requested_section = self.request.POST.get("section")
            scoping_state = normalize_project_scoping(project.scoping)
            sections = _build_ai_review_sections(
                scoping_state, getattr(project, "ai_review", {})
            )
            if requested_section:
                sections = [section for section in sections if section["key"] == requested_section]
                if not sections:
                    return JsonResponse(
                        {
                            "result": "warning",
                            "message": "The requested AI review section is not available.",
                            "data": {},
                        },
                        status=404,
                    )
            if not sections:
                return JsonResponse(
                    {"result": "warning", "message": "No in-scope AI review sections are available."}
                )

            # The benchmark counts are brought up to date with the result
            # rows first. Where that fails they are left out of the prompt.
            projections = benchmark_results.refresh_projections(project)
            project.benchmark_counts_stale = not projections.benchmark
            if project.benchmark_counts_stale:
                project.benchmark_platforms_held = benchmark_results.held_platforms(project)
            workbook = normalize_workbook_payload(getattr(project, "workbook_data", {}))
            if not projections.attack_paths:
                # Attack-path values from earlier rules that could not be worked out again, and
                # what follows from them: the prompts and their risks read the same copy.
                workbook = benchmark_results.withheld_attack_paths(project, workbook, {}, {})[0]
            artifacts = normalize_nexpose_artifacts_map(
                getattr(project, "data_artifacts", {}) or {}
            )
            ai_outputs: Dict[str, str] = {}
            failed_sections: list[str] = []
            prompts: list[tuple[str, str]] = []
            prompt_texts = AIReviewPromptTemplate.get_prompt_texts()

            for section in sections:
                try:
                    prompt = _build_ai_review_prompt(
                        section["key"], project, workbook, artifacts, prompt_texts=prompt_texts
                    )
                except Exception as exc:  # pragma: no cover - defensive logging
                    logger.warning(
                        "Failed to build AI review prompt for %s on project %s: %s",
                        section["key"],
                        project.pk,
                        exc,
                    )
                    failed_sections.append(section["key"])
                    continue

                if not prompt:
                    failed_sections.append(section["key"])
                    continue

                prompts.append((section["key"], prompt))

            if prompts:
                max_workers = min(8, len(prompts))
                with ThreadPoolExecutor(max_workers=max_workers) as executor:
                    future_map = {
                        executor.submit(submit_prompt_to_assistant, prompt): key
                        for key, prompt in prompts
                    }
                    for future in as_completed(future_map):
                        section_key = future_map[future]
                        try:
                            ai_response = future.result()
                        except Exception as exc:  # pragma: no cover - defensive logging
                            logger.warning(
                                "AI review generation failed for %s on project %s: %s",
                                section_key,
                                project.pk,
                                exc,
                            )
                            ai_response = None

                        if ai_response:
                            ai_outputs[section_key] = _normalize_ai_response(ai_response)
                        else:
                            failed_sections.append(section_key)

            if ai_outputs:
                current_payload = _normalize_ai_review_payload(project.ai_review)
                current_payload.update(ai_outputs)
                project.ai_review = current_payload
                project.save(update_fields=["ai_review"])

            if not ai_outputs:
                message = (
                    "AI review generation did not return any content. "
                    "The OpenAI run may have timed out; please try again."
                )
                logger.warning(
                    "AI review generation returned no content for project %s; failed sections: %s",
                    project.pk,
                    failed_sections,
                )
                return JsonResponse(
                    {"result": "warning", "message": message, "data": {}}, status=502
                )

            if requested_section:
                success_message = "AI review generation complete."
                failure_message = "Unable to generate the requested AI review."
                response_message = success_message if not failed_sections else failure_message
            else:
                response_message = (
                    "AI review generation complete." if not failed_sections else "Some sections could not be generated."
                )
            if failed_sections:
                logger.warning(
                    "AI review generation partially completed for project %s; failed sections: %s",
                    project.pk,
                    failed_sections,
                )
            return JsonResponse(
                {
                    "result": "success",
                    "message": response_message,
                    "data": ai_outputs,
                    "failed": failed_sections,
                }
            )
        except Exception:  # pragma: no cover - defensive logging
            logger.exception(
                "AI review generation encountered an unexpected error for project %s",
                project.pk,
            )
            return JsonResponse(
                {
                    "result": "error",
                    "message": "AI review generation failed due to an internal error.",
                },
                status=500,
            )


class ProjectAiReviewSave(RoleBasedAccessControlMixin, SingleObjectMixin, View):
    """Persist manual AI review updates submitted from the project page."""

    model = Project

    def test_func(self):
        return self.get_object().user_can_edit(self.request.user)

    def handle_no_permission(self):
        messages.error(self.request, "You do not have permission to update this project.")
        return redirect("home:dashboard")

    def post(self, *args, **kwargs):
        project = self.get_object()
        scoping_state = normalize_project_scoping(project.scoping)
        sections = _build_ai_review_sections(scoping_state, getattr(project, "ai_review", {}))

        if not sections:
            messages.warning(self.request, "No in-scope AI review sections found to update.")
            return redirect(reverse("rolodex:project_detail", kwargs={"pk": project.pk}) + "#ai-review")

        payload = _normalize_ai_review_payload(project.ai_review)
        for section in sections:
            field_name = f"ai_review_{section['key']}"
            payload[section["key"]] = self.request.POST.get(field_name, "") or ""

        project.ai_review = payload
        project.save(update_fields=["ai_review"])
        messages.success(self.request, "AI review updates saved.")
        return redirect(reverse("rolodex:project_detail", kwargs={"pk": project.pk}) + "#ai-review")


class ProjectObjectiveStatusUpdate(RoleBasedAccessControlMixin, SingleObjectMixin, View):
    """Update the ``status`` field of an individual :model:`rolodex.ProjectObjective`."""

    model = ProjectObjective

    def test_func(self):
        return self.get_object().project.user_can_edit(self.request.user)

    def handle_no_permission(self):
        return ForbiddenJsonResponse()

    def post(self, *args, **kwargs):
        objective = self.get_object()
        try:
            success = False
            # Save the old status
            old_status = objective.status
            # Get all available status
            all_status = ObjectiveStatus.objects.all()
            new_status = all_status[0]
            total_status = all_status.count()
            for i, status in enumerate(all_status):
                if status == old_status:
                    # Check if we're at the last status
                    next_index = i + 1
                    if total_status - 1 >= next_index:
                        new_status = all_status[next_index]
                    # If at end, roll-over to the first status
                    else:
                        new_status = all_status[0]

                    objective.status = new_status
                    logger.info("Switching to %s", new_status)
                    objective.save()
                    success = True

            if not success:
                logger.warning("Failed to match old status, %s, with any existing status, so set status to ``0``")
                objective.status = new_status
                objective.save()

            # Prepare the JSON response data
            data = {
                "result": "success",
                "status": new_status.objective_status,
            }
            logger.info(
                "Updated status of %s %s from %s to %s by request of %s",
                objective.__class__.__name__,
                objective.id,
                old_status,
                new_status,
                self.request.user,
            )
        except Exception as exception:  # pragma: no cover
            template = "An exception of type {0} occurred. Arguments:\n{1!r}"
            log_message = template.format(type(exception).__name__, exception.args)
            logger.error(log_message)
            data = {"result": "error", "message": "Could not update objective status"}

        return JsonResponse(data)


class ProjectStatusToggle(RoleBasedAccessControlMixin, SingleObjectMixin, View):
    """Toggle the ``complete`` field of an individual :model:`rolodex.Project`."""

    model = Project

    def test_func(self):
        return self.get_object().user_can_edit(self.request.user)

    def handle_no_permission(self):
        return ForbiddenJsonResponse()

    def post(self, *args, **kwargs):
        obj = self.get_object()
        # Only the one field is written below. A whole-row save from here
        # would write back the uploaded evidence and workbook values as this
        # request first read them, undoing a change saved since.
        try:
            if obj.complete:
                obj.complete = False
                data = {
                    "result": "success",
                    "message": "Project successfully marked as incomplete.",
                    "status": "In Progress",
                    "toggle": 0,
                }
            else:
                obj.complete = True
                data = {
                    "result": "success",
                    "message": "Project successfully marked as complete.",
                    "status": "Complete",
                    "toggle": 1,
                }
            obj.save(update_fields=["complete"])
            logger.info(
                "Toggled status of %s %s by request of %s",
                obj.__class__.__name__,
                obj.id,
                self.request.user,
            )
        except Exception as exception:  # pragma: no cover
            template = "An exception of type {0} occurred. Arguments:\n{1!r}"
            log_message = template.format(type(exception).__name__, exception.args)
            logger.error(log_message)
            data = {"result": "error", "message": "Could not update project status."}

        return JsonResponse(data)


class ProjectObjectiveDelete(RoleBasedAccessControlMixin, SingleObjectMixin, View):
    """Delete an individual :model:`rolodex.ProjectObjective`."""

    model = ProjectObjective

    def test_func(self):
        return self.get_object().project.user_can_edit(self.request.user)

    def handle_no_permission(self):
        return ForbiddenJsonResponse()

    def post(self, *args, **kwargs):
        obj = self.get_object()
        obj_id = obj.id
        obj.delete()
        data = {"result": "success", "message": "Objective successfully deleted!"}
        logger.info(
            "Deleted %s %s by request of %s",
            obj.__class__.__name__,
            obj_id,
            self.request.user,
        )
        return JsonResponse(data)


class ProjectAssignmentDelete(RoleBasedAccessControlMixin, SingleObjectMixin, View):
    """Delete an individual :model:`rolodex.ProjectAssignment`."""

    model = ProjectAssignment

    def test_func(self):
        return verify_user_is_privileged(self.request.user)

    def handle_no_permission(self):
        return ForbiddenJsonResponse()

    def post(self, *args, **kwargs):
        obj = self.get_object()
        obj_id = obj.id
        obj.delete()
        data = {"result": "success", "message": "Assignment successfully deleted!"}
        logger.info(
            "Deleted %s %s by request of %s",
            obj.__class__.__name__,
            obj_id,
            self.request.user,
        )
        return JsonResponse(data)


class ProjectNoteDelete(RoleBasedAccessControlMixin, SingleObjectMixin, View):
    """Delete an individual :model:`rolodex.ProjectNote`."""

    model = ProjectNote

    def test_func(self):
        obj = self.get_object()
        return obj.operator.id == self.request.user.id or verify_user_is_privileged(self.request.user)

    def handle_no_permission(self):
        messages.error(self.request, "You do not have permission to access that.")
        return redirect(reverse("rolodex:project_detail", kwargs={"pk": self.get_object().project.pk}) + "#notes")

    def post(self, *args, **kwargs):
        obj = self.get_object()
        obj_id = obj.id
        obj.delete()
        data = {"result": "success", "message": "Note successfully deleted!"}
        logger.info(
            "Deleted %s %s by request of %s",
            obj.__class__.__name__,
            obj_id,
            self.request.user,
        )
        return JsonResponse(data)


class ClientNoteDelete(RoleBasedAccessControlMixin, SingleObjectMixin, View):
    """Delete an individual :model:`rolodex.ClientNote`."""

    model = ClientNote

    def test_func(self):
        obj = self.get_object()
        return obj.operator.id == self.request.user.id or verify_user_is_privileged(self.request.user)

    def handle_no_permission(self):
        messages.error(self.request, "You do not have permission to access that.")
        return redirect(reverse("rolodex:client_detail", kwargs={"pk": self.get_object().client.pk}) + "#notes")

    def post(self, *args, **kwargs):
        obj = self.get_object()
        obj_id = obj.id
        obj.delete()
        data = {"result": "success", "message": "Note successfully deleted!"}
        logger.info(
            "Deleted %s %s by request of %s",
            obj.__class__.__name__,
            obj_id,
            self.request.user,
        )
        return JsonResponse(data)


class ClientContactDelete(RoleBasedAccessControlMixin, SingleObjectMixin, View):
    """Delete an individual :model:`rolodex.ClientContact`."""

    model = ClientContact

    def test_func(self):
        return self.get_object().client.user_can_edit(self.request.user)

    def handle_no_permission(self):
        return ForbiddenJsonResponse()

    def post(self, *args, **kwargs):
        obj = self.get_object()
        obj_id = obj.id
        obj.delete()
        data = {"result": "success", "message": "Contact successfully deleted!"}
        logger.info(
            "Deleted %s %s by request of %s",
            obj.__class__.__name__,
            obj_id,
            self.request.user,
        )
        return JsonResponse(data)


class ClientInviteDelete(RoleBasedAccessControlMixin, SingleObjectMixin, View):
    """Delete an individual :model:`rolodex.ClientInvite`."""

    model = ClientInvite

    def test_func(self):
        return verify_user_is_privileged(self.request.user)

    def handle_no_permission(self):
        return ForbiddenJsonResponse()

    def post(self, *args, **kwargs):
        obj = self.get_object()
        obj_id = obj.id
        obj.delete()
        data = {"result": "success", "message": "Invite successfully deleted!"}
        logger.info(
            "Deleted %s %s by request of %s",
            obj.__class__.__name__,
            obj_id,
            self.request.user,
        )
        return JsonResponse(data)


class ProjectInviteDelete(RoleBasedAccessControlMixin, SingleObjectMixin, View):
    """Delete an individual :model:`rolodex.ProjectInvite`."""

    model = ProjectInvite

    def test_func(self):
        return verify_user_is_privileged(self.request.user)

    def handle_no_permission(self):
        return ForbiddenJsonResponse()

    def post(self, *args, **kwargs):
        obj = self.get_object()
        obj_id = obj.id
        obj.delete()
        data = {"result": "success", "message": "Invite successfully deleted!"}
        logger.info(
            "Deleted %s %s by request of %s",
            obj.__class__.__name__,
            obj_id,
            self.request.user,
        )
        return JsonResponse(data)


class ProjectTargetDelete(RoleBasedAccessControlMixin, SingleObjectMixin, View):
    """Delete an individual :model:`rolodex.ProjectTarget`."""

    model = ProjectTarget

    def test_func(self):
        return self.get_object().project.user_can_edit(self.request.user)

    def handle_no_permission(self):
        return ForbiddenJsonResponse()

    def post(self, *args, **kwargs):
        obj = self.get_object()
        obj_id = obj.id
        obj.delete()
        data = {"result": "success", "message": "Target successfully deleted!"}
        logger.info(
            "Deleted %s %s by request of %s",
            obj.__class__.__name__,
            obj_id,
            self.request.user,
        )
        return JsonResponse(data)


class ProjectTargetToggle(RoleBasedAccessControlMixin, SingleObjectMixin, View):
    """Toggle the ``compromised`` field of an individual :model:`rolodex.ProjectTarget`."""

    model = ProjectTarget

    def test_func(self):
        return self.get_object().project.user_can_edit(self.request.user)

    def handle_no_permission(self):
        return ForbiddenJsonResponse()

    def post(self, *args, **kwargs):
        obj = self.get_object()
        try:
            if obj.compromised:
                obj.compromised = False
                data = {
                    "result": "success",
                    "message": "Target successfully marked as NOT compromised.",
                    "toggle": 0,
                }
            else:
                obj.compromised = True
                data = {
                    "result": "success",
                    "message": "Target successfully marked as compromised.",
                    "toggle": 1,
                }
            obj.save()
            logger.info(
                "Toggled status of %s %s by request of %s",
                obj.__class__.__name__,
                obj.id,
                self.request.user,
            )
        except Exception as exception:  # pragma: no cover
            template = "An exception of type {0} occurred. Arguments:\n{1!r}"
            log_message = template.format(type(exception).__name__, exception.args)
            logger.error(log_message)
            data = {"result": "error", "message": "Could not update target status."}

        return JsonResponse(data)


class ProjectScopeDelete(RoleBasedAccessControlMixin, SingleObjectMixin, View):
    """
    Delete an individual :model:`rolodex.ProjectScope`.
    """

    model = ProjectScope

    def test_func(self):
        return self.get_object().project.user_can_edit(self.request.user)

    def handle_no_permission(self):
        return ForbiddenJsonResponse()

    def post(self, *args, **kwargs):
        obj = self.get_object()
        obj_id = obj.id
        obj.delete()
        data = {"result": "success", "message": "Scope list successfully deleted!"}
        logger.info(
            "Deleted %s %s by request of %s",
            obj.__class__.__name__,
            obj_id,
            self.request.user,
        )
        return JsonResponse(data)


class ProjectTaskCreate(RoleBasedAccessControlMixin, SingleObjectMixin, View):
    """
    Create a new :model:`rolodex.ProjectSubTask` for an individual :model:`ProjectObjective`.
    """

    model = ProjectObjective

    def test_func(self):
        return self.get_object().project.user_can_edit(self.request.user)

    def handle_no_permission(self):
        return ForbiddenJsonResponse()

    def post(self, *args, **kwargs):
        obj = self.get_object()
        task = self.request.POST.get("task", None)
        deadline = self.request.POST.get("deadline", None)
        try:
            if task and deadline:
                deadline = datetime.datetime.strptime(deadline, "%Y-%m-%d")

                if deadline.date() <= obj.deadline:
                    new_task = ProjectSubTask(
                        parent=obj,
                        task=task,
                        deadline=deadline.date(),
                    )
                    new_task.save()
                    data = {
                        "result": "success",
                        "message": "Task successfully saved.",
                    }
                    logger.info(
                        "Created new %s %s under %s %s by request of %s",
                        new_task.__class__.__name__,
                        new_task.id,
                        obj.__class__.__name__,
                        obj.id,
                        self.request.user,
                    )
                else:
                    data = {
                        "result": "error",
                        "message": "Your new due date must be before (or the same) as the objective due date.",
                    }
            else:
                data = {
                    "result": "error",
                    "message": "Your new task must have a valid task and due date.",
                }
        except Exception as exception:  # pragma: no cover
            template = "An exception of type {0} occurred. Arguments:\n{1!r}"
            log_message = template.format(type(exception).__name__, exception.args)
            logger.error(log_message)
            data = {
                "result": "error",
                "message": "Could not create new task with provided values.",
            }

        return JsonResponse(data)


class ProjectTaskToggle(RoleBasedAccessControlMixin, SingleObjectMixin, View):
    """
    Toggle the ``complete`` field of an individual :model:`rolodex.ProjectSubTask`.
    """

    model = ProjectSubTask

    def test_func(self):
        return self.get_object().parent.project.user_can_edit(self.request.user)

    def handle_no_permission(self):
        return ForbiddenJsonResponse()

    def post(self, *args, **kwargs):
        obj = self.get_object()
        try:
            if obj.complete:
                obj.complete = False
                data = {
                    "result": "success",
                    "message": "Task successfully marked as incomplete.",
                    "toggle": 0,
                }
            else:
                obj.complete = True
                data = {
                    "result": "success",
                    "message": "Task successfully marked as complete.",
                    "toggle": 1,
                }
            obj.save()
            logger.info(
                "Toggled status of %s %s by request of %s",
                obj.__class__.__name__,
                obj.id,
                self.request.user,
            )
        except Exception as exception:  # pragma: no cover
            template = "An exception of type {0} occurred. Arguments:\n{1!r}"
            log_message = template.format(type(exception).__name__, exception.args)
            logger.error(log_message)
            data = {"result": "error", "message": "Could not update task status."}

        return JsonResponse(data)


class ProjectObjectiveToggle(RoleBasedAccessControlMixin, SingleObjectMixin, View):
    """
    Toggle the ``complete`` field of an individual :model:`rolodex.ProjectObjective`.
    """

    model = ProjectObjective

    def test_func(self):
        return self.get_object().project.user_can_edit(self.request.user)

    def handle_no_permission(self):
        return ForbiddenJsonResponse()

    def post(self, *args, **kwargs):
        obj = self.get_object()
        try:
            if obj.complete:
                obj.complete = False
                data = {
                    "result": "success",
                    "message": "Objective successfully marked as incomplete.",
                    "toggle": 0,
                }
            else:
                obj.complete = True
                data = {
                    "result": "success",
                    "message": "Objective successfully marked as complete.",
                    "toggle": 1,
                }
            obj.save()
            logger.info(
                "Toggled status of %s %s by request of %s",
                obj.__class__.__name__,
                obj.id,
                self.request.user,
            )
        except Exception as exception:  # pragma: no cover
            template = "An exception of type {0} occurred. Arguments:\n{1!r}"
            log_message = template.format(type(exception).__name__, exception.args)
            logger.error(log_message)
            data = {"result": "error", "message": "Could not update objective status."}

        return JsonResponse(data)


class ProjectTaskDelete(RoleBasedAccessControlMixin, SingleObjectMixin, View):
    """
    Delete an individual :model:`rolodex.ProjectSubTask`.
    """

    model = ProjectSubTask

    def test_func(self):
        return self.get_object().parent.project.user_can_edit(self.request.user)

    def handle_no_permission(self):
        return ForbiddenJsonResponse()

    def post(self, *args, **kwargs):
        obj = self.get_object()
        obj_id = obj.id
        obj.delete()
        data = {"result": "success", "message": "Task successfully deleted!"}
        logger.info(
            "Deleted %s %s by request of %s",
            obj.__class__.__name__,
            obj_id,
            self.request.user,
        )
        return JsonResponse(data)


class ProjectTaskUpdate(RoleBasedAccessControlMixin, SingleObjectMixin, View):
    """
    Update an individual :model:`rolodex.ProjectSubTask`.
    """

    model = ProjectSubTask

    def test_func(self):
        return self.get_object().parent.project.user_can_edit(self.request.user)

    def handle_no_permission(self):
        messages.error(self.request, "You do not have permission to access that.")
        return redirect("home:dashboard")

    def post(self, *args, **kwargs):
        obj = self.get_object()
        task = self.request.POST.get("task", None)
        deadline = self.request.POST.get("deadline", None)
        try:
            if task and deadline:
                deadline = datetime.datetime.strptime(deadline, "%Y-%m-%d")
                logger.info(deadline.date())
                logger.info(obj.deadline)
                if deadline.date() <= obj.parent.deadline:
                    obj.task = task
                    obj.deadline = deadline.date()
                    obj.save()
                    data = {
                        "result": "success",
                        "message": "Task successfully updated.",
                    }
                    logger.info(
                        "Updated %s %s by request of %s",
                        obj.__class__.__name__,
                        obj.id,
                        self.request.user,
                    )
                else:
                    data = {
                        "result": "error",
                        "message": "Your task due date must be before (or the same) as the objective due date.",
                    }
            else:
                data = {
                    "result": "error",
                    "message": "Task cannot be updated without a valid task and due date.",
                }
        except Exception as exception:  # pragma: no cover
            template = "An exception of type {0} occurred. Arguments:\n{1!r}"
            log_message = template.format(type(exception).__name__, exception.args)
            logger.error(log_message)
            data = {
                "result": "error",
                "message": "Could not update the task with provided values.",
            }

        return JsonResponse(data)


class ProjectTaskRefresh(RoleBasedAccessControlMixin, SingleObjectMixin, View):
    """
    Return an updated version of the template following an update or delete action related
    to an individual :model:`rolodex.ProjectSubTask.

    **Template**

    :template:`snippets/project_objective_subtasks.html`
    """

    model = ProjectObjective

    def test_func(self):
        return self.get_object().project.user_can_view(self.request.user)

    def handle_no_permission(self):
        return ForbiddenJsonResponse()

    def get(self, *args, **kwargs):
        obj = self.get_object()
        html = render_to_string(
            "snippets/project_objective_subtasks.html",
            {"objective": obj},
            request=self.request,
        )
        return HttpResponse(html)


class ProjectObjectiveRefresh(RoleBasedAccessControlMixin, SingleObjectMixin, View):
    """
    Return an updated version of the template following an update action related
    to an individual :model:`rolodex.ProjectObjective`.

    **Template**

    :template:`snippets/project_objective_row.html`
    """

    model = ProjectObjective

    def test_func(self):
        return self.get_object().project.user_can_view(self.request.user)

    def handle_no_permission(self):
        return ForbiddenJsonResponse()

    def get(self, *args, **kwargs):
        obj = self.get_object()
        html = render_to_string(
            "snippets/project_objective_row.html",
            {"objective": obj},
            request=self.request,
        )
        return HttpResponse(html)


class ProjectScopeExport(RoleBasedAccessControlMixin, SingleObjectMixin, View):
    """Export scope list from an individual :model:`rolodex.ProjectScope` as a file."""

    model = ProjectScope

    def test_func(self):
        return self.get_object().project.user_can_view(self.request.user)

    def handle_no_permission(self):
        return ForbiddenJsonResponse()

    def get(self, *args, **kwargs):
        lines = []
        obj = self.get_object()
        for row in obj.scope.split("\n"):
            lines.append(row)
        response = HttpResponse(lines, content_type="text/plain")
        add_content_disposition_header(response, f"{obj.name}_scope.txt")
        return response


class DeconflictionDelete(RoleBasedAccessControlMixin, SingleObjectMixin, View):
    """
    Delete an individual :model:`rolodex.Deconfliction`.
    """

    model = Deconfliction

    def test_func(self):
        return self.get_object().project.user_can_edit(self.request.user)

    def handle_no_permission(self):
        messages.error(self.request, "You do not have permission to access that.")
        return redirect("home:dashboard")

    def post(self, *args, **kwargs):
        obj = self.get_object()
        obj_id = obj.id
        obj.delete()
        data = {"result": "success", "message": "Deconfliction event successfully deleted!"}
        logger.info(
            "Deleted %s %s by request of %s",
            obj.__class__.__name__,
            obj_id,
            self.request.user,
        )
        return JsonResponse(data)


class AssignProjectContact(RoleBasedAccessControlMixin, SingleObjectMixin, View):
    """Copy an individual :model:`rolodex.ClientContact` to create a new :model:`rolodex.ProjectContact`"""

    model = Project

    def test_func(self):
        return self.get_object().user_can_edit(self.request.user)

    def handle_no_permission(self):
        return ForbiddenJsonResponse()

    def post(self, *args, **kwargs):
        data = {"result": "success", "message": ""}
        contact_id = self.request.POST.get("contact", None)
        logger.info("Received AJAX POST to assign contact %s to project", contact_id)
        try:
            contact_id = int(contact_id)
            if contact_id:
                if contact_id < 0:
                    return JsonResponse({"result": "error", "message": "You must choose a contact."})
                contact_instance = get_object_or_404(ClientContact, id=contact_id)
                if not contact_instance.client.user_can_edit(self.request.user):
                    return ForbiddenJsonResponse()
                contact_dict = to_dict(contact_instance, resolve_fk=True)
                del contact_dict["client"]
                del contact_dict["description"]

                # Check if this contact already exists in the project
                if ProjectContact.objects.filter(**contact_dict, project=self.get_object()).count() > 0:
                    message = "{} already exists in your project.".format(contact_instance.name)
                    data = {"result": "error", "message": message}
                else:
                    project_contact = ProjectContact(
                        project=self.get_object(), **contact_dict, description=contact_instance.description
                    )
                    project_contact.save()

                    message = "{} successfully added to your project.".format(contact_instance.name)
                    data = {"result": "success", "message": message}
                    logger.info(
                        "Assigned %s %s to %s %s by request of %s",
                        contact_instance.__class__.__name__,
                        contact_instance.id,
                        self.get_object().__class__.__name__,
                        self.get_object().id,
                        self.request.user,
                    )
        except ValueError:
            data = {
                "result": "error",
                "message": "Submitted contact ID was not an integer.",
            }
            logger.error(
                "Received an invalid (non-integer) contact IDs (%s) from a request submitted by %s",
                contact_id,
                self.request.user,
            )
        except Exception:  # pragma: no cover
            data = {
                "result": "error",
                "message": "An exception prevented contact assignment.",
            }
            logger.exception(
                "Encountered an error trying to create a project contact with contact ID %s from a request submitted by %s",
                contact_id,
                self.request.user,
            )
        return JsonResponse(data)


##################
# View Functions #
##################


@login_required
def index(request):
    """Display the main homepage."""
    return HttpResponseRedirect(reverse("home:dashboard"))


################
# View Classes #
################

# CBVs related to :model:`rolodex.Client`


class ClientListView(RoleBasedAccessControlMixin, ListView):
    """
    Display a list of all :model:`rolodex.Client`.

    **Context**

    ``filter``
        Instance of :filter:`rolodex.ClientFilter`

    **Template**

    :template:`rolodex/client_list.html`
    """

    model = Client
    template_name = "rolodex/client_list.html"

    def __init__(self):
        super().__init__()
        self.autocomplete = []

    def get_queryset(self):
        user = self.request.user
        queryset = get_client_list(user)

        self.autocomplete = queryset

        # Check if a search parameter is in the request
        try:
            search_term = self.request.GET.get("client_search").strip()
        except AttributeError:
            search_term = ""

        if search_term:
            messages.success(
                self.request,
                "Displaying search results for: {}".format(search_term),
                extra_tags="alert-success",
            )
            queryset = queryset.filter(name__icontains=search_term)
        return queryset

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx["filter"] = ClientFilter(self.request.GET, queryset=self.get_queryset(), request=self.request)
        ctx["autocomplete"] = self.autocomplete
        ctx["tags"] = Tag.objects.all()
        return ctx


class ClientDetailView(RoleBasedAccessControlMixin, DetailView):
    """
    Display an individual :model:`rolodex.Client`.

    **Context**

    ``domains``
        List of :model:`shepherd.Domain` associated with :model:`rolodex.Client`
    ``servers``
        List of :model:`shepherd.StaticServer` associated with :model:`rolodex.Client`
    ``vps``
        List of :model:`shepherd.TransientServer` associated with :model:`rolodex.Client`

    **Template**

    :template:`rolodex/client_detail.html`
    """

    model = Client

    def get_queryset(self):
        projects = Project.objects.select_related("project_type", "client").prefetch_related(
            "projectassignment_set__operator"
        )
        return Client.objects.prefetch_related(
            "clientcontact_set",
            "clientnote_set__operator",
            Prefetch("project_set", queryset=projects),
        )

    def test_func(self):
        return self.get_object().user_can_view(self.request.user)

    def handle_no_permission(self):
        messages.error(self.request, "You do not have permission to access that.")
        return redirect("home:dashboard")

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        client_instance = self.get_object()
        domain_history = (
            History.objects.select_related("domain", "project", "activity_type", "operator")
            .filter(client=client_instance)
        )
        server_history = (
            ServerHistory.objects.select_related("server", "project", "activity_type", "operator", "server_role")
            .filter(client=client_instance)
        )
        projects = client_instance.project_set.all()

        client_vps = TransientServer.objects.select_related(
            "project",
            "activity_type",
            "server_role",
            "server_provider",
            "operator",
        ).filter(project__in=projects)
        ctx["domains"] = domain_history
        ctx["servers"] = server_history
        ctx["vps"] = client_vps
        ctx["projects"] = projects
        ctx["client_extra_fields_spec"] = ExtraFieldSpec.objects.filter(target_model=Client._meta.label)

        return ctx


class ClientCreate(RoleBasedAccessControlMixin, CreateView):
    """
    Create an individual :model:`rolodex.Client`.

    **Context**

    ``contacts``
        Instance of the `ClientContactFormSet()` formset
    ``cancel_link``
        Link for the form's Cancel button to return to clients list page

    **Template**

    :template:`rolodex/client_form.html`
    """

    model = Client
    form_class = ClientForm
    template_name = "rolodex/client_form.html"

    def test_func(self):
        return verify_user_is_privileged(self.request.user)

    def handle_no_permission(self):
        messages.error(self.request, "You do not have permission to access that.")
        return redirect("home:dashboard")

    def get_success_url(self):
        messages.success(
            self.request,
            "Client successfully saved.",
            extra_tags="alert-success",
        )
        return reverse("rolodex:client_detail", kwargs={"pk": self.object.pk})

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx["cancel_link"] = reverse("rolodex:clients")
        ctx["contacts"] = self.contacts
        return ctx

    def get(self, request, *args, **kwargs):
        self.contacts = ClientContactFormSet(prefix="poc")
        self.contacts.extra = 1
        return super().get(request, *args, **kwargs)

    def post(self, request, *args, **kwargs):
        form = self.get_form()
        self.contacts = ClientContactFormSet(request.POST, prefix="poc")
        if form.is_valid() and self.contacts.is_valid():
            return self.form_valid(form)
        return self.form_invalid(form)

    def form_valid(self, form):
        try:
            with transaction.atomic():
                # Save the parent form – will rollback if a child fails validation
                obj = form.save(commit=False)
                self.object = obj
                obj.save()
                try:
                    for i in self.contacts.save(commit=False):
                        i.client = obj
                        i.save()
                    self.contacts.save_m2m()
                    form.save_m2m()
                except IntegrityError:  # pragma: no cover
                    form.add_error(None, "You cannot have duplicate contacts for a client.")
                    return self.form_invalid(form)
                return HttpResponseRedirect(self.get_success_url())
        except Exception as exception:  # pragma: no cover
            template = "An exception of type {0} occurred. Arguments:\n{1!r}"
            message = template.format(type(exception).__name__, exception.args)
            logger.exception(message)
            return super().form_invalid(form)


    def get_initial(self):
        # Generate and assign a unique codename to the project
        codename_verified = False
        codename = ""
        while not codename_verified:
            codename = codenames.codename(uppercase=True)
            clients = Client.objects.filter(codename__iexact="foo")
            if not clients:
                codename_verified = True
        return {
            "codename": codename,
            "extra_fields": ExtraFieldSpec.initial_json(self.model),
        }


class ClientUpdate(RoleBasedAccessControlMixin, UpdateView):
    """
    Update an individual :model:`rolodex.Client`.

    **Context**

    ``contacts``
        Instance of the ``ClientContactFormSet()`` formset
    ``cancel_link``
        Link for the form's Cancel button to return to client detail page

    **Template**

    :template:`rolodex/client_form.html`
    """

    model = Client
    form_class = ClientForm
    template_name = "rolodex/client_form.html"

    def test_func(self):
        return verify_user_is_privileged(self.request.user)

    def handle_no_permission(self):
        messages.error(self.request, "You do not have permission to access that.")
        return redirect("home:dashboard")

    def get_success_url(self):
        messages.success(
            self.request,
            "Client successfully saved.",
            extra_tags="alert-success",
        )
        return reverse("rolodex:client_detail", kwargs={"pk": self.object.pk})

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx["cancel_link"] = reverse("rolodex:client_detail", kwargs={"pk": self.object.id})
        if self.request.POST:
            ctx["contacts"] = ClientContactFormSet(self.request.POST, prefix="poc", instance=self.object)
        else:
            contacts = ClientContactFormSet(prefix="poc", instance=self.object)
            if self.object.clientcontact_set.all().count() < 1:
                contacts.extra = 1
            ctx["contacts"] = contacts
        return ctx

    def form_valid(self, form):
        # Get form context data – used for validation of inline forms
        ctx = self.get_context_data()
        contacts = ctx["contacts"]

        # Now validate inline formsets
        try:
            with transaction.atomic():
                # Save the parent form – will rollback if a child fails validation
                obj = form.save(commit=False)

                formsets_valid = contacts.is_valid()
                if formsets_valid:
                    contacts.instance = obj
                    try:
                        contacts.save()
                    except IntegrityError:  # pragma: no cover
                        form.add_error(None, "You cannot have duplicate contacts for a client.")

                if form.is_valid() and formsets_valid:
                    obj.save()
                    form.save_m2m()
                    return HttpResponseRedirect(self.get_success_url())
                # Raise an error to rollback transactions
                raise forms.ValidationError(_("Invalid form data"))
        # Otherwise return ``form_invalid`` and display errors
        except Exception as exception:  # pragma: no cover
            template = "An exception of type {0} occurred. Arguments:\n{1!r}"
            message = template.format(type(exception).__name__, exception.args)
            logger.error(message)
            return super().form_invalid(form)


class ClientDelete(RoleBasedAccessControlMixin, DeleteView):
    """
    Delete an individual :model:`rolodex.Client`.

    **Context**

    ``object_type``
        String describing what is to be deleted
    ``object_to_be_deleted``
        To-be-deleted instance of :model:`rolodex.Client`
    ``cancel_link``
        Link for the form's Cancel button to return to client detail page

    **Template**

    :template:`ghostwriter/confirm_delete.html`
    """

    model = Client
    template_name = "confirm_delete.html"
    success_url = reverse_lazy("rolodex:clients")

    def test_func(self):
        return verify_user_is_privileged(self.request.user)

    def handle_no_permission(self):
        messages.error(self.request, "You do not have permission to access that.")
        return redirect("home:dashboard")

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        queryset = kwargs["object"]
        ctx["object_type"] = "client and all associated data"
        ctx["object_to_be_deleted"] = queryset.name
        ctx["cancel_link"] = reverse("rolodex:client_detail", kwargs={"pk": self.object.id})
        return ctx


class ClientNoteCreate(RoleBasedAccessControlMixin, CreateView):
    """
    Create an individual :model:`rolodex.ClientNote`.

    **Context**

    ``note_object``
        Instance of :model:`rolodex.Client` associated with note
    ``cancel_link``
        Link for the form's Cancel button to return to client detail page

    **Template**

    :template:`ghostwriter/note_form.html`
    """

    model = ClientNote
    form_class = ClientNoteForm
    template_name = "note_form.html"

    def test_func(self):
        self.client_instance = get_object_or_404(Client, pk=self.kwargs.get("pk"))
        return self.client_instance.user_can_edit(self.request.user)

    def handle_no_permission(self):
        messages.error(self.request, "You do not have permission to access that.")
        return redirect("home:dashboard")

    def get_success_url(self):
        messages.success(
            self.request,
            "Note successfully added to this client.",
            extra_tags="alert-success",
        )
        return "{}#notes".format(reverse("rolodex:client_detail", kwargs={"pk": self.object.client.id}))

    def get_initial(self):
        return {"client": self.client_instance, "operator": self.request.user}

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx["note_object"] = self.client_instance
        ctx["cancel_link"] = "{}#notes".format(reverse("rolodex:client_detail", kwargs={"pk": self.client_instance.id}))
        return ctx

    def form_valid(self, form, **kwargs):
        obj = form.save(commit=False)
        obj.operator = self.request.user
        obj.client_id = self.kwargs.get("pk")
        obj.save()
        return super().form_valid(form)


class ClientNoteUpdate(RoleBasedAccessControlMixin, UpdateView):
    """
    Update an individual :model:`rolodex.ClientNote`.

    **Context**

    ``note_object``
        Instance of :model:`rolodex.Client` associated with note
    ``cancel_link``
        Link for the form's Cancel button to return to client detail page

    **Template**

    :template:`ghostwriter/note_form.html`
    """

    model = ClientNote
    form_class = ClientNoteForm
    template_name = "note_form.html"

    def test_func(self):
        obj = self.get_object()
        return obj.operator.id == self.request.user.id or verify_user_is_privileged(self.request.user)

    def handle_no_permission(self):
        messages.error(self.request, "You do not have permission to access that.")
        return redirect(reverse("rolodex:client_detail", kwargs={"pk": self.get_object().client.pk}) + "#notes")

    def get_success_url(self):
        messages.success(self.request, "Note successfully updated.", extra_tags="alert-success")
        return "{}#notes".format(reverse("rolodex:client_detail", kwargs={"pk": self.object.client.id}))

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx["note_object"] = self.object.client
        ctx["cancel_link"] = "{}#notes".format(reverse("rolodex:client_detail", kwargs={"pk": self.object.client.id}))
        return ctx


# CBVs related to :model:`rolodex.Project`


class ProjectListView(RoleBasedAccessControlMixin, ListView):
    """
    Display a list of all :model:`rolodex.Project`.

    **Context**

    ``filter``
        Instance of :filter:`rolodex.ProjectFilter`

    **Template**

    :template:`rolodex/project_list.html`
    """

    model = Project
    template_name = "rolodex/project_list.html"

    def __init__(self):
        super().__init__()
        self.autocomplete = []

    def get_queryset(self):
        user = self.request.user
        queryset = get_project_list(user).defer("extra_fields")
        self.autocomplete = queryset
        return queryset

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        # Copy the GET request data
        data = self.request.GET.copy()
        # If user has not submitted their own filter, default to showing only active projects
        if len(data) == 0:
            data["complete"] = 0
        ctx["filter"] = ProjectFilter(data, queryset=self.get_queryset(), request=self.request)
        ctx["autocomplete"] = self.autocomplete
        ctx["tags"] = Tag.objects.all()
        return ctx


class ProjectDetailView(RoleBasedAccessControlMixin, DetailView):
    """
    Display an individual :model:`rolodex.Project`.

    **Template**

    :template:`rolodex/project_detail.html`
    """

    model = Project

    def test_func(self):
        return self.get_object().user_can_view(self.request.user)

    def handle_no_permission(self):
        messages.error(self.request, "You do not have permission to access that.")
        return redirect("home:dashboard")

    def get(self, request, *args, **kwargs):
        response = super().get(request, *args, **kwargs)
        # get_context_data() checkpoints stop at "end of get_context_data",
        # but that's before the template is actually rendered (json_script
        # re-serializes several already-large context vars to JSON strings,
        # which could itself be a significant additional allocation).
        # add_post_render_callback() is Django's own hook for running code
        # right after rendering finalizes -- must return None, since a
        # non-None return value replaces the response.
        if hasattr(response, "add_post_render_callback"):
            def _checkpoint_after_render(rendered_response):
                _log_memory_checkpoint("after full template render")
                return None

            response.add_post_render_callback(_checkpoint_after_render)
        return response

    def get_context_data(self, object: Project, **kwargs):
        _log_memory_checkpoint("start")
        # The counts of the cloud benchmark results, worked out again where
        # the result rows have moved on since they were stored.
        projections = benchmark_results.refresh_projections(object)
        benchmark_counts_stale = not projections.benchmark
        # What this page reads of the project. Where the counts could not be
        # brought up to date, copies without them: of the workbook data, of
        # the artifacts, and so of everything below that is built from
        # either. Nothing stored is changed, and what is saved further down
        # is the project's own artifacts, never these.
        shown_workbook, shown_artifacts = object.workbook_data, object.data_artifacts
        if benchmark_counts_stale:
            shown_workbook, shown_artifacts = benchmark_results.withheld_projection(object)
        # The same for attack-path values worked out by earlier rules: the page shows the
        # copy the report reads, and its risks come from that copy (review CW-AD-02).
        shown_risks = None
        if not projections.attack_paths:
            shown_workbook = benchmark_results.withheld_attack_paths(object, shown_workbook, {}, {})[0]
            shown_risks = object.build_risk_summary(shown_workbook)
            messages.warning(self.request, STALE_ATTACK_PATHS_WARNING)

        def shown(artifacts):
            if not benchmark_counts_stale:
                return artifacts
            return benchmark_results.withheld_projection(object, shown_workbook, artifacts)[1]

        ctx = super().get_context_data(object=object, **kwargs)
        ctx["project_extra_fields_spec"] = ExtraFieldSpec.objects.filter(target_model=Project._meta.label)
        ctx["export_templates"] = ReportTemplate.objects.filter(
            Q(doc_type__doc_type__iexact="project_docx") | Q(doc_type__doc_type__iexact="pptx")
        ).filter(Q(client=object.client) | Q(client__isnull=True))
        project_type_name = getattr(getattr(object, "project_type", None), "project_type", None)
        scoping_state = normalize_project_scoping(object.scoping)
        questions, required_files = build_data_configuration(
            shown_workbook,
            project_type_name,
            data_artifacts=shown_artifacts,
            project_risks=object.current_risks() if shown_risks is None else shown_risks,
            scoping=scoping_state,
        )
        _log_memory_checkpoint("after build_data_configuration")
        ctx["workbook_form"] = ProjectWorkbookForm()
        # A card's stored values in the shape the card reads now, for a project not worked out
        # again since its fields changed (review CW-CC-04). Nothing stored changes here.
        normalized_workbook = adapt_stored_workbook(object, normalize_workbook_payload(shown_workbook))
        _log_memory_checkpoint("after normalize_workbook_payload")
        # build_workbook_sections() does a full recursive deep-walk of the
        # entire workbook_data tree (see _normalise_workbook_value in
        # workbook.py), and the result is only ever rendered when the legacy
        # `workbook_file` upload is set (project_detail.html gates the
        # {% include workbook_value.html %} loop behind `project.workbook_file`).
        # No current project uses that legacy field -- every project now
        # drives the Workbook UI from workbook_data/data_artifacts directly --
        # so skip the computation entirely rather than paying its cost
        # (which scales with workbook_data size) on every single page load
        # for a result nothing ever displays.
        ctx["workbook_sections"] = (
            build_workbook_sections(normalized_workbook) if object.workbook_file else []
        )
        _log_memory_checkpoint("after build_workbook_sections")
        ctx["data_file_form"] = ProjectDataFileForm()
        ctx["data_questions"] = questions
        normalized_responses = prepare_data_responses_initial(
            object.data_responses,
            project_type_name,
        )
        _log_memory_checkpoint("after prepare_data_responses_initial")
        data_responses_form = ProjectDataResponsesForm(
            question_definitions=questions,
            initial=normalized_responses,
        )
        ctx["data_responses_form"] = data_responses_form
        ctx["pending_question_sections_count"] = _count_pending_question_sections(
            questions, normalized_responses
        )
        ctx["project_scoping_json"] = scoping_state
        ctx["project_scoping_weights_json"] = {
            category: {option: float(weight) for option, weight in weights.items()}
            for category, weights in object.scoping_weights.items()
        }
        ctx["project_scoping_weight_gaps_json"] = object.scoping_weight_gaps()
        ctx["project_scoping_config_json"] = {
            key: {"label": value.get("label"), "options": value.get("options", {})}
            for key, value in object.get_scoping_configuration().items()
        }
        ca_resolved = object._ca_resolved() if object.is_ca_model else {}
        ctx["ca_scope_json"] = (
            {
                "depth": object.ca_depth,
                "is_express": object.ca_is_express,
                "band": object.ca_band,
                "item_ids": ca_resolved.get("item_ids") or [],
                "option_flags": ca_resolved.get("option_flags") or {},
                "not_performed": ca_resolved.get("not_performed") or [],
            }
            if object.is_ca_model
            else None
        )
        ctx["option_cards_json"] = build_option_cards(object, workbook=shown_workbook, artifacts=shown_artifacts)
        ctx["option_scoring_json"] = build_option_scoring(object)
        # The attack-path metrics and context file added with the new model:
        # the page draws their upload rows and rubric from these.
        ctx["attack_paths_extra_json"] = {
            "metrics": [
                {
                    "key": key,
                    "label": label,
                    "hint": ATTACK_PATHS_NEW_FILE_HINTS.get(key, ""),
                    "unknown": key in ATTACK_PATHS_UNKNOWN_COUNT_FUNCTIONS,
                    # The deferred AD checks say how the audit run went (``<metric>_run_status``).
                    "run_status": key in DEFERRED_CHECK_LOG_KEYS.values(),
                }
                for key, label in ATTACK_PATHS_NEW_METRIC_LABELS.items()
            ],
            "context": [
                {
                    "key": key,
                    "label": label,
                    "hint": ATTACK_PATHS_NEW_FILE_HINTS.get(key, ""),
                    "run_status": key in DEFERRED_CHECK_LOG_KEYS.values(),
                }
                for key, label in ATTACK_PATHS_CONTEXT_LABELS.items()
            ],
        }
        ctx["attack_paths_new_rubric"] = [
            {
                "label": ATTACK_PATHS_NEW_METRIC_LABELS.get(key, key),
                "cells": [dict(rows).get(score, "") for score in range(1, 7)],
            }
            for key, rows in ATTACK_PATHS_NEW_RUBRIC.items()
        ]
        ctx["ca_scope_differences"] = ca_scope_rules.scoping_differences(
            getattr(object, "ca_scope", None), scoping_state
        )
        ctx["ai_review_sections"] = _build_ai_review_sections(scoping_state, getattr(object, "ai_review", {}))
        _log_memory_checkpoint("after _build_ai_review_sections")
        ctx["risk_score_map_json"] = {
            risk: {"min": float(bounds[0]), "max": float(bounds[1])}
            for risk, bounds in RiskScoreRangeMapping.get_risk_score_map().items()
        }
        scoring_settings = ScoringConfiguration.get_values()
        ctx["scoring_config_json"] = {
            "area_exponent": float(scoring_settings.area_score_exponent),
            "overall_exponent": float(scoring_settings.overall_score_exponent),
            "wireless_overall_weight": float(scoring_settings.wireless_overall_weight),
        }
        if benchmark_counts_stale and benchmark_results.held_platforms(object):
            messages.warning(self.request, STALE_COUNTS_WARNING)
        ctx["workbook_data_json"] = normalized_workbook
        ctx["ad_threshold_map_json"] = load_ad_threshold_map()
        ctx["password_compliance_matrix_json"] = load_password_compliance_matrix()
        ctx["data_responses_fields"] = {
            definition["key"]: data_responses_form[definition["key"]]
            for definition in questions
            if definition["key"] in data_responses_form.fields
        }
        _log_memory_checkpoint("after workbook_data_json/threshold maps/data_responses_fields")
        data_files = object.data_files.all()
        ctx["data_files"] = data_files
        required_file_lookup = {
            data_file.requirement_slug: data_file
            for data_file in data_files
            if data_file.requirement_slug
        }
        dns_issue_counts: Dict[str, int] = {}
        artifacts = normalize_nexpose_artifacts_map(object.data_artifacts or {})
        _log_memory_checkpoint("after normalize_nexpose_artifacts_map")
        artifacts_updated = False
        object.data_artifacts = artifacts
        ctx["project_data_artifacts_json"] = shown(_strip_large_unused_artifacts(artifacts))
        _log_memory_checkpoint("after _strip_large_unused_artifacts")
        matrix_gap_summary = summarize_nexpose_matrix_gaps(artifacts)
        ctx["nexpose_matrix_gap_summary"] = matrix_gap_summary
        ctx["has_nexpose_matrix_gaps"] = bool(matrix_gap_summary)
        web_issue_gap_summary = summarize_web_issue_matrix_gaps(artifacts)
        ctx["web_issue_matrix_gap_summary"] = web_issue_gap_summary
        ctx["has_web_issue_matrix_gaps"] = bool(web_issue_gap_summary)
        processed_cards, artifacts_updated = _build_processed_cards(
            object, artifacts, required_file_lookup
        )
        _log_memory_checkpoint("after _build_processed_cards")
        if artifacts_updated:
            processed_cards = _save_processed_cards(
                object, required_file_lookup, processed_cards, self.request.user
            )
            ctx["project_data_artifacts_json"] = shown(_strip_large_unused_artifacts(object.data_artifacts or {}))
        ctx["processed_data_cards"] = processed_cards
        cap_payload = object.cap if isinstance(object.cap, dict) else {}
        nexpose_section = cap_payload.get("nexpose") if isinstance(cap_payload, dict) else None
        if not isinstance(nexpose_section, dict):
            nexpose_section = {}
        ctx["nexpose_distilled"] = bool(nexpose_section.get("distilled"))
        for dns_entry in artifacts.get("dns_issues", []) or []:
            domain = (dns_entry.get("domain") or "").strip()
            if domain:
                dns_issue_counts[domain.lower()] = len(dns_entry.get("issues") or [])

        ip_cards = []
        for artifact_type in IP_ARTIFACT_ORDER:
            definition = IP_ARTIFACT_DEFINITIONS[artifact_type]
            existing = required_file_lookup.get(definition.slug)
            card_entry = {
                "type": artifact_type,
                "label": definition.label,
                "slug": definition.slug,
                "artifact_key": definition.artifact_key,
                "existing": existing,
                "ip_count": len(artifacts.get(definition.artifact_key) or []),
            }
            ip_cards.append(card_entry)

        nexpose_requirement_labels = {
            "external_nexpose_xml.xml",
            "internal_nexpose_xml.xml",
            "iot_nexpose_xml.xml",
        }
        burp_requirement_labels = {"burp_xml.xml"}
        reordered_requirements = []
        nexpose_requirements = []
        burp_insert_index = None
        for requirement in required_files:
            label = (requirement.get("label") or "").strip().lower()
            if label in nexpose_requirement_labels:
                nexpose_requirements.append(requirement)
                continue
            reordered_requirements.append(requirement)
            if label in burp_requirement_labels:
                burp_insert_index = len(reordered_requirements)
        if nexpose_requirements:
            if burp_insert_index is None:
                reordered_requirements.extend(nexpose_requirements)
            else:
                reordered_requirements[burp_insert_index:burp_insert_index] = nexpose_requirements
        required_files = reordered_requirements

        supplemental_cards = [
            {"card_type": "ip", "data": card} for card in ip_cards
        ]
        for requirement in required_files:
            label = (requirement.get("label") or "").strip().lower()
            slug = requirement.get("slug")
            existing = required_file_lookup.get(slug) if slug else None
            if slug:
                requirement["existing"] = existing
            artifact_key = resolve_nexpose_requirement_artifact_key(requirement)
            requirement["artifact_key"] = artifact_key
            requirement["missing_matrix_entries"] = (
                matrix_gap_summary.get(artifact_key, []) if artifact_key else []
            )
            requirement["missing_web_matrix_entries"] = (
                web_issue_gap_summary if label == "burp_xml.xml" else []
            )
            if existing and label == "dns_report.csv":
                candidate_values = [
                    existing.requirement_context,
                    existing.description,
                    existing.filename,
                ]
                fail_count = None
                seen_candidates: Set[str] = set()
                for candidate in candidate_values:
                    key = (candidate or "").strip().lower()
                    if not key or key in seen_candidates:
                        continue
                    seen_candidates.add(key)
                    if key in dns_issue_counts:
                        fail_count = dns_issue_counts[key]
                        break
                if fail_count is None:
                    fail_count = 0
                requirement["parsed_fail_count"] = fail_count
                setattr(existing, "parsed_fail_count", fail_count)
            supplemental_cards.append({"card_type": "required", "data": requirement})

        ctx["required_data_files"] = required_files
        ctx["supplemental_cards"] = supplemental_cards
        ctx["ip_artifact_cards"] = ip_cards
        _log_memory_checkpoint("after ip_cards/required_files/supplemental_cards")
        ctx.update(CollabModelUpdate.context_data(
            self.request.user,
            object.pk,
            None,
        ))
        _log_memory_checkpoint("after CollabModelUpdate.context_data")

        bhc = BloodHoundConfiguration.get_solo()
        ctx["global_bloodhound_config"] = bhc

        if object.has_bloodhound_api():
            ctx["bhc_api"] = object
        elif bhc.has_bloodhound_api():
            ctx["bhc_api"] = bhc
        else:
            ctx["bhc_api"] = None

        _log_memory_checkpoint("end of get_context_data")
        return ctx


class ProjectWorkbookUpload(RoleBasedAccessControlMixin, SingleObjectMixin, View):
    """Handle workbook uploads and removals for a project."""

    model = Project

    def test_func(self):
        return self.get_object().user_can_edit(self.request.user)

    def handle_no_permission(self):
        messages.error(self.request, "You do not have permission to modify that project.")
        return redirect("home:dashboard")

    def get_success_url(self):
        return reverse("rolodex:project_detail", kwargs={"pk": self.get_object().pk}) + "#workbook"

    def post(self, request, *args, **kwargs):
        project = self.get_object()
        locked = _lock_project_for_user(project, request.user)
        if locked == LOCK_BUSY:
            messages.error(request, PROJECT_BUSY_MESSAGE)
            return redirect(self.get_success_url())
        if locked == LOCK_DENIED:
            # Access was withdrawn while this request waited for the lock:
            # nothing is deleted or replaced.
            return self.handle_no_permission()

        if request.POST.get("clear_workbook"):
            if project.workbook_file:
                project.workbook_file.delete(save=False)
            for data_file in list(project.data_files.all()):
                if data_file.file:
                    data_file.file.delete(save=False)
                data_file.delete()
            # Generated workbooks (Nexpose/firewall metrics XLSX) aren't
            # ProjectDataFile rows -- clearing the workbook needs to drop
            # these too, or they're orphaned in storage with nothing left
            # pointing at them once data_artifacts is reset below.
            for artifact_file in list(project.artifact_files.all()):
                if artifact_file.file:
                    artifact_file.file.delete(save=False)
                artifact_file.delete()
            project.workbook_file = None
            project.workbook_data = {}
            project.data_responses = {}
            project.save(
                update_fields=[
                    "workbook_file",
                    "workbook_data",
                    "data_responses",
                ]
            )
            project.rebuild_data_artifacts()
            messages.success(request, "Workbook removed for this project.")
            return redirect(self.get_success_url())

        form = ProjectWorkbookForm(request.POST, request.FILES)
        if form.is_valid():
            workbook_file = form.cleaned_data["workbook_file"]
            parsed = form.cleaned_data.get("parsed_workbook", {})
            if hasattr(workbook_file, "seek"):
                workbook_file.seek(0)
            # The workbook this one replaces is kept until the import has
            # been saved and the project rebuilt from it. If either fails,
            # the request's transaction is undone and the project still has
            # its earlier workbook, file included.
            previous_storage = project.workbook_file.storage if project.workbook_file else None
            previous_name = project.workbook_file.name if project.workbook_file else ""
            project.workbook_file = workbook_file
            project.workbook_data = parsed
            project.data_responses = ensure_data_responses_defaults({})
            try:
                if project.is_ca_model:
                    # An imported workbook replaces the typed values. Of an
                    # option that has a scorer it can carry one thing: a
                    # score typed for an option whose computed score is
                    # advisory, recorded as typed in by this import. It
                    # cannot carry a computed score, an override, who made
                    # one or why: those are the server's to write. The
                    # scores worked out from the evidence are worked out
                    # again here, so none is taken from the file.
                    project.workbook_data = drop_imported_overrides(project.workbook_data, user=request.user)
                    project.save()
                    project.rebuild_data_artifacts(changed_file_ids=set())
                else:
                    project.save()
            except Exception:
                # Nothing is kept of the import, the file it stored included.
                stored = project.workbook_file
                if stored and getattr(stored, "_committed", False) and stored.name and stored.name != previous_name:
                    try:
                        stored.storage.delete(stored.name)
                    except Exception:  # pylint: disable=broad-except
                        logger.exception("Could not remove the workbook file of a failed import")
                raise
            new_name = project.workbook_file.name if project.workbook_file else ""
            if previous_storage is not None and previous_name and previous_name != new_name:

                def _remove_previous_workbook(storage=previous_storage, name=previous_name):
                    try:
                        storage.delete(name)
                    except Exception:  # pylint: disable=broad-except
                        logger.exception("Could not remove the workbook file that was replaced")

                transaction.on_commit(_remove_previous_workbook)
            messages.success(request, "Workbook uploaded successfully.")
        else:
            error_message = form.errors.as_text()
            if error_message:
                messages.error(request, error_message)
            else:
                messages.error(
                    request,
                    "Unable to upload workbook. Please ensure you selected a valid JSON file.",
                )
        return redirect(self.get_success_url())


class ProjectShareFindingsExport(RoleBasedAccessControlMixin, SingleObjectMixin, View):
    """Produce the full-path file share findings workbook for a project.

    The report and every other export mask the path of a file share finding.
    This workbook is the exception: it is made only when someone who may edit
    the project asks for it, it is never bundled with another download, and
    each one is recorded in :model:`rolodex.ShareFindingsExportLog`.
    """

    model = Project

    def test_func(self):
        return self.get_object().user_can_edit(self.request.user)

    def handle_no_permission(self):
        return ForbiddenJsonResponse()

    def post(self, request, *args, **kwargs):
        from ghostwriter.reporting.supplemental_export import (
            ShareFindingsExportTooLarge,
            build_share_findings_export,
        )

        project = self.get_object()
        artifacts = project.data_artifacts if isinstance(project.data_artifacts, dict) else {}
        findings = artifacts.get("shares_findings")
        if not isinstance(findings, list) or not findings:
            return JsonResponse(
                {"error": "No file share findings have been uploaded for this project."}, status=404
            )

        try:
            file_name, content, row_count = build_share_findings_export(project)
        except ShareFindingsExportTooLarge as exc:
            # Nothing was produced, so nothing is logged as exported.
            return JsonResponse({"error": str(exc)}, status=413)
        ShareFindingsExportLog.objects.create(
            project=project,
            user=request.user,
            username=request.user.get_username(),
            row_count=row_count,
        )
        logger.info(
            "Full-path file share findings exported for project %s by %s (%s rows)",
            project.pk,
            request.user.get_username(),
            row_count,
        )
        response = HttpResponse(
            content,
            content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )
        response["Content-Disposition"] = f'attachment; filename="{file_name}"'
        response["Cache-Control"] = "no-store"
        response["X-Content-Type-Options"] = "nosniff"
        return response


class ProjectWorkbookDataUpdate(RoleBasedAccessControlMixin, SingleObjectMixin, View):
    """Handle inline workbook data updates for a project."""

    model = Project

    @staticmethod
    def _parse_osint_csv(upload) -> tuple[Optional[list[dict[str, str]]], Optional[dict[str, int]], Optional[str]]:
        required_headers = {
            "domain": "Domain",
            "hostname": "Hostname",
            "altnames": "altNames",
            "ip": "IP",
            "port": "Port",
            "info": "Info",
            "tools": "tools",
        }
        try:
            content = upload.read().decode("utf-8-sig")
        except Exception:
            return None, None, None, "Unable to read the uploaded CSV file."

        reader = csv.DictReader(io.StringIO(content))
        header_lookup = {header.lower(): header for header in (reader.fieldnames or [])}
        missing_headers = [
            label for key, label in required_headers.items() if key not in header_lookup
        ]
        if missing_headers:
            return None, None, f"Missing required OSINT headers: {', '.join(missing_headers)}"

        rows: list[dict[str, str]] = []
        domain_set: set[str] = set()
        hostname_set: set[str] = set()
        ip_set: set[str] = set()
        for row in reader:
            normalized_row: dict[str, str] = {}
            for key, label in required_headers.items():
                source_header = header_lookup.get(key) or label
                normalized_row[label] = (row.get(source_header) or "").strip()
            rows.append(normalized_row)
            domain_value = normalized_row.get("Domain", "").strip().lower()
            hostname_value = normalized_row.get("Hostname", "").strip().lower()
            ip_value = normalized_row.get("IP", "").strip().lower()
            if domain_value:
                domain_set.add(domain_value)
            if hostname_value:
                hostname_set.add(hostname_value)
            if ip_value:
                ip_set.add(ip_value)

        metrics = {
            "total_domains": len(domain_set),
            "total_hostnames": len(hostname_set),
            "total_ips": len(ip_set),
        }
        return rows, metrics, None

    @staticmethod
    def _parse_snmp_csv(
        upload,
    ) -> tuple[
        Optional[list[dict[str, str]]],
        Optional[dict[str, Any]],
        Optional[list[str]],
        Optional[str],
    ]:
        required_headers = {
            "host": "Host",
            "string": "String",
            "access": "Access",
            "desc": "Desc",
        }

        try:
            content = upload.read().decode("utf-8-sig")
        except Exception:
            return None, None, None, "Unable to read the uploaded CSV file."

        reader = csv.DictReader(io.StringIO(content))
        header_lookup = {header.lower(): header for header in (reader.fieldnames or [])}
        missing_headers = [
            label for key, label in required_headers.items() if key not in header_lookup
        ]
        if missing_headers:
            return None, None, None, f"Missing required SNMP headers: {', '.join(missing_headers)}"

        rows: list[dict[str, str]] = []
        host_set: set[str] = set()
        has_read_write = False

        for row in reader:
            normalized_row: dict[str, str] = {}
            has_value = False
            for key, label in required_headers.items():
                source_header = header_lookup.get(key) or label
                value = (row.get(source_header) or "").strip()
                normalized_row[label] = value
                has_value = has_value or bool(value)

            if not has_value:
                continue

            rows.append(normalized_row)
            host_value = normalized_row.get("Host", "").strip().lower()
            access_value = normalized_row.get("Access", "").strip().lower()
            if host_value:
                host_set.add(host_value)
            if access_value == "read-write":
                has_read_write = True

        metrics: dict[str, Any] = {
            "total_strings": len(rows),
            "total_systems": len(host_set),
            "read_write_access": "Yes" if has_read_write else "No",
        }

        hosts = sorted(host_set)

        return rows, metrics, hosts, None

    @staticmethod
    def _round_metric_value(value: Any) -> Optional[int]:
        """Coerce numeric values to an integer, rounding half away from zero."""

        if value in (None, ""):
            return None

        parsed: Optional[float]
        if isinstance(value, bool):
            parsed = float(int(value))
        elif isinstance(value, (int, float)):
            parsed = float(value)
        else:
            text = str(value).strip()
            if not text:
                return None
            try:
                parsed = float(text)
            except ValueError:
                return None

        if parsed is None or math.isnan(parsed) or math.isinf(parsed):
            return None

        return int(parsed + 0.5) if parsed >= 0 else int(parsed - 0.5)

    @classmethod
    def _extract_exec_summary_pass_fail(
        cls,
        xlsx_bytes: bytes,
        *,
        context_label: str,
    ) -> tuple[Optional[dict[str, int]], Optional[str]]:
        workbook = None
        try:
            workbook = load_workbook(io.BytesIO(xlsx_bytes), read_only=True, data_only=True)
        except InvalidFileException:
            return (
                None,
                f"{context_label} file could not be read as an .xlsx workbook.",
            )
        except Exception:
            logger.exception("Unexpected error parsing %s workbook", context_label)
            return (
                None,
                f"{context_label} file could not be read as an .xlsx workbook.",
            )

        try:
            if "ExecSummary" not in workbook.sheetnames:
                return (
                    None,
                    f"{context_label} file is missing required worksheet: ExecSummary.",
                )

            summary = workbook["ExecSummary"]
            pass_value = cls._round_metric_value(summary["A4"].value)
            fail_value = cls._round_metric_value(summary["B4"].value)
            if pass_value is None or fail_value is None:
                return (
                    None,
                    f"{context_label} file is missing valid numeric values in ExecSummary cells A4/B4.",
                )

            return {"pass": pass_value, "fail": fail_value}, None
        finally:
            workbook.close()

    @classmethod
    def _extract_system_configuration_metrics(
        cls,
        xlsx_bytes: bytes,
    ) -> tuple[Optional[dict[str, int]], Optional[str]]:
        workbook = None
        try:
            workbook = load_workbook(io.BytesIO(xlsx_bytes), read_only=True, data_only=True)
        except InvalidFileException:
            return None, "System configuration file could not be read as an .xlsx workbook."
        except Exception:
            logger.exception("Unexpected error parsing system configuration workbook")
            return None, "System configuration file could not be read as an .xlsx workbook."

        try:
            if "ExecSummary" not in workbook.sheetnames:
                return None, "System configuration file is missing required worksheet: ExecSummary."

            summary = workbook["ExecSummary"]
            average_pass = cls._round_metric_value(summary["I16"].value)
            average_fail = cls._round_metric_value(summary["J16"].value)
            if average_pass is None or average_fail is None:
                return (
                    None,
                    "System configuration file is missing valid numeric values in ExecSummary cells I16/J16.",
                )

            unique_pass_titles: set[str] = set()
            unique_fail_titles: set[str] = set()
            for sheet_name in workbook.sheetnames:
                if sheet_name == "ExecSummary":
                    continue

                sheet = workbook[sheet_name]
                header_row = next(sheet.iter_rows(min_row=1, max_row=1, values_only=True), None)
                if not header_row:
                    return (
                        None,
                        f"System configuration worksheet '{sheet_name}' is missing required headers: Status, Title.",
                    )

                header_map: dict[str, int] = {}
                for idx, header_value in enumerate(header_row):
                    if isinstance(header_value, str):
                        key = header_value.strip()
                        if key and key not in header_map:
                            header_map[key] = idx

                missing = [header for header in ("Status", "Title") if header not in header_map]
                if missing:
                    return (
                        None,
                        f"System configuration worksheet '{sheet_name}' is missing required headers: {', '.join(missing)}.",
                    )

                status_index = header_map["Status"]
                title_index = header_map["Title"]
                for row in sheet.iter_rows(min_row=2, values_only=True):
                    status_raw = row[status_index] if status_index < len(row) else None
                    title_raw = row[title_index] if title_index < len(row) else None
                    status_text = str(status_raw).strip().lower() if status_raw is not None else ""
                    title_text = str(title_raw).strip() if title_raw is not None else ""
                    if not status_text or not title_text:
                        continue
                    if status_text == "pass":
                        unique_pass_titles.add(title_text)
                    elif status_text == "fail":
                        unique_fail_titles.add(title_text)

            metrics = {
                "average_pass": average_pass,
                "average_fail": average_fail,
                "unique_pass": len(unique_pass_titles),
                "unique_fail": len(unique_fail_titles),
            }
            return metrics, None
        finally:
            workbook.close()

    @staticmethod
    def _parse_dns_csv(upload) -> tuple[
        Optional[list[dict[str, str]]],
        Optional[int],
        Optional[set[str]],
        Optional[bytes],
        Optional[str],
    ]:
        try:
            raw_bytes = upload.read()
            content = raw_bytes.decode("utf-8-sig")
        except Exception:
            return None, None, None, None, "Unable to read the uploaded CSV file."

        reader = csv.DictReader(io.StringIO(content))
        rows: list[dict[str, str]] = []
        fail_count = 0
        unique_tests: set[str] = set()

        for row in reader:
            normalized_row: dict[str, str] = {
                header.strip(): (row.get(header) or "").strip()
                for header in (reader.fieldnames or [])
            }
            rows.append(normalized_row)
            status_value = (normalized_row.get("Status") or normalized_row.get("status") or "").strip()
            if status_value.upper() == "FAIL":
                fail_count += 1
                test_value = (normalized_row.get("Test") or normalized_row.get("test") or "").strip()
                if test_value:
                    unique_tests.add(test_value)

        return rows, fail_count, unique_tests, raw_bytes, None

    @staticmethod
    def _parse_dns_xml(upload) -> tuple[
        Optional[list[dict[str, str]]], Optional[str], Optional[str], Optional[bytes], Optional[str]
    ]:
        try:
            raw_bytes = upload.read()
            content = raw_bytes.decode("utf-8-sig")
        except Exception:
            return None, None, None, None, "Unable to read the uploaded XML file."

        try:
            root = ElementTree.fromstring(content)
        except ElementTree.ParseError:
            return None, None, None, None, "Unable to parse the uploaded XML file."

        records: list[dict[str, str]] = []
        domain_name: Optional[str] = None
        zone_transfer: Optional[str] = None

        for element in root.findall("record"):
            record_entry: dict[str, str] = {key: (value or "").strip() for key, value in element.attrib.items()}
            if record_entry:
                records.append(record_entry)
            if zone_transfer is None:
                transfer_state = record_entry.get("zone_transfer")
                if transfer_state and transfer_state.strip().lower() != "failed":
                    zone_transfer = "yes"

        domain_node = root.find("domain")
        if domain_node is not None:
            domain_name = (domain_node.attrib.get("domain_name") or "").strip() or None

        if zone_transfer is None:
            zone_transfer = "no"

        return records, domain_name, zone_transfer, raw_bytes, None

    @staticmethod
    def _parse_endpoint_csv(upload) -> tuple[Optional[list[dict[str, Any]]], Optional[int], Optional[int], Optional[str]]:
        required_headers = {
            "online_status": "Online_Status",
            "computer": "Computer",
            "username": "Username",
            "securityproduct": "SecurityProduct",
            "version": "Version",
            "status": "Status",
            "lastupdated": "LastUpdated",
            "running": "Running",
            "vtp_enabled": "VTP_Enabled",
            "ssid": "SSID",
            "method": "Method",
        }

        try:
            raw_bytes = upload.read()
        except Exception:
            return None, None, None, "Unable to read the uploaded CSV file."

        content: Optional[str] = None
        for encoding in ("utf-8-sig", "utf-16", "utf-16le", "utf-16be", "latin-1"):
            try:
                content = raw_bytes.decode(encoding)
                break
            except Exception:
                continue
        if content is None:
            try:
                content = raw_bytes.decode("utf-8", errors="replace")
            except Exception:
                return None, None, None, "Unable to decode the uploaded CSV file."

        # Strip null bytes that can break CSV parsing
        if "\x00" in content:
            content = content.replace("\x00", "")

        sample = content[:2048]
        candidate_delimiters = [",", ";", "\t", "|"]
        delimiter = ","
        best_match_count = -1
        best_dialect: Optional[csv.Dialect] = None

        for candidate in candidate_delimiters:
            reader = csv.DictReader(io.StringIO(content), delimiter=candidate)
            header_lookup = {
                (header or "").lower().strip(): header
                for header in (reader.fieldnames or [])
            }
            match_count = sum(1 for key in required_headers if key in header_lookup)
            if match_count == len(required_headers):
                delimiter = candidate
                best_match_count = match_count
                break
            if match_count > best_match_count:
                best_match_count = match_count
                delimiter = candidate

        try:
            sniffed = csv.Sniffer().sniff(sample, delimiters="".join(candidate_delimiters))
            reader = csv.DictReader(io.StringIO(content), dialect=sniffed)
            sniff_header_lookup = {
                (header or "").lower().strip(): header
                for header in (reader.fieldnames or [])
            }
            sniff_match_count = sum(1 for key in required_headers if key in sniff_header_lookup)
            if sniff_match_count > best_match_count:
                delimiter = sniffed.delimiter
                best_dialect = sniffed
                best_match_count = sniff_match_count
        except csv.Error:
            pass

        reader = (
            csv.DictReader(io.StringIO(content), dialect=best_dialect)
            if best_dialect is not None
            else csv.DictReader(io.StringIO(content), delimiter=delimiter)
        )
        header_lookup = {
            (header or "").lower().strip(): header
            for header in (reader.fieldnames or [])
        }

        missing_headers = [
            label
            for key, label in required_headers.items()
            if key not in header_lookup
        ]
        if missing_headers:
            return (
                None,
                None,
                None,
                f"Missing required Endpoint headers: {', '.join(missing_headers)}",
            )

        computer_map: dict[str, dict[str, Any]] = {}

        for row in reader:
            computer_value = (row.get(header_lookup["computer"]) or "").strip()
            if not computer_value:
                continue
            key = computer_value.lower()
            online_status = (row.get(header_lookup["online_status"]) or "").strip()
            username_value = (row.get(header_lookup["username"]) or "").strip()
            security_product_value = (row.get(header_lookup["securityproduct"]) or "").strip()
            version_value = (row.get(header_lookup["version"]) or "").strip()
            status_value = (row.get(header_lookup["status"]) or "").strip()
            last_updated_value = (row.get(header_lookup["lastupdated"]) or "").strip()
            running_value = (row.get(header_lookup["running"]) or "").strip()
            vtp_enabled_value = (row.get(header_lookup["vtp_enabled"]) or "").strip()
            ssid_value = (row.get(header_lookup["ssid"]) or "").strip()
            method_value = (row.get(header_lookup["method"]) or "").strip()

            existing = computer_map.get(key)
            if existing is None:
                existing = {
                    "Computer": computer_value,
                    "Online_Status": online_status,
                }
                computer_map[key] = existing

            if online_status.lower() != "online":
                continue

            if method_value:
                existing["method"] = method_value

            username_normalized = username_value.lower()
            if username_normalized not in {"", "n/a", "-"}:
                usernames = set(existing.get("usernames") or [])
                usernames.add(username_value)
                existing["usernames"] = sorted(usernames)

            if security_product_value and security_product_value.lower() not in {"n/a", "-"}:
                products = existing.get("securityproducts") or []
                product_lookup = {product.get("SecurityProduct", ""): product for product in products if isinstance(product, Mapping)}
                product_entry = product_lookup.get(security_product_value)
                if product_entry is None:
                    product_entry = {"SecurityProduct": security_product_value}
                    products.append(product_entry)
                product_entry["Version"] = version_value
                product_entry["Status"] = status_value
                product_entry["LastUpdated"] = last_updated_value
                product_entry["Running"] = running_value
                product_entry["VTP_Enabled"] = vtp_enabled_value
                existing["securityproducts"] = products

            if ssid_value and ssid_value.lower() not in {"n/a", "-"}:
                ssids = set(existing.get("ssids") or [])
                ssids.add(ssid_value)
                existing["ssids"] = sorted(ssids)

        systems_ood = 0
        wifi_count = 0
        for computer in computer_map.values():
            if str(computer.get("Online_Status", "")).strip().lower() != "online":
                continue
            products = computer.get("securityproducts") or []
            has_up_to_date = any(
                isinstance(product, Mapping)
                and str(product.get("Status", "")).strip() == "Enabled, UpToDate"
                for product in products
            )
            if not has_up_to_date:
                systems_ood += 1

            ssids = computer.get("ssids") or []
            if ssids:
                wifi_count += 1

        return list(computer_map.values()), systems_ood, wifi_count, None


    @staticmethod
    def _render_endpoint_metrics_workbook(
        domain: str,
        rows: List[List[Any]],
        wifi_rows: List[List[Any]],
        ood_rows: List[List[Any]],
    ) -> Optional[bytes]:
        """Create an XLSX workbook for endpoint metrics.

        The cells hold text from the uploaded endpoint file (computer names, usernames,
        SSIDs, security products and versions). Every cell is written as what it holds,
        as in the password workbook: text such as ``=1+1`` stays text, never a formula,
        and nothing becomes a hyperlink. Text longer than a cell may hold is cut with a
        mark that says so, never silently. The domain tab is named from the file too, so
        its name is made one Excel accepts and that no other tab has.
        """

        buffer = io.BytesIO()
        workbook = Workbook(
            buffer,
            {
                "in_memory": True,
                "strings_to_formulas": False,
                "strings_to_urls": False,
                "strings_to_numbers": False,
            },
        )

        header_format = workbook.add_format(
            {"bold": True, "border": 1, "bg_color": "#0066CC", "font_color": "white"}
        )
        text_format = workbook.add_format({"text_wrap": True, "border": 1})
        banded_text_format = workbook.add_format(
            {"text_wrap": True, "border": 1, "bg_color": "#99CCFF"}
        )

        # The fixed tabs keep their names; a domain tab that would repeat one of them
        # gets a suffix instead.
        names = _SheetNames()
        wifi_name = names.claim("WiFi")
        ood_name = names.claim("OOD")
        domain_sheet = workbook.add_worksheet(names.claim(domain or "Endpoint"))
        wifi_sheet = workbook.add_worksheet(wifi_name)
        ood_sheet = workbook.add_worksheet(ood_name)

        domain_headers = [
            "Online_Status",
            "Computer",
            "Username",
            "SecurityProduct",
            "Version",
            "Status",
            "LastUpdated",
            "Running",
            "VTP_Enabled",
            "SSID",
            "Method",
        ]
        wifi_headers = ["Computer", "SSID"]
        ood_headers = ["Computer"]

        def _cell_value(value: Any) -> Any:
            # Numbers and blanks are written as they are; anything else is text.
            if value is None or isinstance(value, (bool, int, float)):
                return value
            return fit_cell_text(str(value))

        def _write_table(
            worksheet: Worksheet, headers: list[str], data_rows: list[list[Any]]
        ) -> None:
            column_widths: list[int] = [len(header) for header in headers]
            for col, header in enumerate(headers):
                _write_literal_cell(worksheet, 0, col, header, header_format)

            for row_index, row_values in enumerate(data_rows, start=1):
                row_format = banded_text_format if row_index % 2 == 0 else text_format
                for col, value in enumerate(row_values):
                    value = _cell_value(value)
                    _write_literal_cell(worksheet, row_index, col, value, row_format)
                    if col >= len(column_widths):
                        column_widths.append(0)
                    column_widths[col] = max(column_widths[col], len(str(value)))

            for col, width in enumerate(column_widths):
                worksheet.set_column(col, col, min(max(width + 2, 10), 60))

        _write_table(domain_sheet, domain_headers, rows)
        _write_table(wifi_sheet, wifi_headers, wifi_rows)
        _write_table(ood_sheet, ood_headers, ood_rows)

        workbook.close()
        return buffer.getvalue()

    @staticmethod
    def _build_endpoint_metrics_payload(
        domain: str,
        computers: List[Dict[str, Any]],
        *,
        systems_ood: Optional[int] = None,
        wifi_count: Optional[int] = None,
        file_name: Optional[str] = None,
        render: bool = True,
    ) -> Dict[str, Any]:
        """Create summary metrics and workbook payload for Endpoint data.

        With ``render`` false, only the summary: no workbook is made (the
        project page's card counts the computers without one).
        """

        normalized_domain = (domain or "").strip() or "Endpoint"
        rows: List[List[str]] = []
        wifi_rows: List[List[str]] = []
        ood_rows: List[List[str]] = []

        total_computers = 0
        online_count = 0
        computed_ood = 0
        computed_wifi = 0

        def _normalize(value: Any, default: str = "-") -> str:
            text = str(value).strip() if value not in (None, "") else ""
            return text or default

        for computer in computers or []:
            if not isinstance(computer, dict):
                continue

            total_computers += 1
            online_status = _normalize(computer.get("Online_Status"), "")
            computer_name = _normalize(computer.get("Computer"))
            method_value = _normalize(computer.get("method") or computer.get("Method"))
            is_online = online_status.lower() == "online"

            if not is_online:
                # computer_name (above) is already available here -- only
                # the per-security-product/username/SSID detail columns are
                # genuinely unavailable for a system that wasn't fully
                # scanned (e.g. "Unreachable", "AdminRestricted", or any
                # other non-"Online" status this ingestion produces).
                rows.append(
                    [
                        online_status,
                        computer_name,
                        "N/A",
                        "N/A",
                        "N/A",
                        "N/A",
                        "N/A",
                        "N/A",
                        "N/A",
                        "N/A",
                        "N/A",
                    ]
                )
                continue

            online_count += 1
            products = computer.get("securityproducts") if isinstance(computer.get("securityproducts"), list) else []
            usernames = computer.get("usernames") if isinstance(computer.get("usernames"), list) else []
            ssids = computer.get("ssids") if isinstance(computer.get("ssids"), list) else []

            has_up_to_date = any(
                isinstance(product, Mapping)
                and str(product.get("Status", "")).strip() == "Enabled, UpToDate"
                for product in products
            )
            if not has_up_to_date:
                computed_ood += 1
                if computer_name not in {"", "-"}:
                    ood_rows.append([computer_name])

            if ssids:
                computed_wifi += 1

            created_row = False
            for product in products:
                if not isinstance(product, Mapping):
                    continue
                rows.append(
                    [
                        online_status,
                        computer_name,
                        "-",
                        _normalize(product.get("SecurityProduct")),
                        _normalize(product.get("Version")),
                        _normalize(product.get("Status")),
                        _normalize(product.get("LastUpdated")),
                        _normalize(product.get("Running")),
                        _normalize(product.get("VTP_Enabled")),
                        "-",
                        method_value,
                    ]
                )
                created_row = True

            for username in usernames:
                rows.append(
                    [
                        online_status,
                        computer_name,
                        _normalize(username),
                        "-",
                        "-",
                        "-",
                        "-",
                        "-",
                        "-",
                        "-",
                        method_value,
                    ]
                )
                created_row = True

            for ssid in ssids:
                normalized_ssid = _normalize(ssid)
                rows.append(
                    [
                        online_status,
                        computer_name,
                        "-",
                        "-",
                        "-",
                        "-",
                        "-",
                        "-",
                        "-",
                        normalized_ssid,
                        method_value,
                    ]
                )
                wifi_rows.append([computer_name, normalized_ssid])
                created_row = True

            if not created_row:
                rows.append(
                    [
                        online_status,
                        computer_name,
                        "-",
                        "-",
                        "-",
                        "-",
                        "-",
                        "-",
                        "-",
                        "-",
                        method_value,
                    ]
                )

        ood_value = systems_ood if systems_ood is not None else computed_ood
        wifi_value = wifi_count if wifi_count is not None else computed_wifi

        metrics_payload: Dict[str, Any] = {
            "domain": normalized_domain,
            "summary": {
                "total_computers": total_computers,
                "online_count": online_count,
                "systems_ood": ood_value,
                "wifi_count": wifi_value,
                "file_name": file_name or "",
            },
            "xlsx_filename": f"endpoint_data_{_slugify_identifier('endpoint', normalized_domain)}.xlsx",
        }
        if not render:
            return metrics_payload

        workbook_bytes = ProjectWorkbookDataUpdate._render_endpoint_metrics_workbook(
            normalized_domain, rows, wifi_rows, ood_rows
        )
        if workbook_bytes:
            metrics_payload["xlsx_base64"] = base64.b64encode(workbook_bytes).decode(
                "ascii"
            )
            # Which renderer wrote it: a cached workbook without this mark was
            # written before every cell was written literally.
            metrics_payload["xlsx_renderer"] = ENDPOINT_WORKBOOK_RENDERER

        return metrics_payload

    @staticmethod
    def _extract_dns_domains(payload: Optional[dict[str, Any]]) -> set[str]:
        domains: set[str] = set()
        if not isinstance(payload, dict):
            return domains
        records = payload.get("records") if isinstance(payload.get("records"), list) else []
        for record in records:
            if not isinstance(record, dict):
                continue
            domain = (record.get("domain") or "").strip()
            if domain:
                domains.add(domain.lower())
        return domains

    @staticmethod
    def _compute_dns_unique_total(records: Optional[list[dict[str, Any]]], findings: Any) -> Optional[int]:
        if not isinstance(records, list):
            return None
        if not isinstance(findings, dict):
            return None

        normalized_findings: dict[str, list[dict[str, Any]]] = {}
        for domain, rows in findings.items():
            if not isinstance(domain, str) or not isinstance(rows, list):
                continue
            normalized_findings[domain.lower()] = rows

        required_domains: list[str] = []
        for record in records:
            if not isinstance(record, dict):
                continue
            domain_value = (record.get("domain") or "").strip()
            if domain_value:
                required_domains.append(domain_value.lower())

        if not required_domains:
            return None

        if any(domain not in normalized_findings for domain in required_domains):
            return None

        unique_tests: set[str] = set()
        for domain in required_domains:
            for row in normalized_findings.get(domain, []):
                if not isinstance(row, dict):
                    continue
                status_value = (row.get("Status") or row.get("status") or "").strip().upper()
                if status_value != "FAIL":
                    continue
                test_value = (row.get("Test") or row.get("test") or "").strip()
                if test_value:
                    unique_tests.add(test_value)

        return len(unique_tests)

    @staticmethod
    def _parse_ad_csv(upload, required_headers: dict[str, str]) -> tuple[
        Optional[list[dict[str, str]]], Optional[str]
    ]:
        """Read one of the older Active Directory CSV files to the named columns.

        These files predate the option uploads and are read as they always
        were. The read is bounded like any other upload.
        """

        try:
            raw_bytes = read_bounded(upload, MAX_LEGACY_BYTES)
        except UploadError as exc:
            return None, str(exc)
        content = decode_upload_bytes(raw_bytes)
        if content is None:
            return None, "Unable to read the uploaded CSV file."
        return parse_delimited_text(content, required_headers)

    @staticmethod
    def _parse_ad_log(upload) -> tuple[Optional[dict[str, Any]], Optional[str], Optional[str]]:
        raw_bytes = upload.read()
        content = None

        for encoding in ("utf-8-sig", "utf-16", "utf-16le", "utf-16be"):
            try:
                content = raw_bytes.decode(encoding)
                break
            except UnicodeDecodeError:
                continue

        if content is None:
            try:
                content = raw_bytes.decode("utf-8", errors="replace")
            except Exception:
                return None, None, "Unable to read the uploaded AD log file."

        lines = content.splitlines()

        def _parse_first_int(value: str) -> Optional[int]:
            match = re.search(r"(-?[0-9,]+)", value)
            if not match:
                return None
            try:
                return int(match.group(1).replace(",", ""))
            except ValueError:
                return None

        enabled_accounts = None
        total_accounts = None
        for line in lines:
            lowered = line.lower()
            if enabled_accounts is None and "enabled users" in lowered:
                enabled_accounts = _parse_first_int(line)
            if total_accounts is None and "total users" in lowered:
                total_accounts = _parse_first_int(line)
            if enabled_accounts is not None and total_accounts is not None:
                break

        functionality_level = None
        if len(lines) >= 8:
            functionality_level = lines[7].strip() or None

        def _parse_section(
            label: str, mapping: dict[str, str], *, stop_at_blank: bool
        ) -> dict[str, Optional[int]]:
            results: dict[str, Optional[int]] = {}
            start_idx = None
            for idx, line in enumerate(lines):
                if line.strip().lower().startswith(label.lower()):
                    start_idx = idx
                    break

            if start_idx is None:
                return results

            for line in lines[start_idx + 1 :]:
                if stop_at_blank and not line.strip():
                    break
                if not line.strip():
                    continue
                if ":" not in line:
                    continue
                key_text, value_text = line.split(":", 1)
                mapped_key = mapping.get(key_text.strip().lower())
                if not mapped_key:
                    continue
                results[mapped_key] = _parse_first_int(value_text)

            return results

        old_password_counts = _parse_section(
            "Old Password Counts:",
            {
                "compliant accounts": "compliant",
                "30+ days": "30_days",
                "90+ days": "90_days",
                "180+ days": "180_days",
                "1+ year": "1_year",
                "2+ years": "2_year",
                "3+ years": "3_year",
                "never": "never",
            },
            stop_at_blank=True,
        )

        inactive_account_counts = _parse_section(
            "Inactive Account Counts:",
            {
                "active accounts": "active",
                # ``IAM_Audit.ps1`` counts at 45 days. A log from before
                # that change says 30, and still loads.
                "30+ days": "30_days",
                "45+ days": "45_days",
                "90+ days": "90_days",
                "180+ days": "180_days",
                "1+ year": "1_year",
                "2+ years": "2_year",
                "3+ years": "3_year",
                "never": "never",
            },
            stop_at_blank=False,
        )

        return (
            {
                "enabled_accounts": enabled_accounts,
                "total_accounts": total_accounts,
                "functionality_level": functionality_level,
                "old_password_counts": old_password_counts,
                "inactive_account_counts": inactive_account_counts,
            },
            content,
            None,
        )

    @staticmethod
    def _parse_ad_admin_users(upload) -> tuple[Optional[list[str]], Optional[str]]:
        raw_bytes = upload.read()
        content = None

        for encoding in ("utf-8-sig", "utf-16", "utf-16le", "utf-16be"):
            try:
                content = raw_bytes.decode(encoding)
                break
            except UnicodeDecodeError:
                continue

        if content is None:
            try:
                content = raw_bytes.decode("utf-8", errors="replace")
            except Exception:
                return None, "Unable to read the uploaded privileged users file."

        entries: list[str] = []
        seen: set[str] = set()

        for line in content.splitlines():
            entry = line.strip()
            if not entry:
                continue
            lowered = entry.lower()
            if lowered in seen:
                continue
            seen.add(lowered)
            entries.append(entry)

        return entries, None

    @staticmethod
    def _parse_password_csv(upload) -> tuple[Optional[list[dict[str, str]]], Optional[str]]:
        filename = (upload.name or "").strip().lower()
        if not filename.endswith(".csv"):
            return None, "Password upload must be a CSV file."

        raw_bytes = upload.read()
        content = None

        for encoding in ("utf-8-sig", "utf-16", "utf-16le", "utf-16be"):
            try:
                content = raw_bytes.decode(encoding)
                break
            except UnicodeDecodeError:
                continue

        if content is None:
            try:
                content = raw_bytes.decode("utf-8", errors="replace")
            except Exception:
                return None, "Unable to read the uploaded password CSV file."

        reader = csv.DictReader(io.StringIO(content))
        headers = reader.fieldnames or []
        header_lookup = {(header or "").strip().lower(): header for header in headers}
        required_headers = [
            "domain",
            "username",
            "ntlm hash",
            "ntlm password",
            "ntlm state",
            "user info",
            "last changed time",
            "lockout",
            "disabled",
            "expired",
            "no expire",
        ]

        missing_headers = [
            header
            for header in required_headers
            if header not in header_lookup
        ]

        if missing_headers:
            return (
                None,
                "Missing required password headers: "
                + ", ".join(sorted(missing_headers)),
            )

        normalized_rows: list[dict[str, str]] = []
        for row in reader:
            if not isinstance(row, dict):
                continue
            normalized_row: dict[str, str] = {}
            for key, value in row.items():
                header = (key or "").strip()
                text = value or ""
                # A recovered password is kept exactly as the file has it: its spaces
                # are part of it (review CW-PW-05). Every other cell is trimmed.
                normalized_row[header] = text if is_password_column(header) else text.strip()
            # Skip completely empty rows
            if any(value.strip() for value in normalized_row.values()):
                normalized_rows.append(normalized_row)

        return normalized_rows, None

    @staticmethod
    def _process_password_csv(
        rows: list[dict[str, str]],
        admin_users_by_domain: dict[str, set[str]],
    ) -> dict[str, Any]:
        def get_value(entry: dict[str, str], key: str) -> str:
            for current_key, value in entry.items():
                if (current_key or "").lower().strip() == key:
                    return (value or "").strip()
            return ""

        def make_tab_name(base: str, domain: str) -> str:
            domain_label = domain or "NoDomain"
            full = f"{base}-{domain_label}"
            if len(full) <= 31:
                return full
            max_domain_length = 31 - (len(base) + 1)
            return f"{base}-{domain_label[:max_domain_length]}"

        domains: dict[str, dict[str, Any]] = {}

        for row in rows:
            domain_value = get_value(row, "domain")
            domain_key = domain_value.lower().strip() or "nodomain"
            domains.setdefault(domain_key, {"domain": domain_value or "NoDomain", "rows": []})
            domains[domain_key]["rows"].append(row)

        processed_domains: dict[str, Any] = {}
        metrics: dict[str, Any] = {}

        for domain_key, payload in domains.items():
            domain_rows = payload.get("rows", [])
            domain_label = (payload.get("domain") or "NoDomain").strip() or "NoDomain"

            def row_value(entry: dict[str, str], key: str) -> str:
                return get_value(entry, key).strip()

            cracked_rows = [
                entry
                for entry in domain_rows
                if row_value(entry, "ntlm state").lower() != "not cracked"
            ]

            admin_users = admin_users_by_domain.get(domain_key, set())
            admin_rows = [
                entry
                for entry in cracked_rows
                if row_value(entry, "username").lower() in admin_users
            ]

            enabled_rows = [
                entry
                for entry in cracked_rows
                if row_value(entry, "disabled").lower() == "n"
            ]

            lanman_rows = [
                entry
                for entry in domain_rows
                if row_value(entry, "lm hash")
            ]

            # By NTLM hash over every account of the domain, as passwordProcessing.ps1 does,
            # counting accounts and only valid hashes (password_scope.group_duplicate_hashes).
            duplicate_groups, duplicates_excluded = group_duplicate_hashes(domain_rows)
            duplicates_rows = [duplicate_entry(group) for group in duplicate_groups]

            processed_domains[domain_key] = {
                "domain": domain_label,
                "sheets": {
                    "cracked": make_tab_name("cracked", domain_label),
                    "admin": make_tab_name("admin", domain_label),
                    "enabled": make_tab_name("enabled", domain_label),
                    "lanman": make_tab_name("LANMAN", domain_label),
                    "duplicates": make_tab_name("duplicates", domain_label),
                },
                "cracked": cracked_rows,
                "admin": admin_rows,
                "enabled": enabled_rows,
                "lanman": lanman_rows,
                "duplicates": duplicates_rows,
                # How many rows could not be grouped, and why: numbers only.
                "duplicates_excluded": duplicates_excluded,
            }

            metrics[domain_key] = {
                "domain_name": domain_label,
                "passwords_cracked": len(cracked_rows),
                "admin_count": len(admin_rows),
                "lanman_stored": "Yes" if lanman_rows else "No",
                "enabled_accounts": len(enabled_rows),
            }

        return {"raw": rows, "domains": processed_domains, "metrics": metrics}

    @staticmethod
    def _render_password_workbook(
        raw_rows: list[dict[str, str]],
        domains: dict[str, dict[str, Any]],
    ) -> Optional[bytes]:
        """Create the analyst's XLSX workbook for processed password data (``rolodex/password_workbook.py``)."""

        return render_password_workbook(raw_rows, domains, include_ntlm_state=True)

    @staticmethod
    def _extract_ad_domains(payload: Optional[dict[str, Any]]) -> set[str]:
        domains: set[str] = set()
        if not isinstance(payload, dict):
            return domains
        records = payload.get("domains") if isinstance(payload.get("domains"), list) else []
        for record in records:
            if not isinstance(record, dict):
                continue
            domain_value = (
                record.get("domain") or record.get("name") or ""
            )
            domain = str(domain_value).strip()
            if domain:
                domains.add(domain.lower())
        return domains

    def _handle_dns_csv_upload(self, request, project):
        upload = request.FILES.get("dns_csv")
        if not upload:
            return JsonResponse({"error": "No DNS CSV provided."}, status=400)

        domain = (request.POST.get("domain") or "").strip()
        rows, fail_count, unique_tests, raw_bytes, error_message = self._parse_dns_csv(upload)
        if error_message:
            return JsonResponse({"error": error_message}, status=400)

        artifacts = project.data_artifacts if isinstance(project.data_artifacts, dict) else {}
        artifacts = dict(artifacts)

        if rows is not None:
            findings = artifacts.get("dns_findings") if isinstance(artifacts.get("dns_findings"), dict) else {}
            findings = dict(findings)
            findings[domain or upload.name] = rows
            artifacts["dns_findings"] = findings

        slug = _slugify_identifier("required", "dns_report.csv", domain or upload.name)
        project.data_files.filter(requirement_slug=slug).delete()

        data_file = ProjectDataFile(
            project=project,
            requirement_slug=slug,
            requirement_label="dns_report.csv",
            requirement_context=domain,
            description="",
        )
        data_file.file.save(upload.name, ContentFile(raw_bytes or b""))
        data_file.save()

        project.rebuild_data_artifacts(changed_file_ids={data_file.pk})
        artifacts = project.data_artifacts if isinstance(project.data_artifacts, dict) else {}

        if rows is not None:
            findings = artifacts.get("dns_findings") if isinstance(artifacts.get("dns_findings"), dict) else {}
            findings = dict(findings)
            findings[domain or upload.name] = rows
            artifacts["dns_findings"] = findings

        normalized_workbook = normalize_workbook_payload(project.workbook_data)
        dns_state = normalized_workbook.get("dns") if isinstance(normalized_workbook.get("dns"), dict) else {}
        if not isinstance(dns_state, dict):
            dns_state = {}
        records = dns_state.get("records") if isinstance(dns_state.get("records"), list) else []
        if not isinstance(records, list):
            records = []
        target_domain = (domain or upload.name).strip()

        match = None
        for record in records:
            if not isinstance(record, dict):
                continue
            if (record.get("domain") or "").strip().lower() == target_domain.lower():
                match = record
                break

        if match is None:
            match = {"domain": target_domain, "total": None, "zone_transfer": None}
            records.append(match)

        match["domain"] = target_domain
        if fail_count is not None:
            match["total"] = fail_count
        if upload.name:
            match["csv_file_name"] = upload.name

        dns_state["records"] = records

        unique_total = self._compute_dns_unique_total(records, artifacts.get("dns_findings"))
        if unique_total is not None:
            dns_state["unique"] = unique_total
        elif unique_tests is not None and rows is not None and target_domain:
            dns_state["unique"] = len(unique_tests)

        workbook_payload = build_workbook_entry_payload(project=project, dns=dns_state)
        project.workbook_data = workbook_payload
        project.data_artifacts = artifacts
        project.save(update_fields=["workbook_data", "data_artifacts"])
        return JsonResponse(
            {"workbook_data": workbook_payload, "data_artifacts": _strip_large_unused_artifacts(project.data_artifacts, strip_xlsx_base64=False)}
        )

    def _handle_dns_xml_upload(self, request, project):
        upload = request.FILES.get("dns_xml")
        if not upload:
            return JsonResponse({"error": "No DNS XML provided."}, status=400)

        records, domain_name, zone_transfer, raw_bytes, error_message = self._parse_dns_xml(upload)
        if error_message:
            return JsonResponse({"error": error_message}, status=400)

        artifacts = project.data_artifacts if isinstance(project.data_artifacts, dict) else {}
        artifacts = dict(artifacts)
        if records is not None:
            dns_records = artifacts.get("dns_records") if isinstance(artifacts.get("dns_records"), dict) else {}
            dns_records = dict(dns_records)
            dns_records[domain_name or upload.name] = records
            artifacts["dns_records"] = dns_records

        normalized_workbook = normalize_workbook_payload(project.workbook_data)
        dns_state = normalized_workbook.get("dns") if isinstance(normalized_workbook.get("dns"), dict) else {}
        if not isinstance(dns_state, dict):
            dns_state = {}
        records_state = dns_state.get("records") if isinstance(dns_state.get("records"), list) else []
        if not isinstance(records_state, list):
            records_state = []
        target_domain = (domain_name or "").strip()

        match = None
        for record in records_state:
            if not isinstance(record, dict):
                continue
            if target_domain and (record.get("domain") or "").strip().lower() == target_domain.lower():
                match = record
                break

        if match is None:
            match = {"domain": target_domain or None, "total": None, "zone_transfer": None}
            records_state.append(match)

        if target_domain:
            match["domain"] = target_domain
        if zone_transfer is not None:
            match["zone_transfer"] = zone_transfer
        if upload.name:
            match["xml_file_name"] = upload.name

        dns_state["records"] = records_state
        unique_total = self._compute_dns_unique_total(records_state, artifacts.get("dns_findings"))
        if unique_total is not None:
            dns_state["unique"] = unique_total

        workbook_payload = build_workbook_entry_payload(project=project, dns=dns_state)
        project.workbook_data = workbook_payload
        project.data_artifacts = artifacts
        project.save(update_fields=["workbook_data", "data_artifacts"])
        return JsonResponse(
            {"workbook_data": workbook_payload, "data_artifacts": _strip_large_unused_artifacts(project.data_artifacts, strip_xlsx_base64=False)}
        )

    def _handle_ad_csv_upload(self, request, project):
        upload = request.FILES.get("ad_csv")
        if not upload:
            return JsonResponse({"error": "No AD CSV provided."}, status=400)

        domain = (request.POST.get("domain") or "").strip()
        if not domain:
            return JsonResponse(
                {"error": "A domain name is required for this upload."}, status=400
            )

        metric = (request.POST.get("ad_metric") or "").strip()

        if metric not in AD_CSV_HEADER_MAP:
            return JsonResponse({"error": "Invalid AD metric provided."}, status=400)

        rows, error_message = self._parse_ad_csv(upload, AD_CSV_HEADER_MAP[metric])
        if error_message:
            return JsonResponse({"error": error_message}, status=400)

        artifacts = project.data_artifacts if isinstance(project.data_artifacts, dict) else {}
        artifacts = dict(artifacts)
        ad_artifacts = artifacts.get("ad") if isinstance(artifacts.get("ad"), dict) else {}
        if not isinstance(ad_artifacts, dict):
            ad_artifacts = {}
        domain_key = domain.lower()
        domain_entry = ad_artifacts.get(domain_key, {}) if isinstance(ad_artifacts, dict) else {}
        if not isinstance(domain_entry, dict):
            domain_entry = {}
        domain_entry[metric] = rows or []
        domain_entry[f"{metric}_file_name"] = upload.name
        ad_artifacts[domain_key] = domain_entry
        artifacts["ad"] = ad_artifacts

        normalized_workbook = normalize_workbook_payload(project.workbook_data)
        ad_state = normalized_workbook.get("ad") if isinstance(normalized_workbook.get("ad"), dict) else {}
        if not isinstance(ad_state, dict):
            ad_state = {}
        domain_records = ad_state.get("domains") if isinstance(ad_state.get("domains"), list) else []
        if not isinstance(domain_records, list):
            domain_records = []

        match = None
        for record in domain_records:
            if not isinstance(record, dict):
                continue
            domain_value = (record.get("domain") or record.get("name") or "").strip()
            if domain_value.lower() == domain_key:
                match = record
                break

        if match is None:
            match = {"domain": domain}
            domain_records.append(match)

        match["domain"] = domain
        match[metric] = len(rows or [])

        ad_state["domains"] = domain_records

        workbook_payload = build_workbook_entry_payload(project=project, areas={"ad": ad_state})
        project.workbook_data = workbook_payload
        project.data_artifacts = artifacts
        project.rebuild_data_artifacts(changed_file_ids=set())
        project.refresh_from_db(
            fields=["workbook_data", "data_artifacts", "data_responses", "cap"]
        )
        return JsonResponse(
            {"workbook_data": project.workbook_data, "data_artifacts": _strip_large_unused_artifacts(project.data_artifacts, strip_xlsx_base64=False)}
        )

    @staticmethod
    def _resolve_option_upload(project, option_id, upload_key):
        """Return ``(definition, spec, error)`` for an option-card file on ``project``."""

        definition = option_registry.definition_by_id(option_id)
        if definition is None or definition not in definitions_in_scope(project):
            return None, None, "This option is not in the project's scope."
        spec = option_registry.upload_spec(definition, str(upload_key or ""))
        context = build_scoring_context(project, project.workbook_data, {})
        if spec is None or not upload_allowed(spec, definition, context):
            return None, None, "This file is not part of the project's scope."
        return definition, spec, None

    @staticmethod
    def _option_upload_response(project):
        project.rebuild_data_artifacts(changed_file_ids=set())
        project.refresh_from_db(
            fields=["workbook_data", "data_artifacts", "data_responses", "cap"]
        )
        return JsonResponse(
            {
                "workbook_data": project.workbook_data,
                "data_artifacts": _strip_large_unused_artifacts(
                    project.data_artifacts, strip_xlsx_base64=False
                ),
            }
        )

    def _drop_facility_surveys(self, project, workbook_payload, named):
        """Delete the survey workbooks of one facility, or of every facility (``named`` is ``None``).

        Only the files and what was read from them go: the counts typed on a
        facility's row (``<count>_typed``) stay, and are the facility's counts
        again once the project is worked out again, as the project's typed
        counts are once the last workbook goes (review CW-CC-04).
        ``workbook_payload`` and ``project.data_artifacts`` are changed; neither
        is saved. A file's bytes are deleted only once the request's change is
        kept (``artifact_storage.retire_source_file``, review CW-CC-02).
        Returns a refusal when ``named`` is no facility the list or a held
        workbook names, with nothing changed, else ``None``.
        """

        from ghostwriter.rolodex.scoring import wireless_extra
        from ghostwriter.rolodex.scoring.facilities import facility_index, facility_key

        wireless_area = workbook_payload.get("wireless")
        wireless_area = wireless_area if isinstance(wireless_area, dict) else {}
        artifacts = dict(project.data_artifacts) if isinstance(project.data_artifacts, dict) else {}
        survey = wireless_extra.survey_entries(artifacts)
        had_survey = bool(survey)
        listed = facility_index(wireless_area)
        key = None if named is None else facility_key(named)
        if named is not None and (not key or (key not in survey and key not in listed)):
            return JsonResponse({"error": WIRELESS_FACILITY_UNKNOWN_MESSAGE}, status=400)

        only_facility = len(listed) == 1
        for held in project.data_files.filter(requirement_slug=WIRELESS_DATA_REQUIREMENT_SLUG):
            held_for = wireless_extra.survey_file_facility(held.requirement_context)
            if key is None or held_for == key or (held_for is None and only_facility and key in listed):
                artifact_storage.retire_source_file(held)
        survey = {} if key is None else {entry_key: entry for entry_key, entry in survey.items() if entry_key != key}
        if survey:
            artifacts[wireless_extra.SURVEY_KEY] = survey
        else:
            artifacts.pop(wireless_extra.SURVEY_KEY, None)
            artifacts.pop(wireless_extra.SURVEY_FILES_KEY, None)
        if not survey and (
            had_survey or wireless_extra.unassigned_alias(artifacts, wireless_extra.survey_files(project)) is None
        ):
            # The last facility's workbook is gone: the single-file key was worked out from it, and a
            # file still held (one from before) says nothing of it. Without such workbooks, it stays
            # only where it is shown to name the one file from before (reviews CW-CC-03-R3, -R4).
            artifacts.pop(WIRELESS_DATA_FILE_NAME_KEY, None)
        project.data_artifacts = artifacts
        return None

    @staticmethod
    def _wireless_removal_response(project):
        """Work the project out again after a survey workbook is removed, and answer as a wireless removal does."""

        project.rebuild_data_artifacts(changed_file_ids=set())
        project.refresh_from_db(fields=["workbook_data", "data_artifacts", "data_responses", "cap"])
        return JsonResponse(
            {
                "workbook_data": project.workbook_data,
                "data_artifacts": _strip_large_unused_artifacts(project.data_artifacts, strip_xlsx_base64=False),
                "cap": project.cap,
                "data_responses": project.data_responses,
            }
        )

    def _handle_facility_survey(self, request, project, upload):
        """Keep a survey workbook for one facility of a project with a scope (CA collection additions spec D.2).

        The facility must be a row of the Wireless card's facility list. The
        workbook is checked as before; its four counts go to that facility
        (``wireless_survey``), and the project's counts become the sums over
        the facilities when the project is worked out again. Only the file
        held for this facility is replaced: a file from before surveys were
        kept per facility counts as this facility's only when it is the only
        one. The new file is written under a name of its own, and the bytes
        of the one it replaces are kept until the request's change is kept,
        so a failure anywhere after costs the project nothing it had
        (``artifact_storage``, review CW-CC-02).
        """

        from ghostwriter.rolodex.scoring import wireless_extra
        from ghostwriter.rolodex.scoring.facilities import facility_index, facility_key, resolve_facility

        named = request.POST.get("facility")
        if not (named or "").strip():
            return JsonResponse({"error": WIRELESS_FACILITY_REQUIRED_MESSAGE}, status=400)
        workbook = project.workbook_data if isinstance(project.workbook_data, dict) else {}
        wireless_area = workbook.get("wireless") if isinstance(workbook.get("wireless"), dict) else {}
        facility = resolve_facility(wireless_area, named)
        if facility is None:
            return JsonResponse({"error": WIRELESS_FACILITY_UNKNOWN_MESSAGE}, status=400)
        counts, survey_error = _read_wireless_survey(upload)
        if survey_error:
            return JsonResponse({"error": survey_error}, status=400)

        filename = (upload.name or "").strip()
        key = facility_key(facility)
        data_file = ProjectDataFile(
            project=project,
            requirement_slug=WIRELESS_DATA_REQUIREMENT_SLUG,
            requirement_label=WIRELESS_DATA_REQUIREMENT_LABEL,
            requirement_context=wireless_extra.survey_context(facility),
            description="",
        )
        artifact_storage.stage_source_file(data_file, filename, upload)
        data_file.save()
        only_facility = len(facility_index(wireless_area)) == 1
        for held in project.data_files.filter(requirement_slug=WIRELESS_DATA_REQUIREMENT_SLUG).exclude(
            pk=data_file.pk
        ):
            held_for = wireless_extra.survey_file_facility(held.requirement_context)
            if held_for == key or (held_for is None and only_facility):
                artifact_storage.retire_source_file(held)

        artifacts = dict(project.data_artifacts) if isinstance(project.data_artifacts, dict) else {}
        survey = wireless_extra.survey_entries(artifacts)
        survey[key] = {"facility": facility, "file_name": filename[:255], "data_file_id": data_file.pk, **counts}
        artifacts[wireless_extra.SURVEY_KEY] = survey
        project.data_artifacts = artifacts
        project.save(update_fields=["data_artifacts"])
        return self._option_upload_response(project)

    def _handle_option_upload(self, request, project):
        """Store a file uploaded from an option card (rolodex/option_uploads.py).

        The file is read and checked first, against the project as this
        request found it. Only then is the project's data locked and
        reloaded, and the upload checked again against the scope and the
        evidence the project holds at that moment, so nothing is decided
        from values another request has since replaced. A file that is
        refused at any step leaves the project exactly as it was.
        """

        upload = request.FILES.get("option_upload")
        if not upload:
            return JsonResponse({"error": "No file provided."}, status=400)
        option_id = request.POST.get("option")
        upload_key = request.POST.get("upload_key")
        definition, spec, error = self._resolve_option_upload(project, option_id, upload_key)
        if error:
            return JsonResponse({"error": error}, status=400)

        scope = None
        if spec.scope:
            scope = clean_scope(request.POST.get("scope"))
            if not scope:
                return JsonResponse(
                    {"error": f"A {spec.scope} name is required for this upload."}, status=400
                )
        if spec.scope == "facility" and _listed_facility(project, request.POST.get("scope")) is None:
            # A file is kept for a facility the Wireless card names (CA collection additions spec D.3).
            return JsonResponse({"error": FACILITY_UNKNOWN_MESSAGE}, status=400)

        try:
            parsed = read_upload(upload, spec)
        except UploadError as exc:
            return JsonResponse({"error": str(exc)}, status=exc.status)

        locked = _lock_project_for_user(project, request.user)
        if locked == LOCK_BUSY:
            return JsonResponse({"error": PROJECT_BUSY_MESSAGE}, status=409)
        if locked == LOCK_DENIED:
            return JsonResponse({"error": "You do not have permission to modify that project."}, status=403)
        # The scope may have changed while the file was being read.
        definition, current_spec, error = self._resolve_option_upload(project, option_id, upload_key)
        if error or current_spec is not spec:
            return JsonResponse(
                {"error": error or "This file is not part of the project's scope."}, status=400
            )

        artifacts = dict(project.data_artifacts) if isinstance(project.data_artifacts, dict) else {}
        if spec.scope == "facility":
            # Checked again against the list as it stands now.
            scope = _listed_facility(project, request.POST.get("scope"))
            if scope is None:
                return JsonResponse({"error": FACILITY_UNKNOWN_MESSAGE}, status=400)
            _settle_facility_files(project, artifacts, definition.option_id, spec, scope)
        try:
            store_upload(
                artifacts,
                definition.option_id,
                spec,
                parsed,
                file_name=upload.name,
                scope=scope,
                user=request.user,
            )
        except UploadError as exc:
            return JsonResponse({"error": str(exc)}, status=exc.status)
        project.data_artifacts = artifacts
        return self._option_upload_response(project)

    def _handle_option_upload_removal(self, project, removal):
        definition, spec, error = self._resolve_option_upload(
            project, removal.get("option"), removal.get("upload_key")
        )
        if error:
            return JsonResponse({"error": error}, status=400)
        scope = clean_scope(removal.get("scope")) if spec.scope else None
        artifacts = dict(project.data_artifacts) if isinstance(project.data_artifacts, dict) else {}
        if spec.scope == "facility":
            # A file from before files were kept per facility is moved under its facility first, and
            # is what a removal naming no facility removes.
            adopted = _settle_facility_files(project, artifacts, definition.option_id, spec, None)
            if scope:
                scope = _held_facility(artifacts, spec, scope)
            else:
                scope = adopted or _held_legacy_facility(project, artifacts, spec)
        if spec.scope and not scope:
            return JsonResponse(
                {"error": f"A {spec.scope} name is required to remove this file."}, status=400
            )
        remove_upload(artifacts, definition.option_id, spec, scope=scope)
        project.data_artifacts = artifacts
        return self._option_upload_response(project)

    def _handle_option_upload_assignment(self, project, assignment):
        """Give a facility-scoped file that names no listed facility to a listed one (review CW-CC-05).

        Such a file was uploaded before files were kept per facility (held
        under "not stated") or for a facility the list no longer names. It is
        moved, rows and record together, so it is counted for its facility
        once and nowhere else. The request names the file it saw
        (``from_scope`` and ``upload_id``): a file replaced or moved since is
        not assigned. The facility must hold no file of its own; one of the
        two is removed first. Runs under the project's data lock.
        """

        from ghostwriter.rolodex.option_uploads import OPTION_UPLOAD_FILES_KEY, stored_upload
        from ghostwriter.rolodex.scoring.facilities import facility_index, legacy_scope, move_scoped_file

        definition, spec, error = self._resolve_option_upload(
            project, assignment.get("option"), assignment.get("upload_key")
        )
        if error:
            return JsonResponse({"error": error}, status=400)
        if spec.scope != "facility":
            return JsonResponse({"error": "Only a file kept per facility can be assigned to one."}, status=400)
        target = _listed_facility(project, assignment.get("facility"))
        if target is None:
            return JsonResponse({"error": FACILITY_UNKNOWN_MESSAGE}, status=400)
        artifacts = dict(project.data_artifacts) if isinstance(project.data_artifacts, dict) else {}
        adopted = _settle_facility_files(project, artifacts, definition.option_id, spec, None)
        held = stored_upload(artifacts, spec)
        held = held if isinstance(held, Mapping) else {}
        named = assignment.get("from_scope")
        if not str(named or "").strip():
            # A page drawn before the file was moved under "not stated" names it by no facility.
            named = adopted or legacy_scope(_facility_area(project))
        from_scope = _held_facility(artifacts, spec, named)
        files = artifacts.get(OPTION_UPLOAD_FILES_KEY)
        records = (files.get(definition.option_id) or {}).get(spec.key) if isinstance(files, dict) else None
        record = records.get(from_scope) if isinstance(records, Mapping) else None
        seen = str(assignment.get("upload_id") or "")
        if from_scope not in held or not isinstance(record, Mapping) or str(record.get("upload_id") or "") != seen:
            return JsonResponse({"error": OPTION_FILE_CHANGED_MESSAGE}, status=409)
        if str(from_scope).casefold() in facility_index(_facility_area(project)):
            return JsonResponse({"error": "That file is already held for a listed facility."}, status=400)
        to_key = _held_facility(artifacts, spec, target)
        if to_key in held:
            return JsonResponse(
                {
                    "error": (
                        f"{target} already holds a {spec.label.lower()} file. Remove one of the two files first, "
                        "so the same results are not counted twice."
                    )
                },
                status=400,
            )
        # Under the key an upload for the facility is stored under (``clean_scope`` of its name).
        if not move_scoped_file(artifacts, definition.option_id, spec, from_scope, to_key):
            return JsonResponse({"error": OPTION_FILE_CHANGED_MESSAGE}, status=409)
        project.data_artifacts = artifacts
        return self._option_upload_response(project)

    def _handle_attack_paths_csv_upload(self, request, project):
        upload = request.FILES.get("attack_paths_csv")
        if not upload:
            return JsonResponse({"error": "No AD Attack Paths CSV provided."}, status=400)

        domain = (request.POST.get("domain") or "").strip()
        if not domain:
            return JsonResponse(
                {"error": "A domain name is required for this upload."}, status=400
            )

        metric = (request.POST.get("attack_paths_metric") or "").strip()

        if metric not in ATTACK_PATHS_CSV_HEADER_MAP:
            return JsonResponse(
                {"error": "Invalid AD Attack Paths metric provided."}, status=400
            )

        # The files are kept by domain. A domain the project already holds
        # files for keeps its key; a new one must be a domain name, so that
        # the same file cannot be stored again under any number of labels.
        domain_key = attack_paths_domain_key(project.data_artifacts, domain)
        if not domain_key:
            return JsonResponse(
                {
                    "error": (
                        "That is not a domain name this upload can be filed under. Use the domain's DNS name "
                        f"(letters, digits, hyphens and dots, {MAX_DOMAIN_CHARS} characters at most)."
                    )
                },
                status=400,
            )
        domain = domain.rstrip(".") or domain

        if metric in ATTACK_PATHS_NEW_CSV_HEADER_MAP:
            # The files added with the Profile, Depth and Size model are read
            # like an option card's files: bounded, every row whole, no
            # column named twice, and each deciding column holding one of
            # the words its file uses. A file that fails any of that is
            # refused, never scored as "nothing found".
            try:
                rows = read_upload(upload, _attack_paths_upload_spec(metric))["rows"]
            except UploadError as exc:
                return JsonResponse({"error": str(exc)}, status=exc.status)
        else:
            rows, error_message = self._parse_ad_csv(upload, ATTACK_PATHS_CSV_HEADER_MAP[metric])
            if error_message:
                return JsonResponse({"error": error_message}, status=400)

        if metric in ATTACK_PATHS_DOMAIN_FILTERED_KEYS:
            # These files hold every domain of the forest. Keep this domain's
            # rows, and refuse a file that names other domains only: scoring
            # it as "nothing found" would hide what the file says.
            domains_found = domains_in_rows(rows or [])
            rows = filter_rows_for_domain(rows or [], domain)
            if domains_found and not rows:
                return JsonResponse(
                    {
                        "error": (
                            f"This file has no rows for {domain}. "
                            f"It holds rows for: {', '.join(domains_found)}."
                        )
                    },
                    status=400,
                )

        # Some files are refused on what they hold as a whole: the forest's one
        # dSHeuristics observation, Finding and Severity that agree. Nothing is
        # stored, and an earlier valid file stays.
        row_set_check = ATTACK_PATHS_ROW_SET_CHECKS.get(metric)
        row_set_error = row_set_check(rows or []) if row_set_check else None
        if row_set_error:
            return JsonResponse({"error": row_set_error}, status=400)

        artifacts = project.data_artifacts if isinstance(project.data_artifacts, dict) else {}
        artifacts = dict(artifacts)
        # These rows are kept in the project and read again on every
        # rebuild, like an option card's. They count against the same
        # budget, checked here, under the project's data lock and before
        # anything is changed. The older Attack Paths files share the
        # storage and the handler, so they are counted and bounded too.
        try:
            check_attack_paths_budget(artifacts, domain_key, metric, rows or [])
        except UploadError as exc:
            return JsonResponse({"error": str(exc)}, status=exc.status)
        attack_paths_artifacts = (
            artifacts.get("ad_attack_paths")
            if isinstance(artifacts.get("ad_attack_paths"), dict)
            else {}
        )
        if not isinstance(attack_paths_artifacts, dict):
            attack_paths_artifacts = {}
        attack_paths_artifacts = dict(attack_paths_artifacts)
        domain_entry = (
            attack_paths_artifacts.get(domain_key)
            if isinstance(attack_paths_artifacts, dict)
            else {}
        )
        domain_entry = dict(domain_entry) if isinstance(domain_entry, dict) else {}
        domain_entry[metric] = rows or []
        domain_entry[f"{metric}_file_name"] = str(upload.name or "")[:255]
        attack_paths_artifacts[domain_key] = domain_entry
        artifacts["ad_attack_paths"] = attack_paths_artifacts

        normalized_workbook = normalize_workbook_payload(project.workbook_data)
        attack_paths_state = (
            normalized_workbook.get("ad_attack_paths")
            if isinstance(normalized_workbook.get("ad_attack_paths"), dict)
            else {}
        )
        if not isinstance(attack_paths_state, dict):
            attack_paths_state = {}
        domain_records = (
            attack_paths_state.get("domains")
            if isinstance(attack_paths_state.get("domains"), list)
            else []
        )
        if not isinstance(domain_records, list):
            domain_records = []

        match = None
        for record in domain_records:
            if not isinstance(record, dict):
                continue
            domain_value = (record.get("domain") or record.get("name") or "").strip()
            if domain_value.lower() == domain_key:
                match = record
                break

        if match is None:
            match = {"domain": domain}
            domain_records.append(match)

        match["domain"] = domain
        if metric not in ATTACK_PATHS_CONTEXT_KEYS:
            # A file that lists more than its findings (the full computer
            # inventory for LAPS, compliant and unreadable rows in the newer
            # files) has a count function; for the others every row is a
            # finding. A context file has no count or score of its own: what
            # it adds to the domain entry is worked out on the rebuild below.
            match[metric] = ATTACK_PATHS_COUNT_FUNCTIONS.get(metric, len)(rows or [])

        attack_paths_state["domains"] = domain_records

        workbook_payload = build_workbook_entry_payload(
            project=project, areas={"ad_attack_paths": attack_paths_state}
        )
        project.workbook_data = workbook_payload
        project.data_artifacts = artifacts
        project.rebuild_data_artifacts(changed_file_ids=set())
        project.refresh_from_db(
            fields=["workbook_data", "data_artifacts", "data_responses", "cap"]
        )
        return JsonResponse(
            {"workbook_data": project.workbook_data, "data_artifacts": _strip_large_unused_artifacts(project.data_artifacts, strip_xlsx_base64=False)}
        )

    def _handle_ad_log_upload(self, request, project):
        upload = request.FILES.get("ad_log")
        if not upload:
            return JsonResponse({"error": "No AD log provided."}, status=400)

        domain = (request.POST.get("domain") or "").strip()
        if not domain:
            return JsonResponse(
                {"error": "A domain name is required for this upload."}, status=400
            )

        parsed, content, error_message = self._parse_ad_log(upload)
        if error_message:
            return JsonResponse({"error": error_message}, status=400)

        artifacts = project.data_artifacts if isinstance(project.data_artifacts, dict) else {}
        artifacts = dict(artifacts)
        ad_artifacts = artifacts.get("ad") if isinstance(artifacts.get("ad"), dict) else {}
        if not isinstance(ad_artifacts, dict):
            ad_artifacts = {}

        domain_key = domain.lower()
        domain_entry = ad_artifacts.get(domain_key, {}) if isinstance(ad_artifacts, dict) else {}
        if not isinstance(domain_entry, dict):
            domain_entry = {}

        domain_entry["ad_log_file_name"] = upload.name
        if content is not None:
            domain_entry["ad_log"] = content
        ad_artifacts[domain_key] = domain_entry
        artifacts["ad"] = ad_artifacts

        normalized_workbook = normalize_workbook_payload(project.workbook_data)
        ad_state = normalized_workbook.get("ad") if isinstance(normalized_workbook.get("ad"), dict) else {}
        if not isinstance(ad_state, dict):
            ad_state = {}
        domain_records = ad_state.get("domains") if isinstance(ad_state.get("domains"), list) else []
        if not isinstance(domain_records, list):
            domain_records = []

        match = None
        for record in domain_records:
            if not isinstance(record, dict):
                continue
            domain_value = (record.get("domain") or record.get("name") or "").strip()
            if domain_value.lower() == domain_key:
                match = record
                break

        if match is None:
            match = {"domain": domain}
            domain_records.append(match)

        match["domain"] = domain

        if parsed:
            if parsed.get("enabled_accounts") is not None:
                match["enabled_accounts"] = parsed.get("enabled_accounts")
            if parsed.get("total_accounts") is not None:
                match["total_accounts"] = parsed.get("total_accounts")
            if parsed.get("functionality_level") is not None:
                match["functionality_level"] = parsed.get("functionality_level")

            old_counts = parsed.get("old_password_counts") if isinstance(parsed.get("old_password_counts"), dict) else {}
            if old_counts:
                existing_old = match.get("old_password_counts") if isinstance(match.get("old_password_counts"), dict) else {}
                if not isinstance(existing_old, dict):
                    existing_old = {}
                existing_old = dict(existing_old)
                existing_old.update({k: v for k, v in old_counts.items() if v is not None})
                match["old_password_counts"] = existing_old

            inactive_counts = parsed.get("inactive_account_counts") if isinstance(parsed.get("inactive_account_counts"), dict) else {}
            if inactive_counts:
                existing_inactive = (
                    match.get("inactive_account_counts")
                    if isinstance(match.get("inactive_account_counts"), dict)
                    else {}
                )
                if not isinstance(existing_inactive, dict):
                    existing_inactive = {}
                existing_inactive = dict(existing_inactive)
                # Which rule this log's counts were collected under. The
                # bucket of the other rule belongs to an earlier log and
                # would be read as this one's.
                if "45_days" in inactive_counts:
                    match["inactive_days"] = 45
                    existing_inactive.pop("30_days", None)
                elif "30_days" in inactive_counts:
                    match["inactive_days"] = 30
                    existing_inactive.pop("45_days", None)
                existing_inactive.update(
                    {k: v for k, v in inactive_counts.items() if v is not None}
                )
                match["inactive_account_counts"] = existing_inactive

        ad_state["domains"] = domain_records

        workbook_payload = build_workbook_entry_payload(project=project, areas={"ad": ad_state})
        project.workbook_data = workbook_payload
        project.data_artifacts = artifacts
        project.rebuild_data_artifacts(changed_file_ids=set())
        project.refresh_from_db(
            fields=["workbook_data", "data_artifacts", "data_responses", "cap"]
        )

        return JsonResponse(
            {"workbook_data": project.workbook_data, "data_artifacts": _strip_large_unused_artifacts(project.data_artifacts, strip_xlsx_base64=False)}
        )

    def _handle_ad_admin_users_upload(self, request, project):
        upload = request.FILES.get("ad_admin_users")
        if not upload:
            return JsonResponse({"error": "No privileged users list provided."}, status=400)

        domain = (request.POST.get("domain") or "").strip()
        if not domain:
            return JsonResponse(
                {"error": "A domain name is required for this upload."}, status=400
            )

        filename = (upload.name or "").strip().lower()
        if not filename.endswith(".txt"):
            return JsonResponse(
                {"error": "Privileged users list must be a .txt file."}, status=400
            )

        admin_users, error_message = self._parse_ad_admin_users(upload)
        if error_message:
            return JsonResponse({"error": error_message}, status=400)

        artifacts = project.data_artifacts if isinstance(project.data_artifacts, dict) else {}
        artifacts = dict(artifacts)
        ad_artifacts = artifacts.get("ad") if isinstance(artifacts.get("ad"), dict) else {}
        if not isinstance(ad_artifacts, dict):
            ad_artifacts = {}

        domain_key = domain.lower()
        domain_entry = ad_artifacts.get(domain_key, {}) if isinstance(ad_artifacts, dict) else {}
        if not isinstance(domain_entry, dict):
            domain_entry = {}

        domain_entry["admin_users_file_name"] = upload.name
        if admin_users is not None:
            domain_entry["admin_users"] = admin_users
        ad_artifacts[domain_key] = domain_entry
        artifacts["ad"] = ad_artifacts

        normalized_workbook = normalize_workbook_payload(project.workbook_data)
        ad_state = normalized_workbook.get("ad") if isinstance(normalized_workbook.get("ad"), dict) else {}
        if not isinstance(ad_state, dict):
            ad_state = {}
        domain_records = ad_state.get("domains") if isinstance(ad_state.get("domains"), list) else []
        if not isinstance(domain_records, list):
            domain_records = []

        match = None
        for record in domain_records:
            if not isinstance(record, dict):
                continue
            domain_value = (record.get("domain") or record.get("name") or "").strip()
            if domain_value.lower() == domain_key:
                match = record
                break

        if match is None:
            match = {"domain": domain}
            domain_records.append(match)

        match["domain"] = domain

        ad_state["domains"] = domain_records

        workbook_payload = build_workbook_entry_payload(project=project, areas={"ad": ad_state})
        project.workbook_data = workbook_payload
        project.data_artifacts = artifacts
        project.save(update_fields=["workbook_data", "data_artifacts"])

        return JsonResponse(
            {"workbook_data": workbook_payload, "data_artifacts": _strip_large_unused_artifacts(project.data_artifacts, strip_xlsx_base64=False)}
        )

    def _handle_password_csv_upload(self, request, project):
        upload = request.FILES.get("password_csv")
        if not upload:
            return JsonResponse({"error": "No password CSV provided."}, status=400)

        rows, error_message = self._parse_password_csv(upload)
        if error_message:
            return JsonResponse({"error": error_message}, status=400)

        artifacts = project.data_artifacts if isinstance(project.data_artifacts, dict) else {}
        artifacts = dict(artifacts)

        ad_artifacts = artifacts.get("ad") if isinstance(artifacts.get("ad"), dict) else {}
        admin_users_by_domain: dict[str, set[str]] = {}
        if isinstance(ad_artifacts, dict):
            for domain_key, entry in ad_artifacts.items():
                if not isinstance(entry, dict):
                    continue
                admin_users = entry.get("admin_users")
                if not isinstance(admin_users, list):
                    continue
                admin_users_by_domain[domain_key] = {
                    (user or "").strip().lower() for user in admin_users if (user or "").strip()
                }

        processed = self._process_password_csv(rows, admin_users_by_domain)

        password_artifacts = artifacts.get("password") if isinstance(artifacts.get("password"), dict) else {}
        password_artifacts = dict(password_artifacts)
        password_artifacts["file_name"] = upload.name
        password_artifacts["raw"] = processed.get("raw", [])
        password_artifacts["domains"] = processed.get("domains", {})
        password_artifacts["metrics"] = processed.get("metrics", {})
        # Rows the duplicates tab could not use, over every domain, for the page to say so.
        excluded_totals = {reason: 0 for reason in EXCLUSION_REASONS}
        for domain_payload in (processed.get("domains") or {}).values():
            for reason, count in ((domain_payload or {}).get("duplicates_excluded") or {}).items():
                if reason in excluded_totals:
                    excluded_totals[reason] += int(count or 0)
        password_artifacts["duplicates_excluded"] = excluded_totals

        client_short = ""
        try:
            client_short = (project.client.short_name or project.client.name or "").strip()
        except Exception:  # pragma: no cover - defensive guard
            client_short = ""
        safe_base = re.sub(r"\s+", "_", client_short or "Client")
        xlsx_filename = f"{safe_base}_Password_Report.xlsx"

        workbook_bytes = self._render_password_workbook(
            processed.get("raw", []), processed.get("domains", {})
        )
        if workbook_bytes:
            password_artifacts["xlsx_base64"] = base64.b64encode(workbook_bytes).decode(
                "ascii"
            )
            password_artifacts["xlsx_filename"] = xlsx_filename
        artifacts["password"] = password_artifacts

        normalized_workbook = normalize_workbook_payload(project.workbook_data)
        password_state = (
            normalized_workbook.get("password")
            if isinstance(normalized_workbook.get("password"), dict)
            else {}
        )
        policies = password_state.get("policies") if isinstance(password_state.get("policies"), list) else []

        policy_map: dict[str, dict[str, Any]] = {}
        for policy in policies:
            if not isinstance(policy, dict):
                continue
            domain_name = (policy.get("domain_name") or "").strip()
            policy_map[domain_name.lower()] = dict(policy)

        metrics = processed.get("metrics", {}) if isinstance(processed.get("metrics", {}), dict) else {}
        for domain_key, metric_payload in metrics.items():
            if not isinstance(metric_payload, dict):
                continue
            domain_name = (metric_payload.get("domain_name") or "").strip()
            if not domain_name:
                continue
            key = domain_name.lower()
            policy_entry = policy_map.get(key, {"domain_name": domain_name})
            admin_count = metric_payload.get("admin_count") or 0
            policy_entry.update(
                {
                    "passwords_cracked": metric_payload.get("passwords_cracked"),
                    "admin_cracked": {
                        "confirm": "Yes" if admin_count > 0 else "No",
                        "count": admin_count if admin_count > 0 else None,
                    },
                    "lanman_stored": metric_payload.get("lanman_stored"),
                    "enabled_accounts": metric_payload.get("enabled_accounts"),
                }
            )
            policy_map[key] = policy_entry

        updated_policies: list[dict[str, Any]] = []
        seen: set[str] = set()
        for policy in policies:
            if not isinstance(policy, dict):
                continue
            key = (policy.get("domain_name") or "").strip().lower()
            if key and key in policy_map:
                updated_policies.append(policy_map[key])
                seen.add(key)

        for key, policy in policy_map.items():
            if key not in seen:
                updated_policies.append(policy)

        updated_password_state = dict(password_state)
        if updated_policies:
            updated_password_state["policies"] = updated_policies

        workbook_payload = build_workbook_entry_payload(
            project=project, areas={"password": updated_password_state}
        )
        project.workbook_data = workbook_payload
        project.data_artifacts = artifacts
        project.save(update_fields=["workbook_data", "data_artifacts"])

        return JsonResponse(
            {"workbook_data": workbook_payload, "data_artifacts": _strip_large_unused_artifacts(project.data_artifacts, strip_xlsx_base64=False)}
        )

    def test_func(self):
        return self.get_object().user_can_edit(self.request.user)

    def handle_no_permission(self):
        messages.error(self.request, "You do not have permission to modify that project.")
        return redirect("home:dashboard")

    def get(self, request, *args, **kwargs):
        """Return the project's current workbook state.

        Used by the frontend to pull fresh data after a background upload
        task (see process_project_data_upload, rolodex/tasks.py) finishes --
        that task has no synchronous response of its own to carry the
        result back through, unlike every other workbook update in this
        view's post().
        """
        project = self.get_object()
        # Read as the project page reads it (review CW-AD-02, round 5): projections that are
        # not current are worked out again first, as on the page (nothing is written when they
        # are current), and what could not be is left out of the answer.
        projections = benchmark_results.refresh_projections(project)
        return JsonResponse(
            _workbook_answer(
                project,
                {
                    "workbook_data": project.workbook_data,
                    "data_artifacts": _strip_large_unused_artifacts(
                        project.data_artifacts, strip_xlsx_base64=False
                    ),
                },
                projections,
            )
        )

    def post(self, request, *args, **kwargs):
        project = self.get_object()
        if "option_upload" in request.FILES:
            # Reads its file before it takes the lock: see the handler. It rebuilds, which
            # works the projections out again; the answer says whether that held.
            return _answer_by_read_contract(project, self._handle_option_upload(request, project))
        # Every other change here reads the project's stored data, changes it
        # and saves it back: take the project's data lock first and work from
        # what is stored now, so two requests cannot undo each other.
        locked = _lock_project_for_user(project, request.user)
        if locked == LOCK_BUSY:
            return JsonResponse({"error": PROJECT_BUSY_MESSAGE}, status=409)
        if locked == LOCK_DENIED:
            return JsonResponse({"error": "You do not have permission to modify that project."}, status=403)
        # Projections worked out by earlier rules are worked out again under the lock held
        # here, before anything is applied to them, whatever the request: an upload that
        # changes another area answers with the whole workbook, which the page then shows
        # (review CW-AD-02, round 5). Where they cannot be, a save that decides a score or a
        # grade is refused, since a box the page left blank keeps the stored score of the
        # earlier rules; anything else goes on, and its answer leaves them out. A request that
        # is refused keeps nothing, the refresh included: the project is left as it was. The
        # rollback restores rows, not storage: a workbook the refresh wrote again is deleted
        # once the request is over, and the file the stored row names is kept (review
        # CW-AD-02-R1, rolodex.artifact_storage). An upload refused before it reads anything
        # is refused before the refresh too.
        refused = _upload_refused_before_refresh(request, project)
        if refused is not None:
            return refused
        before_refresh = transaction.savepoint()
        projections = benchmark_results.refresh_projections_held(project)
        if not projections.attack_paths and _decides_scores_or_grades(request):
            transaction.savepoint_rollback(before_refresh)
            artifact_storage.settle_when_done()
            return JsonResponse({"error": STALE_ATTACK_PATHS_SAVE_MESSAGE}, status=409)
        try:
            response = self._post_locked(request, project)
        except OverrideError as exc:
            # A score override that cannot be accepted (no reason given, say)
            # refuses the whole save: nothing of it is kept.
            transaction.set_rollback(True)
            return JsonResponse({"error": str(exc), "field": exc.field}, status=getattr(exc, "status", 400))
        if response.status_code >= 400:
            transaction.savepoint_rollback(before_refresh)
            artifact_storage.settle_when_done()
            return response
        transaction.savepoint_commit(before_refresh)
        return _answer_by_read_contract(project, response)

    def _post_locked(self, request, project):
        if request.FILES:
            if "dns_csv" in request.FILES:
                return self._handle_dns_csv_upload(request, project)

            if "dns_xml" in request.FILES:
                return self._handle_dns_xml_upload(request, project)

            # Every upload field here is handed off to the same background
            # task (process_project_data_upload, rolodex/tasks.py) instead
            # of being parsed inline -- originally just the three Nexpose
            # fields (whose scans can run to hundreds of MB and hundreds of
            # thousands of findings), now also firewall_xml (a Nipper XML
            # export, which shares the same risk profile -- confirmed an
            # 8-second parse for a 69MB file -- and used to be handled in
            # its own separate, synchronous branch below this loop).
            async_upload_fields = {
                "external_nexpose_xml": ("external_nexpose_xml.xml", "No Nexpose XML provided."),
                "internal_nexpose_xml": ("internal_nexpose_xml.xml", "No Nexpose XML provided."),
                "iot_nexpose_xml": ("iot_nexpose_xml.xml", "No Nexpose XML provided."),
                "firewall_xml": ("firewall_xml.xml", "No Firewall XML provided."),
            }
            for upload_field, (requirement_label, missing_file_error) in async_upload_fields.items():
                if upload_field in request.FILES:
                    upload = request.FILES.get(upload_field)
                    if not upload:
                        return JsonResponse({"error": missing_file_error}, status=400)

                    requirement_slug = _slugify_identifier("required", requirement_label)
                    # Replace any previously uploaded file for this slot so
                    # re-uploads don't accumulate without bound -- each
                    # extra row gets re-parsed and merged into the same key
                    # on every future rebuild (see the multi-file-per-key
                    # merge in data_parsers.build_project_artifacts),
                    # unboundedly growing the stored aggregate and the
                    # generated workbook for no benefit, since only the
                    # latest scan should represent this slot. Matches the
                    # pattern ProjectDataFileUpload.post/ProjectIPArtifactUpload.post
                    # already use.
                    existing_files = list(
                        project.data_files.filter(requirement_slug=requirement_slug)
                    )
                    for existing in existing_files:
                        if existing.file:
                            existing.file.delete(save=False)
                        existing.delete()

                    data_file = ProjectDataFile(
                        project=project,
                        requirement_slug=requirement_slug,
                        requirement_label=requirement_label,
                        requirement_context=f"{upload_field.replace('_', ' ')}",
                        description="",
                    )
                    data_file.file.save(upload.name, upload)
                    data_file.save()

                    # Nexpose scans can run to hundreds of MB and hundreds
                    # of thousands of findings -- parsing that inline risks
                    # nginx's proxy_read_timeout and uvicorn's worker
                    # healthcheck killing this request mid-response. Hand
                    # off to a background task instead (see
                    # process_project_data_upload, rolodex/tasks.py) and
                    # respond immediately; the frontend shows a "Processing"
                    # state on this card until a WebSocket notification (or
                    # a page reload, since the marker below is persisted)
                    # says it's done.
                    area_key = (request.POST.get("area_key") or "").strip()
                    artifacts = project.data_artifacts if isinstance(project.data_artifacts, dict) else {}
                    artifacts = dict(artifacts)
                    processing = dict(artifacts.get("processing_uploads") or {})
                    processing[upload_field] = {
                        "started": timezone.now().isoformat(),
                        "filename": data_file.filename,
                    }
                    artifacts["processing_uploads"] = processing
                    project.data_artifacts = artifacts
                    project.save(update_fields=["data_artifacts"])

                    task_id = async_task(
                        "ghostwriter.rolodex.tasks.process_project_data_upload",
                        project_id=project.pk,
                        data_file_id=data_file.pk,
                        upload_field=upload_field,
                        area_key=area_key,
                        username=request.user.get_clean_username(),
                        group="Project Data Uploads",
                    )

                    return JsonResponse(
                        {
                            "queued": True,
                            "task_id": task_id,
                            "upload_field": upload_field,
                            "message": "Upload received. Processing in the background…",
                        },
                        status=202,
                    )

            if "burp_xml" in request.FILES:
                upload = request.FILES.get("burp_xml")
                if not upload:
                    return JsonResponse({"error": "No Burp XML provided."}, status=400)

                burp_requirement_slug = _slugify_identifier("required", "burp_xml.xml")
                # Replace any previously uploaded file for this slot so
                # re-uploads don't accumulate without bound -- same reasoning
                # as async_upload_fields above (this branch predates that
                # loop and never got the fix at the time). Without this, the
                # web-findings parse path (build_project_artifacts,
                # data_parsers.py) extends parsed_web_findings from every
                # ProjectDataFile row sharing this slug, so a re-upload
                # doubled up every prior finding on top of the new ones, on
                # top of leaking the old file in storage.
                existing_burp_files = list(
                    project.data_files.filter(requirement_slug=burp_requirement_slug)
                )
                for existing in existing_burp_files:
                    if existing.file:
                        existing.file.delete(save=False)
                    existing.delete()

                data_file = ProjectDataFile(
                    project=project,
                    requirement_slug=burp_requirement_slug,
                    requirement_label="burp_xml.xml",
                    requirement_context="burp xml",
                    description="",
                )
                data_file.file.save(upload.name, upload)
                data_file.save()

                project.rebuild_data_artifacts(changed_file_ids={data_file.pk})
                project.refresh_from_db(fields=["workbook_data", "data_artifacts"])

                return JsonResponse(
                    {
                        "workbook_data": project.workbook_data,
                        "data_artifacts": _strip_large_unused_artifacts(project.data_artifacts, strip_xlsx_base64=False),
                    }
                )

            if "cloud_management_xlsx" in request.FILES:
                upload = request.FILES.get("cloud_management_xlsx")
                if not upload:
                    return JsonResponse(
                        {"error": "No cloud management benchmark file provided."},
                        status=400,
                    )

                filename = (upload.name or "").strip()
                if not filename.lower().endswith(".xlsx"):
                    return JsonResponse(
                        {"error": "Cloud management file must be an .xlsx file."},
                        status=400,
                    )

                try:
                    cloud_bytes = upload.read()
                except Exception:
                    return JsonResponse(
                        {"error": "Cloud management file could not be read as an .xlsx workbook."},
                        status=400,
                    )
                cloud_metrics, cloud_error = self._extract_exec_summary_pass_fail(
                    cloud_bytes,
                    context_label="Cloud management",
                )
                if cloud_error:
                    return JsonResponse({"error": cloud_error}, status=400)
                upload.seek(0)

                existing_files = list(
                    project.data_files.filter(
                        requirement_slug=CLOUD_MANAGEMENT_REQUIREMENT_SLUG
                    )
                )
                for data_file in existing_files:
                    if data_file.file:
                        data_file.file.delete(save=False)
                    data_file.delete()

                data_file = ProjectDataFile(
                    project=project,
                    requirement_slug=CLOUD_MANAGEMENT_REQUIREMENT_SLUG,
                    requirement_label=CLOUD_MANAGEMENT_REQUIREMENT_LABEL,
                    requirement_context="cloud management benchmark",
                    description="",
                )
                data_file.file.save(filename, upload)
                data_file.save()

                artifacts = (
                    project.data_artifacts
                    if isinstance(project.data_artifacts, dict)
                    else {}
                )
                artifacts = dict(artifacts)
                artifacts[CLOUD_MANAGEMENT_FILE_NAME_KEY] = filename
                workbook_payload = normalize_workbook_payload(project.workbook_data)
                cloud_payload: Dict[str, Any] = (
                    dict(workbook_payload.get("cloud_config", {}))
                    if isinstance(workbook_payload.get("cloud_config"), dict)
                    else {}
                )
                cloud_payload.update(cloud_metrics or {})
                workbook_payload["cloud_config"] = cloud_payload
                workbook_payload = normalize_workbook_payload(workbook_payload)

                project.workbook_data = workbook_payload
                project.data_artifacts = artifacts
                project.save(update_fields=["workbook_data", "data_artifacts"])

                project.refresh_from_db(fields=["workbook_data", "data_artifacts"])

                return JsonResponse(
                    {"workbook_data": project.workbook_data, "data_artifacts": _strip_large_unused_artifacts(project.data_artifacts, strip_xlsx_base64=False)}
                )

            if "iam_management_xlsx" in request.FILES:
                upload = request.FILES.get("iam_management_xlsx")
                if not upload:
                    return JsonResponse(
                        {"error": "No IAM management benchmark file provided."},
                        status=400,
                    )

                filename = (upload.name or "").strip()
                if not filename.lower().endswith(".xlsx"):
                    return JsonResponse(
                        {"error": "IAM management file must be an .xlsx file."},
                        status=400,
                    )

                try:
                    iam_bytes = upload.read()
                except Exception:
                    return JsonResponse(
                        {"error": "IAM management file could not be read as an .xlsx workbook."},
                        status=400,
                    )
                iam_metrics, iam_error = self._extract_exec_summary_pass_fail(
                    iam_bytes,
                    context_label="IAM management",
                )
                if iam_error:
                    return JsonResponse({"error": iam_error}, status=400)
                upload.seek(0)

                existing_files = list(
                    project.data_files.filter(requirement_slug=IAM_MANAGEMENT_REQUIREMENT_SLUG)
                )
                for data_file in existing_files:
                    if data_file.file:
                        data_file.file.delete(save=False)
                    data_file.delete()

                data_file = ProjectDataFile(
                    project=project,
                    requirement_slug=IAM_MANAGEMENT_REQUIREMENT_SLUG,
                    requirement_label=IAM_MANAGEMENT_REQUIREMENT_LABEL,
                    requirement_context="iam management benchmark",
                    description="",
                )
                data_file.file.save(filename, upload)
                data_file.save()

                artifacts = (
                    project.data_artifacts
                    if isinstance(project.data_artifacts, dict)
                    else {}
                )
                artifacts = dict(artifacts)
                artifacts[IAM_MANAGEMENT_FILE_NAME_KEY] = filename
                workbook_payload = normalize_workbook_payload(project.workbook_data)
                iam_payload: Dict[str, Any] = (
                    dict(workbook_payload.get("iam_cloud_config", {}))
                    if isinstance(workbook_payload.get("iam_cloud_config"), dict)
                    else {}
                )
                iam_payload.update(iam_metrics or {})
                workbook_payload["iam_cloud_config"] = iam_payload
                workbook_payload = normalize_workbook_payload(workbook_payload)

                project.workbook_data = workbook_payload
                project.data_artifacts = artifacts
                project.save(update_fields=["workbook_data", "data_artifacts"])

                project.refresh_from_db(fields=["workbook_data", "data_artifacts"])

                return JsonResponse(
                    {"workbook_data": project.workbook_data, "data_artifacts": _strip_large_unused_artifacts(project.data_artifacts, strip_xlsx_base64=False)}
                )

            if "system_configuration_xlsx" in request.FILES:
                upload = request.FILES.get("system_configuration_xlsx")
                if not upload:
                    return JsonResponse(
                        {"error": "No system configuration benchmark file provided."},
                        status=400,
                    )

                filename = (upload.name or "").strip()
                if not filename.lower().endswith(".xlsx"):
                    return JsonResponse(
                        {"error": "System configuration file must be an .xlsx file."},
                        status=400,
                    )

                try:
                    system_bytes = upload.read()
                except Exception:
                    return JsonResponse(
                        {"error": "System configuration file could not be read as an .xlsx workbook."},
                        status=400,
                    )
                system_metrics, system_error = self._extract_system_configuration_metrics(
                    system_bytes
                )
                if system_error:
                    return JsonResponse({"error": system_error}, status=400)
                upload.seek(0)

                existing_files = list(
                    project.data_files.filter(
                        requirement_slug=SYSTEM_CONFIGURATION_REQUIREMENT_SLUG
                    )
                )
                for data_file in existing_files:
                    if data_file.file:
                        data_file.file.delete(save=False)
                    data_file.delete()

                data_file = ProjectDataFile(
                    project=project,
                    requirement_slug=SYSTEM_CONFIGURATION_REQUIREMENT_SLUG,
                    requirement_label=SYSTEM_CONFIGURATION_REQUIREMENT_LABEL,
                    requirement_context="system configuration benchmark",
                    description="",
                )
                data_file.file.save(filename, upload)
                data_file.save()

                artifacts = (
                    project.data_artifacts
                    if isinstance(project.data_artifacts, dict)
                    else {}
                )
                artifacts = dict(artifacts)
                artifacts[SYSTEM_CONFIGURATION_FILE_NAME_KEY] = filename
                workbook_payload = normalize_workbook_payload(project.workbook_data)
                system_payload: Dict[str, Any] = (
                    dict(workbook_payload.get("system_config", {}))
                    if isinstance(workbook_payload.get("system_config"), dict)
                    else {}
                )
                system_payload.update(system_metrics or {})
                workbook_payload["system_config"] = system_payload
                workbook_payload = normalize_workbook_payload(workbook_payload)

                project.workbook_data = workbook_payload
                project.data_artifacts = artifacts
                project.save(update_fields=["workbook_data", "data_artifacts"])

                project.refresh_from_db(fields=["workbook_data", "data_artifacts"])

                return JsonResponse(
                    {"workbook_data": project.workbook_data, "data_artifacts": _strip_large_unused_artifacts(project.data_artifacts, strip_xlsx_base64=False)}
                )

            if "wireless_xlsx" in request.FILES:
                upload = request.FILES.get("wireless_xlsx")
                if not upload:
                    return JsonResponse(
                        {"error": "No wireless data file provided."}, status=400
                    )
                if getattr(project, "is_ca_model", False):
                    # One survey workbook per facility (CA collection additions spec D.2).
                    return self._handle_facility_survey(request, project, upload)

                filename = (upload.name or "").strip()
                wireless_metrics, survey_error = _read_wireless_survey(upload)
                if survey_error:
                    return JsonResponse({"error": survey_error}, status=400)

                existing_files = list(
                    project.data_files.filter(
                        requirement_slug=WIRELESS_DATA_REQUIREMENT_SLUG
                    )
                )
                for data_file in existing_files:
                    if data_file.file:
                        data_file.file.delete(save=False)
                    data_file.delete()

                data_file = ProjectDataFile(
                    project=project,
                    requirement_slug=WIRELESS_DATA_REQUIREMENT_SLUG,
                    requirement_label=WIRELESS_DATA_REQUIREMENT_LABEL,
                    requirement_context="wireless data",
                    description="",
                )
                data_file.file.save(filename, upload)
                data_file.save()

                artifacts = (
                    project.data_artifacts
                    if isinstance(project.data_artifacts, dict)
                    else {}
                )
                artifacts = dict(artifacts)
                artifacts[WIRELESS_DATA_FILE_NAME_KEY] = filename
                project.data_artifacts = artifacts
                workbook_payload = normalize_workbook_payload(project.workbook_data)
                wireless_payload: Dict[str, Any] = (
                    dict(workbook_payload.get("wireless", {}))
                    if isinstance(workbook_payload.get("wireless"), dict)
                    else {}
                )
                wireless_payload.update(wireless_metrics)
                workbook_payload["wireless"] = wireless_payload
                workbook_payload = normalize_workbook_payload(workbook_payload)

                project.workbook_data = workbook_payload
                project.save(update_fields=["workbook_data", "data_artifacts"])

                project.refresh_from_db(fields=["workbook_data", "data_artifacts"])

                return JsonResponse(
                    {"workbook_data": project.workbook_data, "data_artifacts": _strip_large_unused_artifacts(project.data_artifacts, strip_xlsx_base64=False)}
                )

            if "sql_xlsx" in request.FILES:
                upload = request.FILES.get("sql_xlsx")
                if not upload:
                    return JsonResponse(
                        {"error": "No SQL data file provided."}, status=400
                    )

                filename = (upload.name or "").strip()
                if not filename.lower().endswith(".xlsx"):
                    return JsonResponse(
                        {"error": "SQL data file must be an .xlsx file."},
                        status=400,
                    )

                existing_files = list(
                    project.data_files.filter(
                        requirement_slug=SQL_DATA_REQUIREMENT_SLUG
                    )
                )
                for data_file in existing_files:
                    if data_file.file:
                        data_file.file.delete(save=False)
                    data_file.delete()

                data_file = ProjectDataFile(
                    project=project,
                    requirement_slug=SQL_DATA_REQUIREMENT_SLUG,
                    requirement_label=SQL_DATA_REQUIREMENT_LABEL,
                    requirement_context="sql upload",
                    description="",
                )
                data_file.file.save(filename, upload)
                data_file.save()

                artifacts = (
                    project.data_artifacts
                    if isinstance(project.data_artifacts, dict)
                    else {}
                )
                artifacts = dict(artifacts)
                artifacts[SQL_DATA_FILE_NAME_KEY] = filename
                project.data_artifacts = artifacts
                project.save(update_fields=["data_artifacts"])

                project.refresh_from_db(fields=["workbook_data", "data_artifacts"])

                return JsonResponse(
                    {"workbook_data": project.workbook_data, "data_artifacts": _strip_large_unused_artifacts(project.data_artifacts, strip_xlsx_base64=False)}
                )

            if "ad_csv" in request.FILES:
                return self._handle_ad_csv_upload(request, project)

            if "ad_admin_users" in request.FILES:
                return self._handle_ad_admin_users_upload(request, project)

            if "ad_log" in request.FILES:
                return self._handle_ad_log_upload(request, project)

            if "attack_paths_csv" in request.FILES:
                return self._handle_attack_paths_csv_upload(request, project)

            if "password_csv" in request.FILES:
                return self._handle_password_csv_upload(request, project)

            if "endpoint_csv" in request.FILES:
                return self._handle_endpoint_csv_upload(request, project)

            if "osint_csv" in request.FILES:
                upload = request.FILES.get("osint_csv")
                if not upload:
                    return JsonResponse({"error": "No OSINT CSV provided."}, status=400)

                rows, metrics, error_message = self._parse_osint_csv(upload)
                if error_message:
                    return JsonResponse({"error": error_message}, status=400)

                workbook_payload = build_workbook_entry_payload(
                    project=project,
                    areas={"osint": metrics or {}},
                )
                artifacts = project.data_artifacts if isinstance(project.data_artifacts, dict) else {}
                artifacts = dict(artifacts)
                if rows is not None:
                    artifacts["osint"] = rows
                    artifacts["osint_file_name"] = upload.name
                project.workbook_data = workbook_payload
                project.data_artifacts = artifacts
                project.save(update_fields=["workbook_data", "data_artifacts"])

                return JsonResponse(
                    {"workbook_data": workbook_payload, "data_artifacts": _strip_large_unused_artifacts(project.data_artifacts, strip_xlsx_base64=False)}
                )

            if "snmp_csv" in request.FILES:
                upload = request.FILES.get("snmp_csv")
                if not upload:
                    return JsonResponse({"error": "No SNMP CSV provided."}, status=400)

                rows, metrics, hosts, error_message = self._parse_snmp_csv(upload)
                if error_message:
                    return JsonResponse({"error": error_message}, status=400)

                workbook_payload = build_workbook_entry_payload(
                    project=project, areas={"snmp": metrics or {}}
                )

                artifacts = project.data_artifacts if isinstance(project.data_artifacts, dict) else {}
                artifacts = dict(artifacts)
                if rows is not None:
                    artifacts["snmp"] = [dict(row) for row in rows]
                    artifacts["snmp_file_name"] = upload.name
                    artifacts["snmp_hosts"] = hosts or []

                project.workbook_data = workbook_payload
                project.data_artifacts = artifacts
                project.save(update_fields=["workbook_data", "data_artifacts"])

                return JsonResponse(
                    {"workbook_data": workbook_payload, "data_artifacts": _strip_large_unused_artifacts(project.data_artifacts, strip_xlsx_base64=False)}
                )

            return JsonResponse({"error": "Unsupported upload type."}, status=400)

        try:
            payload = json.loads(request.body.decode("utf-8")) if request.body else {}
        except json.JSONDecodeError:
            return JsonResponse({"error": "Invalid JSON payload."}, status=400)

        dns_payload = payload.get("dns") if isinstance(payload, dict) else None
        artifacts_updated = False
        areas_payload = payload.get("areas") if isinstance(payload.get("areas"), dict) else {}
        area_updates_payload = (
            payload.get("area_updates") if isinstance(payload.get("area_updates"), dict) else {}
        )

        if isinstance(dns_payload, dict):
            artifacts = (
                project.data_artifacts if isinstance(project.data_artifacts, dict) else {}
            )
            existing_domains = self._extract_dns_domains(
                normalize_workbook_payload(project.workbook_data).get("dns")
            )
            submitted_domains = self._extract_dns_domains(dns_payload)
            removed_domains = existing_domains - submitted_domains
            if removed_domains:
                for domain in removed_domains:
                    slug = _slugify_identifier("required", "dns_report.csv", domain)
                    project.data_files.filter(requirement_slug=slug).delete()
                project.rebuild_data_artifacts(changed_file_ids=set())
                artifacts = (
                    project.data_artifacts if isinstance(project.data_artifacts, dict) else {}
                )
                artifacts_updated = True

            unique_total = self._compute_dns_unique_total(
                dns_payload.get("records"), artifacts.get("dns_findings")
            )
            if unique_total is not None:
                dns_payload["unique"] = unique_total
            payload["dns"] = dns_payload
            if artifacts_updated:
                project.data_artifacts = artifacts

        ad_payload = areas_payload.get("ad") if isinstance(areas_payload.get("ad"), dict) else None
        if ad_payload is not None:
            artifacts = (
                project.data_artifacts if isinstance(project.data_artifacts, dict) else {}
            )
            artifacts = dict(artifacts)
            ad_artifacts = artifacts.get("ad") if isinstance(artifacts.get("ad"), dict) else {}
            if not isinstance(ad_artifacts, dict):
                ad_artifacts = {}
            existing_domains = self._extract_ad_domains(
                normalize_workbook_payload(project.workbook_data).get("ad")
            )
            submitted_domains = self._extract_ad_domains(ad_payload)
            removed_domains = existing_domains - submitted_domains
            if removed_domains:
                for domain in removed_domains:
                    ad_artifacts.pop(domain, None)
                if ad_artifacts:
                    artifacts["ad"] = ad_artifacts
                else:
                    artifacts.pop("ad", None)
                project.data_artifacts = artifacts
                artifacts_updated = True

        ad_removal = payload.get("remove_ad_metric")
        if isinstance(ad_removal, dict):
            domain = (ad_removal.get("domain") or "").strip()
            metric = (ad_removal.get("metric") or "").strip()

            if not domain or metric not in AD_CSV_HEADER_MAP:
                return JsonResponse({"error": "Invalid AD removal request."}, status=400)

            artifacts = (
                project.data_artifacts if isinstance(project.data_artifacts, dict) else {}
            )
            artifacts = dict(artifacts)
            ad_artifacts = artifacts.get("ad") if isinstance(artifacts.get("ad"), dict) else {}
            if not isinstance(ad_artifacts, dict):
                ad_artifacts = {}

            domain_key = domain.lower()
            domain_artifact = (
                ad_artifacts.get(domain_key) if isinstance(ad_artifacts, dict) else {}
            )
            if not isinstance(domain_artifact, dict):
                domain_artifact = {}
            domain_artifact.pop(metric, None)
            domain_artifact.pop(f"{metric}_file_name", None)

            if domain_artifact:
                ad_artifacts[domain_key] = domain_artifact
            else:
                ad_artifacts.pop(domain_key, None)

            if ad_artifacts:
                artifacts["ad"] = ad_artifacts
            else:
                artifacts.pop("ad", None)

            normalized_workbook = normalize_workbook_payload(project.workbook_data)
            ad_state = (
                normalized_workbook.get("ad")
                if isinstance(normalized_workbook.get("ad"), dict)
                else {}
            )
            if not isinstance(ad_state, dict):
                ad_state = {}
            domain_records = (
                ad_state.get("domains") if isinstance(ad_state.get("domains"), list) else []
            )
            if not isinstance(domain_records, list):
                domain_records = []

            match = None
            for record in domain_records:
                if not isinstance(record, dict):
                    continue
                domain_value = (record.get("domain") or record.get("name") or "").strip()
                if domain_value.lower() == domain_key:
                    match = record
                    break

            if match is None and domain:
                match = {"domain": domain}
                domain_records.append(match)

            if match is not None:
                match[metric] = None

            ad_state["domains"] = domain_records

            workbook_payload = build_workbook_entry_payload(
                project=project, areas={"ad": ad_state}
            )
            project.workbook_data = workbook_payload
            project.data_artifacts = artifacts
            project.rebuild_data_artifacts(changed_file_ids=set())
            project.refresh_from_db(
                fields=["workbook_data", "data_artifacts", "data_responses", "cap"]
            )
            return JsonResponse(
                {"workbook_data": project.workbook_data, "data_artifacts": _strip_large_unused_artifacts(project.data_artifacts, strip_xlsx_base64=False)}
            )

        option_upload_removal = payload.get("remove_option_upload")
        if isinstance(option_upload_removal, dict):
            return self._handle_option_upload_removal(project, option_upload_removal)

        option_upload_assignment = payload.get("assign_option_upload")
        if isinstance(option_upload_assignment, dict):
            return self._handle_option_upload_assignment(project, option_upload_assignment)

        attack_paths_removal = payload.get("remove_attack_paths_metric")
        if isinstance(attack_paths_removal, dict):
            domain = (attack_paths_removal.get("domain") or "").strip()
            metric = (attack_paths_removal.get("metric") or "").strip()

            if not domain or metric not in ATTACK_PATHS_CSV_HEADER_MAP:
                return JsonResponse(
                    {"error": "Invalid AD Attack Paths removal request."}, status=400
                )

            artifacts = (
                project.data_artifacts if isinstance(project.data_artifacts, dict) else {}
            )
            artifacts = dict(artifacts)
            attack_paths_artifacts = (
                artifacts.get("ad_attack_paths")
                if isinstance(artifacts.get("ad_attack_paths"), dict)
                else {}
            )
            if not isinstance(attack_paths_artifacts, dict):
                attack_paths_artifacts = {}

            domain_key = attack_paths_domain_key(artifacts, domain) or domain.lower()
            had_files = isinstance(attack_paths_artifacts.get(domain_key), dict)
            domain_artifact = (
                attack_paths_artifacts.get(domain_key)
                if isinstance(attack_paths_artifacts, dict)
                else {}
            )
            if not isinstance(domain_artifact, dict):
                domain_artifact = {}
            domain_artifact.pop(metric, None)
            domain_artifact.pop(f"{metric}_file_name", None)

            if domain_artifact:
                attack_paths_artifacts[domain_key] = domain_artifact
            else:
                attack_paths_artifacts.pop(domain_key, None)

            if attack_paths_artifacts:
                artifacts["ad_attack_paths"] = attack_paths_artifacts
            else:
                artifacts.pop("ad_attack_paths", None)

            normalized_workbook = normalize_workbook_payload(project.workbook_data)
            attack_paths_state = (
                normalized_workbook.get("ad_attack_paths")
                if isinstance(normalized_workbook.get("ad_attack_paths"), dict)
                else {}
            )
            if not isinstance(attack_paths_state, dict):
                attack_paths_state = {}
            domain_records = (
                attack_paths_state.get("domains")
                if isinstance(attack_paths_state.get("domains"), list)
                else []
            )
            if not isinstance(domain_records, list):
                domain_records = []

            match = None
            for record in domain_records:
                if not isinstance(record, dict):
                    continue
                domain_value = (record.get("domain") or record.get("name") or "").strip()
                if domain_value.lower() == domain_key:
                    match = record
                    break

            if match is None and domain and had_files:
                # Only for a domain the project held files for: a removal
                # naming any other domain must not add a record for it.
                match = {"domain": domain}
                domain_records.append(match)

            if match is not None and metric not in ATTACK_PATHS_CONTEXT_KEYS:
                match[metric] = None

            attack_paths_state["domains"] = domain_records

            workbook_payload = build_workbook_entry_payload(
                project=project, areas={"ad_attack_paths": attack_paths_state}
            )
            project.workbook_data = workbook_payload
            project.data_artifacts = artifacts
            project.rebuild_data_artifacts(changed_file_ids=set())
            project.refresh_from_db(
                fields=["workbook_data", "data_artifacts", "data_responses", "cap"]
            )
            return JsonResponse(
                {
                    "workbook_data": project.workbook_data,
                    "data_artifacts": _strip_large_unused_artifacts(project.data_artifacts, strip_xlsx_base64=False),
                }
            )

        ad_domain_removal = payload.get("remove_ad_domain")
        if isinstance(ad_domain_removal, str):
            domain = ad_domain_removal.strip()
            if not domain:
                return JsonResponse({"error": "A domain name is required."}, status=400)

            artifacts = (
                project.data_artifacts if isinstance(project.data_artifacts, dict) else {}
            )
            artifacts = dict(artifacts)
            ad_artifacts = (
                artifacts.get("ad") if isinstance(artifacts.get("ad"), dict) else {}
            )
            if not isinstance(ad_artifacts, dict):
                ad_artifacts = {}

            ad_artifacts.pop(domain.lower(), None)
            if ad_artifacts:
                artifacts["ad"] = ad_artifacts
            else:
                artifacts.pop("ad", None)

            attack_paths_artifacts = (
                artifacts.get("ad_attack_paths")
                if isinstance(artifacts.get("ad_attack_paths"), dict)
                else {}
            )
            if not isinstance(attack_paths_artifacts, dict):
                attack_paths_artifacts = {}
            attack_paths_artifacts.pop(domain.lower(), None)
            if attack_paths_artifacts:
                artifacts["ad_attack_paths"] = attack_paths_artifacts
            else:
                artifacts.pop("ad_attack_paths", None)

            normalized_workbook = normalize_workbook_payload(project.workbook_data)
            ad_state = (
                normalized_workbook.get("ad")
                if isinstance(normalized_workbook.get("ad"), dict)
                else {}
            )
            if not isinstance(ad_state, dict):
                ad_state = {}
            domain_records = (
                ad_state.get("domains") if isinstance(ad_state.get("domains"), list) else []
            )
            if not isinstance(domain_records, list):
                domain_records = []

            domain_lower = domain.lower()
            domain_records = [
                record
                for record in domain_records
                if not isinstance(record, dict)
                or (record.get("domain") or record.get("name") or "").strip().lower()
                != domain_lower
            ]

            attack_paths_state = (
                normalized_workbook.get("ad_attack_paths")
                if isinstance(normalized_workbook.get("ad_attack_paths"), dict)
                else {}
            )
            if not isinstance(attack_paths_state, dict):
                attack_paths_state = {}
            attack_paths_domain_records = (
                attack_paths_state.get("domains")
                if isinstance(attack_paths_state.get("domains"), list)
                else []
            )
            if not isinstance(attack_paths_domain_records, list):
                attack_paths_domain_records = []
            attack_paths_domain_records = [
                record
                for record in attack_paths_domain_records
                if not isinstance(record, dict)
                or (record.get("domain") or record.get("name") or "").strip().lower()
                != domain_lower
            ]
            attack_paths_state["domains"] = attack_paths_domain_records

            password_state = (
                normalized_workbook.get("password")
                if isinstance(normalized_workbook.get("password"), dict)
                else {}
            )
            password_policies = (
                password_state.get("policies")
                if isinstance(password_state.get("policies"), list)
                else []
            )
            password_policies = [
                policy
                for policy in password_policies
                if not isinstance(policy, dict)
                or (policy.get("domain_name") or "").strip().lower() != domain_lower
            ]
            removed_domains = password_state.get("removed_ad_domains")
            if isinstance(removed_domains, list):
                removed_domains = [
                    entry
                    for entry in removed_domains
                    if (entry or "").strip().lower() != domain_lower
                ]
                if removed_domains:
                    password_state["removed_ad_domains"] = removed_domains
                else:
                    password_state.pop("removed_ad_domains", None)
            password_state["policies"] = password_policies

            ad_state["domains"] = domain_records

            workbook_payload = build_workbook_entry_payload(
                project=project,
                areas={
                    "ad": ad_state,
                    "ad_attack_paths": attack_paths_state,
                    "password": password_state,
                },
            )
            project.workbook_data = workbook_payload
            project.data_artifacts = artifacts
            project.rebuild_data_artifacts(changed_file_ids=set())
            project.refresh_from_db(
                fields=["workbook_data", "data_artifacts", "data_responses", "cap"]
            )
            return JsonResponse(
                {
                    "workbook_data": project.workbook_data,
                    "data_artifacts": _strip_large_unused_artifacts(project.data_artifacts, strip_xlsx_base64=False),
                }
            )

        if payload.get("remove_osint"):
            artifacts = project.data_artifacts if isinstance(project.data_artifacts, dict) else {}
            artifacts = dict(artifacts)
            artifacts.pop("osint", None)
            artifacts.pop("osint_file_name", None)
            workbook_payload = normalize_workbook_payload(project.workbook_data)
            workbook_payload["osint"] = {field: None for field in OSINT_FIELDS}
            project.workbook_data = workbook_payload
            project.data_artifacts = artifacts
            project.save(update_fields=["workbook_data", "data_artifacts"])
            return JsonResponse(
                {"workbook_data": workbook_payload, "data_artifacts": _strip_large_unused_artifacts(project.data_artifacts, strip_xlsx_base64=False)}
            )

        if payload.get("remove_snmp"):
            artifacts = project.data_artifacts if isinstance(project.data_artifacts, dict) else {}
            artifacts = dict(artifacts)
            artifacts.pop("snmp", None)
            artifacts.pop("snmp_file_name", None)
            artifacts.pop("snmp_hosts", None)

            workbook_payload = normalize_workbook_payload(project.workbook_data)
            default_snmp = copy.deepcopy(WORKBOOK_DEFAULTS.get("snmp"))
            if default_snmp is not None:
                workbook_payload["snmp"] = default_snmp
            else:
                workbook_payload.pop("snmp", None)

            project.workbook_data = workbook_payload
            project.data_artifacts = artifacts
            project.rebuild_data_artifacts(changed_file_ids=set())
            project.refresh_from_db(fields=["workbook_data", "data_artifacts", "cap"])

            return JsonResponse(
                {"workbook_data": project.workbook_data, "data_artifacts": _strip_large_unused_artifacts(project.data_artifacts, strip_xlsx_base64=False)}
            )

        if payload.get("remove_sql"):
            workbook_payload = normalize_workbook_payload(project.workbook_data)
            default_sql = copy.deepcopy(WORKBOOK_DEFAULTS.get("sql"))
            if default_sql is not None:
                workbook_payload["sql"] = default_sql
            else:
                workbook_payload.pop("sql", None)

            project_cap = dict(project.cap or {}) if isinstance(project.cap, dict) else {}
            project_cap.pop("sql", None)

            project.data_files.filter(
                requirement_slug=SQL_DATA_REQUIREMENT_SLUG
            ).delete()
            artifacts = project.data_artifacts if isinstance(project.data_artifacts, dict) else {}
            artifacts = dict(artifacts)
            artifacts.pop(SQL_DATA_FILE_NAME_KEY, None)

            project.workbook_data = workbook_payload
            project.data_artifacts = artifacts
            project.cap = project_cap
            project.save(update_fields=["workbook_data", "data_artifacts", "cap"])

            return JsonResponse(
                {
                    "workbook_data": project.workbook_data,
                    "data_artifacts": _strip_large_unused_artifacts(project.data_artifacts, strip_xlsx_base64=False),
                    "cap": project.cap,
                }
            )

        if payload.get("remove_iam_management"):
            workbook_payload = normalize_workbook_payload(project.workbook_data)
            default_iam = copy.deepcopy(WORKBOOK_DEFAULTS.get("iam_cloud_config"))
            if default_iam is not None:
                workbook_payload["iam_cloud_config"] = default_iam
            else:
                workbook_payload.pop("iam_cloud_config", None)

            for data_file in project.data_files.filter(
                requirement_slug=IAM_MANAGEMENT_REQUIREMENT_SLUG
            ):
                if data_file.file:
                    data_file.file.delete(save=False)
                data_file.delete()

            artifacts = project.data_artifacts if isinstance(project.data_artifacts, dict) else {}
            artifacts = dict(artifacts)
            artifacts.pop(IAM_MANAGEMENT_FILE_NAME_KEY, None)

            project.workbook_data = workbook_payload
            project.data_artifacts = artifacts
            project.rebuild_data_artifacts(changed_file_ids=set())
            project.refresh_from_db(
                fields=["workbook_data", "data_artifacts", "cap", "data_responses"]
            )

            return JsonResponse(
                {
                    "workbook_data": project.workbook_data,
                    "data_artifacts": _strip_large_unused_artifacts(project.data_artifacts, strip_xlsx_base64=False),
                }
            )

        if payload.get("remove_cloud_management"):
            workbook_payload = normalize_workbook_payload(project.workbook_data)
            default_cloud_config = copy.deepcopy(WORKBOOK_DEFAULTS.get("cloud_config"))
            if default_cloud_config is not None:
                workbook_payload["cloud_config"] = default_cloud_config
            else:
                workbook_payload.pop("cloud_config", None)

            for data_file in project.data_files.filter(
                requirement_slug=CLOUD_MANAGEMENT_REQUIREMENT_SLUG
            ):
                if data_file.file:
                    data_file.file.delete(save=False)
                data_file.delete()

            artifacts = project.data_artifacts if isinstance(project.data_artifacts, dict) else {}
            artifacts = dict(artifacts)
            artifacts.pop(CLOUD_MANAGEMENT_FILE_NAME_KEY, None)

            project.workbook_data = workbook_payload
            project.data_artifacts = artifacts
            project.rebuild_data_artifacts(changed_file_ids=set())
            project.refresh_from_db(
                fields=["workbook_data", "data_artifacts", "cap", "data_responses"]
            )

            return JsonResponse(
                {
                    "workbook_data": project.workbook_data,
                    "data_artifacts": _strip_large_unused_artifacts(project.data_artifacts, strip_xlsx_base64=False),
                }
            )

        if payload.get("remove_system_configuration"):
            workbook_payload = normalize_workbook_payload(project.workbook_data)
            default_system_config = copy.deepcopy(WORKBOOK_DEFAULTS.get("system_config"))
            if default_system_config is not None:
                workbook_payload["system_config"] = default_system_config
            else:
                workbook_payload.pop("system_config", None)

            for data_file in project.data_files.filter(
                requirement_slug=SYSTEM_CONFIGURATION_REQUIREMENT_SLUG
            ):
                if data_file.file:
                    data_file.file.delete(save=False)
                data_file.delete()

            artifacts = project.data_artifacts if isinstance(project.data_artifacts, dict) else {}
            artifacts = dict(artifacts)
            artifacts.pop(SYSTEM_CONFIGURATION_FILE_NAME_KEY, None)

            project.workbook_data = workbook_payload
            project.data_artifacts = artifacts
            project.rebuild_data_artifacts(changed_file_ids=set())
            project.refresh_from_db(
                fields=["workbook_data", "data_artifacts", "cap", "data_responses"]
            )

            return JsonResponse(
                {
                    "workbook_data": project.workbook_data,
                    "data_artifacts": _strip_large_unused_artifacts(project.data_artifacts, strip_xlsx_base64=False),
                }
            )

        wireless_facility = (payload.get("facility") or "") if isinstance(payload.get("facility"), str) else ""
        if (
            (payload.get("remove_wireless_walkthru") or payload.get("remove_wireless"))
            and wireless_facility.strip()
            and getattr(project, "is_ca_model", False)
        ):
            # One facility's survey workbook and its counts (CA collection additions spec D.2).
            workbook_payload = normalize_workbook_payload(project.workbook_data)
            refused = self._drop_facility_surveys(project, workbook_payload, wireless_facility)
            if refused is not None:
                return refused
            project.workbook_data = workbook_payload
            project.save(update_fields=["workbook_data", "data_artifacts"])
            return self._wireless_removal_response(project)

        if payload.get("remove_wireless_walkthru"):
            workbook_payload = normalize_workbook_payload(project.workbook_data)
            wireless_payload = (
                workbook_payload.get("wireless")
                if isinstance(workbook_payload.get("wireless"), dict)
                else {}
            )

            preserved_wireless = {}
            for key, value in wireless_payload.items():
                if key not in {
                    "open_count",
                    "psk_count",
                    "hidden_count",
                    "rogue_count",
                    "rogue_signals",
                    "weak_psks",
                    "wep_inuse",
                    "802_1x_used",
                    # Kept while the facilities' survey workbooks gave the counts: reset with them.
                    *WIRELESS_COUNTS_KEPT_FOR_SURVEYS,
                }:
                    preserved_wireless[key] = value

            default_wireless = copy.deepcopy(WORKBOOK_DEFAULTS.get("wireless")) or {}
            default_wireless.update(preserved_wireless)
            workbook_payload["wireless"] = default_wireless

            if getattr(project, "is_ca_model", False):
                # Every facility's survey workbook goes with the counts it gave.
                self._drop_facility_surveys(project, workbook_payload, None)
                project.workbook_data = workbook_payload
                project.save(update_fields=["workbook_data", "data_artifacts"])
                return self._wireless_removal_response(project)

            project.workbook_data = workbook_payload
            project.save(update_fields=["workbook_data"])

            project.refresh_from_db(fields=["workbook_data", "data_artifacts", "cap", "data_responses"])

            return JsonResponse(
                {
                    "workbook_data": project.workbook_data,
                    "data_artifacts": _strip_large_unused_artifacts(project.data_artifacts, strip_xlsx_base64=False),
                    "cap": project.cap,
                    "data_responses": project.data_responses,
                }
            )

        if payload.get("remove_wireless"):
            workbook_payload = normalize_workbook_payload(project.workbook_data)
            default_wireless = copy.deepcopy(WORKBOOK_DEFAULTS.get("wireless"))
            if default_wireless is not None:
                workbook_payload["wireless"] = default_wireless
            else:
                workbook_payload.pop("wireless", None)

            meta = workbook_payload.get(WORKBOOK_META_KEY)
            if isinstance(meta, dict):
                stored_sections = meta.get(WORKBOOK_META_SECTIONS_KEY)
                if isinstance(stored_sections, list):
                    meta[WORKBOOK_META_SECTIONS_KEY] = sorted(
                        {section for section in stored_sections if section != "wireless"}
                    )

            project_cap = dict(project.cap or {}) if isinstance(project.cap, dict) else {}
            project_cap.pop("wireless", None)

            for data_file in project.data_files.filter(
                requirement_slug=WIRELESS_DATA_REQUIREMENT_SLUG
            ):
                # The uploaded survey's bytes go once the removal is kept (review CW-CC-02).
                artifact_storage.retire_source_file(data_file)

            artifacts = project.data_artifacts if isinstance(project.data_artifacts, dict) else {}
            artifacts = dict(artifacts)
            artifacts.pop(WIRELESS_DATA_FILE_NAME_KEY, None)
            artifacts.pop(WIRELESS_SURVEY_KEY, None)
            artifacts.pop(WIRELESS_SURVEY_FILES_KEY, None)

            project.workbook_data = workbook_payload
            project.cap = project_cap
            project.data_artifacts = artifacts
            project.save(update_fields=["workbook_data", "cap", "data_artifacts"])

            project.refresh_from_db(
                fields=["workbook_data", "data_artifacts", "data_responses", "cap", "risks"]
            )
            project_type_name = getattr(getattr(project, "project_type", None), "project_type", None)
            questions, _ = build_data_configuration(
                project.workbook_data,
                project_type_name,
                data_artifacts=project.data_artifacts,
                project_risks=project.current_risks(),
                scoping=normalize_project_scoping(project.scoping),
            )
            existing_grouped = ensure_data_responses_defaults(
                project.data_responses if isinstance(project.data_responses, dict) else {}
            )
            existing_grouped.pop("wireless", None)
            refreshed_responses = _build_grouped_data_responses(
                existing_grouped,
                questions,
                existing_grouped=existing_grouped,
                workbook_data=project.workbook_data,
                wifi_assessed=project_wifi_assessed(project, project.workbook_data),
            )
            project.data_responses = ensure_data_responses_defaults(refreshed_responses)
            project.save(update_fields=["data_responses"])

            return JsonResponse(
                {
                    "workbook_data": project.workbook_data,
                    "data_artifacts": _strip_large_unused_artifacts(project.data_artifacts, strip_xlsx_base64=False),
                    "cap": project.cap,
                    "data_responses": project.data_responses,
                }
            )

        if payload.get("remove_web"):
            requirement_slug = _slugify_identifier("required", "burp_xml.xml")
            for data_file in project.data_files.filter(requirement_slug=requirement_slug):
                if data_file.file:
                    data_file.file.delete(save=False)
                data_file.delete()

            artifacts = project.data_artifacts if isinstance(project.data_artifacts, dict) else {}
            artifacts = dict(artifacts)
            for key in (
                "web_findings",
                "web_metrics",
                "web_cap_map",
                "web_cap_entries",
                "web_issue_matrix_gaps",
                "web_issues",
                BURP_XML_FILE_NAME_KEY,
            ):
                artifacts.pop(key, None)

            workbook_payload = normalize_workbook_payload(project.workbook_data)
            default_values = copy.deepcopy(WORKBOOK_DEFAULTS.get("web"))
            if default_values is not None:
                workbook_payload["web"] = default_values
            else:
                workbook_payload.pop("web", None)

            project.workbook_data = workbook_payload
            project.data_artifacts = artifacts
            project.rebuild_data_artifacts(changed_file_ids=set())
            project.refresh_from_db(
                fields=["workbook_data", "data_artifacts", "data_responses", "cap"]
            )

            return JsonResponse(
                {
                    "workbook_data": project.workbook_data,
                    "data_artifacts": _strip_large_unused_artifacts(project.data_artifacts, strip_xlsx_base64=False),
                }
            )

        if payload.get("remove_firewall"):
            requirement_slug = _slugify_identifier("required", "firewall_xml.xml")
            for data_file in project.data_files.filter(requirement_slug=requirement_slug):
                if data_file.file:
                    data_file.file.delete(save=False)
                data_file.delete()

            artifacts = project.data_artifacts if isinstance(project.data_artifacts, dict) else {}
            artifacts = dict(artifacts)
            for key in (
                "firewall_findings",
                "firewall_metrics",
                "firewall_vulnerabilities",
                FIREWALL_XML_FILE_NAME_KEY,
            ):
                artifacts.pop(key, None)

            # Delete the generated workbook's own ProjectArtifactFile row too
            # (not just the JSONField keys above) -- since the storage
            # modernization, firewall_metrics["xlsx"] references one instead
            # of embedding the workbook as base64, so leaving it behind
            # would orphan the file. Mirrors the equivalent cleanup in the
            # remove_nexpose handler below.
            for artifact_file in project.artifact_files.filter(artifact_key="firewall_metrics"):
                if artifact_file.file:
                    artifact_file.file.delete(save=False)
                artifact_file.delete()

            workbook_payload = normalize_workbook_payload(project.workbook_data)
            default_values = copy.deepcopy(WORKBOOK_DEFAULTS.get("firewall"))
            if default_values is not None:
                workbook_payload["firewall"] = default_values
            else:
                workbook_payload.pop("firewall", None)

            project.workbook_data = workbook_payload
            project.data_artifacts = artifacts
            project.rebuild_data_artifacts(changed_file_ids=set())
            project.refresh_from_db(
                fields=["workbook_data", "data_artifacts", "data_responses", "cap"]
            )

            return JsonResponse(
                {
                    "workbook_data": project.workbook_data,
                    "data_artifacts": _strip_large_unused_artifacts(project.data_artifacts, strip_xlsx_base64=False),
                }
            )

        nexpose_removal_key = payload.get("remove_nexpose")
        if isinstance(nexpose_removal_key, str) and nexpose_removal_key:
            nexpose_removal_key = nexpose_removal_key.strip()

        nexpose_removal_map = {
            "external_nexpose": {
                "requirement_label": "external_nexpose_xml.xml",
                "artifact_keys": [
                    "external_nexpose_findings",
                    "external_nexpose_vulnerabilities",
                    "external_nexpose_metrics",
                ],
            },
            "internal_nexpose": {
                "requirement_label": "internal_nexpose_xml.xml",
                "artifact_keys": [
                    "internal_nexpose_findings",
                    "internal_nexpose_vulnerabilities",
                    "internal_nexpose_metrics",
                ],
            },
            "iot_iomt_nexpose": {
                "requirement_label": "iot_nexpose_xml.xml",
                "artifact_keys": [
                    "iot_iomt_nexpose_findings",
                    "iot_iomt_nexpose_vulnerabilities",
                    "iot_iomt_nexpose_metrics",
                    "iot_nexpose_vulnerabilities",
                ],
            },
        }

        if nexpose_removal_key and nexpose_removal_key in nexpose_removal_map:
            removal_meta = nexpose_removal_map[nexpose_removal_key]
            requirement_label = removal_meta["requirement_label"]
            requirement_slug = _slugify_identifier("required", requirement_label)

            for data_file in project.data_files.filter(
                requirement_slug=requirement_slug
            ):
                if data_file.file:
                    data_file.file.delete(save=False)
                data_file.delete()

            artifacts = project.data_artifacts if isinstance(project.data_artifacts, dict) else {}
            artifacts = dict(artifacts)
            for key in removal_meta.get("artifact_keys", []):
                artifacts.pop(key, None)

            for artifact_file in project.artifact_files.filter(
                artifact_key__in=removal_meta.get("artifact_keys", [])
            ):
                if artifact_file.file:
                    artifact_file.file.delete(save=False)
                artifact_file.delete()

            project.data_artifacts = artifacts

            workbook_payload = normalize_workbook_payload(project.workbook_data)
            default_values = copy.deepcopy(WORKBOOK_DEFAULTS.get(nexpose_removal_key))
            if default_values is not None:
                workbook_payload[nexpose_removal_key] = default_values
            else:
                workbook_payload.pop(nexpose_removal_key, None)

            project.workbook_data = workbook_payload
            project.rebuild_data_artifacts(changed_file_ids=set())
            project.refresh_from_db(
                fields=["workbook_data", "data_artifacts", "data_responses", "cap"]
            )

            return JsonResponse(
                {
                    "workbook_data": project.workbook_data,
                    "data_artifacts": _strip_large_unused_artifacts(project.data_artifacts, strip_xlsx_base64=False),
                }
            )

        workbook_payload = build_workbook_entry_payload(
            project=project,
            general=payload.get("general"),
            scores=payload.get("scores"),
            grades=payload.get("grades"),
            areas=areas_payload,
            dns=dns_payload,
            area_updates=area_updates_payload,
            score_overrides=payload.get("score_overrides"),
            score_resets=payload.get("score_resets"),
            score_override_notes=payload.get("score_override_notes"),
            score_confirmations=payload.get("score_confirmations"),
            scores_shown=payload.get("scores_shown"),
            grades_edited=payload.get("grades_edited"),
            user=request.user,
        )

        project.workbook_data = workbook_payload
        update_fields = ["workbook_data"]
        if artifacts_updated:
            update_fields.append("data_artifacts")

        project.rebuild_data_artifacts(changed_file_ids=set())

        project.refresh_from_db(
            fields=["workbook_data", "data_artifacts", "data_responses", "cap", "risks"]
        )

        project_type_name = getattr(getattr(project, "project_type", None), "project_type", None)
        questions, _ = build_data_configuration(
            project.workbook_data,
            project_type_name,
            data_artifacts=project.data_artifacts,
            project_risks=project.current_risks(),
            scoping=normalize_project_scoping(project.scoping),
        )
        existing_grouped = ensure_data_responses_defaults(
            project.data_responses if isinstance(project.data_responses, dict) else {}
        )
        refreshed_responses = _build_grouped_data_responses(
            existing_grouped,
            questions,
            existing_grouped=existing_grouped,
            workbook_data=project.workbook_data,
            wifi_assessed=project_wifi_assessed(project, project.workbook_data),
        )
        project.data_responses = ensure_data_responses_defaults(refreshed_responses)
        project.save(update_fields=["data_responses"])

        # The rebuild above may have changed scores and derived values, so
        # the page is given what was stored, not what was posted.
        return JsonResponse({"workbook_data": project.workbook_data, "data_artifacts": _strip_large_unused_artifacts(project.data_artifacts, strip_xlsx_base64=False)})

    def _handle_endpoint_csv_upload(self, request, project):
        upload = request.FILES.get("endpoint_csv")
        if not upload:
            return JsonResponse({"error": "No Endpoint CSV provided."}, status=400)

        domain = (request.POST.get("domain") or "").strip()
        if not domain:
            return JsonResponse({"error": "A domain name is required for this upload."}, status=400)

        computers, systems_ood, wifi_count, error_message = self._parse_endpoint_csv(upload)
        if error_message:
            return JsonResponse({"error": error_message}, status=400)

        artifacts = project.data_artifacts if isinstance(project.data_artifacts, dict) else {}
        artifacts = dict(artifacts)
        endpoint_artifacts = artifacts.get("endpoint") if isinstance(artifacts.get("endpoint"), dict) else {}
        if not isinstance(endpoint_artifacts, dict):
            endpoint_artifacts = {}
        domain_records = (
            endpoint_artifacts.get("domains") if isinstance(endpoint_artifacts.get("domains"), list) else []
        )
        if not isinstance(domain_records, list):
            domain_records = []

        match = None
        domain_key = domain.lower()
        for record in domain_records:
            if not isinstance(record, dict):
                continue
            record_domain = (record.get("domain") or record.get("name") or "").strip()
            if record_domain.lower() == domain_key:
                match = record
                break

        if match is None:
            match = {"domain": domain}
            domain_records.append(match)

        match["domain"] = domain
        match["computers"] = computers or []
        match["file_name"] = upload.name

        metrics_map = (
            endpoint_artifacts.get("metrics") if isinstance(endpoint_artifacts.get("metrics"), dict) else {}
        )
        metrics_payload = ProjectWorkbookDataUpdate._build_endpoint_metrics_payload(
            domain,
            match["computers"],
            systems_ood=systems_ood,
            wifi_count=wifi_count,
            file_name=upload.name,
        )
        metrics_map[domain_key] = metrics_payload
        match["metrics_key"] = domain_key
        endpoint_artifacts["metrics"] = metrics_map

        endpoint_artifacts["domains"] = domain_records
        artifacts["endpoint"] = endpoint_artifacts

        normalized_workbook = normalize_workbook_payload(project.workbook_data)
        endpoint_state = (
            normalized_workbook.get("endpoint") if isinstance(normalized_workbook.get("endpoint"), dict) else {}
        )
        if not isinstance(endpoint_state, dict):
            endpoint_state = {}
        endpoint_domains = endpoint_state.get("domains") if isinstance(endpoint_state.get("domains"), list) else []
        if not isinstance(endpoint_domains, list):
            endpoint_domains = []

        endpoint_match = None
        for record in endpoint_domains:
            if not isinstance(record, dict):
                continue
            record_domain = (record.get("domain") or record.get("name") or "").strip()
            if record_domain.lower() == domain_key:
                endpoint_match = record
                break

        if endpoint_match is None:
            endpoint_match = {"domain": domain}
            endpoint_domains.append(endpoint_match)

        endpoint_match["domain"] = domain
        if systems_ood is not None:
            endpoint_match["systems_ood"] = systems_ood
        if wifi_count is not None:
            endpoint_match["open_wifi"] = wifi_count

        endpoint_state["domains"] = endpoint_domains

        workbook_payload = build_workbook_entry_payload(project=project, areas={"endpoint": endpoint_state})
        project.workbook_data = workbook_payload
        project.data_artifacts = artifacts
        project.save(update_fields=["workbook_data", "data_artifacts"])

        return JsonResponse({"workbook_data": workbook_payload, "data_artifacts": artifacts})
class ProjectDataFileUpload(RoleBasedAccessControlMixin, SingleObjectMixin, View):
    """Upload supporting data files for a project."""

    model = Project

    def test_func(self):
        return self.get_object().user_can_edit(self.request.user)

    def handle_no_permission(self):
        messages.error(self.request, "You do not have permission to modify that project.")
        return redirect("home:dashboard")

    def get_success_url(self):
        return reverse("rolodex:project_detail", kwargs={"pk": self.get_object().pk}) + "#supplementals"

    def post(self, request, *args, **kwargs):
        project = self.get_object()
        redirect_url = (request.POST.get("redirect_url") or "").strip()
        if not redirect_url:
            redirect_url = self.get_success_url()
        locked = _lock_project_for_user(project, request.user)
        if locked == LOCK_BUSY:
            messages.error(request, PROJECT_BUSY_MESSAGE)
            return redirect(redirect_url)
        if locked == LOCK_DENIED:
            return self.handle_no_permission()
        form = ProjectDataFileForm(request.POST, request.FILES)
        if form.is_valid():
            data_file = form.save(commit=False)
            data_file.project = project
            requirement_slug = request.POST.get("requirement_slug", "").strip()
            requirement_label = request.POST.get("requirement_label", "").strip()
            requirement_context = request.POST.get("requirement_context", "").strip()
            if requirement_slug:
                # Replace any previously uploaded file for this requirement so the latest upload is used.
                existing_files = list(project.data_files.filter(requirement_slug=requirement_slug))
                for existing in existing_files:
                    if existing.file:
                        existing.file.delete(save=False)
                    existing.delete()
                uploaded_file = data_file.file
                nexpose_xlsx_slugs = {
                    definition.get("slug")
                    for definition in NEXPOSE_UPLOAD_REQUIREMENTS.values()
                    if definition.get("slug")
                }
                if (
                    uploaded_file
                    and requirement_slug in nexpose_xlsx_slugs
                    and Path(uploaded_file.name).suffix.lower() != ".xlsx"
                ):
                    messages.error(request, "Only XLSX files are allowed for Nexpose data uploads.")
                    return redirect(redirect_url)
                data_file.requirement_slug = requirement_slug
                data_file.requirement_label = requirement_label
                data_file.requirement_context = requirement_context
                if not data_file.description:
                    description_parts = [requirement_label]
                    if requirement_context:
                        description_parts.append(f"for {requirement_context}")
                    data_file.description = " ".join(part for part in description_parts if part).strip()
            data_file.save()
            project.rebuild_data_artifacts(changed_file_ids={data_file.pk})
            messages.success(request, "Supporting data file uploaded.")
        else:
            error_message = form.errors.as_text()
            if error_message:
                messages.error(request, error_message)
            else:
                messages.error(request, "Unable to upload data file. Please review the form for errors.")
        return redirect(redirect_url)


NEXPOSE_MISSING_CSV_COLUMNS = [
    "Vulnerability",
    "Action Required",
    "Remediation Impact",
    "Vulnerability Threat",
    "Category",
    "CVE",
]
WEB_ISSUE_MISSING_CSV_COLUMNS = ["issue", "impact", "fix"]


def render_nexpose_missing_csv(entries: Iterable[Any]) -> str:
    """Render missing Nexpose matrix entries as CSV text (shared with Scan Processing)."""
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=NEXPOSE_MISSING_CSV_COLUMNS)
    writer.writeheader()
    for row in entries:
        if not isinstance(row, dict):
            continue
        writer.writerow(
            {column: neutralize_csv_cell(row.get(column, "")) for column in NEXPOSE_MISSING_CSV_COLUMNS}
        )
    return buffer.getvalue()


def render_web_issue_missing_csv(entries: Iterable[Any]) -> str:
    """Render missing web issue matrix entries as CSV text (shared with Scan Processing)."""
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=WEB_ISSUE_MISSING_CSV_COLUMNS)
    writer.writeheader()
    for row in entries:
        if not isinstance(row, dict):
            continue
        writer.writerow(
            {column: neutralize_csv_cell(row.get(column, "")) for column in WEB_ISSUE_MISSING_CSV_COLUMNS}
        )
    return buffer.getvalue()


class ProjectNexposeMissingMatrixDownload(RoleBasedAccessControlMixin, SingleObjectMixin, View):
    """Provide a CSV export of missing Nexpose matrix entries for a project."""

    model = Project

    def test_func(self):
        return self.get_object().user_can_edit(self.request.user)

    def handle_no_permission(self):
        messages.error(self.request, "You do not have permission to modify that project.")
        return redirect("home:dashboard")

    def get_success_url(self, project: Project) -> str:
        return reverse("rolodex:project_detail", kwargs={"pk": project.pk}) + "#supplementals"

    def get(self, request, *args, **kwargs):
        project = self.get_object()
        artifact_key = (request.GET.get("artifact") or "").strip()
        summary = summarize_nexpose_matrix_gaps(project.data_artifacts or {})
        entries = summary.get(artifact_key)
        if not entries:
            messages.error(
                request,
                "No missing Nexpose matrix entries are available for download.",
            )
            return HttpResponseRedirect(self.get_success_url(project))

        response = HttpResponse(render_nexpose_missing_csv(entries), content_type="text/csv")
        add_content_disposition_header(response, "nexpose-missing.csv")
        return response


class ProjectWebIssueMissingDownload(RoleBasedAccessControlMixin, SingleObjectMixin, View):
    """Provide a CSV export of missing web issue matrix entries for a project."""

    model = Project

    def test_func(self):
        return self.get_object().user_can_edit(self.request.user)

    def handle_no_permission(self):
        messages.error(self.request, "You do not have permission to modify that project.")
        return redirect("home:dashboard")

    def get_success_url(self, project: Project) -> str:
        return reverse("rolodex:project_detail", kwargs={"pk": project.pk}) + "#supplementals"

    def get(self, request, *args, **kwargs):
        project = self.get_object()
        entries = summarize_web_issue_matrix_gaps(project.data_artifacts or {})
        if not entries:
            messages.error(request, "No missing Web issues are available for download.")
            return HttpResponseRedirect(self.get_success_url(project))

        response = HttpResponse(render_web_issue_missing_csv(entries), content_type="text/csv")
        add_content_disposition_header(response, "burp-missing.csv")
        return response


class ProjectNexposeDataDownload(RoleBasedAccessControlMixin, SingleObjectMixin, View):
    """Provide the processed Nexpose XLSX download for a project."""

    model = Project

    def test_func(self):
        return self.get_object().user_can_edit(self.request.user)

    def handle_no_permission(self):
        messages.error(self.request, "You do not have permission to modify that project.")
        return redirect("home:dashboard")

    def get_success_url(self, project: Project) -> str:
        return reverse("rolodex:project_detail", kwargs={"pk": project.pk}) + "#processed-data"

    def _resolve_metrics_payload(self, project: Project, artifact: str) -> Optional[Dict[str, Any]]:
        artifacts = project.data_artifacts or {}
        if not isinstance(artifacts, dict):
            return None
        payload = artifacts.get(artifact)
        # A direct hit only counts if it's the *metrics* payload (has the
        # summary/xlsx data downloads need) -- since NEXPOSE_AGGREGATE_SCHEMA_VERSION
        # 2, the findings key (e.g. "internal_nexpose_findings") also
        # resolves to a dict here, but only {"schema_version", "software"},
        # never an xlsx. Prefer the metrics key whenever one exists for
        # ``artifact``, falling back to a direct hit only when there is none
        # (``artifact`` was already a metrics key, or an unrelated key).
        metrics_key = NEXPOSE_METRICS_KEY_MAP.get(artifact)
        if metrics_key:
            metrics_payload = artifacts.get(metrics_key)
            if isinstance(metrics_payload, dict):
                return metrics_payload
        if isinstance(payload, dict):
            return payload
        return None

    def get(self, request, *args, **kwargs):
        project = self.get_object()
        artifact_key = (request.GET.get("artifact") or "").strip()
        if not artifact_key:
            messages.error(request, "A Nexpose artifact was not specified for download.")
            return HttpResponseRedirect(self.get_success_url(project))

        payload = self._resolve_metrics_payload(project, artifact_key)
        if not payload:
            messages.error(request, "No Nexpose data file is available for download.")
            return HttpResponseRedirect(self.get_success_url(project))
        if scanner_workbook_stale(payload):
            messages.error(request, STALE_SCANNER_WORKBOOK_MESSAGE.format(label="Nexpose"))
            return HttpResponseRedirect(self.get_success_url(project))
        if payload.get("xlsx_pending"):
            messages.error(request, PENDING_SCANNER_WORKBOOK_MESSAGE.format(label="Nexpose"))
            return HttpResponseRedirect(self.get_success_url(project))

        filename = payload.get("xlsx_filename") or "nexpose_data.xlsx"
        content_type = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"

        xlsx_ref = payload.get("xlsx")
        if isinstance(xlsx_ref, dict) and xlsx_ref.get("artifact_file_id"):
            artifact_file = ProjectArtifactFile.objects.filter(
                project=project, pk=xlsx_ref["artifact_file_id"]
            ).first()
            if artifact_file and artifact_file.file:
                try:
                    response = FileResponse(
                        artifact_file.file.open("rb"), content_type=content_type
                    )
                    add_content_disposition_header(response, filename)
                    return response
                except (FileNotFoundError, OSError):  # pragma: no cover - storage backend edge case
                    logger.exception(
                        "Generated Nexpose workbook file is missing from storage (project ID=%s, artifact_file ID=%s)",
                        project.pk,
                        artifact_file.pk,
                    )

        # Fallback for data written before NEXPOSE_AGGREGATE_SCHEMA_VERSION 2
        # (base64-embedded in data_artifacts rather than a ProjectArtifactFile).
        workbook_b64 = payload.get("xlsx_base64")
        if not workbook_b64:
            # Its stored file is gone, or none was ever stored: the next rebuild makes it (CW-SC-01).
            messages.error(request, MISSING_SCANNER_WORKBOOK_MESSAGE.format(label="Nexpose"))
            return HttpResponseRedirect(self.get_success_url(project))

        try:
            workbook_bytes = base64.b64decode(workbook_b64)
        except (ValueError, binascii.Error):  # pragma: no cover - defensive guard
            logger.exception("Failed to decode Nexpose XLSX payload")
            messages.error(request, "Unable to decode the Nexpose data file.")
            return HttpResponseRedirect(self.get_success_url(project))

        response = HttpResponse(workbook_bytes, content_type=content_type)
        add_content_disposition_header(response, filename)
        return response


class ProjectWebDataDownload(RoleBasedAccessControlMixin, SingleObjectMixin, View):
    """Provide the processed web findings XLSX download for a project."""

    model = Project

    def test_func(self):
        return self.get_object().user_can_edit(self.request.user)

    def handle_no_permission(self):
        messages.error(self.request, "You do not have permission to modify that project.")
        return redirect("home:dashboard")

    def get_success_url(self, project: Project) -> str:
        return reverse("rolodex:project_detail", kwargs={"pk": project.pk}) + "#processed-data"

    def get(self, request, *args, **kwargs):
        project = self.get_object()
        artifacts = project.data_artifacts or {}
        if not isinstance(artifacts, dict):
            messages.error(request, "No web data file is available for download.")
            return HttpResponseRedirect(self.get_success_url(project))

        payload = artifacts.get("web_metrics")
        if not isinstance(payload, dict):
            messages.error(request, "No web data file is available for download.")
            return HttpResponseRedirect(self.get_success_url(project))
        if scanner_workbook_stale(payload):
            messages.error(request, STALE_SCANNER_WORKBOOK_MESSAGE.format(label="web application"))
            return HttpResponseRedirect(self.get_success_url(project))

        workbook_b64 = payload.get("xlsx_base64")
        if not workbook_b64:
            messages.error(request, "The web data file is not available for download yet.")
            return HttpResponseRedirect(self.get_success_url(project))

        try:
            workbook_bytes = base64.b64decode(workbook_b64)
        except (ValueError, binascii.Error):  # pragma: no cover - defensive guard
            logger.exception("Failed to decode web XLSX payload")
            messages.error(request, "Unable to decode the web data file.")
            return HttpResponseRedirect(self.get_success_url(project))

        response = HttpResponse(
            workbook_bytes,
            content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )
        filename = payload.get("xlsx_filename") or "burp_data.xlsx"
        add_content_disposition_header(response, filename)
        return response


def _is_workbook_bytes(content: Any) -> bool:
    """Say whether bytes are an XLSX package at all: a ZIP holding a workbook part. Cheap: nothing is parsed."""

    if not isinstance(content, (bytes, bytearray)) or not content:
        return False
    try:
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            names = set(archive.namelist())
    except (zipfile.BadZipFile, ValueError, OSError):
        return False
    return "[Content_Types].xml" in names and "xl/workbook.xml" in names


def _endpoint_record_domain(record: Any) -> str:
    if not isinstance(record, Mapping):
        return ""
    return str(record.get("domain") or record.get("name") or "").strip()


def endpoint_workbook_domains(endpoint_artifacts: Any) -> List[Tuple[str, str, Optional[Mapping]]]:
    """Return every domain an endpoint workbook is owed for: ``(key, label, cached payload or None)``.

    The domains uploaded (``domains``) and any cached workbook kept with no
    domain record (``metrics``, from older uploads), once each, keyed by the
    domain name in lower case whatever case either was stored in. A domain
    with no cached workbook is listed too, with ``None``: the checklist, the
    client's bundle and the analyst's download all ask
    :func:`endpoint_workbook_status` about it, so none of them leaves it out
    without a word (review CW-EP-01).
    """

    if not isinstance(endpoint_artifacts, Mapping):
        return []
    metrics_map = endpoint_artifacts.get("metrics")
    cached: Dict[str, Mapping] = {}
    for key, payload in (metrics_map.items() if isinstance(metrics_map, Mapping) else []):
        normalized = str(key or "").strip().lower()
        if normalized and isinstance(payload, Mapping) and payload and normalized not in cached:
            cached[normalized] = payload
    owed: List[Tuple[str, str, Optional[Mapping]]] = []
    seen = set()
    records = endpoint_artifacts.get("domains")
    for record in records if isinstance(records, list) else []:
        label = _endpoint_record_domain(record)
        key = label.lower()
        if not key or key in seen:
            continue
        seen.add(key)
        owed.append((key, label, cached.get(key)))
    for key, payload in cached.items():
        if key not in seen:
            seen.add(key)
            owed.append((key, str(payload.get("domain") or key).strip() or key, payload))
    return owed


def endpoint_workbook_status(
    endpoint_artifacts: Any, domain_key: str, payload: Any
) -> Tuple[str, Optional[bytes], Optional[Mapping]]:
    """Say how a domain's endpoint workbook can be delivered, without building it.

    ``current``: the cached workbook was written by the current renderer and
    is a workbook (its bytes come with it). ``rebuildable``: the cache is
    older, unreadable or not a workbook, and the computers it is made from
    are kept (the record comes with it). ``stored``: only an older cached
    workbook is kept, with no computers to build it from: it is never
    delivered, and the CSV has to be uploaded again. ``unavailable``: there
    is nothing to build it from at all.

    The computers must be a list as the upload keeps it, an empty one
    included (a file with no computer in it). A record without one is not
    taken for a file with no computers: no empty workbook is made up for it.
    """

    payload = payload if isinstance(payload, Mapping) else {}
    stored_bytes: Optional[bytes] = None
    workbook_b64 = payload.get("xlsx_base64")
    if workbook_b64:
        try:
            stored_bytes = base64.b64decode(workbook_b64)
        except (ValueError, binascii.Error, TypeError):
            stored_bytes = None
    if payload.get("xlsx_renderer") == ENDPOINT_WORKBOOK_RENDERER and _is_workbook_bytes(stored_bytes):
        return "current", stored_bytes, None

    record = endpoint_domain_record(endpoint_artifacts, domain_key)
    if record is not None:
        return "rebuildable", None, record
    if stored_bytes:
        return "stored", None, None
    return "unavailable", None, None


def endpoint_domain_record(endpoint_artifacts: Any, domain_key: str) -> Optional[Mapping]:
    """Return the domain's stored record with its computers (a list, an empty one included), or ``None``."""

    key = str(domain_key or "").strip().lower()
    records = endpoint_artifacts.get("domains") if isinstance(endpoint_artifacts, Mapping) else None
    for record in records if isinstance(records, list) else []:
        if not isinstance(record, Mapping) or not isinstance(record.get("computers"), list):
            continue
        if _endpoint_record_domain(record).lower() == key:
            return record
    return None


# The counts an endpoint card shows, in order, with their labels.
ENDPOINT_SUMMARY_COUNTS = (
    ("total_computers", "Total Systems"),
    ("online_count", "Online Systems"),
    ("systems_ood", "Systems OOD"),
    ("wifi_count", "Systems on WiFi"),
)


def _known_count(value: Any) -> Optional[int]:
    """Return ``value`` as a count when it is one (a whole number, zero included), else ``None``."""

    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if isinstance(value, float) and not (math.isfinite(value) and value.is_integer()):
        return None
    return int(value) if value >= 0 else None


def endpoint_card_summary(endpoint_artifacts: Any, domain_key: str, domain_label: str, cached: Any) -> Dict[str, Any]:
    """Return what an endpoint card says of a domain's systems, without building or storing anything.

    Each count is taken from the cached summary when it holds one. Where it
    holds no summary, or one without every count, and the domain's computers
    are kept, the counts are worked out from them (``render=False``: no
    workbook is made), an empty list giving genuine zeroes. Otherwise a count
    the cache does not hold is ``None``, and the card says it is not
    available: a count is never taken to be zero because it is missing.
    """

    summary = cached.get("summary") if isinstance(cached, Mapping) else None
    summary = dict(summary) if isinstance(summary, Mapping) else {}
    counts = {key: _known_count(summary.get(key)) for key, _label in ENDPOINT_SUMMARY_COUNTS}
    if any(value is None for value in counts.values()):
        record = endpoint_domain_record(endpoint_artifacts, domain_key)
        if record is not None:
            try:
                worked_out = ProjectWorkbookDataUpdate._build_endpoint_metrics_payload(
                    domain_label,
                    record["computers"],
                    systems_ood=record.get("systems_ood"),
                    wifi_count=record.get("open_wifi"),
                    file_name=record.get("file_name"),
                    render=False,
                )["summary"]
            except Exception as exc:  # pylint: disable=broad-except
                # The type only: the message could quote a cell of the file.
                logger.error("Unable to count the endpoint summary: %s", type(exc).__name__)
            else:
                counts = {key: _known_count(worked_out.get(key)) for key, _label in ENDPOINT_SUMMARY_COUNTS}
                if not summary.get("file_name") and worked_out.get("file_name"):
                    summary["file_name"] = worked_out.get("file_name")
    return {
        "file_name": summary.get("file_name"),
        **counts,
        "counts": [{"label": label, "value": counts[key]} for key, label in ENDPOINT_SUMMARY_COUNTS],
        "unavailable": all(value is None for value in counts.values()),
    }


def endpoint_workbook_for_delivery(
    endpoint_artifacts: Any, domain_key: str, payload: Any
) -> Tuple[Optional[bytes], str]:
    """Return a domain's endpoint workbook as it may be delivered, and how it was obtained.

    ``current``: the cached workbook. ``rebuilt``: built again from the
    stored computers (review CW-EP-01); nothing is saved, a download never
    writes the project. ``failed``: building it again failed, and nothing is
    delivered in its place. ``stored`` and ``unavailable`` (see
    :func:`endpoint_workbook_status`): nothing is delivered, to the analyst
    or the client. An older workbook is never served, however it is named.
    """

    status, content, record = endpoint_workbook_status(endpoint_artifacts, domain_key, payload)
    if status == "current":
        return content, "current"
    if status != "rebuildable":
        return None, status
    try:
        rebuilt = ProjectWorkbookDataUpdate._build_endpoint_metrics_payload(
            _endpoint_record_domain(record),
            record["computers"],
            systems_ood=record.get("systems_ood"),
            wifi_count=record.get("open_wifi"),
            file_name=record.get("file_name"),
        )
        content = base64.b64decode(rebuilt["xlsx_base64"])
    except Exception as exc:  # pylint: disable=broad-except
        # The type only: the message could quote a cell of the file.
        logger.error("Unable to build the endpoint workbook: %s", type(exc).__name__)
        return None, "failed"
    if not _is_workbook_bytes(content):
        return None, "failed"
    return content, "rebuilt"


STALE_ATTACK_PATHS_SAVE_MESSAGE = (
    "The AD attack path results were worked out by an earlier version and could not be worked out again just "
    "now, so no score or grade was saved: it would have been decided from the earlier results. Load the page "
    "again and save once more; if this stays, ask an administrator to look at the project's AD attack path files."
)
STALE_ATTACK_PATHS_WARNING = (
    "The AD attack path results were worked out by an earlier version and could not be worked out again just now, "
    "so the deferred checks, the Attack Paths score and what follows from it are shown as not available. Load the "
    "page again; if this stays, save the Workbook tab."
)


ENDPOINT_STORED_ONLY_MESSAGE = (
    "This endpoint workbook was made before every cell was written as plain text, and the computers it was made "
    "from are not kept, so it is not served. Upload the endpoint CSV for this domain again."
)
ENDPOINT_UNAVAILABLE_MESSAGE = (
    "No endpoint workbook can be made for this domain from what is stored. Upload the endpoint CSV for this domain "
    "again."
)
ENDPOINT_BUILD_FAILED_MESSAGE = (
    "Unable to build the endpoint data file for {domain}. Try the download again; if this stays, upload the "
    "endpoint CSV for this domain again."
)


class ProjectEndpointDataDownload(RoleBasedAccessControlMixin, SingleObjectMixin, View):
    """Provide the processed endpoint metrics XLSX download for a project."""

    model = Project

    def test_func(self):
        return self.get_object().user_can_edit(self.request.user)

    def handle_no_permission(self):
        messages.error(self.request, "You do not have permission to modify that project.")
        return redirect("home:dashboard")

    def get_success_url(self, project: Project) -> str:
        return reverse("rolodex:project_detail", kwargs={"pk": project.pk}) + "#processed-data"

    def get(self, request, *args, **kwargs):
        project = self.get_object()
        domain_key = (request.GET.get("domain") or "").strip().lower()
        artifacts = project.data_artifacts or {}
        endpoint_artifacts = (
            artifacts.get("endpoint") if isinstance(artifacts, dict) else None
        )
        if not isinstance(endpoint_artifacts, dict):
            messages.error(request, "No endpoint data file is available for download.")
            return HttpResponseRedirect(self.get_success_url(project))

        # Every domain owed a workbook, cached or not, goes through the same checks as the
        # client's bundle: a domain with no cached workbook is built from its stored computers
        # when they are kept, and nothing is made up when they are not (review CW-EP-01).
        # Nothing is saved: a download never writes the project.
        owed = endpoint_workbook_domains(endpoint_artifacts)
        if domain_key:
            match = next((entry for entry in owed if entry[0] == domain_key), None)
        else:
            match = owed[0] if owed else None
        if match is None:
            messages.error(request, "No endpoint data file is available for download.")
            return HttpResponseRedirect(self.get_success_url(project))
        domain_key, domain_label, payload = match

        workbook_bytes, source = endpoint_workbook_for_delivery(endpoint_artifacts, domain_key, payload)
        if source == "failed":
            messages.error(request, ENDPOINT_BUILD_FAILED_MESSAGE.format(domain=domain_label))
            return HttpResponseRedirect(self.get_success_url(project))
        if source == "stored":
            # Only a workbook written by an older renderer is kept, with no computers to build
            # it again. It is never served: it may hold formulas or links (review CW-EP-01).
            messages.error(request, ENDPOINT_STORED_ONLY_MESSAGE)
            return HttpResponseRedirect(self.get_success_url(project))
        if not workbook_bytes:
            messages.error(request, ENDPOINT_UNAVAILABLE_MESSAGE)
            return HttpResponseRedirect(self.get_success_url(project))

        response = HttpResponse(
            workbook_bytes,
            content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )
        filename = (payload or {}).get("xlsx_filename") or (
            f"endpoint_data_{_slugify_identifier('endpoint', domain_label)}.xlsx"
        )
        add_content_disposition_header(response, filename)
        return response


class ProjectFirewallDataDownload(RoleBasedAccessControlMixin, SingleObjectMixin, View):
    """Provide the processed firewall findings XLSX download for a project."""

    model = Project

    def test_func(self):
        return self.get_object().user_can_edit(self.request.user)

    def handle_no_permission(self):
        messages.error(self.request, "You do not have permission to modify that project.")
        return redirect("home:dashboard")

    def get_success_url(self, project: Project) -> str:
        return reverse("rolodex:project_detail", kwargs={"pk": project.pk}) + "#processed-data"

    def get(self, request, *args, **kwargs):
        project = self.get_object()
        artifacts = project.data_artifacts if isinstance(project.data_artifacts, dict) else {}
        payload = artifacts.get("firewall_metrics") if isinstance(artifacts, dict) else None
        if not isinstance(payload, dict):
            messages.error(request, "No firewall data file is available for download.")
            return HttpResponseRedirect(self.get_success_url(project))
        if scanner_workbook_stale(payload):
            messages.error(request, STALE_SCANNER_WORKBOOK_MESSAGE.format(label="firewall"))
            return HttpResponseRedirect(self.get_success_url(project))
        if payload.get("xlsx_pending"):
            messages.error(request, PENDING_SCANNER_WORKBOOK_MESSAGE.format(label="firewall"))
            return HttpResponseRedirect(self.get_success_url(project))

        filename = payload.get("xlsx_filename") or "firewall_data.xlsx"
        content_type = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"

        xlsx_ref = payload.get("xlsx")
        if isinstance(xlsx_ref, dict) and xlsx_ref.get("artifact_file_id"):
            artifact_file = ProjectArtifactFile.objects.filter(
                project=project, pk=xlsx_ref["artifact_file_id"]
            ).first()
            if artifact_file and artifact_file.file:
                try:
                    response = FileResponse(
                        artifact_file.file.open("rb"), content_type=content_type
                    )
                    add_content_disposition_header(response, filename)
                    return response
                except (FileNotFoundError, OSError):  # pragma: no cover - storage backend edge case
                    logger.exception(
                        "Generated firewall workbook file is missing from storage (project ID=%s, artifact_file ID=%s)",
                        project.pk,
                        artifact_file.pk,
                    )

        # Fallback for data written before the firewall storage modernization
        # (base64-embedded in data_artifacts rather than a ProjectArtifactFile).
        workbook_b64 = payload.get("xlsx_base64")
        if not workbook_b64:
            # Its stored file is gone, or none was ever stored: the next rebuild makes it (CW-SC-01).
            messages.error(request, MISSING_SCANNER_WORKBOOK_MESSAGE.format(label="firewall"))
            return HttpResponseRedirect(self.get_success_url(project))

        try:
            workbook_bytes = base64.b64decode(workbook_b64)
        except (ValueError, binascii.Error):  # pragma: no cover - defensive guard
            logger.exception("Failed to decode firewall XLSX payload")
            messages.error(request, "Unable to decode the firewall data file.")
            return HttpResponseRedirect(self.get_success_url(project))

        response = HttpResponse(workbook_bytes, content_type=content_type)
        add_content_disposition_header(response, filename)
        return response


class ProjectPasswordDataDownload(RoleBasedAccessControlMixin, SingleObjectMixin, View):
    """Provide the processed password data XLSX download for a project."""

    model = Project

    def test_func(self):
        return self.get_object().user_can_edit(self.request.user)

    def handle_no_permission(self):
        messages.error(self.request, "You do not have permission to modify that project.")
        return redirect("home:dashboard")

    def get_success_url(self, project: Project) -> str:
        return reverse("rolodex:project_detail", kwargs={"pk": project.pk}) + "#processed-data"

    def get(self, request, *args, **kwargs):
        project = self.get_object()
        artifacts = project.data_artifacts if isinstance(project.data_artifacts, dict) else {}
        payload = artifacts.get("password") if isinstance(artifacts, dict) else None

        if not isinstance(payload, dict):
            messages.error(request, "No password data file is available for download.")
            return HttpResponseRedirect(self.get_success_url(project))

        client_short = (project.client.short_name or project.client.name or "Client").strip()
        fallback_name = re.sub(r"\s+", "_", client_short or "Client") + "_Password_Report.xlsx"
        filename = payload.get("xlsx_filename") or fallback_name

        # Built from the stored rows of the cracking file whenever they are
        # kept: the workbook stored at upload may be in an older layout, or
        # hold cells written before every cell was written literally. A
        # workbook that cannot be built is not replaced by that older one.
        raw_rows = payload.get("raw") if isinstance(payload.get("raw"), list) else []
        domains = payload.get("domains") if isinstance(payload.get("domains"), dict) else {}
        if raw_rows and domains:
            try:
                workbook_bytes = ProjectWorkbookDataUpdate._render_password_workbook(raw_rows, domains)
            except Exception as exc:  # pragma: no cover - defensive guard
                # The type only: the message could quote a cell of the file.
                logger.error("Unable to build the password workbook: %s", type(exc).__name__)
                workbook_bytes = None
            if not workbook_bytes:
                messages.error(request, "Unable to build the password data file.")
                return HttpResponseRedirect(self.get_success_url(project))
        else:
            # Only the workbook stored at upload is kept: it is served as that, and named so.
            workbook_b64 = payload.get("xlsx_base64")
            if not workbook_b64:
                messages.error(request, "The password data file is not available for download yet.")
                return HttpResponseRedirect(self.get_success_url(project))
            try:
                workbook_bytes = base64.b64decode(workbook_b64)
            except (ValueError, binascii.Error):  # pragma: no cover - defensive guard
                logger.exception("Failed to decode password XLSX payload")
                messages.error(request, "Unable to decode the password data file.")
                return HttpResponseRedirect(self.get_success_url(project))
            stem = filename[:-5] if filename.lower().endswith(".xlsx") else filename
            filename = f"{stem} (as stored at upload).xlsx"

        response = HttpResponse(
            workbook_bytes,
            content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )
        add_content_disposition_header(response, filename)
        return response


class ProjectNexposeDistilledUpdate(RoleBasedAccessControlMixin, SingleObjectMixin, View):
    """Toggle the Nexpose distilled flag for a project."""

    model = Project

    def test_func(self):
        return self.get_object().user_can_edit(self.request.user)

    def handle_no_permission(self):
        messages.error(self.request, "You do not have permission to modify that project.")
        return redirect("home:dashboard")

    def get_success_url(self) -> str:
        return reverse("rolodex:project_detail", kwargs={"pk": self.get_object().pk}) + "#processed-data"

    def post(self, request, *args, **kwargs):
        project = self.get_object()
        locked = _lock_project_for_user(project, request.user)
        if locked == LOCK_BUSY:
            messages.error(request, PROJECT_BUSY_MESSAGE)
            return redirect(self.get_success_url())
        if locked == LOCK_DENIED:
            return self.handle_no_permission()
        distilled_selected = bool(request.POST.get("nexpose_distilled"))
        project_cap = dict(project.cap or {})
        nexpose_section = project_cap.get("nexpose")
        if isinstance(nexpose_section, dict):
            nexpose_section = dict(nexpose_section)
        else:
            nexpose_section = {}
        nexpose_section["distilled"] = distilled_selected
        project_cap["nexpose"] = nexpose_section
        project.cap = project_cap
        project.save(update_fields=["cap"])
        messages.success(request, "Updated Nexpose distilled preference.")
        return redirect(self.get_success_url())


class ProjectIPArtifactUpload(RoleBasedAccessControlMixin, SingleObjectMixin, View):
    """Upload supplemental IP address artifacts for a project."""

    model = Project
    form_class = ProjectIPArtifactForm

    def test_func(self):
        return self.get_object().user_can_edit(self.request.user)

    def handle_no_permission(self):
        messages.error(self.request, "You do not have permission to modify that project.")
        return redirect("home:dashboard")

    def get_success_url(self):
        return reverse("rolodex:project_detail", kwargs={"pk": self.get_object().pk}) + "#supplementals"

    def post(self, request, *args, **kwargs):
        project = self.get_object()
        locked = _lock_project_for_user(project, request.user)
        if locked == LOCK_BUSY:
            messages.error(request, PROJECT_BUSY_MESSAGE)
            return redirect(self.get_success_url())
        if locked == LOCK_DENIED:
            return self.handle_no_permission()
        form = self.form_class(request.POST, request.FILES)
        if form.is_valid():
            ip_type = form.cleaned_data["ip_type"]
            definition = IP_ARTIFACT_DEFINITIONS[ip_type]
            ip_values = form.cleaned_data["parsed_ips"]
            content = "\n".join(ip_values) + "\n"

            existing_files = list(project.data_files.filter(requirement_slug=definition.slug))
            for existing in existing_files:
                if existing.file:
                    existing.file.delete(save=False)
                existing.delete()

            data_file = ProjectDataFile(
                project=project,
                requirement_slug=definition.slug,
                requirement_label=definition.label,
                description=f"{definition.label} list",
            )
            data_file.file.save(definition.filename, ContentFile(content), save=False)
            data_file.save()
            project.rebuild_data_artifacts(changed_file_ids={data_file.pk})
            messages.success(request, f"{definition.label} saved for this project.")
        else:
            error_message = form.errors.as_text()
            if error_message:
                messages.error(request, error_message)
            else:
                messages.error(request, "Unable to process the submitted IP addresses. Please review the form for errors.")
        return redirect(self.get_success_url())


# Maps a ProjectDataFile's own requirement_label (the literal string every
# upload branch in ProjectWorkbookDataUpdate.post sets it to -- see
# async_upload_fields above) to the artifact_key of the ProjectArtifactFile
# a successful upload of that file generates. Used by ProjectDataFileDelete
# below: deleting one of these four uploaded files also orphans its
# generated workbook unless that row is deleted too, and this view (unlike
# remove_nexpose/remove_firewall) only ever has the ProjectDataFile itself
# to work from, not which upload branch created it.
_XML_REQUIREMENT_LABEL_TO_ARTIFACT_KEY = {
    "external_nexpose_xml.xml": "external_nexpose_metrics",
    "internal_nexpose_xml.xml": "internal_nexpose_metrics",
    "iot_nexpose_xml.xml": "iot_iomt_nexpose_metrics",
    "firewall_xml.xml": "firewall_metrics",
}


class ProjectDataFileDelete(RoleBasedAccessControlMixin, SingleObjectMixin, View):
    """Delete a supporting data file from a project."""

    model = ProjectDataFile

    def dispatch(self, request, *args, **kwargs):
        # Ensure ``self.request`` is available for ``get_object`` fallbacks that
        # rely on POST data before ``View.dispatch`` runs.
        self.request = request
        self.args = args
        self.kwargs = kwargs
        self.object = self.get_object()
        if self.object is None:
            if not request.user.is_authenticated:
                return self.handle_not_authenticated()
            project = self._resolve_project_from_request()
            if project is None or not project.user_can_edit(request.user):
                return self.handle_no_permission()
            self._resolved_project = project
            return self._handle_missing_file(request)
        self._resolved_project = getattr(self.object, "project", None)
        return super().dispatch(request, *args, **kwargs)

    def get_object(self, queryset=None):
        if hasattr(self, "_data_file_cache"):
            return self._data_file_cache

        queryset = (queryset or self.get_queryset()).select_related("project")
        pk = self.kwargs.get(self.pk_url_kwarg)
        data_file = None
        if pk is not None:
            data_file = queryset.filter(pk=pk).first()

        if data_file is None:
            project = self._resolve_project_from_request()
            slug = self._resolve_requirement_slug()
            if project is not None and slug:
                data_file = queryset.filter(project=project, requirement_slug=slug).first()

        if data_file is not None and not hasattr(self, "_resolved_project"):
            self._resolved_project = data_file.project

        self._data_file_cache = data_file
        return data_file

    def test_func(self):
        project = getattr(self, "_resolved_project", None)
        if project is None and self.object is not None:
            project = getattr(self.object, "project", None)
        if project is None:
            project = self._resolve_project_from_request()
        if project is None:
            return False
        self._resolved_project = project
        return project.user_can_edit(self.request.user)

    def handle_no_permission(self):
        messages.error(self.request, "You do not have permission to modify that project.")
        return redirect("home:dashboard")

    def get_success_url(self):
        project = getattr(self, "_resolved_project", None)
        if project is not None:
            return reverse("rolodex:project_detail", kwargs={"pk": project.pk}) + "#supplementals"
        if self.object is not None and getattr(self.object, "project", None) is not None:
            return (
                reverse("rolodex:project_detail", kwargs={"pk": self.object.project.pk})
                + "#supplementals"
            )
        return reverse("home:dashboard")

    def _resolve_requirement_slug(self) -> str:
        if hasattr(self, "_requirement_slug_cache"):
            return self._requirement_slug_cache
        slug = ""
        if hasattr(self, "request"):
            slug = (
                self.request.POST.get("requirement_slug")
                or self.request.GET.get("requirement_slug")
                or ""
            ).strip()
        self._requirement_slug_cache = slug
        return slug

    def _resolve_project_from_request(self) -> Optional[Project]:
        if hasattr(self, "_resolved_project") and self._resolved_project is not None:
            return self._resolved_project
        if not hasattr(self, "request"):
            return None
        project_id = self.request.POST.get("project_id") or self.request.GET.get("project_id")
        try:
            project_pk = int(project_id)
        except (TypeError, ValueError):
            return None
        project = Project.objects.filter(pk=project_pk).first()
        if project is not None:
            self._resolved_project = project
        return project

    def _handle_missing_file(self, request):
        messages.warning(
            request,
            "The selected data file could not be found. Please refresh the page and try again.",
        )
        redirect_url = self.get_success_url()
        if request.headers.get("x-requested-with") == "XMLHttpRequest":
            return JsonResponse({"success": False, "redirect_url": redirect_url}, status=404)
        return redirect(redirect_url)

    def post(self, request, *args, **kwargs):
        data_file = self.object
        if data_file is None:
            return self._handle_missing_file(request)
        project = data_file.project
        locked = _lock_project_for_user(project, request.user)
        if locked == LOCK_BUSY:
            messages.error(request, PROJECT_BUSY_MESSAGE)
            redirect_url = self.get_success_url()
            if request.headers.get("x-requested-with") == "XMLHttpRequest":
                return JsonResponse({"success": False, "redirect_url": redirect_url}, status=409)
            return redirect(redirect_url)
        if locked == LOCK_DENIED:
            return self.handle_no_permission()
        # The file was found before the lock was waited for. It is read
        # again now, by its own key and under a row lock: if it was deleted
        # or replaced in the meantime there is nothing here to delete, and
        # the file that took its place is not this request's to remove.
        data_file = (
            ProjectDataFile.objects.select_for_update()
            .filter(pk=data_file.pk, project_id=project.pk)
            .first()
        )
        if data_file is None:
            return self._handle_missing_file(request)
        if data_file.file:
            data_file.file.delete(save=False)
        artifact_key = _XML_REQUIREMENT_LABEL_TO_ARTIFACT_KEY.get(data_file.requirement_label)
        data_file.delete()
        if artifact_key:
            # This file's own generated workbook (if it has one) is orphaned
            # once its source file is gone -- see
            # _XML_REQUIREMENT_LABEL_TO_ARTIFACT_KEY above.
            for artifact_file in project.artifact_files.filter(artifact_key=artifact_key):
                if artifact_file.file:
                    artifact_file.file.delete(save=False)
                artifact_file.delete()
        project.rebuild_data_artifacts()
        messages.success(request, "Supporting data file deleted.")
        success_url = self.get_success_url()
        if request.headers.get("x-requested-with") == "XMLHttpRequest":
            return JsonResponse({"success": True, "redirect_url": success_url})
        return redirect(success_url)


class ProjectDataResponsesUpdate(RoleBasedAccessControlMixin, SingleObjectMixin, View):
    """Persist responses to dynamically generated reporting questions."""

    model = Project

    def test_func(self):
        return self.get_object().user_can_edit(self.request.user)

    def handle_no_permission(self):
        messages.error(self.request, "You do not have permission to modify that project.")
        return redirect("home:dashboard")

    def get_success_url(self):
        return reverse("rolodex:project_detail", kwargs={"pk": self.get_object().pk}) + "#data"

    def post(self, request, *args, **kwargs):
        project = self.get_object()
        locked = _lock_project_for_user(project, request.user)
        if locked == LOCK_BUSY:
            messages.error(request, PROJECT_BUSY_MESSAGE)
            return redirect(self.get_success_url())
        if locked == LOCK_DENIED:
            return self.handle_no_permission()
        project_type_name = getattr(getattr(project, "project_type", None), "project_type", None)
        scoping_state = normalize_project_scoping(getattr(project, "scoping", {}))
        questions, _ = build_data_configuration(
            project.workbook_data,
            project_type_name,
            data_artifacts=project.data_artifacts,
            project_risks=project.current_risks(),
            scoping=scoping_state,
        )
        form = ProjectDataResponsesForm(request.POST, question_definitions=questions)
        if form.is_valid():
            responses = dict(form.cleaned_data)
            selected_scope = [
                key for key in SCOPE_OPTION_ORDER if scoping_state.get(key, {}).get("selected")
            ]
            if selected_scope:
                responses["scope_count"] = len(selected_scope)
            scope_summary = build_scope_summary(selected_scope)
            if scope_summary:
                responses["scope_string"] = scope_summary
            else:
                responses.pop("scope_string", None)

            first_ca_value = responses.get("general_first_ca")
            if first_ca_value != "no":
                responses.pop("general_scope_changed", None)

            existing_grouped = (
                ensure_data_responses_defaults(project.data_responses)
                if isinstance(project.data_responses, dict)
                else ensure_data_responses_defaults({})
            )
            grouped_responses = _build_grouped_data_responses(
                responses,
                questions,
                existing_grouped=existing_grouped,
                workbook_data=project.workbook_data,
                wifi_assessed=project_wifi_assessed(project, project.workbook_data),
            )

            project.data_responses = ensure_data_responses_defaults(grouped_responses)
            project.save(update_fields=["data_responses"])
            project.rebuild_data_artifacts(changed_file_ids=set())
            project.refresh_from_db(
                fields=["workbook_data", "data_artifacts", "data_responses", "cap", "risks"]
            )
            messages.success(request, "Project data responses saved.")
        else:
            error_message = form.errors.as_text()
            if error_message:
                messages.error(request, error_message)
            else:
                messages.error(request, "Unable to save responses. Please review the form and try again.")
        return redirect(self.get_success_url())


class ProjectCreate(RoleBasedAccessControlMixin, CreateView):
    """
    Create an individual :model:`rolodex.Project` with zero or more
    :model:`rolodex.ProjectAssignment` and :model:`rolodex.ProjectObjective`.

    **Context**

    ``client``
        Instance of :model:`rolodex.Client` associated with this project
    ``assignments``
        Instance of the `ProjectAssignmentFormSet()` formset
    ``cancel_link``
        Link for the form's Cancel button to return to projects list page

    **Template**

    :template:`rolodex/project_form.html`
    """

    model = Project
    form_class = ProjectForm
    template_name = "rolodex/project_form.html"

    def test_func(self):
        return Project.user_can_create(self.request.user)

    def handle_no_permission(self):
        messages.error(self.request, "You do not have permission to access that.")
        return redirect("home:dashboard")

    def setup(self, request, *args, **kwargs):
        super().setup(request, *args, **kwargs)
        # Check if this request is for a specific client or not
        self.client = ""
        # Determine if ``pk`` is in the kwargs
        if "pk" in self.kwargs:
            pk = self.kwargs.get("pk")
            # Try to get the client from :model:`rolodex.Client`
            if pk:
                self.client = get_object_or_404(Client, pk=self.kwargs.get("pk"))

    def get_success_url(self):
        messages.success(
            self.request,
            "Project successfully saved.",
            extra_tags="alert-success",
        )
        return reverse("rolodex:project_detail", kwargs={"pk": self.object.pk})

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx["client"] = self.client
        if self.client:
            ctx["cancel_link"] = reverse("rolodex:client_detail", kwargs={"pk": self.client.pk})
        else:
            ctx["cancel_link"] = reverse("rolodex:projects")
        ctx["assignments"] = self.assignments
        return ctx

    def get(self, request, *args, **kwargs):
        self.object = None
        self.assignments = ProjectAssignmentFormSet(prefix="assign")
        self.assignments.extra = 1
        return super().get(request, *args, **kwargs)

    def get_form_kwargs(self):
        kwargs = super().get_form_kwargs()
        # Who is saving: an adjustment to the scope is attributed to them.
        kwargs["user"] = self.request.user
        return kwargs

    def post(self, request, *args, **kwargs):
        self.object = None
        form = self.get_form()
        self.assignments = ProjectAssignmentFormSet(request.POST, prefix="assign")
        if form.is_valid() and self.assignments.is_valid():
            return self.form_valid(form)
        return self.form_invalid(form)

    def form_valid(self, form):
        form.instance.extra_fields = ExtraFieldSpec.initial_json(self.model)

        try:
            with transaction.atomic():
                # Save the parent form – will rollback if a child fails validation
                obj = form.save(commit=False)
                self.object = obj
                obj.save()
                try:
                    for i in self.assignments.save(commit=False):
                        i.project = obj
                        i.save()
                    self.assignments.save_m2m()
                    form.save_m2m()
                except IntegrityError:  # pragma: no cover
                    form.add_error(None, "You cannot have duplicate assignments for a project.")
                    return self.form_invalid(form)
                return HttpResponseRedirect(self.get_success_url())
        except Exception as exception:  # pragma: no cover
            template = "An exception of type {0} occurred. Arguments:\n{1!r}"
            message = template.format(type(exception).__name__, exception.args)
            logger.exception(message)
            return super().form_invalid(form)

    def get_initial(self):
        # Generate and assign a unique codename to the project
        codename_verified = False
        codename = ""
        while not codename_verified:
            codename = codenames.codename(uppercase=True)
            projects = Project.objects.filter(codename__iexact=codename)
            if not projects:
                codename_verified = True
        return {
            "client": self.client,
            "codename": codename,
        }


class ProjectUpdate(RoleBasedAccessControlMixin, UpdateView):
    """
    Update an individual :model:`rolodex.Project`.

    **Context**

    ``object``
        Instance of :model:`rolodex.Project` being updated
    ``assignments``
        Instance of the `ProjectAssignmentFormSet()` formset
    ``cancel_link``
        Link for the form's Cancel button to return to project's detail page

    **Template**

    :template:`rolodex/project_form.html`
    """

    model = Project
    form_class = ProjectForm
    template_name = "rolodex/project_form.html"

    def test_func(self):
        return verify_user_is_privileged(self.request.user)

    def handle_no_permission(self):
        messages.error(self.request, "You do not have permission to access that.")
        return redirect("home:dashboard")

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx["object"] = self.get_object()
        ctx["cancel_link"] = reverse("rolodex:project_detail", kwargs={"pk": self.object.pk})
        ctx["assignments"] = self.assignments
        return ctx

    def get_success_url(self):
        messages.success(self.request, "Project successfully saved.", extra_tags="alert-success")
        return reverse("rolodex:project_detail", kwargs={"pk": self.object.pk})

    def get(self, request, *args, **kwargs):
        self.object = self.get_object()
        self.assignments = ProjectAssignmentFormSet(prefix="assign", instance=self.object)
        if self.object.projectassignment_set.all().count() < 1:
            self.assignments.extra = 1
        return super().get(request, *args, **kwargs)

    def get_form_kwargs(self):
        kwargs = super().get_form_kwargs()
        # Who is saving: an adjustment to the scope is attributed to them.
        kwargs["user"] = self.request.user
        return kwargs

    def post(self, request, *args, **kwargs):
        self.object = self.get_object()
        # This form saves the whole project, the uploaded evidence and the
        # workbook values with it. It takes the project's data lock and works
        # from what is stored now, so it cannot undo an upload or a workbook
        # save made while the form was open in this request.
        locked = _lock_project_for_user(self.object, request.user, privileged=True)
        if locked == LOCK_BUSY:
            messages.error(request, PROJECT_BUSY_MESSAGE)
            return redirect("rolodex:project_update", pk=self.object.pk)
        if locked == LOCK_DENIED:
            return self.handle_no_permission()
        self._scope_before = self._scope_snapshot(self.object)
        # Before the scope can change: note which report card grades were
        # set by hand, judged against the scope they were worked out for.
        # Every other grade then follows the scores under the new scope.
        ensure_report_card_provenance(self.object)
        form = self.get_form()
        self.assignments = ProjectAssignmentFormSet(request.POST, prefix="assign", instance=self.object)
        if form.is_valid() and self.assignments.is_valid():
            return self.form_valid(form)
        return self.form_invalid(form)

    @staticmethod
    def _scope_snapshot(project):
        """What decides which options a project is scored on, in a form that can be compared."""

        return json.dumps(
            [
                getattr(project, "project_type_id", None),
                normalize_project_scoping(getattr(project, "scoping", {})),
                getattr(project, "ca_scope", None),
            ],
            sort_keys=True,
            default=str,
        )

    def form_valid(self, form):
        try:
            with transaction.atomic():
                # Save the parent form – will rollback if a child fails validation
                obj = form.save(commit=False)
                obj.save()
                # On a project scoped by profile, depth and size, the grades
                # follow the scope: an option taken out of it must stop
                # counting at once, not at the next upload. The results are
                # worked out again here, in the transaction that saves the
                # scope, so the two are stored together or not at all.
                scope_changed = getattr(self, "_scope_before", None) != self._scope_snapshot(obj)
                rebuilt = False
                # A change of scope or of type can change which firewall
                # audits are read. The results are read again from the
                # uploaded report in this same transaction. If that fails the
                # project is still saved: its results stay marked out of
                # date, and no report is generated from them until the
                # firewall report can be read.
                try:
                    if obj.refresh_stale_firewall_artifacts():
                        rebuilt = True
                        logger.info("Rebuilt firewall results for project %s after a scope change", obj.pk)
                except FirewallArtifactsError as exc:
                    logger.warning("Firewall results for project %s are out of date: %s", obj.pk, exc)
                    messages.warning(
                        self.request,
                        "The project was saved, but its firewall results are out of date and the uploaded "
                        "firewall report could not be read again. Upload the firewall report again before "
                        "generating a report.",
                        extra_tags="alert-warning",
                    )
                if scope_changed and obj.is_ca_model:
                    if rebuilt:
                        # The firewall rebuild worked on its own copy of the project.
                        obj.refresh_from_db(fields=["workbook_data", "data_artifacts", "data_responses", "cap"])
                    else:
                        obj.rebuild_data_artifacts(changed_file_ids=set())
                try:
                    self.assignments.save()
                    form.save_m2m()
                except IntegrityError:  # pragma: no cover
                    form.add_error(None, "You cannot have duplicate assignments for a project.")
                    return self.form_invalid(form)
                return HttpResponseRedirect(self.get_success_url())
        except Exception:
            logger.exception("Failed to update the project.")
            return super().form_invalid(form)


class ProjectDelete(RoleBasedAccessControlMixin, DeleteView):
    """
    Delete an individual :model:`rolodex.Project`.

    **Context**

    ``object_type``
        A string describing what is to be deleted.
    ``object_to_be_deleted``
        The to-be-deleted instance of :model:`rolodex.Project`
    ``cancel_link``
        Link for the form's Cancel button to return to project's detail page

    **Template**

    :template:`ghostwriter/confirm_delete.html`
    """

    model = Project
    template_name = "confirm_delete.html"

    def test_func(self):
        return verify_user_is_privileged(self.request.user)

    def handle_no_permission(self):
        messages.error(self.request, "You do not have permission to access that.")
        return redirect("home:dashboard")

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        queryset = kwargs["object"]
        ctx["object_type"] = "project and all associated data (reports, evidence, etc.)"
        ctx["object_to_be_deleted"] = queryset
        ctx["cancel_link"] = "{}".format(reverse("rolodex:project_detail", kwargs={"pk": self.object.id}))
        return ctx

    def get_success_url(self):
        return "{}#history".format(reverse("rolodex:client_detail", kwargs={"pk": self.object.client.id}))


class ProjectComponentsUpdate(RoleBasedAccessControlMixin, UpdateView):
    """
    Update related components of an individual :model:`rolodex.Project`. This view is accessible
    to regular users to add, edit, and remove white cards, objectives, scopes, and targets..

    **Context**

    ``object``
        Instance of :model:`rolodex.Project` being updated
    ``whitecards``
        Instance of the `WhiteCardFormSet()` formset
    ``objectives``
        Instance of the `ProjectObjectiveFormSet()` formset
    ``scopes``
        Instance of the `ProjectScopeFormSet()` formset
    ``targets``
        Instance of the `ProjectTargetFormSet()` formset
    ``cancel_link``
        Link for the form's Cancel button to return to project's detail page

    **Template**

    :template:`rolodex/project_form.html`
    """

    model = Project
    form_class = ProjectComponentForm
    template_name = "rolodex/project_form.html"

    def test_func(self):
        return self.get_object().user_can_edit(self.request.user)

    def handle_no_permission(self):
        messages.error(self.request, "You do not have permission to access that.")
        return redirect("home:dashboard")

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx["object"] = self.get_object()
        ctx["cancel_link"] = reverse("rolodex:project_detail", kwargs={"pk": self.object.pk})
        if self.request.POST:
            ctx["objectives"] = ProjectObjectiveFormSet(self.request.POST, prefix="obj", instance=self.object)
            ctx["scopes"] = ProjectScopeFormSet(self.request.POST, prefix="scope", instance=self.object)
            ctx["targets"] = ProjectTargetFormSet(self.request.POST, prefix="target", instance=self.object)
            ctx["whitecards"] = WhiteCardFormSet(self.request.POST, prefix="card", instance=self.object)
            ctx["contacts"] = ProjectContactFormSet(self.request.POST, prefix="contact", instance=self.object)
        else:
            objectives = ProjectObjectiveFormSet(prefix="obj", instance=self.object)
            if self.object.projectobjective_set.all().count() < 1:
                objectives.extra = 1
            ctx["objectives"] = objectives
            scopes = ProjectScopeFormSet(prefix="scope", instance=self.object)
            if self.object.projectscope_set.all().count() < 1:
                scopes.extra = 1
            ctx["scopes"] = scopes
            targets = ProjectTargetFormSet(prefix="target", instance=self.object)
            if self.object.projecttarget_set.all().count() < 1:
                targets.extra = 1
            ctx["targets"] = targets
            whitecards = WhiteCardFormSet(prefix="card", instance=self.object)
            if self.object.whitecard_set.all().count() < 1:
                whitecards.extra = 1
            ctx["whitecards"] = whitecards
            contacts = ProjectContactFormSet(prefix="contact", instance=self.object)
            if self.object.projectcontact_set.all().count() < 1:
                contacts.extra = 1
            ctx["contacts"] = contacts
        return ctx

    def get_success_url(self):
        messages.success(self.request, "Project components successfully saved.", extra_tags="alert-success")
        return reverse("rolodex:project_detail", kwargs={"pk": self.object.pk})

    def post(self, request, *args, **kwargs):
        # This form saves the whole project row. The project's data lock is
        # taken first, so what the form then loads and writes back is what
        # is stored now, and no upload or workbook save can land in between.
        project = self.get_object()
        locked = _lock_project_for_user(project, request.user)
        if locked == LOCK_BUSY:
            messages.error(request, PROJECT_BUSY_MESSAGE)
            return redirect("rolodex:project_detail", pk=project.pk)
        if locked == LOCK_DENIED:
            return self.handle_no_permission()
        return super().post(request, *args, **kwargs)

    def form_valid(self, form):
        # Get form context data – used for validation of inline forms
        ctx = self.get_context_data()
        scopes = ctx["scopes"]
        targets = ctx["targets"]
        objectives = ctx["objectives"]
        whitecards = ctx["whitecards"]
        contacts = ctx["contacts"]

        # Now validate inline formsets
        # Validation is largely handled by the custom base formset, ``BaseProjectInlineFormSet``
        try:
            with transaction.atomic():
                # Save the parent form – will rollback if a child fails validation
                obj = form.save()

                objectives_valid = objectives.is_valid()
                if objectives_valid:
                    objectives.instance = obj
                    objectives.save()

                scopes_valid = scopes.is_valid()
                if scopes_valid:
                    scopes.instance = obj
                    scopes.save()

                targets_valid = targets.is_valid()
                if targets_valid:
                    targets.instance = obj
                    targets.save()

                whitecards_valid = whitecards.is_valid()
                if whitecards_valid:
                    whitecards.instance = obj
                    whitecards.save()

                contacts_valid = contacts.is_valid()
                if contacts_valid:
                    contacts.instance = obj
                    try:
                        contacts.save()
                    except IntegrityError:  # pragma: no cover
                        form.add_error(None, "You cannot have duplicate contacts for a project.")

                # Proceed with form submission
                if (
                    form.is_valid()
                    and objectives_valid
                    and scopes_valid
                    and targets_valid
                    and whitecards_valid
                    and contacts_valid
                ):
                    obj.save()
                    return super().form_valid(form)
                # Raise an error to rollback transactions
                raise forms.ValidationError(_("Invalid form data"))
        # Otherwise return ``form_invalid`` and display errors
        except Exception:
            logger.exception("Failed to update the project.")
            return super().form_invalid(form)


class ProjectNoteCreate(RoleBasedAccessControlMixin, CreateView):
    """
    Create an individual :model:`rolodex.ProjectNote`.

    **Context**

    ``note_object``
        Instance of :model:`rolodex.Project` associated with note
    ``cancel_link``
        Link for the form's Cancel button to return to project's detail page

    **Template**

    :template:`ghostwriter/note_form.html`
    """

    model = ProjectNote
    form_class = ProjectNoteForm
    template_name = "note_form.html"

    def test_func(self):
        self.project_instance = get_object_or_404(Project, pk=self.kwargs.get("pk"))
        return self.project_instance.user_can_edit(self.request.user)

    def handle_no_permission(self):
        messages.error(self.request, "You do not have permission to access that.")
        return redirect("home:dashboard")

    def get_success_url(self):
        messages.success(
            self.request,
            "Note successfully added to this project.",
            extra_tags="alert-success",
        )
        return "{}#notes".format(reverse("rolodex:project_detail", kwargs={"pk": self.object.project.id}))

    def get_initial(self):
        return {"project": self.project_instance, "operator": self.request.user}

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx["note_object"] = self.project_instance
        ctx["cancel_link"] = "{}#notes".format(
            reverse("rolodex:project_detail", kwargs={"pk": self.project_instance.id})
        )
        return ctx

    def form_valid(self, form, **kwargs):
        obj = form.save(commit=False)
        obj.operator = self.request.user
        obj.project_id = self.kwargs.get("pk")
        obj.save()
        return super().form_valid(form)


class ProjectNoteUpdate(RoleBasedAccessControlMixin, UpdateView):
    """
    Update an individual :model:`rolodex.ProjectNote`.

    **Context**

    ``note_object``
        Instance of :model:`rolodex.Project` associated with note
    ``cancel_link``
        Link for the form's Cancel button to return to project's detail page

    **Template**

    :template:`ghostwriter/note_form.html`
    """

    model = ProjectNote
    form_class = ProjectNoteForm
    template_name = "note_form.html"

    def test_func(self):
        obj = self.get_object()
        return obj.operator.id == self.request.user.id or verify_user_is_privileged(self.request.user)

    def handle_no_permission(self):
        messages.error(self.request, "You do not have permission to access that.")
        return redirect(reverse("rolodex:project_detail", kwargs={"pk": self.get_object().project.pk}) + "#notes")

    def get_success_url(self):
        messages.success(self.request, "Note successfully updated.", extra_tags="alert-success")
        return "{}#notes".format(reverse("rolodex:project_detail", kwargs={"pk": self.object.project.id}))

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx["note_object"] = self.object.project
        ctx["cancel_link"] = "{}#notes".format(reverse("rolodex:project_detail", kwargs={"pk": self.object.project.id}))
        return ctx


class DeconflictionCreate(RoleBasedAccessControlMixin, CreateView):
    """
    Create an individual :model:`rolodex.Deconfliction`.

    **Context**

    ``cancel_link``
        Link for the form's Cancel button to return to project detail page

    **Template**

    :template:`rolodex/deconfliction_form.html`
    """

    model = Deconfliction
    form_class = DeconflictionForm
    template_name = "rolodex/deconfliction_form.html"

    def test_func(self):
        self.project_instance = get_object_or_404(Project, pk=self.kwargs.get("pk"))
        return self.project_instance.user_can_edit(self.request.user)

    def handle_no_permission(self):
        messages.error(self.request, "You do not have permission to access that.")
        return redirect("home:dashboard")

    def get_success_url(self):
        messages.success(
            self.request,
            "Deconfliction successfully saved.",
            extra_tags="alert-success",
        )
        return "{}#deconflictions".format(reverse("rolodex:project_detail", kwargs={"pk": self.object.project.pk}))

    def get_initial(self):
        return {
            "status": 1,
        }

    def form_valid(self, form, **kwargs):
        obj = form.save(commit=False)
        obj.project_id = self.kwargs.get("pk")
        obj.save()
        return super().form_valid(form)

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx["project"] = self.project_instance
        ctx["cancel_link"] = "{}#deconflictions".format(
            reverse("rolodex:project_detail", kwargs={"pk": self.project_instance.id})
        )
        return ctx


class DeconflictionUpdate(RoleBasedAccessControlMixin, UpdateView):
    """
    Update an individual :model:`rolodex.Deconfliction`.

    **Context**

    ``cancel_link``
        Link for the form's Cancel button to return to Deconfliction detail page

    **Template**

    :template:`rolodex/deconfliction_form.html`
    """

    model = Deconfliction
    form_class = DeconflictionForm
    template_name = "rolodex/deconfliction_form.html"

    def test_func(self):
        return self.get_object().project.user_can_edit(self.request.user)

    def handle_no_permission(self):
        messages.error(self.request, "You do not have permission to access that.")
        return redirect("home:dashboard")

    def get_success_url(self):
        messages.success(
            self.request,
            "Deconfliction successfully saved.",
            extra_tags="alert-success",
        )
        return "{}#deconflictions".format(reverse("rolodex:project_detail", kwargs={"pk": self.object.project.pk}))

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx["cancel_link"] = "{}#deconflictions".format(
            reverse("rolodex:project_detail", kwargs={"pk": self.object.project.id})
        )
        return ctx


class BloodhoundApiBaseView(RoleBasedAccessControlMixin, View):
    project: Project | None
    bh_api: Project | BloodHoundConfiguration

    def dispatch(self, request: HttpRequest, *args, **kwargs):
        if "project" in request.GET:
            try:
                project_id = int(request.GET["project"])
            except ValueError:
                return self.render_result(request, messages.constants.ERROR, "Project does not exist.")
            self.project = get_object_or_404(Project, pk=project_id)
            self.bh_api = self.project if self.project.has_bloodhound_api() else BloodHoundConfiguration.get_solo()
        else:
            self.project = None
            self.bh_api = BloodHoundConfiguration.get_solo()
        return super().dispatch(request, *args, **kwargs)

    def test_func(self):
        if self.project is not None:
            return self.project.user_can_view(self.request.user)
        return self.request.user.is_authenticated

    def post(self, request: HttpRequest, *args, **kwargs):
        if not self.bh_api.has_bloodhound_api():
            return self.render_result(request, messages.constants.ERROR, "BloodHound is not configured.")
        bh_url = urlparse(self.bh_api.bloodhound_api_root_url)
        bh_client = BhAPIClient(
            scheme=bh_url.scheme,
            host=bh_url.hostname,
            port=bh_url.port,
            credentials=BhCredentials(
                token_id=self.bh_api.bloodhound_api_key_id,
                token_key=self.bh_api.bloodhound_api_key_token,
            ),
        )
        return self.run(bh_client)

    def run(self, bh_client: BhAPIClient):
        raise NotImplementedError("Override run")

    def render_result(self, level: int, message: str) -> HttpResponse:
        if "X-GW-Async" in self.request.headers:
            if level == messages.SUCCESS:
                return HttpResponse(status=200, content=message)
            return HttpResponse(status=401, content=message)
        messages.add_message(self.request, level, message, extra_tags="error" if level == messages.ERROR else "")
        if self.project is not None:
            url = self.project.get_absolute_url() + "#bloodhound"
        else:
            url = reverse("admin:commandcenter_bloodhoundconfiguration_change")
        return HttpResponseRedirect(url)


class BloodhoundApiTestView(BloodhoundApiBaseView):
    def run(self, bh_client: BhAPIClient):
        try:
            bh_version = bh_client.get_version()
        except (IOError, json.JSONDecodeError, KeyError, BhAPIException):
            logger.exception("BH connection test failed")
            return self.render_result(messages.ERROR, "Could not connect to BloodHound")
        logger.info(f"BloodHound instance version: {bh_version.server_version}, API version {bh_version.current_api_version}, edition: {bh_version.edition}")

        message = "Connected to BloodHound successfully — BloodHound version " + bh_version.server_version + "."
        if bh_version.edition is not None:
            message += " " + bh_version.edition.title() + " Edition"
        return self.render_result(messages.SUCCESS, message)


class BloodhoundApiFetchView(BloodhoundApiBaseView):
    def run(self, bh_client: BhAPIClient):
        try:
            bh_version = bh_client.get_version()
            logger.info(f"BloodHound instance version: {bh_version.server_version}, API version {bh_version.current_api_version}, edition: {bh_version.edition}")

            out = bh_client.get_all()
        except (IOError, json.JSONDecodeError, KeyError, BhAPIException):
            logger.exception("BH connection test failed")
            return self.render_result(messages.ERROR, "Could not connect to BloodHound.")

        self.bh_api.bloodhound_results = out
        self.bh_api.save()

        return self.render_result(messages.SUCCESS, "Findings updated from BloodHound successfully.")
