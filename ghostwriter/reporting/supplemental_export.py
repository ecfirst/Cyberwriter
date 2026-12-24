"""Helpers for generating supplemental XLSX documents from project data artifacts."""

from __future__ import annotations

import base64
import binascii
import io
import logging
import re
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from django.apps import apps
from django.utils import timezone
from django.utils.dateparse import parse_date, parse_datetime
from django.utils.text import get_valid_filename
from xlsxwriter.workbook import Workbook

from ghostwriter.rolodex.data_parsers import NEXPOSE_UPLOAD_REQUIREMENTS_BY_SLUG, scanner_workbook_stale
from ghostwriter.rolodex.password_scope import password_cracking_in_scope
from ghostwriter.rolodex.password_workbook import render_password_workbook
from ghostwriter.rolodex.scoring.endpoint_cloud import project_wifi_assessed
from ghostwriter.rolodex.workbook import (
    CLOUD_MANAGEMENT_REQUIREMENT_SLUG,
    IAM_MANAGEMENT_REQUIREMENT_SLUG,
    SYSTEM_CONFIGURATION_REQUIREMENT_SLUG,
    SQL_DATA_REQUIREMENT_SLUG,
    WIRELESS_DATA_REQUIREMENT_SLUG,
)

logger = logging.getLogger(__name__)


RowFormatFn = Callable[[int, Any, Dict[str, Any], bool], Any]


SHARE_FINDINGS_EXPORT_HEADERS = [
    "Reference",
    "Host",
    "Share",
    "Path",
    "Category",
    "What matched",
    "Opened or matched on name",
    "Modified",
    "Path as written in the report",
]


# The full-path findings list is refused above this many rows. No uploaded
# findings file has ever been allowed more (the present limit on a file is
# lower), and it is well under the 1,048,576 rows a sheet can hold.
SHARE_FINDINGS_EXPORT_MAX_ROWS = 250000
# The longest text a spreadsheet cell holds.
_MAX_CELL_CHARS = 32767


class ShareFindingsExportTooLarge(ValueError):
    """The stored findings are more than the full-path findings list may hold.

    The message is safe to show: it carries numbers only.
    """


def build_share_findings_export(project) -> Tuple[str, bytes, int]:
    """Return the name, content and row count of the full-path file share findings workbook.

    This is the one document that holds the unmasked path of each finding. It
    is produced only on request (never by :meth:`SupplementalDocumentBuilder.build`),
    carries a notice in its first row, and every cell is written as text so a
    path that starts with ``=`` is not read as a formula.

    The rows are written in order, one at a time, with the workbook library
    keeping only the current row in memory. More stored rows than
    :data:`SHARE_FINDINGS_EXPORT_MAX_ROWS` raise
    :class:`ShareFindingsExportTooLarge` before anything is written.
    """

    from ghostwriter.rolodex.share_paths import EXPORT_NOTICE, iter_share_export_rows

    artifacts = project.data_artifacts if isinstance(project.data_artifacts, dict) else {}
    findings = artifacts.get("shares_findings")
    findings = findings if isinstance(findings, list) else []
    stored = sum(1 for row in findings if isinstance(row, dict))
    if stored > SHARE_FINDINGS_EXPORT_MAX_ROWS:
        raise ShareFindingsExportTooLarge(
            f"The findings list would hold {stored} rows, more than the {SHARE_FINDINGS_EXPORT_MAX_ROWS} one "
            "export may hold. Nothing was exported."
        )

    output = io.BytesIO()
    # ``constant_memory`` writes each row out as the next one starts, so the
    # rows must be written top to bottom. It cannot be combined with
    # ``in_memory``: the sheet is assembled through a temporary file.
    workbook = Workbook(
        output,
        {
            "constant_memory": True,
            "strings_to_formulas": False,
            "strings_to_urls": False,
            "strings_to_numbers": False,
        },
    )
    base_font = {"font_name": "Arial", "font_size": 12}
    notice_format = workbook.add_format({**base_font, "bold": True, "font_color": "#FF0000", "text_wrap": True})
    header_format = workbook.add_format(
        {
            **base_font,
            "border": 1,
            "bold": True,
            "bg_color": SupplementalDocumentBuilder.HEADER_FILL,
            "font_color": SupplementalDocumentBuilder.HEADER_FONT,
            "text_wrap": True,
        }
    )
    cell_format = workbook.add_format({**base_font, "border": 1, "text_wrap": True, "valign": "top"})

    worksheet = workbook.add_worksheet("File Share Findings")
    last_column = len(SHARE_FINDINGS_EXPORT_HEADERS) - 1
    worksheet.set_row(0, 36)
    worksheet.merge_range(0, 0, 0, last_column, EXPORT_NOTICE, notice_format)
    worksheet.freeze_panes(2, 0)
    widths = [len(header) for header in SHARE_FINDINGS_EXPORT_HEADERS]
    for column, header in enumerate(SHARE_FINDINGS_EXPORT_HEADERS):
        worksheet.write_string(1, column, header, header_format)
    row_count = 0
    for row_index, row in enumerate(iter_share_export_rows(findings), start=2):
        for column, header in enumerate(SHARE_FINDINGS_EXPORT_HEADERS):
            value = row.get(header)
            text = ("" if value is None else str(value))[:_MAX_CELL_CHARS]
            widths[column] = max(widths[column], min(len(text), 80))
            worksheet.write_string(row_index, column, text, cell_format)
        row_count += 1
    for column, width in enumerate(widths):
        worksheet.set_column(column, column, width + 2)
    workbook.close()

    client_name = getattr(getattr(project, "client", None), "name", "") or "Client"
    file_name = get_valid_filename(f"{client_name}_FileShare-Findings_{timezone.localdate():%Y-%m-%d}.xlsx")
    return file_name, output.getvalue(), row_count


class SupplementalBuildError(Exception):
    """A document the bundle owes could not be built, so no bundle is returned.

    ``documents`` names what failed, in words a user can be shown: the
    platform and the tenant or account, never the error's own text.
    """

    def __init__(self, documents: Sequence[str]):
        self.documents = [str(name) for name in documents]
        super().__init__("Could not build: " + "; ".join(self.documents))


class SupplementalDocumentBuilder:
    """Create supplemental XLSX documents based on ``project.data_artifacts``."""

    HEADER_FILL = "#0066CC"
    BANDED_FILL = "#99CCFF"
    HEADER_FONT = "#FFFFFF"
    RED_FONT = "#FF0000"

    def __init__(self, project):
        self.project = project
        # Documents that are owed and could not be built, by name. ``build``
        # raises once it has tried them all.
        self.failures: List[str] = []
        self.artifacts = project.data_artifacts if isinstance(project.data_artifacts, dict) else {}
        # Only ever part of a file's name. A client's name is typed by a
        # person and can hold a slash or a colon, which in an archive would
        # make a folder or a name a file system refuses.
        from ghostwriter.rolodex.benchmark_results import CLIENT_NAME_BYTES, clean_file_part

        name = getattr(getattr(project, "client", None), "name", "")
        self.client_name = clean_file_part(name, CLIENT_NAME_BYTES) or "Client"
        data_files = getattr(project, "data_files", None)
        if data_files is not None:
            self.data_files_by_slug = {
                data_file.requirement_slug: data_file
                for data_file in data_files.all()
                if getattr(data_file, "requirement_slug", "")
            }
        else:
            self.data_files_by_slug = {}

    def build(self) -> List[Tuple[str, bytes]]:
        files: List[Tuple[str, bytes]] = []

        self._append_osint(files)
        self._append_dns_findings(files)
        self._append_dns_records(files)
        self._append_internal_software(files)
        self._append_ad_reports(files)
        self._append_attack_paths_reports(files)
        self._append_snmp_reports(files)
        self._append_processed_metrics(files)
        # The two older benchmark workbooks belong to options a project of the
        # Profile, Depth and Size model does not have, and its report's
        # appendix names one workbook per platform in their place.
        is_ca_model = bool(getattr(self.project, "is_ca_model", False))
        if not is_ca_model:
            self._append_cloud_management_upload(files)
            self._append_iam_management_upload(files)
        # The system benchmark's workbook is the file the analyst uploaded.
        # On a Profile, Depth and Size project it is delivered only while
        # that option is in scope: a file kept from an earlier scope is not.
        if not is_ca_model or "internal.system_configuration" in self._options_in_scope():
            self._append_system_configuration_upload(files)
        self._append_wireless_upload(files)
        self._append_sql_upload(files)
        self._append_uploaded_nexpose(files)
        self._append_option_uploads(files)
        if is_ca_model:
            self._append_firewall_rule_review(files)
        # Every name is settled here, before the benchmark workbooks are
        # written: their cells quote the names of the files beside them, so
        # no name may change after that.
        self._settle_names(files)
        if is_ca_model:
            self._append_benchmark_workbooks(files)
        self._check_names(files)

        if self.failures:
            # Never a bundle that looks whole with a document missing.
            raise SupplementalBuildError(self.failures)
        return files

    @staticmethod
    def _settle_names(files: List[Tuple[str, bytes]]) -> None:
        """Give every file a name an archive can safely hold: flat, bounded, portable and unique."""

        from ghostwriter.rolodex.benchmark_results import unique_name

        taken: set = set()
        for index, (name, content) in enumerate(files):
            files[index] = (unique_name(str(name), taken), content)

    def _check_names(self, files: List[Tuple[str, bytes]]) -> None:
        """Refuse the bundle when a name in it is not one an archive can safely hold, or is held twice."""

        from ghostwriter.rolodex.benchmark_results import is_safe_member_name, name_key

        seen: set = set()
        for name, _content in files:
            key = name_key(name)
            if not is_safe_member_name(name) or key in seen:
                logger.error(
                    "A supplemental document of project %s has a name an archive cannot safely hold",
                    getattr(self.project, "id", None),
                )
                self.failures.append("a document whose file name could not be made safe")
                return
            seen.add(key)

    def _options_in_scope(self) -> set:
        from ghostwriter.rolodex.scoring.apply import definitions_in_scope

        if not hasattr(self, "_in_scope_ids"):
            try:
                self._in_scope_ids = {definition.option_id for definition in definitions_in_scope(self.project)}
            except Exception:  # pragma: no cover - a project with no readable scope has none
                logger.exception("Could not read the scope of project %s", getattr(self.project, "id", None))
                self._in_scope_ids = set()
        return self._in_scope_ids

    def _append_benchmark_workbooks(self, files: List[Tuple[str, bytes]]) -> None:
        """Build the workbook of each cloud benchmark run from the result files uploaded for it.

        One workbook per run of each platform in scope, under the name the
        report's appendix gives the benchmark, followed by that run's
        long-details files. A platform with typed counts and no result file
        has no detailed results to deliver, so it gets no workbook.
        """

        from ghostwriter.reporting.benchmark_workbook import build_run_bundle
        from ghostwriter.rolodex import benchmark_catalog, benchmark_results
        from ghostwriter.rolodex.scoring import registry

        if not getattr(self.project, "pk", None):
            return
        in_scope = self._options_in_scope()
        # Two tenants whose names differ only by case, or by a character a
        # file name cannot hold, still get a workbook each.
        taken = benchmark_results.taken_names(name for name, _content in files)
        for platform_key, platform in benchmark_catalog.PLATFORMS.items():
            option_id = f"cloud.{platform_key}"
            definition = registry.definition_by_id(option_id)
            if definition is None or option_id not in in_scope:
                continue
            runs = benchmark_results.runs_of(self.project, platform_key)
            for run in runs:
                try:
                    built = build_run_bundle(
                        self.project, definition, platform_key, run, several=len(runs) > 1, taken=taken
                    )
                except Exception:
                    # A workbook that could not be written is a document the
                    # bundle owes the client. It is named, so the bundle is
                    # not handed over as if it were whole. The error's own
                    # text stays in the log: it can quote a check.
                    logger.exception(
                        "Could not build the %s benchmark workbook for project %s",
                        platform_key,
                        getattr(self.project, "id", None),
                    )
                    self.failures.append(f"{platform.label} benchmark workbook ({run})")
                    continue
                if built is None:
                    continue
                filename, content, companions, _model = built
                files.append((filename, content))
                files.extend(companions)

    def _append_option_uploads(self, files: List[Tuple[str, bytes]]) -> None:
        """Add one workbook per scoping option holding the files uploaded on its card.

        Each uploaded file becomes a sheet with the columns its upload keeps,
        less the columns that hold prose (``free_text_headers``): a remark, a
        note or an error text is not something a client is sent as it was
        uploaded. A File Shares file is written from its client-facing rows
        only (the inventory and the sampling summary); its findings, errors
        and cleanup rows are left out, since their full paths leave only
        through the full-path export. Every cell is written as text. A file
        whose upload sets ``client_export`` to ``False`` is the analyst's
        working evidence and is left out. So is a file the card no longer
        takes under the scope as it is now (a Comprehensive-only file on an
        Express, a file whose flag is off): it is kept on the project, for
        the scope to change back, and not delivered (review CW-CC-03).

        The workbook is named by the option's ``export_label``. Where an
        older upload has already put a file of that name in ``files``, the
        option's workbook takes its place: a project gets one file per name.
        """

        from ghostwriter.rolodex.option_cards import upload_allowed
        from ghostwriter.rolodex.option_uploads import upload_present, upload_rows
        from ghostwriter.rolodex.scoring.apply import definitions_in_scope
        from ghostwriter.rolodex.scoring.context import build_scoring_context
        from ghostwriter.rolodex.share_paths import (
            SHARE_ARTIFACT_KEYS,
            SHARE_BUNDLE_ARTIFACT_KEYS,
            build_share_client_rows,
            share_client_columns,
        )

        context = build_scoring_context(self.project, self.project.workbook_data, self.artifacts)
        for definition in definitions_in_scope(self.project, context.get("scoping")):
            sheets = []
            for spec in definition.uploads:
                if spec.fmt == "text" or not spec.client_export:
                    continue
                if not upload_allowed(spec, definition, context):
                    continue
                is_share_file = spec.artifact_key in SHARE_ARTIFACT_KEYS and spec.artifact_subkey is None
                if is_share_file and spec.artifact_key not in SHARE_BUNDLE_ARTIFACT_KEYS:
                    continue
                if not upload_present(self.artifacts, spec):
                    continue
                rows = upload_rows(self.artifacts, spec)
                if not rows:
                    continue
                if is_share_file:
                    headers = list(share_client_columns(spec.artifact_key))
                    rows = build_share_client_rows(spec.artifact_key, rows)
                else:
                    headers = self._client_headers(spec)
                    if spec.scope:
                        scope_header = spec.scope.capitalize()
                        headers = [scope_header] + headers
                        rows = [{**row, scope_header: row.get("_scope", "")} for row in rows]
                    # Only the listed columns: nothing else a stored row holds is written.
                    rows = [{header: self._extract_cell_value(row, header) for header in headers} for row in rows]
                if not headers:
                    continue
                # A sheet name may not hold these characters, repeat, or pass 31.
                name = re.sub(r"[\[\]:*?/\\]", " ", spec.label).strip()[:31] or spec.key[:31]
                if name.lower() in {sheet["name"].lower() for sheet in sheets}:
                    name = spec.key[:31]
                sheets.append({"name": name, "headers": headers, "rows": rows})
            if sheets:
                filename = f"{self.client_name} {definition.export_label}.xlsx"
                files[:] = [entry for entry in files if entry[0].lower() != filename.lower()]
                files.append((filename, self._create_workbook(sheets)))

    def _append_firewall_rule_review(self, files: List[Tuple[str, bytes]]) -> None:
        """Add "Firewall Rule Review": the rules of the assessor's review that are not Justified.

        CA collection additions spec B.6. It gives the client the rules to act
        on, which the report's counts cannot: firewall, rule, source,
        destination, service, action, the assessment and whether the rule is
        any-to-any. The stated reason and the notes are prose and are never
        written. Delivered only while the rule review is in scope (Firewall
        Rules, at Comprehensive) and some rule is not Justified.
        """

        from ghostwriter.rolodex.scoring import firewall_rule_review
        from ghostwriter.rolodex.scoring.context import build_scoring_context

        if firewall_rule_review.OPTION_ID not in self._options_in_scope():
            return
        if not firewall_rule_review.review_allowed(
            build_scoring_context(self.project, self.project.workbook_data, self.artifacts)
        ):
            return
        rows = firewall_rule_review.client_rows(self.artifacts)
        if not rows:
            return
        headers = [header for header, _column in firewall_rule_review.CLIENT_COLUMNS]
        filename = f"{self.client_name} Firewall Rule Review.xlsx"
        files[:] = [entry for entry in files if entry[0].lower() != filename.lower()]
        sheet = {"name": "Rules to review", "headers": headers, "rows": rows}
        files.append((filename, self._create_workbook([sheet])))

    @staticmethod
    def _client_headers(spec) -> List[str]:
        """Return the columns of an uploaded file that an ordinary export may hold: all but its prose."""

        prose = {str(header).strip().lower() for header in (getattr(spec, "free_text_headers", None) or ())}
        listed = list(spec.required_headers) + list(spec.optional_headers or ())
        return [header for header in listed if str(header).strip().lower() not in prose]

    def _create_workbook(self, sheets: Sequence[Dict[str, Any]]) -> bytes:
        output = io.BytesIO()
        workbook = Workbook(
            output,
            {
                "in_memory": True,
                "strings_to_formulas": False,
                "strings_to_urls": False,
            },
        )

        base_font = {"font_name": "Arial", "font_size": 12, "border": 1}
        formats = {
            "header": workbook.add_format(
                {
                    **base_font,
                    "bold": True,
                    "bg_color": self.HEADER_FILL,
                    "font_color": self.HEADER_FONT,
                    "align": "center",
                    "valign": "vcenter",
                    "text_wrap": True,
                }
            ),
            "default": workbook.add_format({**base_font, "text_wrap": True, "valign": "top"}),
            "banded": workbook.add_format(
                {
                    **base_font,
                    "text_wrap": True,
                    "valign": "top",
                    "bg_color": self.BANDED_FILL,
                }
            ),
            "default_red": workbook.add_format(
                {
                    **base_font,
                    "text_wrap": True,
                    "valign": "top",
                    "font_color": self.RED_FONT,
                }
            ),
            "banded_red": workbook.add_format(
                {
                    **base_font,
                    "text_wrap": True,
                    "valign": "top",
                    "bg_color": self.BANDED_FILL,
                    "font_color": self.RED_FONT,
                }
            ),
        }

        for sheet in sheets:
            sheet_name = (sheet.get("name") or "Sheet1")[:31]
            headers: List[str] = list(sheet.get("headers") or [])
            rows: Iterable[Any] = sheet.get("rows") or []
            row_format_fn: RowFormatFn | None = sheet.get("row_format_fn")

            worksheet = workbook.add_worksheet(sheet_name or "Sheet1")
            worksheet.freeze_panes(1, 0)

            widths = [self._string_width(header) for header in headers]
            normalized_rows: List[Tuple[List[str], Any]] = []
            for row in rows:
                normalized_row: List[str] = []
                for idx, header in enumerate(headers):
                    value = self._extract_cell_value(row, header)
                    normalized_row.append(value)
                    widths[idx] = max(widths[idx], self._string_width(value))
                normalized_rows.append((normalized_row, row))

            for col_idx, title in enumerate(headers):
                worksheet.write_string(0, col_idx, title, formats["header"])

            for row_idx, (row, raw_row) in enumerate(normalized_rows, start=1):
                is_banded = row_idx % 2 == 0
                row_format = formats["banded"] if is_banded else formats["default"]
                if row_format_fn:
                    row_format = row_format_fn(
                        row_idx,
                        raw_row,
                        formats,
                        is_banded,
                    )
                for col_idx, value in enumerate(row):
                    worksheet.write_string(row_idx, col_idx, value, row_format)

            for col_idx, width in enumerate(widths):
                worksheet.set_column(col_idx, col_idx, width + 2)

        workbook.close()
        output.seek(0)
        return output.getvalue()

    @staticmethod
    def _string_width(value: str) -> int:
        """Estimate column width based on the longest line of the value."""

        return max((len(line) for line in str(value).splitlines()), default=0)

    @staticmethod
    def _extract_cell_value(row: Any, header: str) -> str:
        if isinstance(row, dict):
            value = row.get(header)
            if value is None:
                alt_header = header.replace(" ", "")
                value = (
                    row.get(header.lower())
                    or row.get(header.replace(" ", "_"))
                    or row.get(alt_header)
                    or row.get(alt_header.lower())
                )
        else:
            value = row
        if value is None:
            return ""
        return str(value)

    def _append_osint(self, files: List[Tuple[str, bytes]]) -> None:
        osint_rows = self.artifacts.get("osint")
        if not isinstance(osint_rows, list) or not osint_rows:
            return

        sorted_rows = sorted(
            osint_rows,
            key=lambda row: (
                self._string_value(row, "Domain").lower(),
                self._string_value(row, "Hostname").lower(),
            ),
        )

        workbook_bytes = self._create_workbook(
            [
                {
                    "name": "OSINT",
                    "headers": ["Domain", "Hostname", "altNames", "IP", "Port", "Info"],
                    "rows": sorted_rows,
                }
            ]
        )
        files.append((f"{self.client_name} OSINT Report.xlsx", workbook_bytes))

    def _append_dns_findings(self, files: List[Tuple[str, bytes]]) -> None:
        findings = self.artifacts.get("dns_findings")
        if not isinstance(findings, dict):
            return

        sheets = []
        for domain, entries in findings.items():
            if not isinstance(entries, list) or not entries:
                continue
            sheets.append(
                {
                    "name": str(domain) if domain else "DNS",
                    "headers": ["Test", "Status", "Info"],
                    "rows": entries,
                }
            )

        if sheets:
            workbook_bytes = self._create_workbook(sheets)
            files.append((f"{self.client_name} DNS Report.xlsx", workbook_bytes))

    def _append_dns_records(self, files: List[Tuple[str, bytes]]) -> None:
        records = self.artifacts.get("dns_records")
        if not isinstance(records, dict):
            return

        headers = [
            "type",
            "zone_transfer",
            "ns_server",
            "domain",
            "mname",
            "address",
            "target",
            "recursive",
            "Version",
            "exchange",
            "name",
            "strings",
        ]
        sheets = []
        for domain, entries in records.items():
            if not isinstance(entries, list) or not entries:
                continue
            sheets.append(
                {
                    "name": str(domain) if domain else "DNS Records",
                    "headers": headers,
                    "rows": entries,
                }
            )

        if sheets:
            workbook_bytes = self._create_workbook(sheets)
            files.append((f"{self.client_name} DNS Records.xlsx", workbook_bytes))

    def _append_internal_software(self, files: List[Tuple[str, bytes]]) -> None:
        internal = self.artifacts.get("internal_nexpose_findings")
        if not isinstance(internal, dict):
            return
        software_entries = internal.get("software")
        if not isinstance(software_entries, list) or not software_entries:
            return

        sorted_rows = sorted(
            software_entries,
            key=lambda row: (
                self._numeric_sort_key(self._string_value(row, "System")),
                self._string_value(row, "Software").lower(),
            ),
        )

        workbook_bytes = self._create_workbook(
            [
                {
                    "name": "Software",
                    "headers": ["System", "Software", "Version"],
                    "rows": sorted_rows,
                }
            ]
        )
        files.append((f"{self.client_name} Internal System Installed Software.xlsx", workbook_bytes))

    def _append_ad_reports(self, files: List[Tuple[str, bytes]]) -> None:
        ad_artifacts = self.artifacts.get("ad")
        if not isinstance(ad_artifacts, dict):
            return

        report_configs = [
            ("domain_admins", "IAM - Domain Admins", ["Account", "Password Last Set"]),
            ("ent_admins", "IAM - Enterprise Admins", ["Account", "Password Last Set"]),
            ("exp_passwords", "IAM - Accounts with Expired Passwords", ["Account", "Password Last Set"]),
            (
                "passwords_never_exp",
                "IAM - Accounts with Passwords that Never Expire",
                ["Account", "Password Last Set"],
            ),
                (
                    "inactive_accounts",
                    "IAM - Potentially Inactive Accounts",
                    ["Account", "Last Login", "Creation Date", "Days Past"],
                ),
            ("generic_accounts", "IAM - Generic Accounts", ["Account", "Creation Date"]),
            (
                "generic_logins",
                "IAM - Systems Logged in with Generic Accounts",
                ["Computer", "Username"],
            ),
            (
                "old_passwords",
                "IAM – Accounts with Old Passwords",
                ["Account", "Password Last Set Date", "Days Past Due"],
            ),
        ]

        sort_strategies = {
            "inactive_accounts": lambda r: (
                self._numeric_sort_key_desc(self._string_value(r, "Days Past")),
                self._string_value(r, "Account").lower(),
            ),
            "generic_accounts": lambda r: (
                self._date_sort_key(self._string_value(r, "Creation Date")),
                self._string_value(r, "Account").lower(),
            ),
            "generic_logins": lambda r: (
                self._string_value(r, "Computer").lower(),
                self._string_value(r, "Username").lower(),
            ),
            "old_passwords": lambda r: (
                self._numeric_sort_key_desc(self._string_value(r, "Days Past Due")),
                self._string_value(r, "Account").lower(),
            ),
        }

        for key, label, headers in report_configs:
            sheets = []
            for domain, entries in ad_artifacts.items():
                if not isinstance(entries, dict):
                    continue
                domain_entries = entries.get(key)
                if not isinstance(domain_entries, list) or not domain_entries:
                    continue

                sorter = sort_strategies.get(key) or (
                    lambda r: (
                        self._date_sort_key(self._string_value(r, "Password Last Set")),
                        self._string_value(r, "Account").lower(),
                    )
                )
                sorted_rows = sorted(domain_entries, key=sorter)
                sheets.append(
                    {
                        "name": str(domain) if domain else label,
                        "headers": headers,
                        "rows": sorted_rows,
                    }
                )

            if sheets:
                workbook_bytes = self._create_workbook(sheets)
                files.append((f"{self.client_name} {label}.xlsx", workbook_bytes))

    def _append_attack_paths_reports(self, files: List[Tuple[str, bytes]]) -> None:
        attack_paths_artifacts = self.artifacts.get("ad_attack_paths")
        if not isinstance(attack_paths_artifacts, dict):
            return

        report_configs = [
            (
                "kerberoastable",
                "Kerberoastable Accounts",
                [
                    "Account",
                    "SPN",
                    "Password Last Set",
                    "Last Logon Date",
                    "Days Since Pwd Set",
                    "Privileged",
                ],
            ),
            (
                "asrep_roastable",
                "ASREP Roastable",
                [
                    "Account",
                    "Password Last Set",
                    "Last Logon Date",
                    "Days Since Pwd Set",
                    "Privileged",
                ],
            ),
            (
                "unconstrained_delegation",
                "Unconstrained Delegation",
                ["Account", "Type", "OS"],
            ),
            (
                "constrained_delegation",
                "Constrained Delegation",
                ["Account", "Type", "DelegatesTo", "ProtocolTransition"],
            ),
            ("rbcd", "RBCD", ["Target", "Type", "AllowedPrincipal"]),
            (
                "shadow_credentials",
                "Shadow Credentials",
                ["Account", "Type", "KeyCount", "LastChanged"],
            ),
            ("privileged_not_protected", "Privileged Not Protected", ["Account", "Role"]),
            (
                "laps_coverage",
                "LAPS Coverage",
                ["Computer", "LegacyLAPS", "WindowsLAPS", "Expiration"],
            ),
            (
                "gpp_passwords",
                "GPP Passwords",
                ["PolicyGUID", "XMLFile", "UserName", "CPassword", "DecryptedPassword"],
            ),
            ("ldap_bind_test", "LDAP Bind Test", ["DC", "AnonymousBind", "UnsignedBind"]),
            (
                "adcs_vulnerable_templates",
                "ADCS Vulnerable Templates",
                [
                    "Template",
                    "ESCFindings",
                    "EnrollmentPrincipals",
                    "CA",
                    "PublishedTo",
                    "EKUs",
                ],
            ),
            ("adcs_ca_config", "ADCS CA Config", ["CA", "CA Host", "Findings", "Detail"]),
        ]
        # The ACL, identity and virtualization and backup files: their
        # columns are the ones the upload keeps.
        from ghostwriter.rolodex.ad_attack_paths_scoring import (
            ATTACK_PATHS_CONTEXT_LABELS,
            ATTACK_PATHS_NEW_CSV_HEADER_MAP,
            ATTACK_PATHS_NEW_METRIC_LABELS,
        )

        new_labels = {**ATTACK_PATHS_NEW_METRIC_LABELS, **ATTACK_PATHS_CONTEXT_LABELS}
        for new_key, header_map in ATTACK_PATHS_NEW_CSV_HEADER_MAP.items():
            report_configs.append((new_key, new_labels.get(new_key, new_key), list(header_map.values())))

        sort_strategies = {
            "kerberoastable": lambda r: (
                self._numeric_sort_key_desc(self._string_value(r, "Days Since Pwd Set")),
                self._string_value(r, "Account").lower(),
            ),
            "asrep_roastable": lambda r: (
                self._numeric_sort_key_desc(self._string_value(r, "Days Since Pwd Set")),
                self._string_value(r, "Account").lower(),
            ),
            "shadow_credentials": lambda r: (
                self._date_sort_key(self._string_value(r, "LastChanged")),
                self._string_value(r, "Account").lower(),
            ),
            "rbcd": lambda r: (
                self._string_value(r, "Target").lower(),
                self._string_value(r, "AllowedPrincipal").lower(),
            ),
            "laps_coverage": lambda r: self._string_value(r, "Computer").lower(),
            "gpp_passwords": lambda r: self._string_value(r, "UserName").lower(),
            "ldap_bind_test": lambda r: self._string_value(r, "DC").lower(),
            "adcs_vulnerable_templates": lambda r: self._string_value(
                r, "Template"
            ).lower(),
            "adcs_ca_config": lambda r: self._string_value(r, "CA").lower(),
            "operator_group_members": lambda r: (
                self._string_value(r, "Group").lower(),
                self._string_value(r, "Member").lower(),
            ),
            "acl_principal_members": lambda r: (
                self._string_value(r, "Source").lower(),
                self._string_value(r, "Principal").lower(),
                self._string_value(r, "Member").lower(),
            ),
        }

        for key, label, headers in report_configs:
            sheets = []
            for domain, entries in attack_paths_artifacts.items():
                if not isinstance(entries, dict):
                    continue
                domain_entries = entries.get(key)
                if not isinstance(domain_entries, list) or not domain_entries:
                    continue

                sorter = sort_strategies.get(key) or (
                    lambda r, first_header=headers[0]: self._string_value(
                        r, first_header
                    ).lower()
                )
                sorted_rows = sorted(domain_entries, key=sorter)
                sheet_headers = headers
                if key == "backup_account_risks":
                    # How sure the inventory is that each account belongs to a
                    # virtualization or backup system, where both files are held.
                    confidence = self._inventory_confidence(entries.get("virt_backup_inventory"))
                    if confidence:
                        sheet_headers = headers + ["Confidence"]
                        sorted_rows = [
                            {**row, "Confidence": confidence.get(self._account_key(row.get("Account")), "")}
                            if isinstance(row, dict)
                            else row
                            for row in sorted_rows
                        ]
                sheets.append(
                    {
                        "name": str(domain) if domain else label,
                        "headers": sheet_headers,
                        "rows": sorted_rows,
                    }
                )

            if sheets:
                workbook_bytes = self._create_workbook(sheets)
                files.append((f"{self.client_name} AAP - {label}.xlsx", workbook_bytes))

    @staticmethod
    def _account_key(value: Any) -> str:
        """Return an account or object name for matching: no domain prefix, any letter case."""

        text = str(value or "").strip().lower()
        return text.rsplit("\\", 1)[-1]

    @classmethod
    def _inventory_confidence(cls, inventory: Any) -> Dict[str, str]:
        """Return each inventory object's confidence, keyed for matching to an account."""

        confidence: Dict[str, str] = {}
        for row in inventory if isinstance(inventory, list) else []:
            if not isinstance(row, dict):
                continue
            name = cls._account_key(row.get("Object"))
            level = str(row.get("Confidence") or "").strip()
            if name and level:
                confidence.setdefault(name, level)
        return confidence

    def _append_snmp_reports(self, files: List[Tuple[str, bytes]]) -> None:
        snmp_entries = self.artifacts.get("snmp")
        snmp_hosts = self.artifacts.get("snmp_hosts")
        sheets = []

        if isinstance(snmp_entries, list) and snmp_entries:
            sorted_snmp = sorted(
                snmp_entries,
                key=lambda r: (
                    self._numeric_sort_key(self._string_value(r, "Host")),
                    self._string_value(r, "String").lower(),
                ),
            )
            sheets.append(
                {
                    "name": "SNMP",
                    "headers": ["Host", "String", "Desc"],
                    "rows": sorted_snmp,
                    "row_format_fn": self._format_snmp_row,
                }
            )

        if isinstance(snmp_hosts, list) and snmp_hosts:
            sorted_hosts = sorted(
                snmp_hosts,
                key=lambda r: self._numeric_sort_key(self._string_value(r, "Host")),
            )
            sheets.append(
                {
                    "name": "Hosts",
                    "headers": ["Host"],
                    "rows": sorted_hosts,
                }
            )

        if sheets:
            workbook_bytes = self._create_workbook(sheets)
            files.append((f"{self.client_name} Insecure SNMP Community String Findings.xlsx", workbook_bytes))

    @staticmethod
    def _format_snmp_row(row_idx: int, row: List[str], formats: Dict[str, Any], is_banded: bool):
        access_value = ""
        if isinstance(row, dict):
            access_value = row.get("Access") or row.get("access") or row.get("ACCESS")
        elif isinstance(row, (list, tuple)):
            access_value = row[3] if len(row) > 3 else (row[1] if len(row) > 1 else "")

        if str(access_value).lower() == "read-write":
            return formats["banded_red"] if is_banded else formats["default_red"]
        return formats["banded"] if is_banded else formats["default"]

    def _append_processed_metrics(self, files: List[Tuple[str, bytes]]) -> None:
        self._append_processed_payload(
            files,
            self.artifacts.get("web_metrics"),
            f"{self.client_name} Detailed Web App Vulnerability Findings.xlsx",
        )
        self._append_processed_payload(
            files,
            self.artifacts.get("firewall_metrics"),
            f"{self.client_name} Detailed Firewall Vulnerability Findings.xlsx",
        )

        # The workbook made from an Active Directory endpoint file lists the
        # open wireless networks each computer joined. In cloud mode that is
        # not evidence of this assessment, so the file kept from an earlier
        # mode is not delivered. It stays stored for a return to that mode.
        endpoint_artifacts = self.artifacts.get("endpoint")
        if isinstance(endpoint_artifacts, dict) and project_wifi_assessed(self.project):
            # Every domain owed a workbook, whether a workbook is cached for it or not, and
            # through the current renderer only: one with no cached workbook, or one written
            # before every cell was written literally, is built from the stored computers. One
            # with nothing to build it from is left out, and the report checklist names it
            # (review finding CW-EP-01).
            from ghostwriter.rolodex.views import endpoint_workbook_domains, endpoint_workbook_for_delivery

            owed = endpoint_workbook_domains(endpoint_artifacts)
            if owed:
                base_filename = f"{self.client_name} Detailed Endpoint Findings.xlsx"
                for idx, (domain, _label, payload) in enumerate(owed):
                    workbook_bytes, source = endpoint_workbook_for_delivery(endpoint_artifacts, domain, payload)
                    if source == "failed":
                        # Its computers are kept and it could not be built: the bundle is not handed
                        # over without it. Named by its domain only.
                        self.failures.append(f"Endpoint workbook ({domain})")
                        continue
                    if source not in ("current", "rebuilt") or not workbook_bytes:
                        # Nothing it may be made from: the report checklist asks for the CSV again.
                        continue
                    if len(owed) == 1:
                        filename = base_filename
                    else:
                        suffix = f" - {domain}" if domain else f" - {idx + 1}"
                        filename = f"{base_filename[:-5]}{suffix}.xlsx"
                    files.append((filename, workbook_bytes))

        self._append_password_metrics(files)

    def _append_processed_payload(self, files: List[Tuple[str, bytes]], payload: Any, filename: str) -> None:
        if not isinstance(payload, dict):
            return
        # A workbook written before every cell was written literally, or one that could not be
        # made or stored, is not delivered: the next rebuild of the project's data makes it
        # again (review findings CW-12, CW-SC-01). The report checklist names it.
        if scanner_workbook_stale(payload) or payload.get("xlsx_pending"):
            return

        # Generated workbooks that went through the on-disk storage modernization
        # (currently firewall metrics; see ``_persist_generated_workbook`` in
        # ``rolodex.data_parsers``) carry a ``ProjectArtifactFile`` reference under
        # "xlsx" instead of embedding the workbook as base64.
        workbook_bytes = self._read_artifact_file_reference(payload.get("xlsx"))
        if workbook_bytes:
            files.append((filename, workbook_bytes))
            return

        # Fallback for payloads that still embed the workbook as base64.
        workbook_b64 = payload.get("xlsx_base64")
        if not workbook_b64:
            return

        try:
            workbook_bytes = base64.b64decode(workbook_b64)
        except (ValueError, binascii.Error):
            logger.exception("Failed to decode supplemental XLSX payload")
            return

        if not isinstance(workbook_bytes, (bytes, bytearray)):
            return

        files.append((filename, workbook_bytes))

    def _read_artifact_file_reference(self, xlsx_ref: Any) -> bytes | None:
        """Return the bytes of a generated workbook referenced by ``{"artifact_file_id": ...}``."""
        if not isinstance(xlsx_ref, dict) or not xlsx_ref.get("artifact_file_id"):
            return None

        ProjectArtifactFile = apps.get_model("rolodex", "ProjectArtifactFile")
        artifact_file = ProjectArtifactFile.objects.filter(
            project=self.project, pk=xlsx_ref["artifact_file_id"]
        ).first()
        if not artifact_file or not artifact_file.file:
            return None

        try:
            with artifact_file.file.open("rb") as handle:
                content = handle.read()
        except (FileNotFoundError, OSError):
            logger.exception(
                "Generated workbook file is missing from storage (project ID=%s, artifact_file ID=%s)",
                getattr(self.project, "pk", "?"),
                artifact_file.pk,
            )
            return None

        if not isinstance(content, (bytes, bytearray)) or not content:
            return None
        return bytes(content)

    def _append_password_metrics(self, files: List[Tuple[str, bytes]]):
        # Hashes and recovered passwords: delivered only when hash cracking
        # is part of this assessment's scope (always on a tier project).
        if not password_cracking_in_scope(self.project):
            return
        password_payload = self.artifacts.get("password")
        if not isinstance(password_payload, dict):
            return

        raw_rows = password_payload.get("raw") if isinstance(password_payload.get("raw"), list) else []
        domains = password_payload.get("domains") if isinstance(password_payload.get("domains"), dict) else {}
        if not raw_rows or not domains:
            return

        workbook_bytes = self._render_password_workbook(
            raw_rows,
            domains,
            include_ntlm_state=False,
        )
        if not workbook_bytes:
            return

        filename = f"{self.client_name} Detailed Password Strength Findings.xlsx"
        files.append((filename, workbook_bytes))

    @staticmethod
    def _render_password_workbook(
        raw_rows: List[Dict[str, str]],
        domains: Dict[str, Dict[str, Any]],
        *,
        include_ntlm_state: bool,
    ) -> bytes | None:
        """The client's copy of the password workbook (``rolodex/password_workbook.py``)."""

        return render_password_workbook(raw_rows, domains, include_ntlm_state=include_ntlm_state)

    def _append_cloud_management_upload(self, files: List[Tuple[str, bytes]]):
        data_file = self.data_files_by_slug.get(CLOUD_MANAGEMENT_REQUIREMENT_SLUG)
        if not data_file or not getattr(data_file, "file", None):
            return

        try:
            content = data_file.file.read()
            if hasattr(data_file.file, "seek"):
                data_file.file.seek(0)
        except Exception:
            logger.exception(
                "Failed to read cloud management XLSX upload for project ID=%s",
                getattr(self.project, "id", "?"),
            )
            return

        if not isinstance(content, (bytes, bytearray)) or not content:
            return

        files.append(
            (
                f"{self.client_name} Detailed Cloud Management Benchmark Assessment.xlsx",
                content,
            )
        )

    def _append_iam_management_upload(self, files: List[Tuple[str, bytes]]):
        data_file = self.data_files_by_slug.get(IAM_MANAGEMENT_REQUIREMENT_SLUG)
        if not data_file or not getattr(data_file, "file", None):
            return

        try:
            content = data_file.file.read()
            if hasattr(data_file.file, "seek"):
                data_file.file.seek(0)
        except Exception:
            logger.exception(
                "Failed to read IAM management XLSX upload for project ID=%s",
                getattr(self.project, "id", "?"),
            )
            return

        if not isinstance(content, (bytes, bytearray)) or not content:
            return

        files.append(
            (f"{self.client_name} Detailed IAM Management Benchmark Assessment.xlsx", content)
        )

    def _append_system_configuration_upload(self, files: List[Tuple[str, bytes]]):
        data_file = self.data_files_by_slug.get(SYSTEM_CONFIGURATION_REQUIREMENT_SLUG)
        if not data_file or not getattr(data_file, "file", None):
            return

        try:
            content = data_file.file.read()
            if hasattr(data_file.file, "seek"):
                data_file.file.seek(0)
        except Exception:
            logger.exception(
                "Failed to read system configuration XLSX upload for project ID=%s",
                getattr(self.project, "id", "?"),
            )
            return

        if not isinstance(content, (bytes, bytearray)) or not content:
            return

        files.append(
            (
                f"{self.client_name} Detailed System Configuration Benchmark Assessment.xlsx",
                content,
            )
        )

    def _append_wireless_upload(self, files: List[Tuple[str, bytes]]):
        surveys = self._facility_surveys()
        if surveys is not None:
            # One survey workbook per facility (CA collection additions spec D.2): named for
            # its facility when there is more than one, as before when there is one.
            for facility, data_file in surveys:
                content = self._read_wireless_file(data_file)
                if content is None:
                    continue
                if len(surveys) > 1 and facility:
                    from ghostwriter.rolodex.benchmark_results import clean_file_part

                    name = f"{self.client_name} Detailed Wireless Findings - {clean_file_part(facility, 90)}.xlsx"
                else:
                    name = f"{self.client_name} Detailed Wireless Findings.xlsx"
                files.append((name, content))
            return

        data_file = self.data_files_by_slug.get(WIRELESS_DATA_REQUIREMENT_SLUG)
        content = self._read_wireless_file(data_file)
        if content is None:
            return

        files.append(
            (f"{self.client_name} Detailed Wireless Findings.xlsx", content)
        )

    def _facility_surveys(self) -> Optional[List[Tuple[str, Any]]]:
        """The survey workbooks of a project that keeps one per facility, in the facility list's order.

        ``None`` for a project that does not (a tier project, or one with
        only a survey from before), which delivers its one survey as before.
        A workbook held for no facility (from before) comes last, unnamed.
        On a project with a scope nothing is delivered while the walkthrough
        is out of scope, and a workbook held for a facility the list no
        longer names (its counts are not used) is not delivered either
        (review CW-CC-03): both stay on the project. Which facilities' are
        delivered is decided as for the report's copy of the survey keys
        (``wireless_extra.listed_surveys``, review CW-CC-03-R2).
        """

        from ghostwriter.rolodex.models import normalize_project_scoping
        from ghostwriter.rolodex.scoring import wireless_extra
        from ghostwriter.rolodex.workbook import scoping_option_selected

        if not getattr(self.project, "is_ca_model", False):
            return None
        if not scoping_option_selected(normalize_project_scoping(self.project.scoping), "wireless", "walkthru"):
            return []
        survey = wireless_extra.survey_entries(self.artifacts)
        if not survey:
            return None
        workbook = self.project.workbook_data if isinstance(self.project.workbook_data, dict) else {}
        listed = wireless_extra.listed_surveys(self.artifacts, workbook.get(wireless_extra.WORKBOOK_KEY))
        data_files = getattr(self.project, "data_files", None)
        if data_files is None:
            return None
        held = list(data_files.filter(requirement_slug=WIRELESS_DATA_REQUIREMENT_SLUG).order_by("pk"))
        by_id = {data_file.pk: data_file for data_file in held}
        claimed = {entry.get("data_file_id") for entry in survey.values()}
        surveys: List[Tuple[str, Any]] = [
            (str(entry.get("facility") or ""), by_id[entry.get("data_file_id")])
            for entry in listed.values()
            if entry.get("data_file_id") in by_id
        ]
        surveys.extend(
            ("", data_file)
            for data_file in held
            if data_file.pk not in claimed
            and wireless_extra.survey_file_facility(data_file.requirement_context) is None
        )
        return surveys

    def _read_wireless_file(self, data_file: Any) -> Optional[bytes]:
        if not data_file or not getattr(data_file, "file", None):
            return None
        try:
            content = data_file.file.read()
            if hasattr(data_file.file, "seek"):
                data_file.file.seek(0)
        except Exception:
            logger.exception(
                "Failed to read wireless XLSX upload for project ID=%s",
                getattr(self.project, "id", "?"),
            )
            return None
        if not isinstance(content, (bytes, bytearray)) or not content:
            return None
        return bytes(content)

    def _append_sql_upload(self, files: List[Tuple[str, bytes]]):
        data_file = self.data_files_by_slug.get(SQL_DATA_REQUIREMENT_SLUG)
        if not data_file or not getattr(data_file, "file", None):
            return

        try:
            content = data_file.file.read()
            if hasattr(data_file.file, "seek"):
                data_file.file.seek(0)
        except Exception:
            logger.exception(
                "Failed to read SQL XLSX upload for project ID=%s",
                getattr(self.project, "id", "?"),
            )
            return

        if not isinstance(content, (bytes, bytearray)) or not content:
            return

        files.append(
            (f"{self.client_name} SQL Instances Allowing Open Access.xlsx", content)
        )

    def _append_uploaded_nexpose(self, files: List[Tuple[str, bytes]]) -> None:
        for slug, definition in NEXPOSE_UPLOAD_REQUIREMENTS_BY_SLUG.items():
            data_file = self.data_files_by_slug.get(slug)
            if not data_file or not getattr(data_file, "file", None):
                continue

            try:
                content = data_file.file.read()
                if hasattr(data_file.file, "seek"):
                    data_file.file.seek(0)
            except Exception:
                logger.exception("Failed to read Nexpose XLSX upload for slug %s", slug)
                continue

            if not isinstance(content, (bytes, bytearray)) or not content:
                continue

            filename_template = definition.get("filename_template")
            if not filename_template:
                continue

            files.append((filename_template.format(client_name=self.client_name), content))

    @staticmethod
    def _string_value(row: Any, header: str) -> str:
        """Extract a cell value as a string without altering original row data."""

        if isinstance(row, dict):
            value = row.get(header)
            if value is None:
                alt_header = header.replace(" ", "")
                value = (
                    row.get(header.lower())
                    or row.get(header.replace(" ", "_"))
                    or row.get(alt_header)
                    or row.get(alt_header.lower())
                )
        else:
            value = row
        return "" if value is None else str(value)

    @staticmethod
    def _numeric_sort_key(value: str):
        """Sort helper that treats dotted-quad IPs and numeric strings numerically."""

        import ipaddress

        try:
            return (0, float(value))
        except (TypeError, ValueError):
            pass

        try:
            return (0, float(int(ipaddress.ip_address(value))))
        except (ValueError, ipaddress.AddressValueError):
            pass

        parts = [int(piece) if piece.isdigit() else piece.lower() for piece in re.split(r"(\d+)", value)]
        return (1, tuple(parts))

    def _numeric_sort_key_desc(self, value: str):
        """Descending numeric-first sort helper compatible with :meth:`_numeric_sort_key`."""

        flag, parsed = self._numeric_sort_key(value)
        if flag == 0:
            try:
                return (flag, -parsed)
            except TypeError:
                pass
        return (flag, parsed)

    @staticmethod
    def _date_sort_key(value: str) -> float:
        """Convert common date/datetime strings to a sortable timestamp, placing missing values last."""

        if not value:
            return float("inf")

        dt = parse_datetime(value) or parse_date(value)

        if dt is None:
            from datetime import datetime

            for fmt in (
                "%m/%d/%Y %H:%M",
                "%m/%d/%Y %H:%M:%S",
                "%m/%d/%y %H:%M",
                "%m/%d/%Y",
                "%m/%d/%y",
            ):
                try:
                    dt = datetime.strptime(value, fmt)
                    break
                except ValueError:
                    continue

        if dt is None:
            return float("inf")
        if hasattr(dt, "timestamp"):
            return dt.timestamp()

        from datetime import datetime as dt_class

        try:
            dt = dt_class.combine(dt, dt_class.min.time())
            return dt.timestamp()
        except Exception:
            return float("inf")
