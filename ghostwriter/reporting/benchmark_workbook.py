"""Build the client workbook of a cloud CIS benchmark assessment.

The layout follows the two workbooks the assessment team filled in by hand
("CIS M365 Benchmark Report" and "CIS Azure Benchmarks Report"): a summary
sheet with the logo, the title, a pie of the totals, a bar chart and the
summary table, then one tab per area with the checks as the script wrote
them. Two layouts: one benchmark with a row per area, or several benchmarks
with a row each and the areas listed below (Azure).

What differs from those workbooks, on purpose:

* the counts are written as numbers, not as formulas over the tabs;
* the columns that told an analyst which file to paste where are left out;
* a tab is written only for an area a result file was uploaded for;
* the pie is flat (the library has no three-dimensional pie);
* the summary has a completeness block the hand-filled workbooks had no need
  of: how many checks the files hold, how many have a final status, and four
  answers that are never folded into one: whether every check is decided,
  whether what the workbook covers is known, whether every long-details
  file is held, and whether the result files were read with certainty. Then
  what it does not cover or settle, and what the files' reader was unsure
  of, whether or not someone has since compared the file with the script's.
  The three counted statuses and both charts leave undecided checks out, so
  the block and the chart titles say so.

Every text cell is written as a string, with formulas and links switched
off: nothing a script copied from a tenant can turn into a formula.
"""

from __future__ import annotations

# Standard Libraries
import io
import math
from typing import Any, Dict, List, Mapping, Optional, Tuple

# Django Imports
from django.conf import settings
from django.contrib.staticfiles import finders
from django.utils import timezone

# 3rd Party Libraries
from xlsxwriter.workbook import Workbook

# Ghostwriter Libraries
from ghostwriter.rolodex import benchmark_catalog as catalog
from ghostwriter.rolodex import benchmark_results as results
from ghostwriter.rolodex.benchmark_results import clean_file_part, unique_name
from ghostwriter.rolodex.models_benchmarks import (
    STATUS_COMPLIANT,
    STATUS_MANUAL,
    STATUS_NA,
    STATUS_NOT_COMPLIANT,
    STATUS_UNKNOWN,
)

SUMMARY_SHEET = "ExecSummary"
LOGO_STATIC_PATH = "images/benchmark_report_logo.png"
HEADERS: Tuple[str, ...] = ("Item", "Status", "Details", "CIS Controls")
COLUMN_WIDTHS: Tuple[float, ...] = (60, 15, 90, 45)
# The legend of the summary, in the order of the pie.
SUMMARY_STATUSES: Tuple[Tuple[str, str], ...] = (
    (STATUS_COMPLIANT, "compliant"),
    (STATUS_NOT_COMPLIANT, "not_compliant"),
    (STATUS_NA, "na"),
)
BRAND_BLUE = "#195897"
TITLE_BLUE = "#1F70C1"
CHART_COLORS: Tuple[str, ...] = ("#00B050", "#FF0000", "#A5A5A5")
# Fill and font of a status cell, as the example workbooks colour them.
STATUS_COLORS: Dict[str, Tuple[str, str]] = {
    STATUS_COMPLIANT: ("#C6EFCE", "#006100"),
    STATUS_NOT_COMPLIANT: ("#FFC7CE", "#9C0006"),
    STATUS_NA: ("#EDEDED", "#595959"),
    STATUS_UNKNOWN: ("#FFEB9C", "#9C5700"),
    STATUS_MANUAL: ("#FFEB9C", "#9C5700"),
}
# xlsxwriter adds this much to a width it is given, as Excel does to one
# typed in its dialog. The widths below are the ones the example files store.
WIDTH_PADDING = 0.7109375
# The logo is placed and sized as in the example workbooks: half its
# size, inside the first of the two title rows.
LOGO_SCALE = 0.5
LOGO_OFFSET = (43, 35)
TITLE_ROW_HEIGHTS = (130, 30)
# Excel holds 32,767 characters in a cell.
MAX_CELL_CHARS = 32000
CELL_CUT_MARKER = "\n[The text is longer than a cell holds and is cut here.]"
FOOTER = '&C&"-,Bold"&16© All Rights Reserved | Confidential | ecfirst | {year} | www.ecfirst.com'
_NOT_XML = (0xFFFE, 0xFFFF)
# How many characters of the summary's notes fit on a line across the table's columns.
NOTE_LINE_CHARS = 68
NOTE_LINE_HEIGHT = 15

__all__ = [
    "build_benchmark_workbook",
    "build_run_bundle",
    "clean_file_part",
    "unique_name",
    "workbook_file_name",
    "workbook_stem",
]


def client_name(project: Any) -> str:
    return getattr(getattr(project, "client", None), "name", None) or "Client"


def workbook_stem(project: Any, definition: Any, run: str, several: bool = False) -> str:
    """The workbook's file name without its extension.

    The name the report's appendix gives the benchmark. The run is added
    only where the platform has more than one, so that each has its own file.

    Every part is made safe for a file name here, the client's name
    included: it is typed by a person and can hold a slash, which in an
    archive would put the workbook in a folder of its own, away from the
    files its cells say are delivered with it.
    """

    client = clean_file_part(client_name(project), results.CLIENT_NAME_BYTES) or "Client"
    stem = f"{client} {clean_file_part(definition.export_label, 80)}"
    suffix = clean_file_part(run, results.RUN_NAME_BYTES) if several else ""
    return results.safe_member_name(f"{stem} - {suffix}" if suffix else stem)


def workbook_file_name(project: Any, definition: Any, run: str, several: bool = False) -> str:
    return f"{workbook_stem(project, definition, run, several)}.xlsx"


def report_date(project: Any):
    """The date on the workbook: the day the assessment ended, or today."""

    return getattr(project, "end_date", None) or timezone.localdate()


def _logo_path() -> Optional[str]:
    found = finders.find(LOGO_STATIC_PATH)
    if found:
        return found
    fallback = settings.APPS_DIR / "static" / LOGO_STATIC_PATH
    return str(fallback) if fallback.exists() else None


def _cell_text(value: Any) -> str:
    text = str(value if value is not None else "").replace("\r\n", "\n").replace("\r", "\n")
    # Control characters, lone surrogates and the two non-characters cannot be stored in a workbook.
    text = "".join(
        char
        for char in text
        if char in "\n\t" or (ord(char) >= 32 and not 0xD800 <= ord(char) <= 0xDFFF and ord(char) not in _NOT_XML)
    )
    if len(text) > MAX_CELL_CHARS:
        text = text[:MAX_CELL_CHARS] + CELL_CUT_MARKER
    return text


class _Formats:
    def __init__(self, workbook: Workbook):
        base = {"font_name": "Calibri", "font_size": 11}
        self.title = workbook.add_format(
            dict(base, font_size=22, font_color=TITLE_BLUE, align="center", valign="vcenter", text_wrap=True)
        )
        self.blank = workbook.add_format(dict(base))
        self.table_header = workbook.add_format(
            dict(base, font_size=12, font_color="#FFFFFF", bg_color=BRAND_BLUE, border=1)
        )
        self.table_text = workbook.add_format(dict(base, border=1))
        self.table_number = workbook.add_format(dict(base, border=1, num_format="0"))
        self.total_text = workbook.add_format(dict(base, border=1, bold=True))
        self.total_number = workbook.add_format(dict(base, border=1, bold=True, num_format="0"))
        self.label = workbook.add_format(dict(base, bold=True))
        self.value = workbook.add_format(dict(base, align="left", border=1))
        self.header = workbook.add_format(dict(base, bold=True, font_color="#FFFFFF", bg_color=BRAND_BLUE))
        self.cell = workbook.add_format(dict(base, text_wrap=True, valign="top"))
        self.note = workbook.add_format(dict(base, text_wrap=True, valign="top", border=1))
        self.warning = workbook.add_format(
            dict(base, text_wrap=True, valign="top", border=1, bold=True, bg_color="#FFEB9C", font_color="#9C5700")
        )
        self.status = {
            status: workbook.add_format(dict(base, bg_color=fill, font_color=font))
            for status, (fill, font) in STATUS_COLORS.items()
        }


def _write_area_sheet(workbook: Workbook, formats: _Formats, tab: str, rows: List[Mapping[str, Any]]) -> None:
    sheet = workbook.add_worksheet(tab)
    for column, (header, width) in enumerate(zip(HEADERS, COLUMN_WIDTHS)):
        sheet.set_column(column, column, width - WIDTH_PADDING, formats.cell)
        sheet.write_string(0, column, header, formats.header)
    sheet.freeze_panes(1, 0)
    for index, row in enumerate(rows, start=1):
        sheet.write_string(index, 0, _cell_text(row.get("item")), formats.cell)
        sheet.write_string(index, 1, _cell_text(row.get("status")), formats.cell)
        sheet.write_string(index, 2, _cell_text(row.get("details")), formats.cell)
        sheet.write_string(index, 3, _cell_text(row.get("cis_controls")), formats.cell)
    last = max(len(rows), 999)
    for status, fmt in formats.status.items():
        sheet.conditional_format(
            1, 1, last, 1, {"type": "cell", "criteria": "equal to", "value": f'"{status}"', "format": fmt}
        )


def _set_widths(sheet: Any, widths: Mapping[int, float]) -> None:
    for column, width in widths.items():
        sheet.set_column(column, column, max(width - WIDTH_PADDING, 0))


def _write_counts(sheet: Any, row: int, column: int, counts: Mapping[str, Any], fmt: Any) -> None:
    for offset, (_status, key) in enumerate(SUMMARY_STATUSES):
        sheet.write_number(row, column + offset, int(counts.get(key) or 0), fmt)


def _summary_areas_layout(sheet: Any, formats: _Formats, model: Mapping[str, Any]) -> Dict[str, Any]:
    """One benchmark: a row per area, then the total. Returns where the chart finds its figures."""

    block = model["benchmarks"][0]
    _set_widths(sheet, {8: 19, 9: 17, 10: 22, 11: 16, 12: 3})
    sheet.write_string(2, 8, "Area", formats.table_header)
    for offset, (status, _key) in enumerate(SUMMARY_STATUSES):
        sheet.write_string(2, 9 + offset, status, formats.table_header)
    row = 3
    for entry in block["areas"]:
        sheet.write_string(row, 8, entry["area"].label, formats.table_text)
        _write_counts(sheet, row, 9, entry["counts"], formats.table_number)
        row += 1
    last = row - 1
    sheet.write_string(row, 8, "Total", formats.total_text)
    _write_counts(sheet, row, 9, model["counts"], formats.total_number)
    run_row = row + 2
    sheet.write_string(run_row, 8, model["platform"].run_label, formats.label)
    sheet.merge_range(run_row, 9, run_row, 11, _cell_text(model["run"]), formats.value)
    return {
        "first": 3,
        "last": last,
        "category": 8,
        "values": 9,
        "title": "Compliance by Area",
        "end": run_row,
        "last_column": 11,
    }


def _summary_benchmarks_layout(sheet: Any, formats: _Formats, model: Mapping[str, Any]) -> Dict[str, Any]:
    """Several benchmarks: a row each with its version, the total, then every area below."""

    _set_widths(sheet, {8: 19, 9: 20, 10: 13, 11: 15, 12: 9})
    sheet.write_string(2, 8, "Benchmark", formats.table_header)
    sheet.write_string(2, 9, "Version", formats.table_header)
    for offset, (status, _key) in enumerate(SUMMARY_STATUSES):
        sheet.write_string(2, 10 + offset, status, formats.table_header)
    row = 3
    for block in model["benchmarks"]:
        sheet.write_string(row, 8, block["benchmark"].short, formats.table_text)
        sheet.write_string(row, 9, block["benchmark"].version, formats.table_text)
        _write_counts(sheet, row, 10, block["counts"], formats.table_number)
        row += 1
    last = row - 1
    sheet.write_string(row, 8, "Total", formats.total_text)
    sheet.write_string(row, 9, "", formats.total_text)
    _write_counts(sheet, row, 10, model["counts"], formats.total_number)
    run_row = row + 2
    sheet.write_string(run_row, 8, model["platform"].run_label, formats.label)
    sheet.merge_range(run_row, 9, run_row, 12, _cell_text(model["run"]), formats.value)
    row = run_row + 2
    sheet.write_string(row, 8, "Benchmark", formats.table_header)
    sheet.write_string(row, 9, "Area", formats.table_header)
    for offset, (status, _key) in enumerate(SUMMARY_STATUSES):
        sheet.write_string(row, 10 + offset, status, formats.table_header)
    row += 1
    for block in model["benchmarks"]:
        for entry in block["areas"]:
            sheet.write_string(row, 8, block["benchmark"].short, formats.table_text)
            sheet.write_string(row, 9, entry["area"].label, formats.table_text)
            _write_counts(sheet, row, 10, entry["counts"], formats.table_number)
            row += 1
    return {
        "first": 3,
        "last": last,
        "category": 8,
        "values": 10,
        "title": "Compliance by Benchmark",
        "end": row - 1,
        "last_column": 12,
    }


def _write_completeness(sheet: Any, formats: _Formats, model: Mapping[str, Any], row: int, last_column: int) -> int:
    """Write what the counts above cover and what they leave out. Returns the last row used.

    The three statuses of the table and the charts count decided checks
    only. This block gives the whole: every check of the result files, how
    many have a final status, how many are still Unknown or Manual, and
    what the workbook does not hold. Figures are numbers, never formulas.
    """

    counts = model.get("counts") or {}
    total = int(model.get("total") or 0)
    sheet.merge_range(row, 8, row, last_column, "Completeness", formats.table_header)
    figures = (
        ("Checks in the result files", total),
        ("Checks with a final status", int(model.get("decided") or 0)),
        ("Unknown, no final status", int(counts.get("unknown") or 0)),
        ("Manual, no final status", int(counts.get("manual") or 0)),
    )
    for label, value in figures:
        row += 1
        sheet.merge_range(row, 8, row, last_column - 1, label, formats.table_text)
        sheet.write_number(row, last_column, value, formats.table_number)

    def line(text: str, fmt: Any) -> None:
        nonlocal row
        row += 1
        text = _cell_text(text)
        sheet.merge_range(row, 8, row, last_column, text, fmt)
        sheet.set_row(row, NOTE_LINE_HEIGHT * max(1, math.ceil(len(text) / NOTE_LINE_CHARS)))

    # Four answers, each on its own line: a workbook can have every check
    # decided and still not say what it covers, or rest on a file that was
    # not read with certainty.
    states = model.get("states") or {}
    for key in results.STATE_KEYS:
        state = states.get(key)
        if state:
            line(f"{state['label']}: {state['text']}", formats.note if state.get("ok") else formats.warning)
    final = bool(model.get("complete"))
    line(
        "Status: FINAL" if final else "Status: DRAFT. Not for delivery as final results until the lines below "
        "are settled.",
        formats.note if final else formats.warning,
    )
    for text in model.get("coverage") or []:
        line(text, formats.warning)
    for text in model.get("remarks") or []:
        line(text, formats.note)
    return row


def _write_summary(workbook: Workbook, formats: _Formats, project: Any, model: Mapping[str, Any]) -> None:
    sheet = workbook.add_worksheet(SUMMARY_SHEET)
    platform: catalog.BenchmarkPlatform = model["platform"]
    date = report_date(project)
    _set_widths(sheet, {0: 10.14, 1: 12.29, 2: 3.86, 6: 10.57})
    sheet.set_row(0, TITLE_ROW_HEIGHTS[0])
    sheet.set_row(1, TITLE_ROW_HEIGHTS[1])
    sheet.merge_range(0, 0, 1, 6, "", formats.blank)
    logo = _logo_path()
    if logo:
        sheet.insert_image(
            0,
            0,
            logo,
            {
                "x_offset": LOGO_OFFSET[0],
                "y_offset": LOGO_OFFSET[1],
                "x_scale": LOGO_SCALE,
                "y_scale": LOGO_SCALE,
                "object_position": 2,
            },
        )
    title = "\n".join([client_name(project), *platform.title_lines, f"{date:%B} {date.day}, {date.year}"])
    sheet.merge_range(0, 7, 1, 12, _cell_text(title), formats.title)

    # The pie's figures. They sit behind the chart, as in the example workbooks.
    for column, (status, key) in enumerate(SUMMARY_STATUSES):
        sheet.write_string(2, column, status, formats.blank)
        sheet.write_number(3, column, int(model["counts"].get(key) or 0), formats.blank)

    if platform.layout == catalog.LAYOUT_BENCHMARKS:
        table = _summary_benchmarks_layout(sheet, formats, model)
    else:
        table = _summary_areas_layout(sheet, formats, model)

    table["end"] = _write_completeness(sheet, formats, model, table["end"] + 2, table["last_column"])
    # Both charts count decided checks only. With any undecided, their titles say what they are a share of.
    undecided = int(model.get("unresolved") or 0)
    decided_of = f" ({int(model.get('decided') or 0)} of {int(model.get('total') or 0)} checks decided)"

    pie = workbook.add_chart({"type": "pie"})
    pie.add_series(
        {
            "name": "Compliance Status",
            "categories": [SUMMARY_SHEET, 2, 0, 2, len(SUMMARY_STATUSES) - 1],
            "values": [SUMMARY_SHEET, 3, 0, 3, len(SUMMARY_STATUSES) - 1],
            "points": [{"fill": {"color": color}} for color in CHART_COLORS],
            "data_labels": {"value": True},
        }
    )
    pie.set_title({"name": "Compliance Status" + (decided_of if undecided else "")})
    pie.set_legend({"position": "bottom"})
    pie.set_size({"width": 470, "height": 285})
    sheet.insert_chart(2, 0, pie, {"x_offset": 1, "y_offset": 1, "object_position": 2})

    bars = workbook.add_chart({"type": "bar", "subtype": "percent_stacked"})
    for offset, (status, _key) in enumerate(SUMMARY_STATUSES):
        column = table["values"] + offset
        bars.add_series(
            {
                "name": [SUMMARY_SHEET, 2, column],
                "categories": [SUMMARY_SHEET, table["first"], table["category"], table["last"], table["category"]],
                "values": [SUMMARY_SHEET, table["first"], column, table["last"], column],
                "fill": {"color": CHART_COLORS[offset]},
                "border": {"color": "#FFFFFF"},
                "gap": 150,
            }
        )
    bars.set_title({"name": table["title"] + (" (decided checks only)" if undecided else "")})
    bars.set_legend({"position": "bottom"})
    # On a bar chart the categories run up the side: listed from the top, as the table is.
    bars.set_x_axis({"reverse": True})
    bars.set_y_axis({"num_format": "0%", "major_gridlines": {"visible": False}})
    bars.set_size({"width": 470, "height": 380})
    sheet.insert_chart(17, 0, bars, {"x_offset": 1, "y_offset": 0, "object_position": 2})

    last_row = max(36, table["end"])
    sheet.print_area(0, 0, last_row, table["last_column"])
    sheet.set_portrait()
    sheet.set_print_scale(61)
    sheet.set_footer(FOOTER.format(year=date.year))


def build_benchmark_workbook(project: Any, model: Mapping[str, Any]) -> bytes:
    """Return the workbook of one run, from its report model (``benchmark_results.report_model``)."""

    output = io.BytesIO()
    workbook = Workbook(
        output,
        {
            "in_memory": True,
            "strings_to_formulas": False,
            "strings_to_urls": False,
            "strings_to_numbers": False,
        },
    )
    formats = _Formats(workbook)
    _write_summary(workbook, formats, project, model)
    for block in model["benchmarks"]:
        for entry in block["areas"]:
            _write_area_sheet(workbook, formats, entry["area"].tab, entry["rows"])
    workbook.close()
    return output.getvalue()


def build_run_bundle(
    project: Any,
    definition: Any,
    platform_key: str,
    run: str,
    *,
    several: bool,
    taken: Optional[set] = None,
) -> Optional[Tuple[str, bytes, List[Tuple[str, bytes]], Dict[str, Any]]]:
    """Build one run's workbook and the files delivered beside it.

    Returns the workbook's name, its bytes, the companion files (name and
    bytes) and the model it was written from, or ``None`` when the run holds
    nothing. The names are settled first, against ``taken`` (the names the
    bundle already holds, added to): the workbook's own, then each companion
    file's, and only then is a cell written, so what a cell quotes is the
    name of the file that sits beside the workbook.
    """

    taken = taken if taken is not None else set()
    names = set(taken)
    file_name = unique_name(f"{workbook_stem(project, definition, run, several)}.xlsx", names)
    model = results.report_model(project, platform_key, run, stem=file_name[: -len(".xlsx")], taken=names)
    if model is None or not model["benchmarks"]:
        return None
    content = build_benchmark_workbook(project, model)
    companions = results.companion_files(model)
    for name in [file_name, *(name for name, _data in companions)]:
        if not results.is_safe_member_name(name):
            # Every name was made safe where it was settled. One that is not
            # is a fault here, and the bundle is not written with it.
            raise ValueError("A file of the benchmark bundle has a name an archive cannot safely hold.")
    taken.update(names)
    return file_name, content, companions, model
