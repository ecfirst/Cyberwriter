"""CW-12: scanner-derived workbook cells are literal text, whatever XlsxWriter would guess.

These tests open the generated XLSX files as ZIP archives and inspect the worksheet XML
and relationship parts directly, so they do not depend on how a spreadsheet reader
classifies a cell.
"""

# Standard Libraries
import io
import os
import re
import zipfile
from html import escape
from pathlib import Path
from unittest import mock

# Django Imports
from django.core.files.base import ContentFile
from django.test import SimpleTestCase

# 3rd Party Libraries
import xlsxwriter
from openpyxl import load_workbook
from xlsxwriter.workbook import Workbook
from xlsxwriter.worksheet import Worksheet

# Ghostwriter Libraries
from ghostwriter.rolodex import data_parsers
from ghostwriter.rolodex import scan_processing as store

# Harmless synthetic payloads: ordinary and brace-wrapped (array) formulas, the other
# formula-leading characters, and a URL that ``write()`` would turn into a hyperlink.
PAYLOADS = ("=1+2", "{=1+2}", "+cmd", "@SUM(1)", "-2+3", "http://example.test")

# First XlsxWriter release in which ``strings_to_formulas=False`` also covers
# ``{=...}`` strings (upstream issue #1212, see the project's Changes file).
FIRST_FIXED_XLSXWRITER = (3, 3, 1)

REPO_ROOT = Path(__file__).resolve().parents[3]


def _inspect(workbook_bytes):
    """Return what the XLSX archive itself says about formulas, links, and cell types."""
    archive = zipfile.ZipFile(io.BytesIO(workbook_bytes))
    formula_cells, hyperlink_parts, numeric_cells, sheets = [], [], 0, 0
    for name in archive.namelist():
        text = archive.read(name).decode("utf-8")
        if name.startswith("xl/worksheets/") and name.endswith(".xml"):
            sheets += 1
            if re.search(r"<f[\s>/]", text):
                formula_cells.append(name)
            if "<hyperlink" in text:
                hyperlink_parts.append(name)
            # A numeric cell has a value and no ``t=`` (type) attribute.
            numeric_cells += len(re.findall(r"<c r=\"[A-Z]+[0-9]+\"(?: s=\"[0-9]+\")?><v>", text))
        elif name.endswith(".rels") and "hyperlink" in text.lower():
            hyperlink_parts.append(name)
    strings = set()
    for sheet in load_workbook(io.BytesIO(workbook_bytes)).worksheets:
        for row in sheet.iter_rows():
            for cell in row:
                if isinstance(cell.value, str):
                    strings.add(cell.value)
    return {
        "formula_cells": formula_cells,
        "hyperlink_parts": hyperlink_parts,
        "numeric_cells": numeric_cells,
        "sheets": sheets,
        "strings": strings,
    }


def _read_and_remove(path):
    try:
        with open(path, "rb") as handle:
            return handle.read()
    finally:
        os.unlink(path)


def _nexpose_xml(payload):
    """A Nexpose export whose host name, title, and proof are all ``payload``."""
    text = escape(payload, quote=True)
    return (
        "<?xml version='1.0' encoding='UTF-8'?><NexposeReport version='1.0'><nodes>"
        "<node address='10.0.0.5' status='alive'>"
        f"<names><name>{text}</name></names>"
        "<tests><test id='synthetic-issue' status='vulnerable-exploited'>"
        f"<Paragraph><Paragraph>{text}</Paragraph></Paragraph></test></tests></node>"
        "</nodes><vulnerabilityDefinitions>"
        f"<vulnerability id='synthetic-issue' title=\"{text}\" severity='8'>"
        f"<description>{text}</description><solution>{text}</solution>"
        "</vulnerability></vulnerabilityDefinitions></NexposeReport>"
    ).encode("utf-8")


def _burp_xml(payload):
    """A Burp export whose issue name, host, path, and detail are all ``payload``."""
    text = escape(payload, quote=True)
    return (
        "<?xml version='1.0' encoding='UTF-8'?><issues><issue>"
        "<serialNumber>1</serialNumber><type>134217728</type>"
        f"<name>{text}</name><host ip='192.0.2.1'>{text}</host>"
        f"<path>{text}</path><location>{text}</location>"
        "<severity>High</severity><confidence>Firm</confidence>"
        f"<issueBackground>{text}</issueBackground><issueDetail>{text}</issueDetail>"
        f"<remediationBackground>{text}</remediationBackground>"
        "</issue></issues>"
    ).encode("utf-8")


def _firewall_findings(payload):
    return [
        {
            "Risk": "High",
            "Issue": payload,
            "Devices": payload,
            "Solution": payload,
            "Impact": payload,
            "Details": payload,
            "Reference": payload,
            "Accepted": "No",
            "Type": "Rule",
            "Score": "8.0",
        }
    ]


class WorkbookLiteralTextTests(SimpleTestCase):
    """Nexpose, Burp, and firewall workbooks, generated through the real builders."""

    def _nexpose_workbook(self, payload):
        _result, workbook = store.process_nexpose_upload(
            ContentFile(_nexpose_xml(payload), name="scan.xml"), vulnerability_matrix={}
        )
        return workbook

    def _burp_workbook(self, payload):
        _result, workbook = store.process_burp_upload(
            ContentFile(_burp_xml(payload), name="burp.xml"), web_issue_matrix={}
        )
        return workbook

    def _firewall_workbook(self, payload):
        metrics = data_parsers._build_firewall_metrics_payload(_firewall_findings(payload))
        return _read_and_remove(metrics.pop("_xlsx_temp_path"))

    def _builders(self):
        return (
            ("nexpose", self._nexpose_workbook),
            ("burp", self._burp_workbook),
            ("firewall", self._firewall_workbook),
        )

    def test_formula_and_url_text_is_stored_as_literal_strings(self):
        for name, build in self._builders():
            for payload in PAYLOADS:
                with self.subTest(workbook=name, payload=payload):
                    workbook = build(payload)
                    self.assertTrue(workbook, "no workbook was generated")
                    found = _inspect(workbook)
                    self.assertEqual(found["formula_cells"], [])
                    self.assertEqual(found["hyperlink_parts"], [])
                    # The text survives exactly, not neutralized or truncated.
                    self.assertTrue(
                        any(payload in value for value in found["strings"]),
                        f"{payload!r} not found in {sorted(found['strings'])[:8]}",
                    )

    def test_true_numbers_stay_numeric(self):
        for name, build in self._builders():
            with self.subTest(workbook=name):
                found = _inspect(build("{=1+2}"))
                self.assertGreater(found["numeric_cells"], 0)
                self.assertGreater(found["sheets"], 1)

    def test_buffered_executive_summary_cells_are_literal(self):
        """Executive Summary cells are buffered and flushed row-major; they are covered too."""
        hosts = [
            {"host": payload, "high": index, "med": 0, "low": 0}
            for index, payload in enumerate(PAYLOADS)
        ]
        nexpose = _read_and_remove(
            data_parsers._render_nexpose_metrics_workbook_to_tempfile(
                {"host_counts": hosts, "summary": {"total": len(hosts)}, "tab_index_entries": list(PAYLOADS)}
            )
        )
        firewall_metrics = data_parsers._build_firewall_metrics_payload(_firewall_findings("{=1+2}"))
        firewall = _read_and_remove(firewall_metrics.pop("_xlsx_temp_path"))
        for name, workbook in (("nexpose", nexpose), ("firewall", firewall)):
            with self.subTest(workbook=name):
                found = _inspect(workbook)
                self.assertEqual(found["formula_cells"], [])
                self.assertEqual(found["hyperlink_parts"], [])
                sheet = load_workbook(io.BytesIO(workbook))["Executive Summary"]
                cells = {cell.value: cell.data_type for row in sheet.iter_rows() for cell in row}
                self.assertEqual(cells.get("{=1+2}"), "s")
        sheet = load_workbook(io.BytesIO(nexpose))["Executive Summary"]
        first_column = [row[0].value for row in sheet.iter_rows(min_row=2, max_row=1 + len(PAYLOADS))]
        self.assertEqual(first_column, list(PAYLOADS))
        self.assertEqual(sheet["B3"].data_type, "n")  # the host's count stays a number

    def test_no_writer_relies_on_type_guessing(self):
        """Independent of the installed XlsxWriter: ``Worksheet.write`` is never used.

        ``write()`` is the only API that guesses a formula or a URL from a string. With
        it disabled entirely, every workbook must still be produced.
        """
        with mock.patch.object(Worksheet, "write", side_effect=AssertionError("write() used")):
            for name, build in self._builders():
                with self.subTest(workbook=name):
                    self.assertTrue(build("{=1+2}"))

    def test_generation_is_safe_even_if_the_workbook_options_were_lost(self):
        """Defense in depth runs both ways: the explicit writes do not need the options."""
        real_init = Workbook.__init__

        def permissive_init(self, filename=None, options=None):
            options = dict(options or {})
            options.pop("strings_to_formulas", None)
            options.pop("strings_to_urls", None)
            real_init(self, filename, options)

        with mock.patch.object(Workbook, "__init__", permissive_init):
            for name, build in self._builders():
                for payload in ("=1+2", "{=1+2}", "http://example.test"):
                    with self.subTest(workbook=name, payload=payload):
                        found = _inspect(build(payload))
                        self.assertEqual(found["formula_cells"], [])
                        self.assertEqual(found["hyperlink_parts"], [])


class WriteLiteralCellTests(SimpleTestCase):
    """The typed dispatch every scanner workbook writer goes through."""

    def _write(self, values, mode):
        buffer = io.BytesIO()
        workbook = Workbook(buffer, {mode: True})  # deliberately *without* the safe options
        worksheet = workbook.add_worksheet("cells")
        cell_format = workbook.add_format({"border": 1})
        for row, value in enumerate(values):
            data_parsers._write_literal_cell(worksheet, row, 0, value, cell_format)
        workbook.close()
        return buffer.getvalue()

    def test_types_are_chosen_from_the_python_type(self):
        values = ["=1+2", "{=1+2}", "http://example.test", 7, 2.5, True, None, "", float("nan")]
        for mode in ("in_memory", "constant_memory"):
            with self.subTest(mode=mode):
                workbook = self._write(values, mode)
                found = _inspect(workbook)
                self.assertEqual(found["formula_cells"], [])
                self.assertEqual(found["hyperlink_parts"], [])
                sheet = load_workbook(io.BytesIO(workbook))["cells"]
                cells = [sheet.cell(row=index + 1, column=1) for index in range(len(values))]
                self.assertEqual([cell.value for cell in cells[:3]], values[:3])
                self.assertEqual([cell.data_type for cell in cells[:3]], ["s", "s", "s"])
                self.assertEqual((cells[3].value, cells[3].data_type), (7, "n"))
                self.assertEqual((cells[4].value, cells[4].data_type), (2.5, "n"))
                self.assertEqual((cells[5].value, cells[5].data_type), (True, "b"))
                self.assertIsNone(cells[6].value)
                self.assertEqual(cells[8].value, "nan")

    def test_a_number_as_text_is_not_coerced(self):
        """Scanner text that happens to look numeric stays the text the scanner sent."""
        workbook = self._write(["0012", "1e5"], "in_memory")
        sheet = load_workbook(io.BytesIO(workbook))["cells"]
        self.assertEqual([sheet["A1"].value, sheet["A2"].value], ["0012", "1e5"])
        self.assertEqual([sheet["A1"].data_type, sheet["A2"].data_type], ["s", "s"])


class XlsxWriterDependencyTests(SimpleTestCase):
    def test_installed_release_contains_the_upstream_fix(self):
        installed = tuple(int(part) for part in xlsxwriter.__version__.split(".")[:3])
        self.assertGreaterEqual(installed, FIRST_FIXED_XLSXWRITER)

    def test_requirements_pin_a_fixed_release(self):
        requirements = (REPO_ROOT / "requirements" / "base.txt").read_text()
        match = re.search(r"^XlsxWriter==([0-9.]+)", requirements, flags=re.MULTILINE | re.IGNORECASE)
        self.assertIsNotNone(match, "XlsxWriter is not pinned in requirements/base.txt")
        pinned = tuple(int(part) for part in match.group(1).split(".")[:3])
        self.assertGreaterEqual(pinned, FIRST_FIXED_XLSXWRITER)

    def test_brace_wrapped_text_is_literal_with_the_safe_options(self):
        """The library behaviour the pin is for, checked against what is installed."""
        buffer = io.BytesIO()
        workbook = Workbook(
            buffer, {"in_memory": True, "strings_to_formulas": False, "strings_to_urls": False}
        )
        worksheet = workbook.add_worksheet()
        for row, payload in enumerate(PAYLOADS):
            worksheet.write(row, 0, payload)
        workbook.close()
        found = _inspect(buffer.getvalue())
        self.assertEqual(found["formula_cells"], [])
        self.assertEqual(found["hyperlink_parts"], [])
