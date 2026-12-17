import io

from typing import Any, Dict, List, Optional

from ghostwriter.modules.reportwriter.base.xlsx import ExportXlsxBase
from ghostwriter.modules.reportwriter.cap_rows import (
    DEFAULT_PRIORITY_RULES,
    PRIORITY_OVERRIDES,
    collect_cap_rows,
    stringify,
)
from ghostwriter.modules.reportwriter.report.base import ExportReportBase


class ExportReportXlsx(ExportXlsxBase, ExportReportBase):
    FILENAME_TEMPLATE = (
        "{{ now }} - {{ client.name }} Cybersecurity Assessment Report CAP {{ project.end_year }}"
    )
    HEADERS = [
        "Sev",
        "Issue",
        "System(s)/Resource",
        "Recommendation",
        "Status",
        "Owner",
        "Due Date",
        "Start Date",
        "End Date",
        "Validation Metric",
        "Review Date",
        "Notes",
    ]

    SHEET_CONFIGS = [
        {
            "name": "High Priority",
            "tab_color": "#FF0000",
            "header_fill": "#800000",
            "header_font": "#FFFFFF",
            "banded_fill": "#FF8080",
        },
        {
            "name": "Med Priority",
            "tab_color": "#FF6600",
            "header_fill": "#FF9900",
            "banded_fill": "#FFCC99",
        },
        {
            "name": "Lower Priority",
            "tab_color": "#008000",
            "header_fill": "#339966",
            "banded_fill": "#CCFFCC",
        },
    ]

    DEFAULT_PRIORITY_RULES = DEFAULT_PRIORITY_RULES
    PRIORITY_OVERRIDES = PRIORITY_OVERRIDES

    def run(self) -> io.BytesIO:
        cap_data = self._get_project_cap_data()
        rows_by_priority = self._collect_cap_entries(cap_data)

        workbook = self.workbook
        base_font = {"font_name": "Arial", "font_size": 12}

        for sheet_config in self.SHEET_CONFIGS:
            worksheet = workbook.add_worksheet(sheet_config["name"])
            worksheet.set_tab_color(sheet_config["tab_color"])

            header_format = workbook.add_format(
                {
                    **base_font,
                    "bold": True,
                    "bg_color": sheet_config["header_fill"],
                    "font_color": sheet_config.get("header_font", "#000000"),
                    "align": "center",
                    "valign": "vcenter",
                    "text_wrap": True,
                    "border": 1,
                }
            )
            default_row_format = workbook.add_format(
                {**base_font, "text_wrap": True, "valign": "top", "border": 1}
            )
            banded_row_format = workbook.add_format(
                {
                    **base_font,
                    "text_wrap": True,
                    "valign": "top",
                    "bg_color": sheet_config["banded_fill"],
                    "border": 1,
                }
            )

            for col_idx, title in enumerate(self.HEADERS):
                worksheet.write_string(0, col_idx, title, header_format)

            worksheet.set_column(0, 0, 8)
            worksheet.set_column(1, 1, 40)
            worksheet.set_column(2, 2, 30)
            worksheet.set_column(3, 3, 50)
            worksheet.set_column(4, len(self.HEADERS) - 1, 18)
            worksheet.freeze_panes(1, 0)

            data_rows = sorted(
                rows_by_priority.get(sheet_config["name"], []),
                key=self._row_sort_key,
                reverse=True,
            )
            for row_idx, row in enumerate(data_rows, start=1):
                row_format = banded_row_format if row_idx % 2 == 0 else default_row_format
                worksheet.write_string(row_idx, 0, row["Sev"], row_format)
                worksheet.write_string(row_idx, 1, row["Issue"], row_format)
                worksheet.write_string(row_idx, 2, row["System(s)/Resource"], row_format)
                worksheet.write_string(row_idx, 3, row["Recommendation"], row_format)
                for col_idx in range(4, len(self.HEADERS)):
                    worksheet.write_blank(row_idx, col_idx, None, row_format)

        return super().run()

    def _get_project_cap_data(self) -> Dict[str, Any]:
        project = self.data.get("project") if isinstance(self.data, dict) else {}
        if not isinstance(project, dict):
            return {}
        cap_data = project.get("cap")
        return cap_data if isinstance(cap_data, dict) else {}

    def _collect_cap_entries(self, cap_data: Dict[str, Any]) -> Dict[str, List[Dict[str, str]]]:
        rows = {config["name"]: [] for config in self.SHEET_CONFIGS}
        if not cap_data:
            return rows

        # The rows come from ``cap_rows.collect_cap_rows`` so the Express
        # findings summary reads the same issues with the same scores.
        for row in collect_cap_rows(cap_data):
            self._add_row(
                rows,
                row["section"],
                row["score"],
                row["system"],
                row["issue"],
                row["recommendation"],
            )

        return rows

    def _stringify(self, value: Any) -> str:
        return stringify(value)

    def _add_row(
        self,
        rows: Dict[str, List[Dict[str, str]]],
        section_name: str,
        score,
        system_value: str,
        issue_text: str,
        recommendation: str,
    ):
        numeric_score = self._coerce_score(score)
        priority = self._determine_priority(section_name, numeric_score)
        rows.setdefault(priority, []).append(
            {
                "Sev": self._format_severity(score),
                "Issue": issue_text,
                "System(s)/Resource": system_value,
                "Recommendation": recommendation,
                "_score": numeric_score,
            }
        )

    def _determine_priority(self, section_name: str, numeric_score: Optional[float]) -> str:
        if numeric_score is None:
            return "Lower Priority"
        rules = self.PRIORITY_OVERRIDES.get(section_name, self.DEFAULT_PRIORITY_RULES)
        if numeric_score >= rules["high"]:
            return "High Priority"
        if numeric_score >= rules["med"]:
            return "Med Priority"
        return "Lower Priority"

    def _row_sort_key(self, row: Dict[str, Any]) -> float:
        score = row.get("_score")
        if isinstance(score, (int, float)):
            return float(score)
        return float("-inf")

    def _coerce_score(self, score) -> Optional[float]:
        if isinstance(score, (int, float)):
            return float(score)
        if isinstance(score, str):
            text = score.strip()
            if not text:
                return None
            try:
                return float(text)
            except ValueError:
                return None
        return None

    def _format_severity(self, score) -> str:
        if score in (None, ""):
            return ""
        return str(score)
