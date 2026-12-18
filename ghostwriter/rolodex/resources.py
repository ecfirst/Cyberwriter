"""Import/export resources for the Rolodex application."""

from import_export import resources

from ghostwriter.rolodex.matrix_text import (
    neutralize_csv_cell,
    normalize_matrix_text,
    strip_csv_neutralization,
)
from ghostwriter.rolodex.models import ScoringRule, VulnerabilityMatrixEntry, WebIssueMatrixEntry


class SpreadsheetSafeTextMixin:
    """Keep matrix text spreadsheet-safe on export and restore it on import.

    Exported text that a spreadsheet would run as a formula gets a leading
    apostrophe (see ``neutralize_csv_cell``). The same apostrophe is removed on
    import, so both a matrix export and a "Download Missing" CSV round-trip.
    """

    def export_field(self, field, instance, **kwargs):
        return neutralize_csv_cell(super().export_field(field, instance, **kwargs))

    def before_import_row(self, row, **kwargs):
        for key in list(row.keys()):
            row[key] = strip_csv_neutralization(row[key])
        super().before_import_row(row, **kwargs)


class VulnerabilityMatrixEntryResource(SpreadsheetSafeTextMixin, resources.ModelResource):
    """Import/export configuration for :model:`rolodex.VulnerabilityMatrixEntry`."""

    class Meta:
        model = VulnerabilityMatrixEntry
        skip_unchanged = False
        fields = (
            "id",
            "vulnerability",
            "action_required",
            "remediation_impact",
            "vulnerability_threat",
            "category",
            "short_action",
        )
        export_order = fields

    def before_import_row(self, row, **kwargs):
        super().before_import_row(row, **kwargs)
        # Defensive normalization: a CSV exported from a database with
        # already-corrupted (HTML-wrapped) matrix entries should not
        # round-trip that HTML straight back in on re-import.
        for field_name in ("vulnerability", "action_required", "remediation_impact", "vulnerability_threat"):
            if field_name in row:
                row[field_name] = normalize_matrix_text(row[field_name])


class WebIssueMatrixEntryResource(SpreadsheetSafeTextMixin, resources.ModelResource):
    """Import/export configuration for :model:`rolodex.WebIssueMatrixEntry`."""

    class Meta:
        model = WebIssueMatrixEntry
        skip_unchanged = False
        fields = (
            "id",
            "title",
            "impact",
            "fix",
            "short_action",
        )
        export_order = fields

    def before_import_row(self, row, **kwargs):
        super().before_import_row(row, **kwargs)
        for field_name in ("title", "impact", "fix"):
            if field_name in row:
                row[field_name] = normalize_matrix_text(row[field_name])


class ScoringRuleResource(SpreadsheetSafeTextMixin, resources.ModelResource):
    """Export configuration for :model:`rolodex.ScoringRule`.

    Used for the download only. An upload replaces the rules of each option
    the file names, all or nothing, and is read by the view
    (``ScoringRuleImportView``), which checks every condition first.
    """

    class Meta:
        model = ScoringRule
        fields = ("area", "option", "metric", "position", "condition", "score", "explanation", "active")
        export_order = fields
