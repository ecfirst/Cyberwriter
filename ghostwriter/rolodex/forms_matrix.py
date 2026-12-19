"""Forms for managing vulnerability and web issue matrices."""

from django import forms

from ghostwriter.rolodex.matrix_text import normalize_matrix_text
from ghostwriter.rolodex.models import ScoringRule, VulnerabilityMatrixEntry, WebIssueMatrixEntry
from ghostwriter.rolodex.scoring import registry as option_registry
from ghostwriter.rolodex.scoring.rules import validate_rule


def _no_tinymce_textarea(rows=3):
    """Return a Textarea widget that opts out of the global TinyMCE hookup.

    Matrix fields are always consumed as plain strings, never as rich text,
    so a WYSIWYG editor would silently save HTML (e.g. "<p>...</p>") into
    them. The "no-auto-tinymce" class is the pattern already used elsewhere
    in the codebase (see rolodex/forms_workbook.py, commandcenter/models.py)
    to exclude a textarea from static/js/tinymce/config.js's selector.
    """

    return forms.Textarea(attrs={"class": "form-control no-auto-tinymce", "rows": rows})


class BaseMatrixEntryForm(forms.ModelForm):
    """Shared configuration for matrix entry forms."""

    def clean(self):
        cleaned_data = super().clean()
        # Normalize all string fields to plain text. This trims whitespace
        # (to avoid duplicate entries) and also strips/unwraps any HTML that
        # may still arrive from a WYSIWYG editor, so already-corrupted rows
        # self-heal the next time they're saved.
        for field_name, value in cleaned_data.items():
            if isinstance(value, str):
                cleaned_data[field_name] = normalize_matrix_text(value)
        return cleaned_data


class VulnerabilityMatrixEntryForm(BaseMatrixEntryForm):
    class Meta:
        model = VulnerabilityMatrixEntry
        fields = (
            "vulnerability",
            "action_required",
            "remediation_impact",
            "vulnerability_threat",
            "category",
            "short_action",
        )
        widgets = {
            "vulnerability": _no_tinymce_textarea(rows=2),
            "action_required": _no_tinymce_textarea(),
            "remediation_impact": _no_tinymce_textarea(),
            "vulnerability_threat": _no_tinymce_textarea(),
        }

    def clean_vulnerability_threat(self):
        # Normalize here (rather than relying solely on the shared clean())
        # since field-level clean_<field> methods run before Form.clean(),
        # and the <EC> check needs to see the plain-text value.
        value = normalize_matrix_text(self.cleaned_data.get("vulnerability_threat", ""))
        if value and "<EC>" not in value:
            raise forms.ValidationError("Vulnerability threat must include the '<EC>' placeholder.")
        return value


class WebIssueMatrixEntryForm(BaseMatrixEntryForm):
    class Meta:
        model = WebIssueMatrixEntry
        fields = (
            "title",
            "impact",
            "fix",
            "short_action",
        )
        widgets = {
            "title": _no_tinymce_textarea(rows=2),
            "impact": _no_tinymce_textarea(),
            "fix": _no_tinymce_textarea(),
        }


def rule_scored_definitions():
    """Return the options whose score comes from the rule table, in registry order."""

    return [definition for definition in option_registry.all_definitions() if definition.rule_scored]


class ScoringRuleForm(forms.ModelForm):
    """One rule of an option's score.

    The condition and the explanation are checked against the names the
    option provides before anything is saved. They are kept as typed: the
    plain-text clean-up the other matrices use would read ``a < 5 and b > 3``
    as a tag.
    """

    option_id = forms.ChoiceField(label="Option", help_text="The option this rule scores.")
    # The version of the option's rules the page was opened at. An edit is
    # saved only if that is still their version (views_matrices.py).
    expected_version = forms.IntegerField(required=False, widget=forms.HiddenInput)

    class Meta:
        model = ScoringRule
        fields = ("option_id", "metric", "position", "condition", "score", "explanation", "active")
        widgets = {
            "condition": _no_tinymce_textarea(rows=2),
            "explanation": _no_tinymce_textarea(rows=2),
        }

    field_order = ("option_id", "metric", "position", "condition", "score", "explanation", "active")

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["option_id"].choices = [
            (definition.option_id, f"{definition.option_id}  ({definition.label})")
            for definition in rule_scored_definitions()
        ]
        self.fields["score"].min_value = 1
        self.fields["score"].max_value = 6
        self.fields["score"].widget.attrs.update({"min": 1, "max": 6})
        self.fields["position"].min_value = 1
        if self.instance and self.instance.pk:
            # A rule stays with its option: moving it would change two options' rules at once.
            current = f"{self.instance.area}.{self.instance.option}"
            self.fields["expected_version"].initial = self.instance.version
            self.fields["option_id"].initial = current
            self.fields["option_id"].disabled = True
            if current not in dict(self.fields["option_id"].choices):
                self.fields["option_id"].choices = [(current, current)] + list(self.fields["option_id"].choices)

    def clean_metric(self):
        metric = str(self.cleaned_data.get("metric") or "").strip().lower()
        if not metric or not metric.replace("_", "").isalnum() or not metric[0].isalpha():
            raise forms.ValidationError("A metric is a short name of letters, numbers and underscores.")
        return metric

    def clean_score(self):
        score = self.cleaned_data.get("score")
        if score is None or not 1 <= int(score) <= 6:
            raise forms.ValidationError("A score is a whole number from 1 to 6.")
        return score

    def clean(self):
        cleaned = super().clean()
        option_id = cleaned.get("option_id") or ""
        definition = option_registry.definition_by_id(option_id)
        if definition is None or not definition.rule_scored:
            self.add_error("option_id", "Choose an option whose score comes from the rule table.")
            return cleaned
        cleaned["condition"] = str(cleaned.get("condition") or "").strip()
        cleaned["explanation"] = str(cleaned.get("explanation") or "").strip()
        for problem in validate_rule(
            definition.input_names, cleaned["condition"], cleaned["explanation"], definition.input_kinds
        ):
            self.add_error("explanation" if problem.startswith("The explanation") else "condition", problem)
        metric, position = cleaned.get("metric"), cleaned.get("position")
        if metric and position:
            taken = ScoringRule.objects.filter(
                area=definition.area, option=definition.option, metric=metric, position=position
            )
            if self.instance and self.instance.pk:
                taken = taken.exclude(pk=self.instance.pk)
            if taken.exists():
                self.add_error("position", "Another rule of this option and metric already has this position.")
        self.instance.area = definition.area
        self.instance.option = definition.option
        return cleaned


class MatrixUploadForm(forms.Form):
    """Form for CSV uploads."""

    csv_file = forms.FileField(
        label="CSV file",
        help_text="Upload a UTF-8 encoded CSV file containing the matrix entries.",
    )

    def clean_csv_file(self):
        csv_file = self.cleaned_data["csv_file"]
        if csv_file.size == 0:
            raise forms.ValidationError("The uploaded file is empty.")
        return csv_file
