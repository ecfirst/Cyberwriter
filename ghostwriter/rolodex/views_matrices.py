"""Views for managing the vulnerability and web issue matrices."""

from __future__ import annotations

# Standard Libraries
import logging
from typing import Sequence, Tuple

# Django Imports
from django.contrib import messages
from django.contrib.messages.views import SuccessMessageMixin
from django.core.exceptions import ImproperlyConfigured
from django.db import IntegrityError, transaction
from django.db.models import Q
from django.http import HttpResponse
from django.shortcuts import redirect
from django.urls import reverse
from django.views import View
from django.views.generic import CreateView, ListView, UpdateView

# 3rd Party Libraries
from tablib import Dataset

# Ghostwriter Libraries
from ghostwriter.api.utils import RoleBasedAccessControlMixin, verify_user_is_privileged
from ghostwriter.modules.shared import add_content_disposition_header
from ghostwriter.rolodex.forms_matrix import (
    MatrixUploadForm,
    ScoringRuleForm,
    VulnerabilityMatrixEntryForm,
    WebIssueMatrixEntryForm,
    rule_scored_definitions,
)
from ghostwriter.rolodex.matrix_text import neutralize_csv_cell, strip_csv_neutralization
from ghostwriter.rolodex.models import ScoringRule, VulnerabilityMatrixEntry, WebIssueMatrixEntry
from ghostwriter.rolodex.resources import (
    ScoringRuleResource,
    VulnerabilityMatrixEntryResource,
    WebIssueMatrixEntryResource,
)
from ghostwriter.rolodex.scoring import registry as option_registry
from ghostwriter.rolodex.scoring.rules import (
    load_scoring_modes,
    load_scoring_rules,
    lock_option_rules,
    option_mode,
    option_version,
    DEFAULT_RULES_VERSION,
    KIND_WORDS,
    record_rules_change,
    rules_out_of_step,
    validate_rule,
)

logger = logging.getLogger(__name__)


class MatrixPermissionRequiredMixin(RoleBasedAccessControlMixin):
    """Ensure that only privileged users can manage the matrices."""

    def test_func(self):
        return verify_user_is_privileged(self.request.user)

    def handle_no_permission(self):
        messages.error(self.request, "You do not have permission to access that.")
        return redirect("home:dashboard")


class MatrixContextMixin(MatrixPermissionRequiredMixin):
    """Common helpers shared by all matrix management views."""

    matrix_slug: str = ""
    matrix_title: str = ""
    table_columns: Sequence[Tuple[str, str]] = ()
    list_url_name: str = ""
    create_url_name: str | None = None
    export_url_name: str | None = None
    import_url_name: str | None = None
    edit_url_name: str | None = None
    resource_class = None

    def get_success_url(self):
        if not self.list_url_name:
            raise ImproperlyConfigured("The list_url_name attribute must be set.")
        return reverse(self.list_url_name)

    def get_matrix_context(self):
        context = {
            "matrix_slug": self.matrix_slug,
            "matrix_title": self.matrix_title,
            "table_columns": self.table_columns,
            "list_url": reverse(self.list_url_name) if self.list_url_name else None,
            "create_url": reverse(self.create_url_name) if self.create_url_name else None,
            "export_url": reverse(self.export_url_name) if self.export_url_name else None,
            "import_url": reverse(self.import_url_name) if self.import_url_name else None,
            "edit_url_name": self.edit_url_name,
        }
        resource_fields = self.get_resource_fields()
        context["csv_field_names"] = [field for field in resource_fields if field != "id"]
        return context

    def get_resource_fields(self):
        meta = getattr(self.resource_class, "Meta", None)
        if meta and getattr(meta, "fields", None):
            return meta.fields
        return []

    def get_resource(self):
        if self.resource_class is None:
            raise ImproperlyConfigured("The resource_class attribute must be set.")
        return self.resource_class()


class BaseMatrixListView(MatrixContextMixin, ListView):
    template_name = "rolodex/matrix_list.html"
    context_object_name = "entries"
    paginate_by = 100
    search_fields: Sequence[str] = ()

    def get_search_query(self) -> str:
        return (self.request.GET.get("q") or "").strip()

    def get_queryset(self):
        queryset = super().get_queryset()
        search_query = self.get_search_query()
        if search_query and self.search_fields:
            terms = [term for term in search_query.split(" ") if term]
            for term in terms:
                term_filters = Q()
                for field in self.search_fields:
                    term_filters |= Q(**{f"{field}__icontains": term})
                queryset = queryset.filter(term_filters)
        return queryset

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context.update(self.get_matrix_context())
        context["upload_form"] = MatrixUploadForm()
        context["search_query"] = self.get_search_query()
        return context


class BaseMatrixEntryFormView(MatrixContextMixin, SuccessMessageMixin):
    template_name = "rolodex/matrix_form.html"
    success_message: str = ""
    form_heading: str = ""

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context.update(self.get_matrix_context())
        context["form_heading"] = self.form_heading
        return context


class MatrixImportView(MatrixContextMixin, View):
    form_class = MatrixUploadForm

    def validate_dataset(self, dataset: Dataset, resource):
        """Validate and optionally modify the dataset prior to import."""

        return dataset

    def run_import(self, dataset: Dataset, resource) -> None:
        """Store the validated dataset. A dry run first, so a bad row stops the whole file."""

        resource.import_data(dataset, dry_run=True, raise_errors=True)
        resource.import_data(dataset, dry_run=False, raise_errors=True)

    def post(self, request, *args, **kwargs):
        form = self.form_class(request.POST, request.FILES)
        if not form.is_valid():
            for error in form.errors.get("csv_file", []):
                messages.error(self.request, error)
            return redirect(self.get_success_url())

        uploaded_file = form.cleaned_data["csv_file"]
        uploaded_file.seek(0)
        file_bytes = uploaded_file.read()
        if not file_bytes:
            messages.error(self.request, "The uploaded file was empty.")
            return redirect(self.get_success_url())

        csv_text = None
        for encoding in ("utf-8-sig", "utf-8"):
            try:
                csv_text = file_bytes.decode(encoding)
                break
            except UnicodeDecodeError:
                continue
        if csv_text is None:
            messages.error(self.request, "Unable to decode the uploaded CSV file. Please use UTF-8 encoding.")
            return redirect(self.get_success_url())

        dataset = Dataset()
        try:
            dataset.load(csv_text, format="csv")
        except Exception as exc:  # pragma: no cover - exercised in integration
            logger.exception("Failed to parse matrix CSV upload")
            messages.error(self.request, f"Unable to read the CSV file: {exc}")
            return redirect(self.get_success_url())

        resource = self.get_resource()
        try:
            dataset = self.validate_dataset(dataset, resource)
        except ValueError as exc:
            messages.error(self.request, str(exc))
            return redirect(self.get_success_url())
        try:
            self.run_import(dataset, resource)
        except Exception as exc:  # pragma: no cover - exercised in integration
            logger.exception("Matrix import failed")
            messages.error(self.request, f"Could not import the CSV file: {exc}")
            return redirect(self.get_success_url())

        messages.success(self.request, f"Successfully imported {dataset.height} entries.")
        return redirect(self.get_success_url())


class MatrixExportView(MatrixContextMixin, View):
    def get(self, request, *args, **kwargs):
        resource = self.get_resource()
        dataset = resource.export()
        response = HttpResponse(dataset.csv, content_type="text/csv; charset=utf-8")
        filename = f"{self.matrix_slug}-matrix.csv"
        add_content_disposition_header(response, filename=filename)
        return response


class VulnerabilityMatrixListView(BaseMatrixListView):
    model = VulnerabilityMatrixEntry
    matrix_slug = "vulnerability"
    matrix_title = "Vulnerability matrix"
    table_columns = (
        ("vulnerability", "Vulnerability"),
        ("category", "Category"),
        ("vulnerability_threat", "Vulnerability Threat"),
        ("action_required", "Action Required"),
        ("remediation_impact", "Remediation Impact"),
    )
    list_url_name = "rolodex:vulnerability_matrix"
    create_url_name = "rolodex:vulnerability_matrix_add"
    export_url_name = "rolodex:vulnerability_matrix_export"
    import_url_name = "rolodex:vulnerability_matrix_import"
    resource_class = VulnerabilityMatrixEntryResource
    edit_url_name = "rolodex:vulnerability_matrix_edit"
    ordering = ["vulnerability"]
    search_fields = (
        "vulnerability",
        "category",
        "vulnerability_threat",
        "action_required",
        "remediation_impact",
    )


class VulnerabilityMatrixCreateView(BaseMatrixEntryFormView, CreateView):
    model = VulnerabilityMatrixEntry
    form_class = VulnerabilityMatrixEntryForm
    matrix_slug = "vulnerability"
    matrix_title = "Vulnerability matrix"
    form_heading = "Add vulnerability matrix entry"
    success_message = "Vulnerability matrix entry added."
    list_url_name = "rolodex:vulnerability_matrix"
    create_url_name = "rolodex:vulnerability_matrix_add"
    export_url_name = "rolodex:vulnerability_matrix_export"
    import_url_name = "rolodex:vulnerability_matrix_import"
    resource_class = VulnerabilityMatrixEntryResource


class VulnerabilityMatrixUpdateView(BaseMatrixEntryFormView, UpdateView):
    model = VulnerabilityMatrixEntry
    form_class = VulnerabilityMatrixEntryForm
    matrix_slug = "vulnerability"
    matrix_title = "Vulnerability matrix"
    form_heading = "Edit vulnerability matrix entry"
    success_message = "Vulnerability matrix entry updated."
    list_url_name = "rolodex:vulnerability_matrix"
    create_url_name = "rolodex:vulnerability_matrix_add"
    export_url_name = "rolodex:vulnerability_matrix_export"
    import_url_name = "rolodex:vulnerability_matrix_import"
    resource_class = VulnerabilityMatrixEntryResource


class VulnerabilityMatrixImportView(MatrixImportView):
    matrix_slug = "vulnerability"
    matrix_title = "Vulnerability matrix"
    list_url_name = "rolodex:vulnerability_matrix"
    resource_class = VulnerabilityMatrixEntryResource

    def validate_dataset(self, dataset: Dataset, resource):
        """Ensure uploaded CSV rows meet vulnerability matrix requirements."""

        required_fields = [
            "vulnerability",
            "action_required",
            "remediation_impact",
            "vulnerability_threat",
            "category",
        ]
        headers = dataset.headers or []
        missing_headers = [field for field in required_fields if field not in headers]
        if missing_headers:
            missing_list = ", ".join(missing_headers)
            raise ValueError(f"Missing required columns: {missing_list}.")

        allowed_categories = {"OOD", "ISC", "IWC"}
        # ``short_action`` is optional: a file exported before the column
        # existed still imports, and leaves the stored value alone.
        optional_fields = [field for field in ("short_action",) if field in headers]
        cleaned_dataset = Dataset(headers=required_fields + optional_fields)

        for row_index, row in enumerate(dataset.dict, start=2):
            values = {}
            for field in required_fields:
                value = row.get(field, "")
                value_str = str(value).strip() if value is not None else ""
                if not value_str:
                    raise ValueError(
                        f"Row {row_index}: '{field}' is required and cannot be empty."
                    )
                if "UPDATE ME" in value_str.upper():
                    raise ValueError(
                        f"Row {row_index}: '{field}' cannot contain placeholder text."
                    )
                values[field] = value_str

            for extra_field, raw_value in row.items():
                extra_value_str = str(raw_value).strip() if raw_value is not None else ""
                if "UPDATE ME" in extra_value_str.upper():
                    raise ValueError(
                        f"Row {row_index}: '{extra_field}' cannot contain placeholder text."
                    )

            category_value = values["category"].upper()
            if category_value not in allowed_categories:
                allowed_list = ", ".join(sorted(allowed_categories))
                raise ValueError(
                    f"Row {row_index}: category must be one of {allowed_list}."
                )

            if "<EC>" not in values["vulnerability_threat"]:
                raise ValueError(
                    f"Row {row_index}: vulnerability_threat must include '<EC>'."
                )

            values["category"] = category_value
            for field in optional_fields:
                optional_value = row.get(field, "")
                optional_text = str(optional_value).strip() if optional_value is not None else ""
                if len(optional_text) > 140:
                    raise ValueError(
                        f"Row {row_index}: '{field}' is longer than 140 characters."
                    )
                values[field] = optional_text
            cleaned_dataset.append([values[field] for field in required_fields + optional_fields])

        return cleaned_dataset


class VulnerabilityMatrixExportView(MatrixExportView):
    matrix_slug = "vulnerability"
    matrix_title = "Vulnerability matrix"
    list_url_name = "rolodex:vulnerability_matrix"
    resource_class = VulnerabilityMatrixEntryResource


class WebIssueMatrixListView(BaseMatrixListView):
    model = WebIssueMatrixEntry
    matrix_slug = "web-issue"
    matrix_title = "Web issue matrix"
    table_columns = (
        ("title", "Title"),
        ("impact", "Impact"),
        ("fix", "Fix"),
    )
    list_url_name = "rolodex:web_issue_matrix"
    create_url_name = "rolodex:web_issue_matrix_add"
    export_url_name = "rolodex:web_issue_matrix_export"
    import_url_name = "rolodex:web_issue_matrix_import"
    resource_class = WebIssueMatrixEntryResource
    edit_url_name = "rolodex:web_issue_matrix_edit"
    ordering = ["title"]
    search_fields = (
        "title",
        "impact",
        "fix",
    )


class WebIssueMatrixCreateView(BaseMatrixEntryFormView, CreateView):
    model = WebIssueMatrixEntry
    form_class = WebIssueMatrixEntryForm
    matrix_slug = "web-issue"
    matrix_title = "Web issue matrix"
    form_heading = "Add web issue matrix entry"
    success_message = "Web issue matrix entry added."
    list_url_name = "rolodex:web_issue_matrix"
    create_url_name = "rolodex:web_issue_matrix_add"
    export_url_name = "rolodex:web_issue_matrix_export"
    import_url_name = "rolodex:web_issue_matrix_import"
    resource_class = WebIssueMatrixEntryResource


class WebIssueMatrixUpdateView(BaseMatrixEntryFormView, UpdateView):
    model = WebIssueMatrixEntry
    form_class = WebIssueMatrixEntryForm
    matrix_slug = "web-issue"
    matrix_title = "Web issue matrix"
    form_heading = "Edit web issue matrix entry"
    success_message = "Web issue matrix entry updated."
    list_url_name = "rolodex:web_issue_matrix"
    create_url_name = "rolodex:web_issue_matrix_add"
    export_url_name = "rolodex:web_issue_matrix_export"
    import_url_name = "rolodex:web_issue_matrix_import"
    resource_class = WebIssueMatrixEntryResource


class WebIssueMatrixImportView(MatrixImportView):
    matrix_slug = "web-issue"
    matrix_title = "Web issue matrix"
    list_url_name = "rolodex:web_issue_matrix"
    resource_class = WebIssueMatrixEntryResource


class WebIssueMatrixExportView(MatrixExportView):
    matrix_slug = "web-issue"
    matrix_title = "Web issue matrix"
    list_url_name = "rolodex:web_issue_matrix"
    resource_class = WebIssueMatrixEntryResource


# ---------------------------------------------------------------------------
# Scoring rules (CA model spec, sections 8.2 and 9)
# ---------------------------------------------------------------------------

SCORING_RULE_COLUMNS = ("area", "option", "metric", "position", "condition", "score", "explanation", "active")
_TRUE_WORDS = {"1", "true", "yes", "y"}
_FALSE_WORDS = {"0", "false", "no", "n"}


def scoring_rule_options():
    """Return what the rule screens show about each option the rule table scores."""

    ruleset = load_scoring_rules()
    modes = load_scoring_modes()
    stored = set(ScoringRule.objects.values_list("area", "option").distinct())
    options = []
    for definition in rule_scored_definitions():
        key = (definition.area, definition.option)
        options.append(
            {
                "option_id": definition.option_id,
                "label": definition.label,
                "mode": option_mode(definition, modes),
                "version": option_version(definition, ruleset),
                "rule_count": len((ruleset.get("rules") or {}).get(key, [])),
                # No rule of its own in the table: it is scored by the rules that ship with the code.
                "uses_defaults": key not in stored
                and str(option_version(definition, ruleset)).startswith(DEFAULT_RULES_VERSION),
                "inputs": sorted(definition.input_names.items()),
                # The same, with what each name holds: a number, a yes or no, or text.
                "inputs_with_kinds": [
                    (name, meaning, KIND_WORDS.get(definition.input_kinds.get(name, ""), ""))
                    for name, meaning in sorted(definition.input_names.items())
                ],
            }
        )
    return options


RULES_CHANGED_MESSAGE = (
    "Another change to this option's rules was saved at the same moment, so this one was not. "
    "Look at the rules as they are now and make the change again."
)
RULE_REMOVED_MESSAGE = (
    "This rule was removed while it was being edited, so nothing was saved. "
    "Add it again if it is still wanted."
)
RULES_CHANGED_SINCE_MESSAGE = (
    "This option's rules were changed after this page was opened, so nothing was saved. "
    "Open the rule again to see the rules as they are now, then make the change."
)


class _StaleRule(Exception):
    """An edit of a rule that is no longer the rule the form was filled in from."""


class ScoringRuleMixin:
    matrix_slug = "scoring-rules"
    matrix_title = "Scoring rules"
    list_url_name = "rolodex:scoring_rules"
    create_url_name = "rolodex:scoring_rule_add"
    export_url_name = "rolodex:scoring_rule_export"
    import_url_name = "rolodex:scoring_rule_import"
    edit_url_name = "rolodex:scoring_rule_edit"
    resource_class = ScoringRuleResource


class ScoringRuleListView(ScoringRuleMixin, BaseMatrixListView):
    model = ScoringRule
    template_name = "rolodex/scoring_rule_list.html"
    table_columns = (
        ("option_id", "Option"),
        ("metric", "Metric"),
        ("position", "Position"),
        ("condition", "Condition"),
        ("score", "Score"),
        ("explanation", "Explanation"),
        ("active", "Active"),
    )
    ordering = ["area", "option", "metric", "position"]
    search_fields = ("area", "option", "metric", "condition", "explanation")

    def get_option_filter(self) -> str:
        return (self.request.GET.get("option") or "").strip()

    def get_queryset(self):
        queryset = super().get_queryset()
        area, _, option = self.get_option_filter().partition(".")
        if area and option:
            queryset = queryset.filter(area=area, option=option)
        return queryset

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["rule_options"] = scoring_rule_options()
        context["option_filter"] = self.get_option_filter()
        context["delete_url_name"] = "rolodex:scoring_rule_delete"
        return context

    def get(self, request, *args, **kwargs):
        out_of_step = rules_out_of_step()
        if out_of_step:
            # Rows changed outside these screens are not what scores are worked out from.
            messages.warning(
                request,
                "The rules listed for "
                + ", ".join(out_of_step)
                + " were changed outside these screens and are not in effect. "
                "Open one of them and save it to put them into effect as the next version.",
            )
        return super().get(request, *args, **kwargs)


class ScoringRuleFormMixin(ScoringRuleMixin):
    """Save a rule, then give its option's rules their next version."""

    template_name = "rolodex/scoring_rule_form.html"

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["rule_options"] = scoring_rule_options()
        return context

    def form_valid(self, form):
        # The form set the rule's option when it was checked (it cannot be
        # changed on an edit). Changes to one option's rules happen one at a
        # time: the lock is taken before the rule is saved, and the new
        # version and its copy are written in the same transaction.
        #
        # An edit was filled in from a rule read before the lock was taken.
        # Under the lock the rule is read again: if it has been removed, or
        # the option's rules have moved to another version since the page
        # was opened, the edit is of something that is no longer there and
        # nothing is saved. Without this, saving would put a removed rule
        # back (a save of a row that is gone inserts it).
        key = (form.instance.area, form.instance.option)
        editing = form.instance.pk
        try:
            with transaction.atomic():
                lock_option_rules([key])
                if editing:
                    current = ScoringRule.objects.filter(pk=editing).values_list("version", flat=True).first()
                    if current is None:
                        raise _StaleRule(RULE_REMOVED_MESSAGE)
                    expected = form.cleaned_data.get("expected_version")
                    if expected is None:
                        expected = getattr(self, "loaded_version", current)
                    if int(expected) != int(current):
                        raise _StaleRule(RULES_CHANGED_SINCE_MESSAGE)
                    form.instance.version = current
                response = super().form_valid(form)
                record_rules_change(key[0], key[1], self.request.user)
        except _StaleRule as stale:
            form.add_error(None, str(stale))
            return self.form_invalid(form)
        except IntegrityError:
            # Another change took the position between the check and the save. Nothing was saved.
            form.add_error(None, RULES_CHANGED_MESSAGE)
            return self.form_invalid(form)
        return response


class ScoringRuleCreateView(ScoringRuleFormMixin, BaseMatrixEntryFormView, CreateView):
    model = ScoringRule
    form_class = ScoringRuleForm
    form_heading = "Add scoring rule"
    success_message = "Scoring rule added."

    def get_initial(self):
        initial = super().get_initial()
        option_id = (self.request.GET.get("option") or "").strip()
        definition = option_registry.definition_by_id(option_id)
        if definition is not None and definition.rule_scored:
            initial["option_id"] = option_id
            last = (
                ScoringRule.objects.filter(area=definition.area, option=definition.option, metric="score")
                .order_by("-position")
                .values_list("position", flat=True)
                .first()
            )
            initial["position"] = (last or 0) + 1
        return initial


class ScoringRuleUpdateView(ScoringRuleFormMixin, BaseMatrixEntryFormView, UpdateView):
    model = ScoringRule
    form_class = ScoringRuleForm
    form_heading = "Edit scoring rule"
    success_message = "Scoring rule updated."

    def get_object(self, queryset=None):
        rule = super().get_object(queryset)
        # The version of the option's rules this request read the rule at.
        self.loaded_version = rule.version
        return rule

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["delete_url"] = reverse("rolodex:scoring_rule_delete", args=[self.object.pk])
        return context


class ScoringRuleDeleteView(ScoringRuleMixin, MatrixContextMixin, View):
    """Remove one rule. The option's rules get their next version, so the removal is on record."""

    def post(self, request, *args, **kwargs):
        key = ScoringRule.objects.filter(pk=kwargs.get("pk")).values_list("area", "option").first()
        removed = False
        if key is not None:
            with transaction.atomic():
                lock_option_rules([key])
                # Read again under the lock: another change may have removed it first.
                rule = ScoringRule.objects.filter(pk=kwargs.get("pk")).first()
                if rule is not None:
                    rule.delete()
                    record_rules_change(key[0], key[1], request.user)
                    removed = True
        if not removed:
            messages.error(request, "That scoring rule no longer exists.")
            return redirect(self.get_success_url())
        messages.success(request, "Scoring rule removed.")
        return redirect(self.get_success_url())


class ScoringRuleImportView(ScoringRuleMixin, MatrixImportView):
    """Replace the rules of every option a CSV file names. All of the file is taken, or none of it."""

    def validate_dataset(self, dataset: Dataset, resource):
        headers = [str(header or "").strip().lower() for header in (dataset.headers or [])]
        missing = [column for column in SCORING_RULE_COLUMNS if column not in headers and column != "active"]
        if missing:
            raise ValueError(f"Missing required columns: {', '.join(missing)}.")

        problems = []
        cleaned = Dataset(headers=list(SCORING_RULE_COLUMNS))
        seen = set()
        for row_number, raw in enumerate(dataset.dict, start=2):
            row = {
                str(key or "").strip().lower(): strip_csv_neutralization(
                    str(value if value is not None else "")
                ).strip()
                for key, value in raw.items()
            }
            if not any(row.values()):
                continue

            def problem(text, row_number=row_number):
                problems.append(f"Row {row_number}: {text}")

            definition = option_registry.get_definition(row.get("area", ""), row.get("option", ""))
            if definition is None or not definition.rule_scored:
                problem(f"{row.get('area')}.{row.get('option')} is not an option the rule table scores.")
                continue
            metric = (row.get("metric") or "score").lower()
            if not metric.replace("_", "").isalnum() or not metric[0].isalpha():
                problem("the metric must be a short name of letters, numbers and underscores.")
            try:
                position = int(row.get("position") or "")
                if position < 1:
                    raise ValueError
            except ValueError:
                problem("the position must be a whole number, 1 or more.")
                position = None
            try:
                score = int(row.get("score") or "")
                if not 1 <= score <= 6:
                    raise ValueError
            except ValueError:
                problem("the score must be a whole number from 1 to 6.")
                score = None
            active_word = (row.get("active") or "true").lower()
            if active_word not in _TRUE_WORDS | _FALSE_WORDS:
                problem("active must be true or false.")
            for text in validate_rule(
                definition.input_names, row.get("condition"), row.get("explanation"), definition.input_kinds
            ):
                problem(text)
            key = (definition.area, definition.option, metric, position)
            if position is not None and key in seen:
                problem("another row has the same option, metric and position.")
            seen.add(key)
            cleaned.append(
                [
                    definition.area,
                    definition.option,
                    metric,
                    position,
                    row.get("condition"),
                    score,
                    row.get("explanation") or "",
                    active_word in _TRUE_WORDS,
                ]
            )
        if problems:
            shown = problems[:12]
            more = len(problems) - len(shown)
            raise ValueError(
                "Nothing was imported. " + " ".join(shown) + (f" And {more} more." if more > 0 else "")
            )
        if not cleaned.height:
            raise ValueError("Nothing was imported. The file has no rules in it.")
        return cleaned

    def run_import(self, dataset: Dataset, resource) -> None:
        by_option = {}
        for row in dataset.dict:
            by_option.setdefault((row["area"], row["option"]), []).append(row)
        with transaction.atomic():
            # Every option the file names, locked in a fixed order before any
            # rule is touched. One failure undoes the whole file.
            lock_option_rules(by_option)
            for (area, option), rows in sorted(by_option.items()):
                ScoringRule.objects.filter(area=area, option=option).delete()
                ScoringRule.objects.bulk_create(
                    [
                        ScoringRule(
                            area=area,
                            option=option,
                            metric=row["metric"],
                            position=row["position"],
                            condition=row["condition"],
                            score=row["score"],
                            explanation=row["explanation"],
                            active=row["active"],
                        )
                        for row in rows
                    ]
                )
                record_rules_change(area, option, self.request.user)


class ScoringRuleExportView(ScoringRuleMixin, MatrixExportView):
    """Download the rules in the table, or the ones that ship with the code for an option with none."""

    def get(self, request, *args, **kwargs):
        ruleset = load_scoring_rules()
        dataset = Dataset(headers=list(SCORING_RULE_COLUMNS))
        for definition in rule_scored_definitions():
            for rule in (ruleset.get("rules") or {}).get((definition.area, definition.option), []):
                values = dict(rule, area=definition.area, option=definition.option)
                # A cell a spreadsheet would run as a formula is made plain text.
                dataset.append([neutralize_csv_cell(values.get(column)) for column in SCORING_RULE_COLUMNS])
        response = HttpResponse(dataset.csv, content_type="text/csv; charset=utf-8")
        add_content_disposition_header(response, filename="scoring-rules.csv")
        return response
