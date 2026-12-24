"""This contains all the database models used by the Rolodex application."""

# Standard Libraries
import json
import os
import re
from collections import OrderedDict
from datetime import time, timedelta
from decimal import Decimal
from typing import Any, Dict, List, Mapping, Optional, Set, Tuple

# Django Imports
from django.conf import settings
from django.core.exceptions import ValidationError
from django.contrib.auth import get_user_model
from django.db import OperationalError, connections, models, router, transaction
from django.urls import reverse
from django.db.models import Q

# 3rd Party Libraries
from taggit.managers import TaggableManager
from timezone_field import TimeZoneField

# Ghostwriter Libraries
from ghostwriter.reporting.models import (
    ReportFindingLink,
    RiskScoreRangeMapping,
    ScopingWeightCategory,
)
from ghostwriter.commandcenter.models import validate_endpoint
from ghostwriter.rolodex import artifact_storage
from ghostwriter.rolodex.validators import validate_ip_range
from ghostwriter.rolodex.constants import (
    BURP_XML_FILE_NAME_KEY,
    CLOUD_MANAGEMENT_FILE_NAME_KEY,
    FIREWALL_AUDITS_KEY,
    FIREWALL_PARSE_ERROR_KEY,
    FIREWALL_POLICY_CHANGED_KEY,
    FIREWALL_SOURCE_KEY,
    FIREWALL_XML_FILE_NAME_KEY,
    IAM_MANAGEMENT_FILE_NAME_KEY,
    SYSTEM_CONFIGURATION_FILE_NAME_KEY,
    SQL_DATA_FILE_NAME_KEY,
    WIRELESS_DATA_FILE_NAME_KEY,
)
from ghostwriter.rolodex.ad_thresholds import (
    AD_THRESHOLD_DEFAULTS,
    AD_THRESHOLD_KEY_CHOICES,
    AD_THRESHOLD_TYPE_CHOICES,
)
from ghostwriter.rolodex.numbers import safe_int as stored_int
from ghostwriter.rolodex.workbook_defaults import normalize_workbook_payload

User = get_user_model()


PROJECT_SCOPING_CONFIGURATION: "OrderedDict[str, Dict[str, Any]]" = OrderedDict(
    [
        (
            "external",
            {
                "label": "External",
                "options": OrderedDict(
                    [
                        ("osint", "OSINT"),
                        ("dns", "DNS"),
                        ("nexpose", "Nexpose"),
                        ("web", "Web"),
                    ]
                ),
            },
        ),
        (
            "internal",
            {
                "label": "Internal",
                "options": OrderedDict(
                    [
                        ("nexpose", "Nexpose"),
                        ("iot_iomt", "IoT/IoMT"),
                        ("endpoint", "Endpoint"),
                        ("snmp", "SNMP"),
                        ("sql", "SQL"),
                        ("shares", "File Shares"),
                        ("virt_backup", "Virtualization & Backup"),
                        ("system_configuration", "System Configuration"),
                        ("db_benchmark", "Database Benchmark"),
                    ]
                ),
            },
        ),
        (
            "iam",
            {
                "label": "IAM",
                "options": OrderedDict(
                    [
                        ("ad", "AD"),
                        ("ad_attack_paths", "AD Attack Paths"),
                        ("password", "Password"),
                        ("entra_identity", "Entra Identity"),
                    ]
                ),
            },
        ),
        (
            "wireless",
            {
                "label": "Wireless",
                "options": OrderedDict(
                    [
                        ("walkthru", "Walkthru"),
                        ("segmentation", "Segmentation"),
                    ]
                ),
            },
        ),
        (
            "firewall",
            {
                "label": "Firewall",
                "options": OrderedDict(
                    [
                        ("os", "OS"),
                        ("configuration", "Configuration"),
                        ("rules", "Rule Review"),
                    ]
                ),
            },
        ),
        (
            "cloud",
            {
                "label": "Cloud",
                "options": OrderedDict(
                    [
                        ("cloud_management", "Cloud Management"),
                        ("iam_management", "IAM Management"),
                        ("system_configuration", "System Configuration"),
                        ("m365", "Microsoft 365"),
                        ("azure", "Azure"),
                        ("aws", "AWS"),
                        ("oci", "OCI"),
                        ("gcp", "GCP"),
                    ]
                ),
            },
        ),
    ]
)

# Cloud options of the Profile, Depth and Size model: one per benchmarked platform.
CA_CLOUD_PLATFORM_OPTIONS: Tuple[str, ...] = ("m365", "azure", "aws", "oci", "gcp")

# Options that exist only on a project with ``ca_scope`` set. A legacy (tier)
# project never shows or selects them.
CA_MODEL_ONLY_OPTIONS: "frozenset[Tuple[str, str]]" = frozenset(
    {
        ("internal", "shares"),
        ("internal", "virt_backup"),
        ("internal", "system_configuration"),
        ("internal", "db_benchmark"),
        ("iam", "entra_identity"),
        ("firewall", "rules"),
    }
    | {("cloud", platform) for platform in CA_CLOUD_PLATFORM_OPTIONS}
)

# Options a new-model project replaces: Cloud is one option per platform, and
# the CIS configuration benchmark sits under Internal.
LEGACY_ONLY_OPTIONS: "frozenset[Tuple[str, str]]" = frozenset(
    {
        ("cloud", "cloud_management"),
        ("cloud", "iam_management"),
        ("cloud", "system_configuration"),
    }
)

# Labels that differ on a new-model project.
CA_MODEL_OPTION_LABELS: Dict[Tuple[str, str], str] = {
    ("internal", "sql"): "Database",
}


def project_scoping_configuration(new_model: bool = False) -> "OrderedDict[str, Dict[str, Any]]":
    """Return the scoping categories and options that apply to a project.

    A legacy project gets today's options. A project with ``ca_scope`` set
    gets the new-model options in place of the ones they replace.
    """

    hidden = LEGACY_ONLY_OPTIONS if new_model else CA_MODEL_ONLY_OPTIONS
    configuration: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
    for category_key, category_data in PROJECT_SCOPING_CONFIGURATION.items():
        options: "OrderedDict[str, str]" = OrderedDict()
        for option_key, option_label in category_data.get("options", {}).items():
            if (category_key, option_key) in hidden:
                continue
            if new_model:
                option_label = CA_MODEL_OPTION_LABELS.get((category_key, option_key), option_label)
            options[option_key] = option_label
        configuration[category_key] = {"label": category_data.get("label", category_key), "options": options}
    return configuration


def default_project_scoping() -> Dict[str, Dict[str, bool]]:
    """Return a default payload for project scoping selections."""

    defaults: "OrderedDict[str, Dict[str, bool]]" = OrderedDict()
    for category_key, category_data in PROJECT_SCOPING_CONFIGURATION.items():
        category_defaults: Dict[str, bool] = {"selected": False}
        for option_key in category_data.get("options", {}):
            category_defaults[option_key] = False
        defaults[category_key] = category_defaults
    return defaults


def normalize_project_scoping(payload: Optional[Dict[str, Any]]) -> Dict[str, Dict[str, bool]]:
    """Normalize arbitrary payloads into the canonical project scoping structure."""

    normalized = default_project_scoping()
    if not isinstance(payload, dict):
        return normalized
    for category_key, category_payload in payload.items():
        if category_key not in normalized or not isinstance(category_payload, dict):
            continue
        normalized_category = normalized[category_key]
        normalized_category["selected"] = bool(category_payload.get("selected"))
        for option_key in normalized_category.keys():
            if option_key == "selected":
                continue
            normalized_category[option_key] = bool(category_payload.get(option_key))

        if (
            category_key == "cloud"
            and normalized_category.get("selected")
            and "system_configuration" in normalized_category
            and "system_configuration" not in category_payload
            and not any(category_payload.get(platform) for platform in CA_CLOUD_PLATFORM_OPTIONS)
        ):
            normalized_category["system_configuration"] = True
    return normalized


# Why an option in scope does not carry a weight of its own (see
# ``scoping_weight_gaps``).
WEIGHT_GAP_ZERO = "zero"
WEIGHT_GAP_STAND_IN = "stand_in"


def _selected_scoping_options(category_config: Mapping[str, Any], category_state: Mapping[str, Any]) -> List[str]:
    """Return the options of one category that are selected, in the order they are shown."""

    option_order = list(category_config.get("options", {}).keys())
    selected = [option_key for option_key in option_order if bool(category_state.get(option_key))]
    for option_key, option_value in category_state.items():
        if option_key in {"selected", *option_order}:
            continue
        if bool(option_value):
            selected.append(option_key)
    return selected


def _raw_option_weights(
    selected_options: List[str], category_weights: Mapping[str, Any]
) -> List[Tuple[str, Decimal, Optional[str]]]:
    """Return ``(option, weight, gap)`` for each selected option, before the weights are scaled.

    Every selected option counts. One with no weight anywhere is not given
    0, which would take its score out of the area's total without a word:
    it takes the average of the weights the others carry (1 when it is the
    only one), and ``gap`` says so. A weight of 0 is an administrator's
    choice and is kept, with ``gap`` saying that too.
    """

    known: List[Tuple[str, Optional[Decimal]]] = []
    for option_key in selected_options:
        weight_value = category_weights.get(option_key)
        if weight_value is not None:
            try:
                weight_value = max(Decimal(str(weight_value)), Decimal("0"))
            except Exception:  # pragma: no cover - a stored weight is a Decimal
                weight_value = None
        known.append((option_key, weight_value))
    present = [weight for _, weight in known if weight is not None and weight > 0]
    stand_in = sum(present, Decimal("0")) / Decimal(len(present)) if present else Decimal("1")
    entries: List[Tuple[str, Decimal, Optional[str]]] = []
    for option_key, weight_value in known:
        if weight_value is None:
            entries.append((option_key, stand_in, WEIGHT_GAP_STAND_IN))
        elif weight_value == 0:
            entries.append((option_key, weight_value, WEIGHT_GAP_ZERO))
        else:
            entries.append((option_key, weight_value, None))
    return entries


def scoping_weight_gaps(payload: Optional[Dict[str, Any]]) -> "OrderedDict[str, OrderedDict[str, str]]":
    """Return the options in scope that do not count with a weight of their own.

    By category and option: ``"zero"`` for an option whose weight is set to
    0 while another option of its area carries weight (its score does not
    move the area's total), and ``"stand_in"`` for one that has no weight
    at all and is counted at the average of the others. Empty when every
    option in scope has its own weight, which is how it should always be.
    """

    normalized = normalize_project_scoping(payload)
    configured_weights = ScopingWeightCategory.get_weight_map()
    gaps: "OrderedDict[str, OrderedDict[str, str]]" = OrderedDict()
    for category_key, category_config in PROJECT_SCOPING_CONFIGURATION.items():
        category_state = normalized.get(category_key, {})
        if not category_state.get("selected"):
            continue
        selected_options = _selected_scoping_options(category_config, category_state)
        entries = _raw_option_weights(selected_options, configured_weights.get(category_key, OrderedDict()))
        any_weight = any(weight > 0 for _, weight, _gap in entries)
        found = OrderedDict(
            (option_key, gap)
            for option_key, _weight, gap in entries
            # With every weight at 0 the options share the total equally, so none is left out.
            if gap == WEIGHT_GAP_STAND_IN or (gap == WEIGHT_GAP_ZERO and any_weight)
        )
        if found:
            gaps[category_key] = found
    return gaps


def build_scoping_weight_distribution(
    payload: Optional[Dict[str, Any]]
) -> "OrderedDict[str, OrderedDict[str, Decimal]]":
    """Return the configured scoping weights for the provided ``payload``.

    Every selected option is in the result, so the weighted mean of an
    area never leaves a scored option out for want of a weight (see
    ``_raw_option_weights``).
    """

    normalized = normalize_project_scoping(payload)
    configured_weights = ScopingWeightCategory.get_weight_map()
    distribution: "OrderedDict[str, OrderedDict[str, Decimal]]" = OrderedDict()

    for category_key, category_config in PROJECT_SCOPING_CONFIGURATION.items():
        category_state = normalized.get(category_key, {})
        if not category_state.get("selected"):
            continue

        selected_options = _selected_scoping_options(category_config, category_state)
        if not selected_options:
            continue

        category_weights = configured_weights.get(category_key, OrderedDict())
        weighted_entries: List[Tuple[str, Decimal]] = [
            (option_key, weight_value)
            for option_key, weight_value, _gap in _raw_option_weights(selected_options, category_weights)
        ]

        total_weight = sum(weight for _, weight in weighted_entries)
        if total_weight > 0:
            scale = Decimal("1") / total_weight
            option_distribution = OrderedDict(
                (option_key, weight * scale) for option_key, weight in weighted_entries
            )
        else:
            equal_share = Decimal("1") / Decimal(len(weighted_entries))
            option_distribution = OrderedDict(
                (option_key, equal_share) for option_key, _ in weighted_entries
            )

        distribution[category_key] = option_distribution

    return distribution


class Client(models.Model):
    """Stores an individual client."""

    name = models.CharField(
        "Client Name",
        max_length=255,
        unique=True,
        help_text="Provide the client's full name as you want it to appear in a report",
    )
    short_name = models.CharField(
        "Client Short Name",
        max_length=255,
        default="",
        blank=True,
        help_text="Provide an abbreviated name to be used in reports",
    )
    codename = models.CharField(
        "Client Codename",
        max_length=255,
        default="",
        blank=True,
        help_text="Give the client a codename (might be a ticket number, CMS reference, or something else)",
    )
    description = models.TextField(
        "Description",
        default="",
        blank=True,
        help_text="Describe the client or provide some additional information",
    )
    timezone = TimeZoneField(
        "Client Timezone",
        default="America/Los_Angeles",
        help_text="Primary timezone of the client",
    )
    address = models.TextField(
        "Client Business Address",
        default="",
        blank=True,
        help_text="An address to be used for reports or shipping",
    )
    logo = models.ImageField(
        "Client Logo",
        upload_to="client_logos/",
        blank=True,
        null=True,
        help_text="Upload a logo to be used for cover pages",
    )
    logo_header = models.ImageField(
        "Client Header Logo",
        upload_to="client_logos/headers/",
        blank=True,
        null=True,
        help_text="Upload a logo to be used for report headers",
    )
    logo_width = models.IntegerField(
        "Logo Width",
        blank=True,
        null=True,
        editable=False,
    )
    logo_height = models.IntegerField(
        "Logo Height",
        blank=True,
        null=True,
        editable=False,
    )
    tags = TaggableManager(blank=True)
    extra_fields = models.JSONField(default=dict)

    class Meta:
        ordering = ["name"]
        verbose_name = "Client"
        verbose_name_plural = "Clients"

    def get_absolute_url(self):
        return reverse("rolodex:client_detail", args=[str(self.id)])

    def __str__(self):
        return f"{self.name}"

    @classmethod
    def for_user(cls, user):
        """
        Retrieve a filtered list of :model:`rolodex.Client` entries based on the user's role.

        Privileged users will receive all entries. Non-privileged users will receive only those entries to which they
        have access.
        """
        if user.is_privileged:
            return cls.objects.all().order_by("name")
        return (
            cls.objects.filter(
                Q(clientinvite__user=user)
                | Q(project__projectinvite__user=user)
                | Q(project__projectassignment__operator=user)
            )
            .order_by("name")
            .distinct()
        )

    @classmethod
    def user_can_create(cls, user) -> bool:
        return user.is_privileged

    def user_can_view(self, user) -> bool:
        return self.for_user(user).filter(pk=self.pk).exists()

    def user_can_edit(self, user) -> bool:
        return self.user_can_view(user)

    def user_can_delete(self, user) -> bool:
        return self.user_can_view(user)

class ClientContact(models.Model):
    """Stores an individual point of contact, related to :model:`rolodex.Client`."""

    name = models.CharField("Name", help_text="Enter the contact's full name", max_length=255)
    job_title = models.CharField(
        "Title or Role",
        max_length=255,
        help_text="Enter the contact's job title or project role as you want it to appear in a report",
    )
    email = models.CharField(
        "Email",
        max_length=255,
        help_text="Enter an email address for this contact",
    )
    # The ITU E.164 states phone numbers should not exceed 15 characters
    # We want valid phone numbers, but validating them (here or in forms) is unnecessary
    # Numbers are not used for anything – and any future use would involve human involvement
    # The `max_length` allows for people adding spaces, other chars, and extension numbers
    phone = models.CharField(
        "Phone",
        max_length=50,
        default="",
        blank=True,
        help_text="Enter a phone number for this contact",
    )
    timezone = TimeZoneField(
        "Timezone",
        default="America/Los_Angeles",
        help_text="The contact's timezone",
    )
    description = models.TextField(
        "Description",
        default="",
        blank=True,
        help_text="Provide additional information about the contact",
    )
    # Foreign keys
    client = models.ForeignKey(Client, on_delete=models.CASCADE, null=False, blank=False)

    class Meta:
        unique_together = ["name", "client"]
        ordering = ["client", "id"]
        verbose_name = "Client POC"
        verbose_name_plural = "Client POCs"

    def __str__(self):
        return f"{self.name} ({self.client})"


class ProjectType(models.Model):
    """Stores an individual project type, related to :model:`rolodex.Project`."""

    project_type = models.CharField(
        "Project Type",
        max_length=255,
        unique=True,
        help_text="Enter a project type (e.g. red team, penetration test)",
    )
    is_active = models.BooleanField(
        "Active",
        default=True,
        help_text="Clear to keep this type on the projects that have it but stop it being chosen for a new project",
    )

    class Meta:
        ordering = ["project_type"]
        verbose_name = "Project type"
        verbose_name_plural = "Project types"

    def __str__(self):
        return f"{self.project_type}"


class DNSFindingMapping(models.Model):
    """Store curated finding summaries for DNS scanner issues."""

    issue_text = models.TextField(
        "DNS issue",
        unique=True,
        help_text="Exact text of the DNS check failure (matches dns_report.csv entries).",
    )
    finding_text = models.TextField(
        "Finding summary",
        help_text="Short description used when summarizing the issue in reports.",
    )

    class Meta:
        ordering = ["issue_text"]
        verbose_name = "DNS finding mapping"
        verbose_name_plural = "DNS finding mappings"

    def __str__(self):
        return f"{self.issue_text}"


class DNSRecommendationMapping(models.Model):
    """Store remediation guidance for DNS scanner issues."""

    issue_text = models.TextField(
        "DNS issue",
        unique=True,
        help_text="Exact text of the DNS check failure (matches dns_report.csv entries).",
    )
    recommendation_text = models.TextField(
        "Recommendation",
        help_text="Remediation guidance presented alongside the DNS finding.",
    )

    class Meta:
        ordering = ["issue_text"]
        verbose_name = "DNS recommendation mapping"
        verbose_name_plural = "DNS recommendation mappings"

    def __str__(self):
        return f"{self.issue_text}"


class DNSImpactMapping(models.Model):
    """Store curated impact statements for DNS scanner issues."""

    issue_text = models.TextField(
        "DNS issue",
        unique=True,
        help_text="Exact text of the DNS check failure (matches dns_report.csv entries).",
    )
    impact_text = models.TextField(
        "Impact",
        help_text="Impact statement presented alongside the DNS finding.",
    )

    class Meta:
        ordering = ["issue_text"]
        verbose_name = "DNS impact mapping"
        verbose_name_plural = "DNS impact mappings"

    def __str__(self):
        return f"{self.issue_text}"


class GeneralCapMapping(models.Model):
    """Store general corrective action plan guidance and scoring."""

    issue_text = models.TextField(
        "Issue",
        unique=True,
        help_text="Exact text describing the issue that needs remediation.",
    )
    recommendation_text = models.TextField(
        "Recommendation",
        help_text="Corrective action guidance presented for this issue.",
    )
    score = models.PositiveSmallIntegerField(
        "Score",
        default=0,
        help_text="Numeric score representing the severity or priority of the issue.",
    )

    short_action = models.CharField(
        "Short action",
        max_length=140,
        blank=True,
        default="",
        help_text="One line of action for the Express findings summary (140 characters at most)",
    )

    class Meta:
        ordering = ["issue_text"]
        verbose_name = "General CAP mapping"
        verbose_name_plural = "General CAP mappings"

    def __str__(self):
        return f"{self.issue_text}"


class DNSCapMapping(models.Model):
    """Store corrective action plan (CAP) entries for DNS scanner issues."""

    issue_text = models.TextField(
        "DNS issue",
        unique=True,
        help_text="Exact text of the DNS check failure (matches dns_report.csv entries).",
    )
    cap_text = models.TextField(
        "Corrective action plan",
        help_text="Prescribed DNS CAP guidance displayed with the DNS finding.",
    )

    short_action = models.CharField(
        "Short action",
        max_length=140,
        blank=True,
        default="",
        help_text="One line of action for the Express findings summary (140 characters at most)",
    )

    class Meta:
        ordering = ["issue_text"]
        verbose_name = "DNS CAP mapping"
        verbose_name_plural = "DNS CAP mappings"

    def __str__(self):
        return f"{self.issue_text}"


class DNSSOACapMapping(models.Model):
    """Store CAP guidance for individual DNS SOA fields."""

    soa_field = models.CharField(
        "SOA field",
        max_length=64,
        unique=True,
        help_text="Name of the SOA field flagged as outside the recommended range.",
    )
    cap_text = models.TextField(
        "Corrective action plan",
        help_text="Guidance presented when the SOA field is selected in DNS responses.",
    )

    short_action = models.CharField(
        "Short action",
        max_length=140,
        blank=True,
        default="",
        help_text="One line of action for the Express findings summary (140 characters at most)",
    )

    class Meta:
        ordering = ["soa_field"]
        verbose_name = "DNS SOA CAP mapping"
        verbose_name_plural = "DNS SOA CAP mappings"

    def __str__(self):
        return f"{self.soa_field}"


class PasswordCapMapping(models.Model):
    """Store CAP guidance for workbook password policy settings."""

    setting = models.CharField(
        "Password setting",
        max_length=64,
        unique=True,
        help_text="Name of the password policy setting captured from workbook data.",
    )
    cap_text = models.TextField(
        "Corrective action plan",
        help_text="Guidance presented when the setting is outside recommended bounds.",
    )

    short_action = models.CharField(
        "Short action",
        max_length=140,
        blank=True,
        default="",
        help_text="One line of action for the Express findings summary (140 characters at most)",
    )

    class Meta:
        ordering = ["setting"]
        verbose_name = "Password CAP mapping"
        verbose_name_plural = "Password CAP mappings"

    def __str__(self):
        return f"{self.setting}"


class ADThresholdMapping(models.Model):
    """Store configurable thresholds for Active Directory CAP generation."""

    key = models.CharField(
        "Threshold key",
        max_length=64,
        unique=True,
        choices=AD_THRESHOLD_KEY_CHOICES,
        help_text="Identifier used by CAP generation logic.",
    )
    label = models.CharField(
        "Label",
        max_length=128,
        help_text="Human-friendly label shown in the admin UI.",
    )
    issue_text = models.CharField(
        "Issue text",
        max_length=255,
        help_text="Issue that will be raised when the threshold is exceeded.",
    )
    threshold_type = models.CharField(
        "Threshold type",
        max_length=32,
        choices=AD_THRESHOLD_TYPE_CHOICES,
        help_text="How the value should be applied (percentage, ratio, or absolute count).",
    )
    value = models.FloatField(
        "Threshold value",
        default=0.0,
        help_text=(
            "Where the metric stops scoring 1; past it a CAP entry is raised. "
            "Read according to the threshold type."
        ),
    )
    weight = models.FloatField(
        "Weight",
        default=0.0,
        help_text="The metric's share of a domain's account hygiene score. The ten weights add up to 1.",
    )
    bands = models.JSONField(
        "Bands",
        default=list,
        blank=True,
        help_text=(
            "The metric's scale: a list of [limit, score] pairs in order, the last with no limit "
            "(null). The first limit must match the threshold value. "
            "Example: [[1, 1], [2, 3], [3, 4], [5, 5], [null, 6]]."
        ),
    )

    class Meta:
        ordering = ["label"]
        verbose_name = "AD threshold mapping"
        verbose_name_plural = "AD threshold mappings"

    def __str__(self):
        return f"{self.label}"

    def clean(self):
        from ghostwriter.rolodex.ad_thresholds import check_bands

        super().clean()
        if self.weight is not None and self.weight < 0:
            raise ValidationError({"weight": "A weight cannot be below 0."})
        # No bands stored means the default bands are used.
        if self.bands:
            problems = check_bands(self.threshold_type, self.value, self.bands)
            if problems:
                raise ValidationError({"bands": problems})


SCORING_MODE_CHOICES = (
    ("advisory", "Advisory: shown beside the score the analyst types"),
    ("prefill", "Pre-fill: the computed score is the option's score"),
)


class ScoringRule(models.Model):
    """One rule of an assessment option's score (CA model spec, section 8.2).

    The rules of an option and metric are read in ``position`` order and
    the first active one whose ``condition`` holds gives the score. The
    condition is text in the small language of
    :mod:`ghostwriter.rolodex.scoring.rules`; it is checked when the rule is
    saved and is never run as code.
    """

    area = models.CharField("Area", max_length=32, help_text="The area of the option, such as external.")
    option = models.CharField("Option", max_length=64, help_text="The option the rule scores, such as osint.")
    metric = models.CharField(
        "Metric",
        max_length=64,
        default="score",
        help_text="The metric the rule scores. An option with one list of rules uses score.",
    )
    position = models.PositiveIntegerField(
        "Position", default=1, help_text="Rules are read in this order; the first that holds gives the score."
    )
    condition = models.TextField(
        "Condition",
        help_text="When the rule applies, such as unique_high > 0. Use true for a rule that always applies.",
    )
    score = models.PositiveSmallIntegerField("Score", help_text="The score the rule gives, from 1 to 6.")
    explanation = models.TextField(
        "Explanation",
        blank=True,
        default="",
        help_text="Shown beside the score. A name in braces, such as {unique_high}, is replaced by its value.",
    )
    active = models.BooleanField("Active", default=True, help_text="A rule that is not active is passed over.")
    version = models.PositiveIntegerField(
        "Version",
        default=1,
        editable=False,
        help_text="The version of the option's rules this rule was last saved in. Set by the server.",
    )

    class Meta:
        ordering = ["area", "option", "metric", "position"]
        verbose_name = "Scoring rule"
        verbose_name_plural = "Scoring rules"
        constraints = [
            models.UniqueConstraint(
                fields=["area", "option", "metric", "position"], name="unique_scoring_rule_position"
            ),
            models.CheckConstraint(check=Q(score__gte=1) & Q(score__lte=6), name="scoring_rule_score_1_to_6"),
        ]

    def __str__(self):
        return f"{self.area}.{self.option} {self.metric} #{self.position}"

    @property
    def option_id(self) -> str:
        return f"{self.area}.{self.option}"


class ScoringRuleRevision(models.Model):
    """The rules of one option as they stood at one version.

    Written whenever an option's rules change. A computed score is stored
    with the version it was worked out by, so this is what explains a
    stored score after the rules have moved on. Never edited.
    """

    area = models.CharField("Area", max_length=32)
    option = models.CharField("Option", max_length=64)
    version = models.PositiveIntegerField("Version")
    rules = models.JSONField("Rules", default=list, help_text="The option's rules at this version.")
    changed_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="+"
    )
    changed_at = models.DateTimeField("Changed", auto_now_add=True)

    class Meta:
        ordering = ["area", "option", "-version"]
        verbose_name = "Scoring rule revision"
        verbose_name_plural = "Scoring rule revisions"
        constraints = [
            models.UniqueConstraint(fields=["area", "option", "version"], name="unique_scoring_rule_revision"),
        ]

    def __str__(self):
        return f"{self.area}.{self.option} rules-{self.version}"


class OptionScoringMode(models.Model):
    """Whether an option's computed score is its score, or is only shown beside the typed one.

    An option with no row here keeps the default its definition names.
    Every option the rule table scores starts as advisory and is moved to
    pre-fill once its rules have been checked against completed projects
    (CA model spec, section 8.4).
    """

    area = models.CharField("Area", max_length=32)
    option = models.CharField("Option", max_length=64)
    mode = models.CharField("Mode", max_length=16, choices=SCORING_MODE_CHOICES, default="advisory")

    class Meta:
        ordering = ["area", "option"]
        verbose_name = "Option scoring mode"
        verbose_name_plural = "Option scoring modes"
        constraints = [
            models.UniqueConstraint(fields=["area", "option"], name="unique_option_scoring_mode"),
        ]

    def __str__(self):
        return f"{self.area}.{self.option}: {self.mode}"

    def clean(self):
        from ghostwriter.rolodex.scoring import registry

        super().clean()
        definition = registry.get_definition(self.area, self.option)
        if definition is None or not definition.has_scorer:
            raise ValidationError(f"{self.area}.{self.option} is not an option a score is worked out for.")


class VulnerabilityMatrixEntry(models.Model):
    """Store reusable remediation context for recurring Nexpose findings."""

    vulnerability = models.TextField(
        "Vulnerability",
        unique=True,
        help_text="Exact vulnerability title as presented in scanner CSV exports.",
    )
    action_required = models.TextField(
        "Action required",
        blank=True,
        default="",
        help_text="Guidance describing the remediation action that must be taken.",
    )
    remediation_impact = models.TextField(
        "Remediation impact",
        blank=True,
        default="",
        help_text="Business or technical impact associated with the remediation effort.",
    )
    vulnerability_threat = models.TextField(
        "Vulnerability threat",
        blank=True,
        default="",
        help_text="Threat statement explaining the risk posed by the vulnerability.",
    )
    category = models.CharField(
        "Category",
        max_length=255,
        blank=True,
        default="",
        help_text="Optional grouping or category for the vulnerability.",
    )

    short_action = models.CharField(
        "Short action",
        max_length=140,
        blank=True,
        default="",
        help_text="One line of action for the Express findings summary (140 characters at most)",
    )

    class Meta:
        ordering = ["vulnerability"]
        verbose_name = "Vulnerability matrix entry"
        verbose_name_plural = "Vulnerability matrix"

    def __str__(self):
        return self.vulnerability


class WebIssueMatrixEntry(models.Model):
    """Store curated impact and fix guidance for recurring web issues."""

    title = models.TextField(
        "Issue title",
        unique=True,
        help_text="Exact issue title as presented in burp.csv exports.",
    )
    impact = models.TextField(
        "Impact",
        blank=True,
        default="",
        help_text="Standardized impact statement for the issue.",
    )
    fix = models.TextField(
        "Fix",
        blank=True,
        default="",
        help_text="Recommended fix or remediation guidance for the issue.",
    )

    short_action = models.CharField(
        "Short action",
        max_length=140,
        blank=True,
        default="",
        help_text="One line of action for the Express findings summary (140 characters at most)",
    )

    class Meta:
        ordering = ["title"]
        verbose_name = "Web issue matrix entry"
        verbose_name_plural = "Web issue matrix"

    def __str__(self):
        return self.title


# The two fields that say whether a project is scoped by Profile, Depth and
# Size, and what that scope is. They are only ever written together, checked.
CA_PROTECTED_FIELDS = frozenset({"project_type", "project_type_id", "ca_scope"})


class FirewallArtifactsError(Exception):
    """The stored firewall results are out of date and could not be read again."""


# How long a request waits for another change to the same project's data to
# finish before it is told to try again.
PROJECT_DATA_LOCK_WAIT_SECONDS = 25


class ProjectBusyError(Exception):
    """Another request is still changing this project's data."""


class ProjectQuerySet(models.QuerySet):
    """Refuses bulk writes that would go round the type and scope check.

    ``Project.save()`` keeps the project type and the scope record in step.
    ``update()``, ``bulk_update()`` and ``bulk_create()`` do not call it, so
    here they refuse to write either field, or check each row first. This is
    the model's base manager as well as its default one, so the writes Django
    makes on a related object's behalf are refused in the same way.

    ``bulk_create()`` checks each object as the new row it would be. With
    ``update_conflicts`` it can also write to a row that is already there, and
    then only the fields it is told to: a candidate that is valid as a whole
    row says nothing about the row that results. So an upsert that would
    write either field is refused, like the other bulk writes.
    """

    @staticmethod
    def _refuse(fields, how):
        named = sorted(CA_PROTECTED_FIELDS.intersection(fields))
        if named:
            raise ValidationError(
                f"{', '.join(named)} cannot be written with {how}: save each project instead, "
                "so its type and scope are checked together."
            )

    def update(self, **kwargs):
        self._refuse(kwargs, "update()")
        return super().update(**kwargs)

    def bulk_update(self, objs, fields, *args, **kwargs):
        self._refuse(fields, "bulk_update()")
        return super().bulk_update(objs, fields, *args, **kwargs)

    def bulk_create(
        self,
        objs,
        batch_size=None,
        ignore_conflicts=False,
        update_conflicts=False,
        update_fields=None,
        unique_fields=None,
    ):
        if update_conflicts:
            self._refuse(update_fields or (), "bulk_create(update_conflicts=True)")
        objs = list(objs)
        for obj in objs:
            obj.enforce_ca_scope_invariant(stored=None)
        return super().bulk_create(
            objs,
            batch_size=batch_size,
            ignore_conflicts=ignore_conflicts,
            update_conflicts=update_conflicts,
            update_fields=update_fields,
            unique_fields=unique_fields,
        )


class Project(models.Model):
    objects = ProjectQuerySet.as_manager()

    """
    Stores an individual project, related to :model:`rolodex.Client`,
    :model:`rolodex.ProjectType`, and :model:`users.User`.
    """

    codename = models.CharField(
        "Project Codename",
        max_length=255,
        default="",
        blank=True,
        help_text="Give the project a codename (might be a ticket number, PMO reference, or something else)",
    )
    start_date = models.DateField("Start Date", max_length=12, help_text="Enter the start date of this project")
    end_date = models.DateField("End Date", max_length=12, help_text="Enter the end date of this project")
    description = models.TextField(
        "Description",
        default="",
        blank=True,
        help_text="Provide additional information about the project and planning",
    )
    workbook_file = models.FileField(
        "Workbook",
        upload_to="project_workbooks/",
        blank=True,
        null=True,
        help_text="Upload the JSON workbook that will be used to drive reporting questions",
    )
    workbook_data = models.JSONField(
        default=dict,
        blank=True,
        help_text="Parsed workbook data used to dynamically generate reporting questions",
    )
    data_artifacts = models.JSONField(
        default=dict,
        blank=True,
        help_text="Parsed supporting data derived from uploaded artifacts",
    )
    cap = models.JSONField(
        default=dict,
        blank=True,
        help_text="Corrective action plan values derived from workbook responses and supporting data",
    )
    data_responses = models.JSONField(
        default=dict,
        blank=True,
        help_text="Responses collected from the dynamic reporting data form",
    )
    risks = models.JSONField(
        default=dict,
        blank=True,
        help_text="Risk ratings derived from the uploaded workbook",
    )
    ai_review = models.JSONField(
        default=dict,
        blank=True,
        help_text="AI-generated review summaries organized by scoped subcards",
    )
    scoping = models.JSONField(
        default=default_project_scoping,
        blank=True,
        help_text="Track the selected scoping categories and their sub-options",
    )
    ca_scope = models.JSONField(
        "Cybersecurity Assessment Scope",
        null=True,
        blank=True,
        default=None,
        help_text="The Profile, Depth and Size scope record. Empty on a project scoped by tier",
    )
    slack_channel = models.CharField(
        "Project Slack Channel",
        max_length=255,
        default="",
        blank=True,
        help_text="Provide an Slack channel to be used for project notifications",
    )
    complete = models.BooleanField("Completed", default=False, help_text="Mark this project as complete")
    timezone = TimeZoneField(
        "Project Timezone",
        default="America/Los_Angeles",
        help_text="Timezone of the project / working hours",
    )
    start_time = models.TimeField(
        "Start Time",
        default=time(9, 00),
        null=True,
        blank=True,
        help_text="Select the start time for each day",
    )
    end_time = models.TimeField(
        "End Time",
        default=time(17, 00),
        null=True,
        blank=True,
        help_text="Select the end time for each day",
    )
    collab_note = models.TextField(
        "Collaborative Notes",
        default="",
        blank=True,
        null=False,
    )
    tags = TaggableManager(blank=True)

    bloodhound_api_root_url = models.CharField(
        max_length=255,
        verbose_name="BloodHound API URL",
        help_text="The URL of the BloodHound instance",
        default="",
        blank=True,
        validators=[validate_endpoint],
    )

    bloodhound_api_key_id = models.CharField(
        max_length=255,
        verbose_name="BloodHound API Key ID",
        help_text="The ID portion of a BloodHound API Key",
        default="",
        blank=True,
    )

    bloodhound_api_key_token = models.CharField(
        max_length=255,
        verbose_name="BloodHound API Key Token",
        help_text="The token portion of a BloodHound API Key",
        default="",
        blank=True,
    )

    bloodhound_results = models.JSONField(
        null=True,
        verbose_name="Bloodhound Data",
        editable=False,
    )

    # Foreign keys
    client = models.ForeignKey(
        "Client",
        on_delete=models.CASCADE,
        null=False,
        help_text="Select the client to which this project should be attached",
    )
    operator = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True)
    project_type = models.ForeignKey(
        "ProjectType",
        on_delete=models.PROTECT,
        null=False,
        help_text="Select a category for this project that best describes the work being performed",
    )

    extra_fields = models.JSONField(default=dict)

    def count_findings(self):
        """
        Count and return the number of findings across all reports associated with
        an individual :model:`rolodex.Project`.
        """
        finding_queryset = ReportFindingLink.objects.select_related("report", "report__project").filter(
            report__project=self.pk
        )
        return finding_queryset.count()

    count = property(count_findings)

    def get_scoping_weights(self):
        """Return the weighted scoping distribution for this project."""

        return build_scoping_weight_distribution(getattr(self, "scoping", None))

    scoping_weights = property(get_scoping_weights)

    def scoping_weight_gaps(self):
        """Return the options in scope that do not count with a weight of their own."""

        return scoping_weight_gaps(getattr(self, "scoping", None))

    # ------------------------------------------------------------------
    # Profile, Depth and Size scope. Everything else reads these helpers,
    # never the raw ``ca_scope`` JSON.
    # ------------------------------------------------------------------

    def _ca_scope_record(self) -> Dict[str, Any]:
        scope = getattr(self, "ca_scope", None)
        return scope if isinstance(scope, dict) and scope else {}

    def _ca_resolved(self) -> Dict[str, Any]:
        resolved = self._ca_scope_record().get("resolved")
        return resolved if isinstance(resolved, dict) else {}

    @property
    def is_ca_model(self) -> bool:
        """``True`` when this project is scoped by Profile, Depth and Size."""

        return bool(self._ca_scope_record())

    @property
    def ca_depth(self) -> Optional[str]:
        if not self.is_ca_model:
            return None
        depth = self._ca_scope_record().get("depth")
        return "comprehensive" if depth == "comprehensive" else "express"

    @property
    def ca_is_express(self) -> bool:
        return self.ca_depth == "express"

    @property
    def ca_users(self) -> Optional[int]:
        if not self.is_ca_model:
            return None
        users = self._ca_scope_record().get("users")
        return users if isinstance(users, int) and not isinstance(users, bool) else None

    @property
    def ca_band(self) -> Optional[str]:
        if not self.is_ca_model:
            return None
        band = self._ca_resolved().get("band")
        if band:
            return str(band)
        from ghostwriter.rolodex.ca_scope import band_for_users

        return band_for_users(self.ca_users or 1)["id"]

    @property
    def ca_profile_label(self) -> Optional[str]:
        if not self.is_ca_model:
            return None
        return self._ca_resolved().get("profile_label") or None

    @property
    def ca_engagement_name(self) -> Optional[str]:
        if not self.is_ca_model:
            return None
        from ghostwriter.rolodex.ca_scope import engagement_name

        return engagement_name(self.ca_depth)

    @property
    def ca_engagement_name_article(self) -> Optional[str]:
        if not self.is_ca_model:
            return None
        from ghostwriter.rolodex.ca_scope import engagement_name_with_article

        return engagement_name_with_article(self.ca_depth)

    def ca_item_in_scope(self, item_id: str) -> bool:
        """Return whether a model item is in scope. Always ``True`` on a legacy project."""

        if not self.is_ca_model:
            return True
        return item_id in (self._ca_resolved().get("item_ids") or [])

    def get_scoping_configuration(self):
        """Return the scoping categories and options that apply to this project."""

        return project_scoping_configuration(self.is_ca_model)

    def apply_ca_scope(
        self, scope: Optional[Dict[str, Any]], *, set_scoping: bool = True, user=None
    ) -> None:
        """Store a scope record and, by default, set ``scoping`` to what it resolves to.

        The record is checked by ``ca_scope.validated_scope``, which raises
        ``CaScopeError`` for one that cannot be saved. ``None`` clears it.
        """

        from ghostwriter.rolodex.ca_scope import validated_scope

        if not scope:
            self.ca_scope = None
            return
        rebuilt = validated_scope(scope, user=user, existing=self.ca_scope)
        self.ca_scope = rebuilt
        self.mark_ca_scope_validated(rebuilt)
        if set_scoping:
            self.scoping = normalize_project_scoping(rebuilt["resolved"]["scoping"])

    @staticmethod
    def _ca_scope_snapshot(scope) -> str:
        return json.dumps(scope, sort_keys=True, default=str)

    def mark_ca_scope_validated(self, scope) -> None:
        """Remember that ``scope`` came out of ``validated_scope`` and need not be resolved again.

        A copy of its content is kept, not the record itself, so a record
        changed in place afterwards no longer matches and is checked again.
        """

        self._ca_scope_validated = self._ca_scope_snapshot(scope)

    def _stored_ca_state(self, *, lock: bool = False, using=None):
        """Return ``(project_type_id, ca_scope)`` as saved, or ``None`` when no row has this key.

        Asked of the database by primary key, never taken from whether this
        object was loaded from it: an object built with the key of a project
        that exists writes to that project's row when it is saved.

        With ``lock`` the row is locked until the surrounding transaction
        ends, so what is read here is still what is stored when the save
        that follows is written.
        """

        if self.pk is None:
            return None
        rows = type(self)._base_manager.using(using).filter(pk=self.pk).order_by()
        if lock:
            rows = rows.select_for_update()
        found = list(rows.values_list("project_type_id", "ca_scope")[:1])
        return found[0] if found else None

    def _ca_fields_written(self, update_fields) -> Tuple[bool, bool]:
        """Whether a save with these ``update_fields`` writes the type, and the scope."""

        if update_fields is None:
            # Django leaves a deferred field out of a full save.
            deferred = self.get_deferred_fields()
            return "project_type_id" not in deferred, "ca_scope" not in deferred
        names = set(update_fields)
        return bool(names & {"project_type", "project_type_id"}), "ca_scope" in names

    def clean(self):
        """Report a type and scope that do not belong together as a form error."""

        super().clean()
        self.enforce_ca_scope_invariant()

    _STORED_UNKNOWN = object()

    def enforce_ca_scope_invariant(self, stored=_STORED_UNKNOWN, written=(True, True)):
        """Keep the project type and the scope record in step.

        Only a "Cybersecurity Assessment" project carries a scope, it cannot
        be saved without a valid one, and no other type keeps one. A project
        whose type and scope are both as they were saved is left alone, so
        an older record is not refused when something else is edited.

        What is checked is the row as it will be once the save is written,
        not this object: ``written`` says whether the type and the scope are
        each part of the save, and the one that is not is taken from what is
        stored. A change of both therefore has to be saved as both; a save
        that would write only one of them is refused, never completed with a
        value it was not asked to write.

        Called by ``save()`` whenever either field is written, so the rule
        holds for every write that goes through the model, and by ``clean()``
        so a form shows it as an error. The scope is resolved again here from
        its answers: a ``resolved`` section that was handed in is not trusted,
        and neither is who an adjustment says made it.
        """

        from ghostwriter.rolodex.ca_scope import (
            CA_PROJECT_TYPE_NAME,
            CaScopeError,
            validated_scope,
        )

        if stored is self._STORED_UNKNOWN:
            stored = self._stored_ca_state()
        type_written, scope_written = written
        if not stored:
            # Nothing is stored yet: the save writes the whole row.
            type_written = scope_written = True
        stored_type = stored[0] if stored else None
        stored_scope = (stored[1] or None) if stored else None
        type_id = self.project_type_id if type_written else stored_type
        scope = stored_scope
        if scope_written:
            scope = self.ca_scope if isinstance(self.ca_scope, dict) and self.ca_scope else None
        if not type_id:
            return
        if stored and stored_type == type_id and stored_scope == scope:
            return
        if type_id == self.project_type_id:
            type_name = self.project_type.project_type
        else:
            type_name = (
                ProjectType.objects.filter(pk=type_id).values_list("project_type", flat=True).first()
            )
        together = (
            " The project type and the scope are saved together: "
            "write both project_type and ca_scope in the same save."
        )
        if (type_name or "").strip() != CA_PROJECT_TYPE_NAME:
            if scope:
                message = "Only a Cybersecurity Assessment project carries a scope record."
                if not (type_written and scope_written):
                    message += together
                raise ValidationError({"ca_scope": message})
            return
        if not scope or not scope_written:
            message = "Enter the scope: the profile answers, the depth and the number of enabled users."
            if not (type_written and scope_written):
                message = "A Cybersecurity Assessment project is saved with its scope." + together
            raise ValidationError({"ca_scope": message})
        if getattr(self, "_ca_scope_validated", None) == self._ca_scope_snapshot(scope):
            return
        try:
            self.ca_scope = validated_scope(scope, existing=stored_scope)
        except CaScopeError as exc:
            raise ValidationError({"ca_scope": exc.messages}) from exc
        self.mark_ca_scope_validated(self.ca_scope)

    @property
    def ca_firewall_audits(self):
        """The Nipper audits this project's scope allows. ``None`` on a legacy project."""

        from ghostwriter.rolodex.ca_scope import firewall_audits

        return firewall_audits(self._ca_scope_record())

    def firewall_data_files(self) -> List["ProjectDataFile"]:
        """The uploaded firewall reports this project's firewall results are read from."""

        if not self.pk:
            return []
        return list(
            self.data_files.filter(
                Q(requirement_label__iexact="firewall_xml.xml")
                | Q(requirement_label="", file__iendswith="firewall_xml.xml")
            )
        )

    def firewall_data_file_ids(self) -> Set[int]:
        return {data_file.pk for data_file in self.firewall_data_files()}

    def _firewall_audits_for(self, type_id, scope) -> List[str]:
        """The Nipper audits this project would be read under with this type and scope."""

        from types import SimpleNamespace

        from ghostwriter.rolodex.ca_scope import firewall_audits
        from ghostwriter.rolodex.data_parsers import (
            nipper_effective_audits,
            resolve_project_type_name,
        )

        type_name = ProjectType.objects.filter(pk=type_id).values_list("project_type", flat=True).first()
        stand_in = SimpleNamespace(
            type=getattr(self, "type", None),
            workbook_data=self.workbook_data,
            extra_fields=self.extra_fields,
            project_type=SimpleNamespace(project_type=type_name),
        )
        record = scope if isinstance(scope, dict) and scope else None
        depth = None
        if record:
            depth = "comprehensive" if record.get("depth") == "comprehensive" else "express"
        return nipper_effective_audits(resolve_project_type_name(stand_in), depth, firewall_audits(record))

    def _note_firewall_policy_change(self, stored, using) -> None:
        """Mark firewall results of unknown provenance when the type they were read under changes.

        Results stored before the audits were recorded say nothing about
        what they were read under. That is left alone while the project
        stays as it was. Once its type changes to one that reads different
        audits, they can no longer be taken to match, and nothing shows it:
        so the change is written down here, with the audits before and
        after, and the results count as out of date until the report is read
        again. No audits are written in as if the old results had been
        checked. Called from ``save()`` with the project row locked.
        """

        current = (
            type(self)._base_manager.using(using).filter(pk=self.pk).values_list("data_artifacts", flat=True).first()
        )
        artifacts = dict(current) if isinstance(current, dict) else {}
        if isinstance(artifacts.get(FIREWALL_AUDITS_KEY), list):
            # Recorded: the comparison with what applies now already shows a change.
            return
        if "firewall_findings" not in artifacts and "firewall_metrics" not in artifacts:
            return
        noted = artifacts.get(FIREWALL_POLICY_CHANGED_KEY)
        previous = (
            list(noted["previous_audits"])
            if isinstance(noted, dict) and isinstance(noted.get("previous_audits"), list)
            else self._firewall_audits_for(stored[0], stored[1])
        )
        now = self.effective_firewall_audits
        was_scoped = isinstance(stored[1], dict) and bool(stored[1])
        if previous == now and not was_scoped:
            if noted is None:
                return
            # Back under the audits it started with.
            artifacts.pop(FIREWALL_POLICY_CHANGED_KEY, None)
        else:
            artifacts[FIREWALL_POLICY_CHANGED_KEY] = {"previous_audits": previous, "audits": now}
        type(self)._base_manager.using(using).filter(pk=self.pk).update(data_artifacts=artifacts)
        mine = self.data_artifacts if isinstance(self.data_artifacts, dict) else None
        # The object's own copy follows only when it holds the results the note
        # is about. One that does not (built fresh for this key, not loaded) is
        # about to replace the stored results with whatever it carries.
        if mine is not None and ("firewall_findings" in mine or "firewall_metrics" in mine):
            if FIREWALL_POLICY_CHANGED_KEY in artifacts:
                self.data_artifacts[FIREWALL_POLICY_CHANGED_KEY] = artifacts[FIREWALL_POLICY_CHANGED_KEY]
            else:
                self.data_artifacts.pop(FIREWALL_POLICY_CHANGED_KEY, None)
        elif mine is not None:
            mine.pop(FIREWALL_POLICY_CHANGED_KEY, None)

    @property
    def firewall_artifacts_stale(self) -> bool:
        """``True`` when the stored firewall results are not what the uploaded report gives now.

        The results record the audits they were read under and which upload
        they were read from, as the file and the version of it that storage
        reported. They are current only while both still hold: the audits
        are the ones the scope or tier reads now, and the upload is still
        that file at that version. A report replaced under the same record,
        one that can no longer be found, and results that do not say where
        they came from all count as out of date, and have to be read again.

        Whether an upload is there to read them from does not come into it. A
        project with no firewall upload is not out of date for that alone, and
        results marked as out of date do not stop being so because the upload
        they would be read from is gone.
        """

        return self.firewall_artifacts_stale_for(self.data_artifacts)

    def firewall_artifacts_stale_for(self, artifacts: Any) -> bool:
        """The same question as ``firewall_artifacts_stale``, asked of ``artifacts``.

        A rebuild asks it of the results it has just read, before they are
        stored, so that what is scored from them is checked against the
        same facts that decide whether a firewall report must be read again.
        """

        from ghostwriter.rolodex.data_parsers import data_file_matches_version

        artifacts = artifacts if isinstance(artifacts, dict) else {}
        recorded = artifacts.get(FIREWALL_AUDITS_KEY)
        source = artifacts.get(FIREWALL_SOURCE_KEY)
        files = {data_file.pk: data_file for data_file in self.firewall_data_files()}
        if not files:
            # No report to read. That makes nothing current: results that say
            # they came from one are left over, a report that could not be
            # read is still unread, and results noted as read under a type
            # the project no longer has are still that. Only results that say
            # nothing at all, on a project nothing has changed about, are
            # left as they are.
            return (
                isinstance(recorded, list)
                or isinstance(source, dict)
                or bool(artifacts.get(FIREWALL_PARSE_ERROR_KEY))
                or bool(artifacts.get(FIREWALL_POLICY_CHANGED_KEY))
            )
        if artifacts.get(FIREWALL_PARSE_ERROR_KEY):
            # The report could not be read last time. Whatever is stored is not its results.
            return True
        if isinstance(recorded, list):
            if list(recorded) != self.effective_firewall_audits:
                return True
            # The audits match, which says nothing about the evidence: the
            # results also have to name the upload they came from, and it
            # has to be that upload still, unchanged.
            if not isinstance(source, dict) or source.get("file_id") not in files:
                return True
            return not data_file_matches_version(files[source["file_id"]], source)
        # Nothing recorded. On a scoped project the results cannot be trusted
        # to match the scope. A tier project's results from before the record
        # was kept are left as they are while nothing about them has changed:
        # not once the project's type has moved to other audits, and not
        # while a new firewall upload is waiting to be read.
        if self.ca_firewall_audits is not None:
            return True
        if artifacts.get(FIREWALL_POLICY_CHANGED_KEY):
            return True
        processing = artifacts.get("processing_uploads")
        return isinstance(processing, dict) and "firewall_xml" in processing

    @property
    def effective_firewall_audits(self) -> List[str]:
        """The Nipper audits this project's firewall report is read under now.

        From the scope on a scoped project, from the tier on any other.
        """

        from ghostwriter.rolodex.data_parsers import (
            nipper_effective_audits,
            resolve_project_type_name,
        )

        depth = self.ca_depth if isinstance(self.ca_depth, str) else None
        return nipper_effective_audits(resolve_project_type_name(self), depth, self.ca_firewall_audits)

    @property
    def firewall_parse_error(self) -> str:
        """Why the uploaded firewall report could not be read, or ``""``."""

        artifacts = self.data_artifacts if isinstance(self.data_artifacts, dict) else {}
        error = artifacts.get(FIREWALL_PARSE_ERROR_KEY)
        if isinstance(error, dict):
            return str(error.get("message") or "The firewall report could not be read.")
        return ""

    def _firewall_results_have_no_source(self) -> bool:
        """Whether there are firewall results that no upload, present or recorded, stands behind."""

        artifacts = self.data_artifacts if isinstance(self.data_artifacts, dict) else {}
        if "firewall_findings" not in artifacts and "firewall_metrics" not in artifacts:
            return False
        if isinstance(artifacts.get(FIREWALL_AUDITS_KEY), list) or isinstance(
            artifacts.get(FIREWALL_SOURCE_KEY), dict
        ):
            return False
        return not self.firewall_data_files()

    def refresh_stale_firewall_artifacts(self) -> bool:
        """Read the firewall report again when its results are out of date. Returns whether it did.

        The uploaded report is kept: only what was derived from it is rebuilt,
        and the findings, the workbook values and the CAP are saved together.
        The project row is locked while that happens, so the scope cannot
        change under a rebuild and leave its results marked current.

        Raises :class:`FirewallArtifactsError` when the results are still out
        of date afterwards, which is when the report cannot be read. Nothing
        is saved in that case: what was stored stays as it was, still out of
        date, and is never marked current.

        With no uploaded report left there is nothing to read again. Results
        that name the upload they came from are then left over from it and
        are cleared with everything derived from them, as when the upload is
        removed in the project. Results that never named one (stored before
        that was recorded) are not: rebuilding from nothing would delete the
        only copy and leave the project looking current. They stay as they
        are, out of date, and this raises, until a firewall report is
        uploaded or the project goes back to the type they were read under.
        """

        if not self.pk or not self.firewall_artifacts_stale:
            return False
        fields = ("data_artifacts", "data_responses", "cap", "workbook_data", "risks")
        with transaction.atomic():
            locked = type(self).objects.select_for_update().get(pk=self.pk)
            rebuilt = locked.firewall_artifacts_stale
            if rebuilt:
                if locked._firewall_results_have_no_source():
                    raise FirewallArtifactsError(
                        "The firewall results were read under a different project type and there is no "
                        "uploaded firewall report to read them from again."
                    )
                locked.rebuild_data_artifacts(changed_file_ids=locked.firewall_data_file_ids())
                if locked.firewall_artifacts_stale:
                    reason = locked.firewall_parse_error or "The firewall results could not be rebuilt."
                    # Leaving the block with an error undoes the rebuild.
                    raise FirewallArtifactsError(reason)
        for field in fields:
            setattr(self, field, getattr(locked, field))
        return rebuilt

    class Meta:
        ordering = ["-start_date", "end_date", "client", "project_type"]
        verbose_name = "Project"
        verbose_name_plural = "Projects"
        # Django writes through the base manager when a project is added to
        # another object's set (``project_type.project_set.add(project)`` is
        # an ``update()`` of ``project_type``). With the plain base manager
        # that went round ``ProjectQuerySet``. It filters nothing, so it is
        # safe as the base manager.
        base_manager_name = "objects"
        # constraints = [
        #     models.CheckConstraint(
        #         check=models.Q(
        #             bloodhound_api_root_url="",
        #             bloodhound_api_key_id="",
        #             bloodhound_api_key_token=""
        #         ) | models.Q(
        #             ~models.Q(bloodhound_api_root_url="") &
        #             ~models.Q(bloodhound_api_key_id="") &
        #             ~models.Q(bloodhound_api_key_token="")
        #         ),
        #         name="rolodex_project_bloodhound_all_or_none_set",
        #         #violation_error_message="Incomplete BloodHound API Configuration",
        #     ),
        # ]

    def get_absolute_url(self):
        return reverse("rolodex:project_detail", args=[str(self.id)])

    def has_bloodhound_api(self) -> bool:
        return self.bloodhound_api_root_url != "" and self.bloodhound_api_key_id != "" and self.bloodhound_api_key_token != ""

    def __str__(self):
        return f"{self.start_date} {self.client} {self.project_type} ({self.codename})"

    @classmethod
    def for_user(cls, user):
        """
        Retrieve a filtered list of :model:`rolodex.Project` entries based on the user's role.

        Privileged users will receive all entries. Non-privileged users will receive only those entries to which they
        have access.
        """
        if user.is_privileged:
            return cls.objects.select_related("client").all().order_by("complete", "client")
        return (
            cls.objects.select_related("client")
            .filter(
                Q(client__clientinvite__user=user)
                | Q(projectinvite__user=user)
                | Q(projectassignment__operator=user)
            )
            .order_by("complete", "client")
        )

    @classmethod
    def user_can_create(cls, user) -> bool:
        return user.is_privileged

    def user_can_view(self, user) -> bool:
        return self.for_user(user).filter(pk=self.pk).exists()

    @classmethod
    def user_viewable(cls, user):
        return cls.for_user(user)

    def user_can_edit(self, user) -> bool:
        return self.user_can_view(user)

    def user_can_delete(self, user) -> bool:
        return self.user_can_view(user)

    def build_risk_summary(self, workbook_data: Any = None) -> Dict[str, str]:
        """Return the risk summary ``workbook_data`` gives for this project (its own workbook by default).

        The one way a project's risks are worked out, for the stored
        ``risks`` and for anything that reads a workbook directly: the
        project's scope decides which results are current, and the report
        card decides the grades.
        """

        from ghostwriter.rolodex.risk import build_project_risk_summary

        if workbook_data is None:
            workbook_data = getattr(self, "workbook_data", {})

        in_scope = None
        if getattr(self, "is_ca_model", False):
            # The scope of a project scoped by profile, depth and size says
            # which results are current: one stored for an option or an
            # area outside it is not carried into the summary.
            from ghostwriter.rolodex.workbook import scoping_option_selected

            scoping = normalize_project_scoping(getattr(self, "scoping", {}))
            configuration = self.get_scoping_configuration()

            def in_scope(area, option=None):
                # Only what the scope model knows can be out of it: a result
                # kept under an older name is read as it always was.
                known = configuration.get(area)
                if not isinstance(known, dict):
                    return True
                area_scope = scoping.get(area)
                area_selected = bool(area_scope.get("selected")) if isinstance(area_scope, dict) else False
                if option is None:
                    return area_selected
                if scoping_option_selected(scoping, area, option):
                    return True
                return area_selected and option not in (known.get("options") or {})

        return build_project_risk_summary(workbook_data, in_scope)

    def update_risks_from_workbook(self) -> Dict[str, str]:
        """Update ``risks`` based on the current ``workbook_data`` contents."""

        summary = self.build_risk_summary()
        self.risks = summary
        return summary

    def current_risks(self) -> Dict[str, str]:
        """Return the risks this project's workbook and scope give now.

        ``risks`` is the copy each save of the workbook stores. A project
        last saved by an older version of the application holds what that
        version worked out, until its next save. Whatever is put in a
        report or decides what a person is shown reads this, so it cannot
        carry a rating the project no longer has. ``refresh_project_risks``
        lists the projects whose stored copy differs, and brings it up to
        date.
        """

        return self.build_risk_summary()

    def save(self, force_insert=False, force_update=False, using=None, update_fields=None):
        # Django's own arguments, by name: a save is checked for the fields
        # it writes, however the caller passed them.
        options = {
            "force_insert": force_insert,
            "force_update": force_update,
            "using": using,
            "update_fields": update_fields,
        }
        # The type and the scope are checked whenever either is written:
        # Django does not call clean() on save, so this is the one place
        # every write through the model passes. The stored row is locked
        # from the check to the write, so two saves cannot each pass against
        # the same stored values and leave a pair that neither was shown.
        written = self._ca_fields_written(update_fields)
        if any(written):
            using = using or router.db_for_write(type(self), instance=self)
            options["using"] = using
            with transaction.atomic(using=using):
                # Whether this writes to a row that is already there is asked
                # of the database, by key. An object that was never loaded
                # but carries an existing project's key updates that project,
                # and with ``update_fields`` only the fields named. Only a
                # forced insert cannot touch a stored row: it adds one or fails.
                stored = None if force_insert else self._stored_ca_state(lock=True, using=using)
                self.enforce_ca_scope_invariant(stored=stored, written=written)
                if stored and written[0] and stored[0] != self.project_type_id:
                    self._note_firewall_policy_change(stored, using)
                self._save_refreshing_risks(**options)
            return
        self._save_refreshing_risks(**options)

    def _save_refreshing_risks(self, **kwargs):
        update_fields = kwargs.get("update_fields")
        update_field_set = set(update_fields) if update_fields is not None else None
        should_refresh = update_fields is None or (
            update_field_set is not None and "workbook_data" in update_field_set
        )

        if should_refresh:
            self.update_risks_from_workbook()
            if update_fields is not None:
                updated = set(update_fields)
                updated.add("risks")
                kwargs["update_fields"] = list(updated)

        super().save(**kwargs)

    def lock_for_data_update(self, wait_seconds: Optional[int] = None) -> None:
        """Take this project's row lock and reload the project as it is stored now.

        The uploaded evidence, the workbook values and everything derived
        from them are kept in a few JSON fields that are read, changed and
        saved back whole. Two requests doing that at once would each start
        from the same stored values, and the later save would undo the
        earlier one. Every path that changes those fields calls this first:
        the second caller waits here, then works from what the first one
        saved. The lock is held until the surrounding transaction ends, so
        this must be called inside one (a web request is; a background task
        opens its own).

        Raises :class:`ProjectBusyError` when the lock is not free within
        ``wait_seconds``, and the project's ``DoesNotExist`` when it has
        been deleted.
        """

        using = router.db_for_write(type(self), instance=self)
        connection = connections[using]
        if not connection.in_atomic_block:
            raise transaction.TransactionManagementError(
                "lock_for_data_update() must be called inside a transaction."
            )
        wait = PROJECT_DATA_LOCK_WAIT_SECONDS if wait_seconds is None else wait_seconds
        timed = connection.vendor == "postgresql" and wait and wait > 0
        try:
            # A savepoint, so that a lock that cannot be had leaves the
            # request's own transaction usable for the answer.
            with transaction.atomic(using=using):
                if timed:
                    with connection.cursor() as cursor:
                        cursor.execute("SET LOCAL lock_timeout = %s", [f"{int(wait)}s"])
                locked = (
                    type(self)
                    ._base_manager.using(using)
                    .select_for_update()
                    .filter(pk=self.pk)
                    .values_list("pk", flat=True)
                    .first()
                )
                if timed:
                    with connection.cursor() as cursor:
                        cursor.execute("SET LOCAL lock_timeout = DEFAULT")
        except OperationalError as exc:
            raise ProjectBusyError("The project's data is being changed by another request.") from exc
        if locked is None:
            raise type(self).DoesNotExist("The project no longer exists.")
        self.refresh_from_db(using=using)

    def rebuild_data_artifacts(self, *, changed_file_ids: Optional[Set[int]] = None) -> None:
        """Rebuild supporting data artifacts derived from uploaded files.

        The caller holds the project's data lock (:meth:`lock_for_data_update`),
        taken before it read the values it changed.

        ``changed_file_ids`` is forwarded to
        ``data_parsers.build_project_artifacts`` -- see its docstring for
        what it does and why. ``None`` (the default) reparses every
        uploaded file, exactly as before this parameter existed.
        """

        from ghostwriter.rolodex.data_parsers import (
            ATTACK_PATHS_CAP_ISSUES,
            NEXPOSE_ARTIFACT_KEYS,
            NEXPOSE_METRICS_KEY_MAP,
            build_ad_risk_contrib,
            build_project_artifacts,
            build_workbook_ad_attack_paths_response,
            without_generated_attack_paths_keys,
            build_workbook_ad_response,
            build_workbook_dns_response,
            build_workbook_firewall_response,
            build_workbook_password_response,
            coerce_cap_score,
            load_dns_soa_cap_map,
            load_ad_threshold_map,
            load_general_cap_map,
        )
        from ghostwriter.rolodex.ad_attack_paths_scoring import (
            ATTACK_PATHS_METRIC_KEYS,
            deferred_check_run_statuses,
            deferred_report_states,
            derived_domain_values,
            score_attack_paths,
        )
        from ghostwriter.rolodex.workbook_entry import (
            _as_decimal,
            _normalize_score_map,
            _score_to_risk,
            compute_category_score_summary,
        )
        from ghostwriter.rolodex.workbook_metrics import (
            derive_nexpose_workbook_section,
            derive_web_workbook_section,
        )
        from ghostwriter.rolodex.option_uploads import OPTION_UPLOAD_FILES_KEY
        from ghostwriter.rolodex.scoring import registry as option_registry
        from ghostwriter.rolodex.scoring.apply import apply_option_scorers, derive_option_data
        from ghostwriter.rolodex.scoring.context import set_attack_path_cap_facts
        from ghostwriter.rolodex.scoring.endpoint_cloud import project_wifi_assessed
        from ghostwriter.rolodex.password_scope import (
            blank_cracking_summary,
            password_cracking_in_scope,
            scoped_response as scoped_password_response,
        )

        # Hash cracking is its own scope item on a Profile, Depth and Size
        # project. Out of scope, its stored answers reach no report value
        # and raise no corrective action.
        cracking_in_scope = password_cracking_in_scope(self)
        from ghostwriter.rolodex.ad_hygiene_scoring import (
            AD_HYGIENE_METRICS,
            inactive_days as ad_inactive_days,
            past_threshold as ad_past_threshold,
            prefill_risk_words as prefill_ad_risk_words,
            threshold_entry as ad_threshold_entry,
        )
        from ghostwriter.rolodex.ad_thresholds import INACTIVE_DAYS_PLACEHOLDER
        from ghostwriter.rolodex.scoring.attack_paths import (
            CONTEXT_RESULT_KEY as ATTACK_PATHS_CONTEXT_RESULT_KEY,
        )

        # A project scoped by tier works its report card grades out when its scores are saved.
        # The rebuild that works out again the attack-path values of earlier rules is the one
        # exception: the IAM and overall grades then follow the new values, as the next save of
        # the Scoring card would make them, unless the analyst set them by hand (review CW-AD-02).
        from ghostwriter.rolodex.ad_attack_paths_scoring import attack_paths_projection_current
        from ghostwriter.rolodex.scoring.apply import ensure_report_card_provenance, follow_stored_area_grades

        follow_attack_path_grades = (
            not self.is_ca_model
            and bool(normalize_project_scoping(self.scoping).get("iam", {}).get("selected"))
            and not attack_paths_projection_current(self)
        )
        if follow_attack_path_grades:
            # Which grades were set by hand, judged before any total changes below.
            ensure_report_card_provenance(self)

        existing_artifacts = dict(self.data_artifacts or {})
        artifacts = build_project_artifacts(self, changed_file_ids=changed_file_ids)

        ad_artifacts = (
            existing_artifacts.get("ad") if isinstance(existing_artifacts.get("ad"), Mapping) else None
        )
        attack_paths_artifacts = (
            existing_artifacts.get("ad_attack_paths")
            if isinstance(existing_artifacts.get("ad_attack_paths"), Mapping)
            else None
        )

        for preserved_key in ("dns_records", "password"):
            if preserved_key in existing_artifacts and preserved_key not in artifacts:
                artifacts[preserved_key] = existing_artifacts[preserved_key]

        # The cloud benchmark results are kept in tables of their own. Their
        # counts are worked out again here each time, for the cards and the
        # scores: nothing of a check's text is put in the artifacts.
        if self.is_ca_model and self.pk:
            from ghostwriter.rolodex import benchmark_results

            # Only for the platforms in scope now. What is held for a
            # platform taken out of scope stays in its tables, for a return
            # to that scope, and is in no summary, card, score or report.
            from ghostwriter.rolodex.scoring.benchmarks import platforms_of_project

            benchmark_summary = benchmark_results.summary(self, platforms=platforms_of_project(self))
            if benchmark_summary:
                artifacts[benchmark_results.SUMMARY_KEY] = benchmark_summary
            # Which rows those counts were worked out from. A reader that
            # finds the rows have moved on works the counts out again first
            # (``benchmark_results.refresh_projection``).
            artifacts[benchmark_results.STAMP_KEY] = benchmark_results.projection_stamp(self)

        # Which rules the attack-path values below are worked out by, for both kinds of
        # project: a reader finding an older mark rebuilds first (review CW-AD-02).
        from ghostwriter.rolodex.ad_attack_paths_scoring import AAP_PROJECTION_KEY, AAP_PROJECTION_VERSION

        artifacts[AAP_PROJECTION_KEY] = AAP_PROJECTION_VERSION

        for key in (
            "osint",
            "osint_file_name",
            "snmp",
            "snmp_file_name",
            "snmp_hosts",
            FIREWALL_XML_FILE_NAME_KEY,
            WIRELESS_DATA_FILE_NAME_KEY,
            SQL_DATA_FILE_NAME_KEY,
            CLOUD_MANAGEMENT_FILE_NAME_KEY,
            IAM_MANAGEMENT_FILE_NAME_KEY,
            SYSTEM_CONFIGURATION_FILE_NAME_KEY,
            BURP_XML_FILE_NAME_KEY,
        ):
            if key in existing_artifacts and key not in artifacts:
                artifacts[key] = existing_artifacts[key]

        # Rows uploaded through an option card (rolodex/option_uploads.py), and
        # the record of what was uploaded, live only in data_artifacts.
        for key in (*option_registry.upload_artifact_keys(), OPTION_UPLOAD_FILES_KEY):
            if key in existing_artifacts and key not in artifacts:
                artifacts[key] = existing_artifacts[key]

        # What each facility's survey workbook gave (CA collection additions spec D.2),
        # kept in step with the survey files the project still holds.
        from ghostwriter.rolodex.scoring import wireless_extra

        for key in (wireless_extra.SURVEY_KEY, wireless_extra.SURVEY_FILES_KEY):
            if key in existing_artifacts and key not in artifacts:
                artifacts[key] = existing_artifacts[key]
        if wireless_extra.SURVEY_KEY in artifacts:
            stored_workbook = self.workbook_data if isinstance(self.workbook_data, dict) else {}
            wireless_extra.reconcile_survey(
                artifacts, stored_workbook.get("wireless"), wireless_extra.survey_files(self)
            )
        elif getattr(self, "is_ca_model", False) and WIRELESS_DATA_FILE_NAME_KEY in artifacts:
            # Where no survey is kept per facility, the single-file key may still name a facility's
            # workbook since removed: it stays only as the exact stored name of the one file held for
            # no facility, never worked back from it (reviews CW-CC-03-R3, -R4).
            if wireless_extra.unassigned_alias(artifacts, wireless_extra.survey_files(self)) is None:
                artifacts.pop(WIRELESS_DATA_FILE_NAME_KEY, None)
        if getattr(self, "is_ca_model", False):
            # A follow-on wireless file stored before files were kept per facility is moved under its
            # facility, or under "not stated" (CA collection additions spec D.3).
            from ghostwriter.rolodex.scoring.facilities import adopt_unscoped, legacy_scope

            stored_workbook = self.workbook_data if isinstance(self.workbook_data, dict) else {}
            where = legacy_scope(stored_workbook.get("wireless"))
            for spec in wireless_extra.FACILITY_UPLOADS:
                adopt_unscoped(artifacts, wireless_extra.OPTION_ID, spec, where)

        if ad_artifacts and "ad" not in artifacts:
            artifacts["ad"] = dict(ad_artifacts)

        if attack_paths_artifacts and "ad_attack_paths" not in artifacts:
            artifacts["ad_attack_paths"] = dict(attack_paths_artifacts)

        endpoint_artifact = existing_artifacts.get("endpoint")
        if isinstance(endpoint_artifact, dict):
            existing_endpoint = artifacts.get("endpoint")
            if isinstance(existing_endpoint, dict):
                merged_endpoint = dict(endpoint_artifact)
                merged_endpoint.update(existing_endpoint)
                artifacts["endpoint"] = merged_endpoint
            else:
                artifacts["endpoint"] = endpoint_artifact

        existing_responses = dict(self.data_responses or {})
        existing_cap = dict(self.cap or {})
        for key in NEXPOSE_ARTIFACT_KEYS:
            existing_responses.pop(key, None)

        workbook_payload = normalize_workbook_payload(
            getattr(self, "workbook_data", None)
        )

        # What a domain's attack-path files add to its entry beyond the
        # counts the page posts (rows a file could not read, the
        # virtualization and backup inventory, whether the domain is synced
        # to Entra ID) is worked out again here from the stored rows. So is
        # how the audit run reported each deferred AD check, from the
        # domain's stored ``_AD.log``.
        attack_paths_area = workbook_payload.get("ad_attack_paths")
        attack_paths_rows = artifacts.get("ad_attack_paths")
        ad_log_artifacts = artifacts.get("ad") if isinstance(artifacts.get("ad"), dict) else {}
        if isinstance(attack_paths_area, dict) and isinstance(attack_paths_area.get("domains"), list):
            for domain_entry in attack_paths_area["domains"]:
                if not isinstance(domain_entry, dict):
                    continue
                domain_name = str(domain_entry.get("domain") or domain_entry.get("name") or "").strip().lower()
                domain_rows = attack_paths_rows.get(domain_name) if isinstance(attack_paths_rows, dict) else None
                domain_entry.update(derived_domain_values(domain_rows))
                ad_log_entry = ad_log_artifacts.get(domain_name) if isinstance(ad_log_artifacts, dict) else None
                run_statuses = deferred_check_run_statuses(
                    ad_log_entry.get("ad_log") if isinstance(ad_log_entry, dict) else None
                )
                domain_entry.update(run_statuses)
                # What a report may say of each deferred check's count (rows read in full or not).
                domain_entry.update(deferred_report_states(domain_rows, run_statuses))

        # Work the rows uploaded through the option cards into workbook values
        # before anything below reads them.
        option_context = derive_option_data(self, workbook_payload, artifacts)

        endpoint_state = (
            workbook_payload.get("endpoint")
            if isinstance(workbook_payload.get("endpoint"), Mapping)
            else {}
        )
        active_endpoint_domains: set[str] = set()
        removed_endpoint_domains: set[str] = set()
        endpoint_domains_provided = False
        if isinstance(endpoint_state, Mapping):
            entries = (
                endpoint_state.get("domains")
                if isinstance(endpoint_state.get("domains"), list)
                else []
            )
            endpoint_domains_provided = isinstance(endpoint_state.get("domains"), list)
            for entry in entries:
                if not isinstance(entry, Mapping):
                    continue
                name = (entry.get("domain") or entry.get("name") or "").strip()
                if name:
                    active_endpoint_domains.add(name.lower())

            removed_entries = (
                endpoint_state.get("removed_ad_domains")
                if isinstance(endpoint_state.get("removed_ad_domains"), list)
                else []
            )
            for entry in removed_entries:
                name = (entry or "").strip()
                if name:
                    removed_endpoint_domains.add(name.lower())

        endpoint_artifacts = artifacts.get("endpoint")
        if isinstance(endpoint_artifacts, dict):
            if (
                endpoint_domains_provided
                and not active_endpoint_domains
                and not removed_endpoint_domains
            ):
                artifacts.pop("endpoint", None)
            else:
                endpoint_artifacts = dict(endpoint_artifacts)
                domain_records = (
                    endpoint_artifacts.get("domains")
                    if isinstance(endpoint_artifacts.get("domains"), list)
                    else []
                )

                filtered_domains: list[dict[str, Any]] = []
                for record in domain_records:
                    if not isinstance(record, Mapping):
                        continue
                    domain_value = (record.get("domain") or record.get("name") or "").strip()
                    domain_key = domain_value.lower()
                    if not domain_key:
                        continue
                    if removed_endpoint_domains and domain_key in removed_endpoint_domains:
                        continue
                    if active_endpoint_domains and domain_key not in active_endpoint_domains:
                        continue
                    filtered_domains.append(dict(record))

                metrics_map = (
                    endpoint_artifacts.get("metrics")
                    if isinstance(endpoint_artifacts.get("metrics"), dict)
                    else {}
                )
                filtered_metrics = {}
                for domain_key, payload in metrics_map.items():
                    if removed_endpoint_domains and domain_key in removed_endpoint_domains:
                        continue
                    if active_endpoint_domains and domain_key not in active_endpoint_domains:
                        continue
                    filtered_metrics[domain_key] = payload

                if filtered_domains:
                    endpoint_artifacts["domains"] = filtered_domains
                else:
                    endpoint_artifacts.pop("domains", None)

                if filtered_metrics:
                    endpoint_artifacts["metrics"] = filtered_metrics
                else:
                    endpoint_artifacts.pop("metrics", None)

                if endpoint_artifacts:
                    artifacts["endpoint"] = endpoint_artifacts
                else:
                    artifacts.pop("endpoint", None)
        elif "endpoint" in artifacts:
            artifacts.pop("endpoint", None)

        def _safe_int(value: Any) -> int:
            if isinstance(value, bool):
                return int(value)
            # Never raises: infinity and a figure too large to be a count give 0.
            return stored_int(value, 0)

        def _normalize_cap_value(value: Any) -> str:
            if value in (None, ""):
                return ""
            return str(value).strip()

        def _is_truthy(value: Any) -> bool:
            if isinstance(value, bool):
                return value
            if value in (None, ""):
                return False
            if isinstance(value, str):
                text = value.strip().lower()
                if not text:
                    return False
                return text in {"true", "1", "yes", "y"}
            if isinstance(value, (int, float)):
                return bool(value)
            return bool(value)

        def _normalize_issue_key(value: Any) -> str:
            if value in (None, ""):
                return ""
            return str(value).strip().lower()

        def _apply_nexpose_metrics(metrics_key: str, workbook_key: str) -> None:
            metrics_payload = artifacts.get(metrics_key)
            if not isinstance(metrics_payload, dict):
                return

            # Derivation shared with the Scan Processing page (workbook_metrics.py).
            workbook_payload[workbook_key] = derive_nexpose_workbook_section(
                metrics_payload, workbook_payload.get(workbook_key)
            )

        def _apply_web_metrics() -> None:
            metrics_payload = artifacts.get("web_metrics")
            if not isinstance(metrics_payload, dict):
                return

            summary = metrics_payload.get("summary")
            if not isinstance(summary, dict):
                return

            # Derivation shared with the Scan Processing page (workbook_metrics.py).
            workbook_payload["web"] = derive_web_workbook_section(
                metrics_payload, workbook_payload.get("web")
            )

        def _apply_firewall_metrics() -> None:
            metrics_payload = artifacts.get("firewall_metrics")
            if not isinstance(metrics_payload, dict):
                return

            summary = metrics_payload.get("summary")
            devices = metrics_payload.get("devices")

            firewall_payload = workbook_payload.get("firewall")
            if not isinstance(firewall_payload, dict):
                firewall_payload = {}

            if isinstance(summary, dict):
                def _normalize_type(value: Any) -> Optional[str]:
                    if value in (None, ""):
                        return None
                    text = str(value).strip()
                    normalized = text.lower()
                    if normalized == "config":
                        return "Configuration"
                    if normalized == "rules":
                        return "Rules"
                    if normalized == "even":
                        return "Even"
                    return text

                firewall_payload.update(
                    {
                        "unique": _safe_int(summary.get("unique")),
                        "unique_high": _safe_int(summary.get("unique_high")),
                        "unique_med": _safe_int(summary.get("unique_med")),
                        "unique_low": _safe_int(summary.get("unique_low")),
                        "majority_type": _normalize_type(summary.get("majority_type")),
                        "majority_count": _safe_int(summary.get("majority_count")),
                        "minority_type": _normalize_type(summary.get("minority_type")),
                        "minority_count": _safe_int(summary.get("minority_count")),
                        "complexity_count": _safe_int(summary.get("complexity_count")),
                    }
                )

            if isinstance(devices, list):
                normalized_devices: list[Dict[str, Any]] = []
                for device in devices:
                    if not isinstance(device, dict):
                        continue
                    entry: Dict[str, Any] = {}
                    name_value = (device.get("device") or device.get("name") or "").strip()
                    if name_value:
                        entry["device"] = name_value
                    for field in ("total_high", "total_med", "total_low"):
                        if field in device:
                            entry[field] = _safe_int(device.get(field))
                    if "ood" in device:
                        ood_value = str(device.get("ood") or "").strip().lower()
                        entry["ood"] = "yes" if ood_value in {"yes", "true", "1", "y"} else "no"
                    if entry:
                        normalized_devices.append(entry)
                firewall_payload["devices"] = normalized_devices

            workbook_payload["firewall"] = firewall_payload

        def _build_nexpose_cap_entries_from_metrics() -> List[Dict[str, Any]]:
            issue_map: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
            # Deduped system labels per unique vulnerability title, sourced
            # directly from each metrics payload's own "cap_systems" (built
            # in the same pass as "unique_issues" -- see
            # _build_nexpose_metrics_payload in data_parsers.py) instead of
            # re-deriving them from the raw findings list, which is no
            # longer stored (data_artifacts[<findings_key>] only keeps a
            # "software" list -- see NEXPOSE_AGGREGATE_SCHEMA_VERSION).
            systems_lookup: Dict[str, List[str]] = {}

            for metrics_key in NEXPOSE_METRICS_KEY_MAP.values():
                metrics_payload = artifacts.get(metrics_key)
                if not isinstance(metrics_payload, dict):
                    continue
                unique_issues = metrics_payload.get("unique_issues")
                if not isinstance(unique_issues, list):
                    continue
                for issue_entry in unique_issues:
                    if not isinstance(issue_entry, dict):
                        continue
                    title = (issue_entry.get("issue") or "").strip()
                    key = _normalize_issue_key(title)
                    if not key:
                        continue
                    issue_record = issue_map.setdefault(key, {"issue": title})
                    if not issue_record.get("issue"):
                        issue_record["issue"] = title
                    severity = _safe_int(issue_entry.get("severity"))
                    current_score = issue_record.get("score")
                    if severity is not None and (current_score is None or severity > current_score):
                        issue_record["score"] = severity
                    remediation = (issue_entry.get("remediation") or "").strip()
                    if remediation and not issue_record.get("action"):
                        issue_record["action"] = remediation

                cap_systems = metrics_payload.get("cap_systems")
                if isinstance(cap_systems, list):
                    for cap_entry in cap_systems:
                        if not isinstance(cap_entry, dict):
                            continue
                        key = (cap_entry.get("key") or "").strip()
                        systems = cap_entry.get("systems")
                        if not key or not isinstance(systems, list):
                            continue
                        existing = systems_lookup.setdefault(key, [])
                        seen = set(existing)
                        for label in systems:
                            if label and label not in seen:
                                seen.add(label)
                                existing.append(label)

            cap_entries: List[Dict[str, Any]] = []
            for key, meta in issue_map.items():
                systems = systems_lookup.get(key, [])

                entry: Dict[str, Any] = {}
                issue_text = (meta.get("issue") or "").strip()
                if issue_text:
                    entry["issue"] = issue_text
                action_text = (meta.get("action") or "").strip()
                if action_text:
                    entry["action"] = action_text
                systems_text = "\n".join(systems)
                if systems_text:
                    entry["systems"] = systems_text
                score_value = coerce_cap_score(meta.get("score"))
                if score_value is not None:
                    entry["score"] = score_value
                if entry:
                    cap_entries.append(entry)

            return cap_entries

        nexpose_cap_entries = _build_nexpose_cap_entries_from_metrics()

        _apply_nexpose_metrics("external_nexpose_metrics", "external_nexpose")
        _apply_nexpose_metrics("internal_nexpose_metrics", "internal_nexpose")
        _apply_nexpose_metrics("iot_iomt_nexpose_metrics", "iot_iomt_nexpose")
        _apply_web_metrics()
        _apply_firewall_metrics()

        # all_issues/high_issues/med_issues/low_issues are the confirmed
        # source of the bloat here: all_issues is every finding (with full
        # free-text details/evidence/remediation per entry), and high/med/
        # low_issues are the *same* entries again, just re-partitioned by
        # severity -- together a second full copy of the finding set on top
        # of the first, on top of what's already stored once under
        # *_nexpose_findings/web_findings. That pairing alone made
        # internal_nexpose_metrics 134MB for a data-heavy project (confirmed
        # via pg_column_size).
        #
        # majority_subset belongs in this same dropped set, not the "bounded"
        # one below -- despite the name pairing it with majority_unique (which
        # *is* bounded, filtered from the deduped unique_issues), it's built
        # from total_entries (data_parsers.py's _build_nexpose_metrics_payload),
        # the exact same full, undeduplicated per-finding list all_issues is.
        # For a scan where most findings match the majority category, this is
        # a THIRD full copy of the finding set -- confirmed as the cause of a
        # `psycopg2.errors.InternalError_: invalid memory alloc request size
        # 1073741824` (Postgres's hard 1GB single-value ceiling) crash on a
        # 237MB/419K-finding real-world scan, well after all_issues/high/med/
        # low_issues alone would have fit. majority_unique is dropped
        # alongside it purely for consistency with this function's own
        # documented intent (see _build_nexpose_metrics_payload's docstring,
        # which already listed both as transient-only) -- it isn't itself a
        # bloat risk.
        #
        # Everything else in these payloads (summary/host_counts/top_hosts*/
        # top_impacts/tab_index_entries/unique_issues/cap_systems/
        # majority_type/minority_type) is bounded (capped at 10, a fixed
        # constant, a scalar, or sized by unique-issue/host count rather than
        # raw finding count) and IS read back out of a *stored*
        # data_artifacts: ProjectSerializer.to_representation
        # (custom_serializers.py) runs data_artifacts through
        # normalize_nexpose_artifacts_map for the report-generation Jinja
        # context, and a template can reference any of these fields
        # directly (the linter's sample context advertises the full shape,
        # linting_utils.py) -- trimming them unconditionally silently
        # emptied that context for any template that used them, exactly the
        # ad_attack_paths bug from a few rounds ago. Drop only the confirmed
        # duplicative set; the still-large all_issues/high/med/low_issues/
        # majority_subset data remains one click away via the generated
        # workbook (xlsx/xlsx_base64, which already has a full "All Issues"/
        # "High Risk Issues"/etc. tab per tab_index_entries' own
        # descriptions). For Nexpose specifically (unlike web/firewall
        # below), the raw *_nexpose_findings artifact no longer holds a copy
        # either -- see NEXPOSE_AGGREGATE_SCHEMA_VERSION in data_parsers.py
        # -- so unique_issues/cap_systems in the metrics payload (kept below)
        # are the only remaining per-vulnerability detail in storage.
        _DROP_DUPLICATE_ISSUE_LISTS = (
            "all_issues",
            "high_issues",
            "med_issues",
            "low_issues",
            "majority_unique",
            "majority_subset",
        )

        for metrics_key in NEXPOSE_METRICS_KEY_MAP.values():
            metrics_payload = artifacts.get(metrics_key)
            if isinstance(metrics_payload, dict):
                artifacts[metrics_key] = {
                    key: value
                    for key, value in metrics_payload.items()
                    if key not in _DROP_DUPLICATE_ISSUE_LISTS
                }

        web_metrics_payload = artifacts.get("web_metrics")
        if isinstance(web_metrics_payload, dict):
            artifacts["web_metrics"] = {
                key: value
                for key, value in web_metrics_payload.items()
                if key not in _DROP_DUPLICATE_ISSUE_LISTS
            }

        firewall_metrics_payload = artifacts.get("firewall_metrics")
        if isinstance(firewall_metrics_payload, dict):
            # "xlsx" (a ProjectArtifactFile reference) replaces "xlsx_base64"
            # here -- the generated workbook is now written to disk via
            # _persist_generated_workbook instead of embedded as base64 (see
            # _render_firewall_metrics_workbook_to_tempfile, data_parsers.py),
            # the same storage modernization Nexpose already went through.
            compact_firewall_metrics = {
                "summary": firewall_metrics_payload.get("summary"),
                "devices": firewall_metrics_payload.get("devices"),
                "xlsx": firewall_metrics_payload.get("xlsx"),
                "xlsx_filename": firewall_metrics_payload.get("xlsx_filename"),
            }
            # Whether the workbook is the current renderer's, or could not be made or stored,
            # goes with it: without these a workbook stored a moment ago reads as an older one
            # and is refused, and one that failed reads as nothing (review CW-SC-01).
            for marker in ("xlsx_renderer", "xlsx_pending"):
                if marker in firewall_metrics_payload:
                    compact_firewall_metrics[marker] = firewall_metrics_payload[marker]
            artifacts["firewall_metrics"] = compact_firewall_metrics

        def _is_explicit_no(value: Any) -> bool:
            if isinstance(value, bool):
                return value is False
            if not isinstance(value, str):
                return False
            text = value.strip().lower()
            if not text:
                return False
            return text in {"no", "false", "0", "n"}

        def _extract_domains(value: Any) -> List[str]:
            if not isinstance(value, str):
                return []

            domains: List[str] = []
            seen: Set[str] = set()
            for token in re.split(r"[\\/,]", value):
                text = token.strip()
                if not text:
                    continue
                text = text.strip("'\" ")
                if not text or text.lower() == "and":
                    continue
                if text not in seen:
                    seen.add(text)
                    domains.append(text)
            return domains

        # General CAP guidance is database managed, so always load the latest
        # definitions regardless of whether workbook data is present. This
        # allows CAP generation to respect admin overrides (for example, the
        # "Weak PSK's in use" guidance comes from the General CAP mappings).
        general_cap_map: Dict[str, Dict[str, Any]] = load_general_cap_map()
        ad_threshold_map: Dict[str, Dict[str, Any]] = load_ad_threshold_map()

        # Other options' scorers read the same thresholds (scoring/ad_hygiene.py).
        option_context["ad_threshold_map"] = ad_threshold_map

        def _clone_cap_entry(issue: str) -> Dict[str, Any]:
            entry = (
                general_cap_map.get(issue)
                if isinstance(general_cap_map, dict)
                else None
            )
            if not isinstance(entry, dict):
                return {}
            payload: Dict[str, Any] = {}
            recommendation = entry.get("recommendation")
            score = entry.get("score")
            if recommendation is not None:
                payload["recommendation"] = recommendation
            if score is not None:
                payload["score"] = score
            return payload

        workbook_ad_response = build_workbook_ad_response(workbook_payload)
        if workbook_ad_response:
            existing_ad_section = existing_responses.get("ad")
            if isinstance(existing_ad_section, dict):
                combined_ad_section = dict(existing_ad_section)
            elif isinstance(existing_ad_section, list):
                combined_ad_section = {"entries": list(existing_ad_section)}
            else:
                combined_ad_section = {}

            combined_ad_section.update(workbook_ad_response)
            combined_ad_section["risk_contrib"] = build_ad_risk_contrib(
                workbook_payload,
                combined_ad_section.get("entries"),
            )
            existing_responses["ad"] = combined_ad_section

        ad_cap_section = existing_cap.get("ad")
        if isinstance(ad_cap_section, dict):
            ad_cap_section = dict(ad_cap_section)
        else:
            ad_cap_section = {}

        ad_cap_map: Dict[str, Dict[str, Any]] = {}

        # One entry per metric past its threshold, for each domain. The
        # thresholds are the ones the account hygiene score reads
        # (ad_hygiene_scoring.py), compared by their type, so the action
        # plan and the score cannot disagree. The functional level is read
        # as a level: a domain below the lowest acceptable one gets "Domain
        # Functional Level", which replaces the older "less than 2008" entry.
        workbook_ad_data = (
            workbook_payload.get("ad") if isinstance(workbook_payload, dict) else None
        )
        workbook_ad_domains = (
            workbook_ad_data.get("domains")
            if isinstance(workbook_ad_data, dict)
            else None
        )
        if isinstance(workbook_ad_domains, list):
            for domain_entry in workbook_ad_domains:
                if not isinstance(domain_entry, dict):
                    continue

                domain_value = domain_entry.get("domain") or domain_entry.get("name")
                domain = str(domain_value).strip() if domain_value else ""
                if not domain:
                    continue

                def _record_ad_issue(issue: str) -> None:
                    entry = _clone_cap_entry(issue)
                    if entry:
                        recommendation = entry.get("recommendation")
                        if isinstance(recommendation, str) and INACTIVE_DAYS_PLACEHOLDER in recommendation:
                            entry["recommendation"] = recommendation.replace(
                                INACTIVE_DAYS_PLACEHOLDER, str(ad_inactive_days(domain_entry))
                            )
                        domain_issues = ad_cap_map.setdefault(domain, {})
                        domain_issues[issue] = entry

                for metric_key, threshold_key, _metric_label in AD_HYGIENE_METRICS:
                    threshold = ad_threshold_entry(ad_threshold_map, threshold_key)
                    issue = str(threshold.get("issue") or "")
                    if not issue:
                        continue
                    # Only a metric that was measured and is past its
                    # threshold. One that cannot be measured (no enabled
                    # or total accounts to set it against, a count that is
                    # not a whole number) raises nothing: a missing
                    # denominator is not a failed ratio.
                    past, _measured = ad_past_threshold(metric_key, domain_entry, threshold)
                    if past is True:
                        _record_ad_issue(issue)

        if ad_cap_map:
            ad_cap_section["ad_cap_map"] = ad_cap_map
        else:
            ad_cap_section.pop("ad_cap_map", None)

        if ad_cap_section:
            existing_cap["ad"] = ad_cap_section
        else:
            existing_cap.pop("ad", None)

        workbook_attack_paths_response = build_workbook_ad_attack_paths_response(
            workbook_payload
        )
        # What the rebuild works out replaces what an earlier rebuild left, so a metric or a
        # domain taken away, the last one included, leaves nothing behind (review CW-AD-02).
        combined_attack_paths_section = without_generated_attack_paths_keys(
            existing_responses.get("ad_attack_paths")
        )
        combined_attack_paths_section.update(workbook_attack_paths_response or {})
        if combined_attack_paths_section:
            existing_responses["ad_attack_paths"] = combined_attack_paths_section
        else:
            existing_responses.pop("ad_attack_paths", None)

        attack_paths_cap_section = existing_cap.get("ad_attack_paths")
        if isinstance(attack_paths_cap_section, dict):
            attack_paths_cap_section = dict(attack_paths_cap_section)
        else:
            attack_paths_cap_section = {}

        attack_paths_cap_map: Dict[str, Dict[str, Any]] = {}

        workbook_attack_paths_data = (
            workbook_payload.get("ad_attack_paths")
            if isinstance(workbook_payload, dict)
            else None
        )
        workbook_attack_paths_domains = (
            workbook_attack_paths_data.get("domains")
            if isinstance(workbook_attack_paths_data, dict)
            else None
        )
        if isinstance(workbook_attack_paths_domains, list):
            for domain_entry in workbook_attack_paths_domains:
                if not isinstance(domain_entry, dict):
                    continue

                domain_value = domain_entry.get("domain") or domain_entry.get("name")
                domain = str(domain_value).strip() if domain_value else ""
                if not domain:
                    continue

                def _record_attack_paths_issue(metric_key: str, issue: str) -> None:
                    if _safe_int(domain_entry.get(metric_key)) <= 0:
                        return
                    entry = _clone_cap_entry(issue)
                    if entry:
                        domain_issues = attack_paths_cap_map.setdefault(domain, {})
                        domain_issues[issue] = entry

                for metric_key, issue in ATTACK_PATHS_CAP_ISSUES.items():
                    _record_attack_paths_issue(metric_key, issue)

        if attack_paths_cap_map:
            attack_paths_cap_section["ad_attack_paths_cap_map"] = attack_paths_cap_map
        else:
            attack_paths_cap_section.pop("ad_attack_paths_cap_map", None)
        # What other options may rely on this action plan already saying.
        set_attack_path_cap_facts(option_context, attack_paths_cap_map)

        if attack_paths_cap_section:
            existing_cap["ad_attack_paths"] = attack_paths_cap_section
        else:
            existing_cap.pop("ad_attack_paths", None)

        risk_score_map = _normalize_score_map(RiskScoreRangeMapping.get_risk_score_map())

        attack_paths_data_artifacts = (
            artifacts.get("ad_attack_paths")
            if isinstance(artifacts.get("ad_attack_paths"), dict)
            else {}
        )
        ad_domains_for_scoring = (
            workbook_payload.get("ad", {}).get("domains")
            if isinstance(workbook_payload.get("ad"), dict)
            else None
        )
        attack_paths_domains_for_scoring = (
            workbook_payload.get("ad_attack_paths", {}).get("domains")
            if isinstance(workbook_payload.get("ad_attack_paths"), dict)
            else None
        )
        # A project scoped by profile, depth and size has Attack Paths
        # scored through the registry (scoring/attack_paths.py), where a
        # metric with no file is not assessed. The domains are scored here
        # once and the result handed on. A project scoped by tier keeps the
        # score this block has always written, a missing file scoring 1.
        attack_paths_in_registry = bool(
            self.is_ca_model and option_registry.get_definition("iam", "ad_attack_paths") is not None
        )
        attack_paths_score_result = score_attack_paths(
            attack_paths_data_artifacts,
            attack_paths_domains_for_scoring,
            ad_domains_for_scoring,
            context=option_context,
            missing_file_is_not_assessed=attack_paths_in_registry,
        )
        if attack_paths_in_registry:
            option_context[ATTACK_PATHS_CONTEXT_RESULT_KEY] = attack_paths_score_result

        grades_section = workbook_payload.get("external_internal_grades")
        if not isinstance(grades_section, dict):
            grades_section = {}
        iam_grades = grades_section.get("iam")
        if not isinstance(iam_grades, dict):
            iam_grades = {}

        if not attack_paths_in_registry:
            aap_score_decimal = _as_decimal(attack_paths_score_result.get("aggregate"))
            iam_grades["ad_attack_paths"] = {
                "score": None if aap_score_decimal is None else float(aap_score_decimal),
                "risk": _score_to_risk(aap_score_decimal, risk_score_map),
                "metric_scores": attack_paths_score_result.get("metric_scores", {}),
            }

        attack_paths_domain_results = attack_paths_score_result.get("domains", {})
        if attack_paths_domain_results:
            attack_paths_risk_strings: Dict[str, Any] = {}
            for metric_key in ATTACK_PATHS_METRIC_KEYS:
                per_domain_labels = []
                for domain_result in attack_paths_domain_results.values():
                    domain_metric_score = domain_result.get("metric_scores", {}).get(metric_key)
                    risk_label = _score_to_risk(_as_decimal(domain_metric_score), risk_score_map)
                    per_domain_labels.append(risk_label or "")
                attack_paths_risk_strings[f"{metric_key}_risk_string"] = "/".join(per_domain_labels)

            existing_attack_paths_response = existing_responses.get("ad_attack_paths")
            combined_attack_paths_response = (
                dict(existing_attack_paths_response)
                if isinstance(existing_attack_paths_response, dict)
                else {}
            )
            combined_attack_paths_response.update(attack_paths_risk_strings)
            existing_responses["ad_attack_paths"] = combined_attack_paths_response

        iam_option_scores: Dict[str, Any] = {}
        for option_key in PROJECT_SCOPING_CONFIGURATION["iam"]["options"]:
            existing_option = iam_grades.get(option_key)
            if isinstance(existing_option, dict):
                option_score = _as_decimal(existing_option.get("score"))
                if option_score is not None:
                    iam_option_scores[option_key] = option_score

        iam_weights = (self.scoping_weights or {}).get("iam", {})
        iam_summary = compute_category_score_summary(
            scores=iam_option_scores, weights=iam_weights, risk_score_map=risk_score_map
        )
        iam_total = iam_summary["total"]
        iam_grades["total"] = None if iam_total is None else float(iam_total)
        iam_grades["grade"] = iam_summary["grade"]

        grades_section["iam"] = iam_grades
        workbook_payload["external_internal_grades"] = grades_section

        # The options scored in code (rolodex/scoring): score, CAP entries, and
        # the totals of the areas they belong to.
        apply_option_scorers(
            self,
            workbook_payload,
            artifacts,
            existing_responses,
            existing_cap,
            risk_score_map,
            option_context,
            general_cap_map,
        )
        if follow_attack_path_grades:
            follow_stored_area_grades(workbook_payload, {"iam"}, risk_score_map, option_context.get("scoping") or {})

        # While the account hygiene score is the option's score (pre-fill),
        # each metric's risk word that the analyst has not chosen is filled
        # from its score, so the words and the numbers agree. In advisory
        # mode the words stay the analyst's alone.
        iam_ad_grade = (workbook_payload.get("external_internal_grades") or {}).get("iam")
        iam_ad_grade = iam_ad_grade.get("ad") if isinstance(iam_ad_grade, dict) else None
        if isinstance(iam_ad_grade, dict) and iam_ad_grade.get("score_mode") == "prefill":
            hygiene_domains = (iam_ad_grade.get("details") or {}).get("domains")
            if isinstance(hygiene_domains, dict) and hygiene_domains:
                filled_ad_section = prefill_ad_risk_words(
                    existing_responses.get("ad"), hygiene_domains, risk_score_map
                )
                filled_ad_section["risk_contrib"] = build_ad_risk_contrib(
                    workbook_payload, filled_ad_section.get("entries")
                )
                existing_responses["ad"] = filled_ad_section

        (
            workbook_password_response,
            workbook_password_domain_values,
            workbook_password_domains,
        ) = scoped_password_response(
            build_workbook_password_response(workbook_payload), cracking_in_scope
        )
        existing_password_section = (
            existing_responses.get("password")
            if isinstance(existing_responses.get("password"), dict)
            else {}
        )
        existing_responses.pop("password", None)
        existing_cap.pop("password", None)

        if workbook_password_domain_values and workbook_password_domains:

            combined_password_section: Dict[str, Any] = dict(existing_password_section)

            if isinstance(workbook_password_response, dict):
                combined_password_section.update(workbook_password_response)
            if not cracking_in_scope:
                # A summary stored while cracking was in scope is not kept.
                # Each domain's risk answer stays where the analyst left it.
                blank_cracking_summary(combined_password_section)

            existing_additional_controls = existing_password_section.get(
                "password_additional_controls"
            )
            existing_enforce_mfa = existing_password_section.get(
                "password_enforce_mfa_all_accounts"
            )

            existing_entries = existing_password_section.get("entries")
            existing_entry_map: Dict[str, Dict[str, Any]] = {}
            if isinstance(existing_entries, list):
                for entry in existing_entries:
                    if not isinstance(entry, dict):
                        continue
                    domain_value = entry.get("domain") or entry.get("name")
                    domain_text = str(domain_value).strip() if domain_value else ""
                    if not domain_text:
                        continue
                    existing_entry_map[domain_text] = dict(entry)

            workbook_password_entries: List[Dict[str, Any]] = []
            if isinstance(workbook_password_domain_values, dict):
                for domain, values in workbook_password_domain_values.items():
                    if not isinstance(values, dict):
                        continue
                    domain_text = str(domain).strip()
                    if not domain_text:
                        continue

                    entry_payload: Dict[str, Any] = dict(
                        existing_entry_map.get(domain_text, {})
                    )
                    entry_payload["domain"] = domain_text

                    for key in (
                        "policy_cap_values",
                        "policy_cap_fields",
                        "fgpp_cap_fields",
                        "fgpp_cap_values",
                    ):
                        value = values.get(key)
                        if isinstance(value, dict) and value:
                            entry_payload[key] = dict(value)
                        elif isinstance(value, list) and value:
                            entry_payload[key] = list(value)
                        else:
                            entry_payload.pop(key, None)

                    workbook_password_entries.append(entry_payload)

            if workbook_password_entries:
                combined_password_section["entries"] = workbook_password_entries
            else:
                combined_password_section.pop("entries", None)

            existing_responses["password"] = combined_password_section

            password_cap_section = existing_cap.get("password")
            if isinstance(password_cap_section, dict):
                password_cap_section = dict(password_cap_section)
            else:
                password_cap_section = {}

            cap_fields = combined_password_section.get("policy_cap_fields")
            if isinstance(cap_fields, list) and cap_fields:
                password_cap_section["policy_cap_fields"] = list(cap_fields)
            else:
                password_cap_section.pop("policy_cap_fields", None)

            cap_context = combined_password_section.get("policy_cap_context")
            if isinstance(cap_context, dict) and cap_context:
                password_cap_section["policy_cap_context"] = dict(cap_context)
            else:
                password_cap_section.pop("policy_cap_context", None)

            cap_map = combined_password_section.get("policy_cap_map")
            if isinstance(cap_map, dict) and cap_map:
                password_cap_section["policy_cap_map"] = dict(cap_map)
            else:
                password_cap_section.pop("policy_cap_map", None)

            cap_entries: List[Dict[str, Any]] = []
            existing_cap_entries = password_cap_section.get("entries")
            if isinstance(existing_cap_entries, list):
                for entry in existing_cap_entries:
                    if not isinstance(entry, dict):
                        continue
                    domain_value = entry.get("domain") or entry.get("name")
                    domain = str(domain_value).strip() if domain_value else ""
                    if not domain:
                        continue
                    entry_payload: Dict[str, Any] = {}
                    stored_values = entry.get("policy_cap_values")
                    if isinstance(stored_values, dict) and stored_values:
                        entry_payload["policy_cap_values"] = dict(stored_values)
                    if entry_payload:
                        entry_payload["domain"] = domain
                        cap_entries.append(entry_payload)

            entry_index: Dict[str, Dict[str, Any]] = {
                entry["domain"]: entry
                for entry in cap_entries
                if isinstance(entry, dict) and entry.get("domain")
            }

            password_entries = combined_password_section.get("entries")
            current_password_domains: Set[str] = set()
            if isinstance(password_entries, list):
                for entry in password_entries:
                    if not isinstance(entry, dict):
                        continue
                    domain_value = entry.get("domain") or entry.get("name")
                    domain = str(domain_value).strip() if domain_value else ""
                    if not domain:
                        continue
                    current_password_domains.add(domain)
                    policy_values = entry.get("policy_cap_values")
                    if not isinstance(policy_values, dict) or not policy_values:
                        # fall back to workbook derived values when missing from entry
                        workbook_values = (
                            workbook_password_domain_values.get(domain, {})
                            if isinstance(workbook_password_domain_values, dict)
                            else {}
                        )
                        policy_values = workbook_values.get("policy_cap_values")
                    if not isinstance(policy_values, dict) or not policy_values:
                        entry_index.pop(domain, None)
                        continue
                    stored_entry = entry_index.get(domain)
                    if stored_entry is None:
                        stored_entry = {"domain": domain}
                        entry_index[domain] = stored_entry
                    stored_entry["policy_cap_values"] = dict(policy_values)

            if entry_index:
                stale_domains = set(entry_index.keys()) - current_password_domains
                for domain in stale_domains:
                    entry_index.pop(domain, None)

            if entry_index:
                password_cap_section["entries"] = [entry_index[key] for key in sorted(entry_index.keys())]
            else:
                password_cap_section.pop("entries", None)

            workbook_additional_controls = (
                workbook_password_response.get("password_additional_controls")
                if isinstance(workbook_password_response, dict)
                else None
            )
            workbook_enforce_mfa = (
                workbook_password_response.get("password_enforce_mfa_all_accounts")
                if isinstance(workbook_password_response, dict)
                else None
            )

            def _coalesce_flag(primary: Any, secondary: Any) -> Any:
                if primary not in (None, ""):
                    return primary
                return secondary

            def _is_no(value: Any) -> bool:
                if isinstance(value, str):
                    return value.strip().lower() == "no"
                if isinstance(value, bool):
                    return value is False
                return False

            additional_controls_missing = _is_no(
                _coalesce_flag(existing_additional_controls, workbook_additional_controls)
            )
            enforce_mfa_missing = _is_no(
                _coalesce_flag(existing_enforce_mfa, workbook_enforce_mfa)
            )

            badpass_cap_map: Dict[str, Any] = {}
            global_badpass_entries: Dict[str, Any] = {}
            if isinstance(workbook_password_domain_values, dict):
                for domain, values in workbook_password_domain_values.items():
                    if not isinstance(values, dict):
                        continue
                    domain_entries: Dict[str, Dict[str, Any]] = {}
                    if _safe_int(values.get("passwords_cracked")) > 0:
                        entry = _clone_cap_entry("Weak passwords in use")
                        if entry:
                            domain_entries["Weak passwords in use"] = entry
                    if _is_truthy(values.get("lanman")):
                        entry = _clone_cap_entry("LANMAN password hashing enabled")
                        if entry:
                            domain_entries["LANMAN password hashing enabled"] = entry
                    if _is_truthy(values.get("no_fgpp")):
                        entry = _clone_cap_entry("Fine-grained Password Policies not defined")
                        if entry:
                            domain_entries["Fine-grained Password Policies not defined"] = entry
                    if domain_entries:
                        badpass_cap_map[domain] = domain_entries
            if additional_controls_missing:
                entry = _clone_cap_entry("Additional password controls not implemented")
                if entry:
                    global_badpass_entries["Additional password controls not implemented"] = entry
            if enforce_mfa_missing:
                entry = _clone_cap_entry("MFA not enforced for all accounts")
                if entry:
                    global_badpass_entries["MFA not enforced for all accounts"] = entry
            if global_badpass_entries:
                badpass_cap_map["global"] = global_badpass_entries
            if badpass_cap_map:
                password_cap_section["badpass_cap_map"] = badpass_cap_map
            else:
                password_cap_section.pop("badpass_cap_map", None)

            if password_cap_section:
                existing_cap["password"] = password_cap_section
            else:
                existing_cap.pop("password", None)
        else:
            # No workbook-derived password domain data (e.g. no password CSV
            # has been uploaded yet, or Password is out of scope). The block
            # above only re-populates existing_responses["password"] when it
            # has domain data to work with, so without this branch the
            # operator-entered answers to the two general password
            # questions -- which aren't derived from the workbook -- would
            # be silently discarded by the existing_responses.pop("password",
            # None) above on every save.
            preserved_password_section: Dict[str, Any] = {}
            for key in (
                "password_additional_controls",
                "password_enforce_mfa_all_accounts",
                "hashes_obtained",
            ):
                value = existing_password_section.get(key)
                if value not in (None, ""):
                    preserved_password_section[key] = value
            if preserved_password_section:
                existing_responses["password"] = preserved_password_section

        workbook_firewall_response = build_workbook_firewall_response(workbook_payload)
        if workbook_firewall_response:
            existing_firewall_section = existing_responses.get("firewall")
            if isinstance(existing_firewall_section, dict):
                combined_firewall_section = dict(existing_firewall_section)
            elif isinstance(existing_firewall_section, list):
                combined_firewall_section = {"entries": list(existing_firewall_section)}
            else:
                combined_firewall_section = {}

            combined_firewall_section.update(workbook_firewall_response)
            existing_responses["firewall"] = combined_firewall_section

        firewall_response_section = existing_responses.get("firewall")
        if isinstance(firewall_response_section, dict):
            firewall_periodic_reviews = firewall_response_section.get(
                "firewall_periodic_reviews"
            )
        else:
            firewall_periodic_reviews = None

        firewall_cap_section = existing_cap.get("firewall")
        if isinstance(firewall_cap_section, dict):
            firewall_cap_section = dict(firewall_cap_section)
        else:
            firewall_cap_section = {}

        firewall_cap_entries: List[Dict[str, Any]] = []
        firewall_artifact = artifacts.get("firewall_findings")
        if isinstance(firewall_artifact, dict):
            firewall_findings = firewall_artifact.get("findings")
        elif isinstance(firewall_artifact, list):
            firewall_findings = firewall_artifact
        else:
            firewall_findings = None

        if not firewall_findings:
            firewall_alt = artifacts.get("firewall_cap_findings")
            if isinstance(firewall_alt, list):
                firewall_findings = firewall_alt
            elif isinstance(firewall_alt, dict):
                firewall_findings = firewall_alt.get("findings")

        def _normalize_firewall_value(value: Any) -> Optional[str]:
            if value in (None, ""):
                return None
            if isinstance(value, str):
                text = value.strip()
                return text or None
            return str(value)

        def _coerce_finding_score(value: Any) -> Optional[Any]:
            if isinstance(value, (int, float)):
                return float(value)
            if isinstance(value, str):
                text = value.strip()
                if not text:
                    return None
                normalized = text.replace(",", "")
                try:
                    return float(normalized)
                except ValueError:
                    return text
            return None

        if isinstance(firewall_findings, list):
            for entry in firewall_findings:
                if not isinstance(entry, dict):
                    continue

                normalized_entry: Dict[str, Any] = {}
                cap_defaults = _clone_cap_entry(
                    "Business justification for firewall rules"
                )
                if cap_defaults:
                    normalized_entry.update(cap_defaults)

                for key, value in entry.items():
                    normalized_key = key.lower()
                    if normalized_key == "score":
                        score_value = _coerce_finding_score(value)
                        if score_value is not None:
                            normalized_entry["score"] = score_value
                        continue

                    normalized_value = _normalize_firewall_value(value)
                    if normalized_value is not None:
                        normalized_entry[normalized_key] = normalized_value

                if normalized_entry:
                    firewall_cap_entries.append(normalized_entry)

        global_firewall_entries: Dict[str, Dict[str, Any]] = {}
        if firewall_periodic_reviews not in (None, ""):
            normalized_reviews = str(firewall_periodic_reviews).strip().lower()
        else:
            normalized_reviews = ""
        if normalized_reviews == "no":
            entry = _clone_cap_entry("Business justification for firewall rules")
            if entry:
                global_firewall_entries["Business justification for firewall rules"] = entry

        if firewall_cap_entries:
            firewall_cap_section["firewall_cap_map"] = firewall_cap_entries
        else:
            firewall_cap_section.pop("firewall_cap_map", None)

        if global_firewall_entries:
            firewall_cap_section["global"] = global_firewall_entries
        else:
            firewall_cap_section.pop("global", None)

        if firewall_cap_section:
            existing_cap["firewall"] = firewall_cap_section
        else:
            existing_cap.pop("firewall", None)

        if isinstance(firewall_artifact, dict):
            firewall_artifact.pop("findings", None)

        workbook_dns_response = build_workbook_dns_response(workbook_payload)
        if workbook_dns_response:
            existing_dns_section = existing_responses.get("dns")
            if isinstance(existing_dns_section, dict):
                combined_dns_section = dict(existing_dns_section)
            elif isinstance(existing_dns_section, list):
                combined_dns_section = {"entries": list(existing_dns_section)}
            else:
                combined_dns_section = {}

            combined_dns_section.update(workbook_dns_response)
            existing_responses["dns"] = combined_dns_section

        def _collect_domain_soa_fields(entries: Any) -> Dict[str, List[str]]:
            domain_fields: Dict[str, List[str]] = {}
            if not isinstance(entries, list):
                return domain_fields
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                fields = entry.get("soa_fields")
                if not isinstance(fields, list):
                    continue
                domain_value = (
                    entry.get("domain")
                    or entry.get("name")
                    or entry.get("zone")
                    or entry.get("fqdn")
                )
                domain_text = str(domain_value).strip() if domain_value else ""
                if not domain_text:
                    continue
                domain_entry = domain_fields.setdefault(domain_text, [])
                seen_fields = set(domain_entry)
                for field in fields:
                    if field is None:
                        continue
                    text = str(field).strip()
                    if not text or text in seen_fields:
                        continue
                    seen_fields.add(text)
                    domain_entry.append(text)
            return domain_fields

        dns_section_created = False
        dns_section = existing_responses.get("dns")
        if isinstance(dns_section, dict):
            pass
        elif isinstance(dns_section, list):
            dns_section = {"entries": list(dns_section)}
            existing_responses["dns"] = dns_section
        else:
            dns_section = {}
            existing_responses["dns"] = dns_section
            dns_section_created = True

        def _merge_soa_fields_from_artifacts(section: Dict[str, Any]) -> None:
            artifact_entries = artifacts.get("dns_issues")
            if not isinstance(artifact_entries, list):
                return

            detected_fields: Dict[str, List[str]] = {}
            target_issue = "One or more SOA fields are outside recommended ranges"

            for artifact_entry in artifact_entries:
                if not isinstance(artifact_entry, dict):
                    continue

                domain_value = artifact_entry.get("domain")
                domain_text = str(domain_value).strip() if domain_value else ""
                if not domain_text:
                    continue

                combined_fields: List[str] = []
                for field in artifact_entry.get("soa_fields", []) or []:
                    if field and field not in combined_fields:
                        combined_fields.append(field)

                issues = artifact_entry.get("issues")
                if isinstance(issues, list):
                    for issue in issues:
                        if not isinstance(issue, dict):
                            continue
                        if (issue.get("issue") or "") != target_issue:
                            continue
                        for field in issue.get("soa_fields", []) or []:
                            if field and field not in combined_fields:
                                combined_fields.append(field)

                if combined_fields:
                    detected_fields[domain_text] = combined_fields

            if not detected_fields:
                return

            entries = section.get("entries")
            if isinstance(entries, list):
                normalized_entries = list(entries)
            else:
                normalized_entries = []

            entry_lookup: Dict[str, Dict[str, Any]] = {}
            for entry in normalized_entries:
                if not isinstance(entry, dict):
                    continue
                domain_value = entry.get("domain") or entry.get("name")
                domain_text = str(domain_value).strip() if domain_value else ""
                if domain_text:
                    entry_lookup[domain_text.lower()] = entry

            changed = False
            for domain, fields in detected_fields.items():
                normalized = domain.lower()
                entry = entry_lookup.get(normalized)
                if entry is None:
                    entry = {"domain": domain}
                    normalized_entries.append(entry)
                    entry_lookup[normalized] = entry
                    changed = True
                elif not entry.get("domain"):
                    entry["domain"] = domain
                existing_fields = entry.setdefault("soa_fields", [])
                for field in fields:
                    if field not in existing_fields:
                        existing_fields.append(field)
                        changed = True

            if changed or normalized_entries:
                section["entries"] = [
                    entry for entry in normalized_entries if isinstance(entry, dict)
                ]

        _merge_soa_fields_from_artifacts(dns_section)

        domain_soa_cap_map: Dict[str, Dict[str, str]] = {}

        if isinstance(dns_section, dict):
            entries = dns_section.get("entries")
            if isinstance(entries, list):
                domain_soa_fields = _collect_domain_soa_fields(entries)
                unique_fields: List[str] = []
                for field_list in domain_soa_fields.values():
                    for field in field_list:
                        if field not in unique_fields:
                            unique_fields.append(field)
                if unique_fields:
                    dns_section["unique_soa_fields"] = unique_fields
                else:
                    dns_section.pop("unique_soa_fields", None)

                if domain_soa_fields:
                    cap_map = load_dns_soa_cap_map()
                    domain_soa_cap_map = {
                        domain: {
                            field: cap_map.get(field, "")
                            for field in fields
                        }
                        for domain, fields in domain_soa_fields.items()
                    }
                    dns_section["soa_field_cap_map"] = domain_soa_cap_map
                else:
                    dns_section.pop("soa_field_cap_map", None)
                    domain_soa_cap_map = {}
            else:
                dns_section.pop("unique_soa_fields", None)
                dns_section.pop("soa_field_cap_map", None)
                domain_soa_cap_map = {}

            dns_artifact_entries = artifacts.get("dns_issues")
            dns_cap_map: Dict[str, Dict[str, str]] = {}
            if isinstance(dns_artifact_entries, list):
                for artifact_entry in dns_artifact_entries:
                    if not isinstance(artifact_entry, dict):
                        continue
                    domain_value = artifact_entry.get("domain")
                    domain_text = str(domain_value).strip() if domain_value else ""
                    if not domain_text:
                        continue
                    issues = artifact_entry.get("issues")
                    if not isinstance(issues, list) or not issues:
                        continue
                    domain_map = dns_cap_map.setdefault(domain_text, {})
                    for issue_entry in issues:
                        if not isinstance(issue_entry, dict):
                            continue
                        issue_text = str(issue_entry.get("issue") or "").strip()
                        if not issue_text:
                            continue
                        cap_text = issue_entry.get("cap")
                        resolved_cap = (
                            str(cap_text) if cap_text is not None else ""
                        )
                        if (
                            issue_text
                            == "One or more SOA fields are outside recommended ranges"
                        ):
                            domain_field_map = domain_soa_cap_map.get(domain_text)
                            if not domain_field_map:
                                soa_cap_map_section = dns_section.get(
                                    "soa_field_cap_map", {}
                                )
                                if isinstance(soa_cap_map_section, dict):
                                    potential_map = soa_cap_map_section.get(domain_text)
                                    if isinstance(potential_map, dict):
                                        domain_field_map = potential_map
                            if domain_field_map:
                                cap_lines: List[str] = []
                                for field_name, field_cap in domain_field_map.items():
                                    field_name_text = str(field_name)
                                    field_cap_text = (
                                        "" if field_cap is None else str(field_cap)
                                    )
                                    cap_lines.append(
                                        f"{field_name_text} - {field_cap_text}"
                                    )
                                if cap_lines:
                                    resolved_cap = "\n".join(cap_lines)
                        domain_map[issue_text] = {
                            "score": 2,
                            "recommendation": resolved_cap,
                        }
            if dns_cap_map:
                dns_section["dns_cap_map"] = dns_cap_map
            else:
                dns_section.pop("dns_cap_map", None)

            dns_cap_section = existing_cap.get("dns")
            if isinstance(dns_cap_section, dict):
                dns_cap_section = dict(dns_cap_section)
            else:
                dns_cap_section = {}

            soa_cap_map = dns_section.get("soa_field_cap_map")
            if isinstance(soa_cap_map, dict) and soa_cap_map:
                dns_cap_section["soa_field_cap_map"] = {
                    domain: dict(fields)
                    for domain, fields in soa_cap_map.items()
                    if isinstance(fields, dict) and fields
                }
            else:
                dns_cap_section.pop("soa_field_cap_map", None)

            dns_cap_values = dns_section.get("dns_cap_map")
            if isinstance(dns_cap_values, dict) and dns_cap_values:
                dns_cap_section["dns_cap_map"] = {
                    domain: dict(issues)
                    for domain, issues in dns_cap_values.items()
                    if isinstance(issues, dict) and issues
                }
            else:
                dns_cap_section.pop("dns_cap_map", None)

            if dns_cap_section:
                existing_cap["dns"] = dns_cap_section
            else:
                existing_cap.pop("dns", None)

        if not dns_section:
            if dns_section_created:
                existing_responses.pop("dns", None)
            else:
                dns_section.pop("unique_soa_fields", None)
                dns_section.pop("soa_field_cap_map", None)
                dns_section.pop("dns_cap_map", None)

        osint_section = existing_cap.get("osint")
        if isinstance(osint_section, dict):
            osint_section = dict(osint_section)
        else:
            osint_section = {}

        osint_cap_map: Dict[str, Dict[str, Any]] = {}
        if isinstance(workbook_payload, dict):
            osint_data = workbook_payload.get("osint")
        else:
            osint_data = None

        if isinstance(osint_data, dict):
            total_assets = (
                _safe_int(osint_data.get("total_ips"))
                + _safe_int(osint_data.get("total_domains"))
                + _safe_int(osint_data.get("total_hostnames"))
            )
            if total_assets >= 2:
                entry = _clone_cap_entry("OSINT identified assets")
                if entry:
                    osint_cap_map["OSINT identified assets"] = entry

            if _safe_int(osint_data.get("total_buckets")) > 0:
                entry = _clone_cap_entry("Exposed buckets identified")
                if entry:
                    osint_cap_map["Exposed buckets identified"] = entry

            if _safe_int(osint_data.get("total_leaks")) > 0:
                entry = _clone_cap_entry("Exposed Credentials identified")
                if entry:
                    osint_cap_map["Exposed Credentials identified"] = entry

            if _safe_int(osint_data.get("total_squat")) > 0:
                entry = _clone_cap_entry("Potential domain squatters identified")
                if entry:
                    osint_cap_map["Potential domain squatters identified"] = entry

        if osint_cap_map:
            osint_section["osint_cap_map"] = osint_cap_map
        else:
            osint_section.pop("osint_cap_map", None)

        if osint_section:
            existing_cap["osint"] = osint_section
        else:
            existing_cap.pop("osint", None)

        endpoint_section = existing_cap.get("endpoint")
        if isinstance(endpoint_section, dict):
            endpoint_section = dict(endpoint_section)
        else:
            endpoint_section = {}

        endpoint_cap_map: Dict[str, Dict[str, Any]] = {}
        if isinstance(workbook_payload, dict):
            endpoint_data = workbook_payload.get("endpoint")
        else:
            endpoint_data = None

        if isinstance(endpoint_data, dict):
            endpoint_domains = endpoint_data.get("domains")
        else:
            endpoint_domains = None

        # Open wireless history is not collected in cloud mode, so a count
        # kept from an earlier mode raises nothing. Nor does one on a scoped
        # project whose mode cannot be established.
        wifi_assessed = project_wifi_assessed(self, workbook_payload)
        if isinstance(endpoint_domains, list):
            for domain_entry in endpoint_domains:
                if not isinstance(domain_entry, dict):
                    continue

                domain_value = domain_entry.get("domain") or domain_entry.get("name")
                domain = str(domain_value).strip() if domain_value else ""
                if not domain:
                    continue

                domain_cap_entries: Dict[str, Dict[str, Any]] = {}

                if _safe_int(domain_entry.get("systems_ood")) > 0:
                    entry = _clone_cap_entry(
                        "Systems without active up-to-date security software"
                    )
                    if entry:
                        domain_cap_entries[
                            "Systems without active up-to-date security software"
                        ] = entry

                if wifi_assessed and _safe_int(domain_entry.get("open_wifi")) > 0:
                    entry = _clone_cap_entry("Systems connecting to Open WiFi networks")
                    if entry:
                        domain_cap_entries[
                            "Systems connecting to Open WiFi networks"
                        ] = entry

                if domain_cap_entries:
                    endpoint_cap_map[domain] = domain_cap_entries

        if endpoint_cap_map:
            endpoint_section["endpoint_cap_map"] = endpoint_cap_map
        else:
            endpoint_section.pop("endpoint_cap_map", None)

        if endpoint_section:
            existing_cap["endpoint"] = endpoint_section
        else:
            existing_cap.pop("endpoint", None)

        wireless_section = existing_cap.get("wireless")
        if isinstance(wireless_section, dict):
            wireless_section = dict(wireless_section)
        else:
            wireless_section = {}

        wireless_cap_map: Dict[str, Dict[str, Any]] = {}

        if isinstance(workbook_payload, dict):
            wireless_data = workbook_payload.get("wireless")
        else:
            wireless_data = None

        base_wireless_values = (
            wireless_data if isinstance(wireless_data, dict) else {}
        )

        if isinstance(existing_responses.get("wireless"), dict):
            existing_wireless_section = existing_responses.get("wireless")
        else:
            existing_wireless_section = None

        domain_sources: Dict[str, Dict[str, Any]] = {}

        if isinstance(wireless_data, dict):
            wireless_domains = wireless_data.get("domains")
        else:
            wireless_domains = None

        if isinstance(wireless_domains, list):
            for domain_entry in wireless_domains:
                if not isinstance(domain_entry, dict):
                    continue
                domain_value = domain_entry.get("domain") or domain_entry.get("name")
                domain = str(domain_value).strip() if domain_value else ""
                if not domain:
                    continue
                domain_sources[domain] = domain_entry

        if not domain_sources and isinstance(existing_wireless_section, dict):
            for domain in _extract_domains(existing_wireless_section.get("domains_str")):
                domain_sources.setdefault(domain, {})

        def _resolve_wireless_value(
            domain_entry: Optional[Dict[str, Any]], key: str
        ) -> Any:
            if isinstance(domain_entry, dict):
                if key in domain_entry and domain_entry[key] is not None:
                    return domain_entry[key]
            if key in base_wireless_values:
                return base_wireless_values.get(key)
            if isinstance(domain_entry, dict):
                return domain_entry.get(key)
            return None

        def _collect_wireless_cap_entries(
            domain_entry: Optional[Dict[str, Any]]
        ) -> Dict[str, Dict[str, Any]]:
            domain_cap_entries: Dict[str, Dict[str, Any]] = {}

            if _safe_int(_resolve_wireless_value(domain_entry, "psk_count")) > 0:
                entry = _clone_cap_entry("PSK’s in use on wireless networks")
                if entry:
                    domain_cap_entries["PSK’s in use on wireless networks"] = entry

            if _safe_int(_resolve_wireless_value(domain_entry, "rogue_count")) > 0:
                entry = _clone_cap_entry("Potentially Rogue Access Points")
                if entry:
                    domain_cap_entries["Potentially Rogue Access Points"] = entry

            wep_values = _resolve_wireless_value(domain_entry, "wep_inuse")
            if isinstance(wep_values, dict):
                wep_confirm = wep_values.get("confirm")
            else:
                wep_confirm = wep_values
            if _is_truthy(wep_confirm):
                entry = _clone_cap_entry("WEP in use on wireless networks")
                if entry:
                    domain_cap_entries["WEP in use on wireless networks"] = entry

            if _is_truthy(_resolve_wireless_value(domain_entry, "internal_access")):
                entry = _clone_cap_entry(
                    "Open wireless network connected to the Internal network"
                )
                if entry:
                    domain_cap_entries[
                        "Open wireless network connected to the Internal network"
                    ] = entry

            if _is_explicit_no(_resolve_wireless_value(domain_entry, "802_1x_used")):
                entry = _clone_cap_entry(
                    "802.1x authentication not implemented for wireless networks"
                )
                if entry:
                    domain_cap_entries[
                        "802.1x authentication not implemented for wireless networks"
                    ] = entry

            if _is_truthy(_resolve_wireless_value(domain_entry, "weak_psks")):
                entry = _clone_cap_entry("Weak PSK's in use")
                if entry:
                    domain_cap_entries["Weak PSK's in use"] = entry

            return domain_cap_entries

        for domain, domain_entry in domain_sources.items():
            domain_cap_entries = _collect_wireless_cap_entries(domain_entry)
            if domain_cap_entries:
                wireless_cap_map[domain] = domain_cap_entries

        if wireless_cap_map:
            wireless_section["wireless_cap_map"] = {
                domain: dict(entries)
                for domain, entries in sorted(wireless_cap_map.items())
            }
        else:
            global_cap_entries = _collect_wireless_cap_entries(None)
            if global_cap_entries:
                wireless_section["wireless_cap_map"] = {
                    issue: dict(entry)
                    for issue, entry in sorted(global_cap_entries.items())
                }
            else:
                wireless_section.pop("wireless_cap_map", None)

        if wireless_section:
            existing_cap["wireless"] = wireless_section
        else:
            existing_cap.pop("wireless", None)

        sql_section = existing_cap.get("sql")
        if isinstance(sql_section, dict):
            sql_section = dict(sql_section)
        else:
            sql_section = {}

        sql_cap_map: Dict[str, Dict[str, Any]] = {}
        if isinstance(workbook_payload, dict):
            sql_data = workbook_payload.get("sql")
        else:
            sql_data = None

        if isinstance(sql_data, dict):
            # ``open_data_stores`` is the count the database review files give;
            # ``total_open`` is the one typed on the card. Either is the finding.
            open_access = max(
                _safe_int(sql_data.get("total_open")), _safe_int(sql_data.get("open_data_stores"))
            )
            if open_access > 0:
                entry = _clone_cap_entry("Databases allowing open access")
                if entry:
                    sql_cap_map["Databases allowing open access"] = entry

            unsupported_payload = sql_data.get("unsupported_dbs")
            unsupported_count = (
                _safe_int(unsupported_payload.get("count"))
                if isinstance(unsupported_payload, dict)
                else 0
            )
            if unsupported_count > 0:
                entry = _clone_cap_entry("Unsupported Database software in use")
                if entry:
                    sql_cap_map["Unsupported Database software in use"] = entry

        if sql_cap_map:
            sql_section["sql_cap_map"] = sql_cap_map
        else:
            sql_section.pop("sql_cap_map", None)

        if sql_section:
            existing_cap["sql"] = sql_section
        else:
            existing_cap.pop("sql", None)

        snmp_section = existing_cap.get("snmp")
        if isinstance(snmp_section, dict):
            snmp_section = dict(snmp_section)
        else:
            snmp_section = {}

        snmp_cap_map: Dict[str, Dict[str, Any]] = {}
        if isinstance(workbook_payload, dict):
            snmp_data = workbook_payload.get("snmp")
        else:
            snmp_data = None

        if isinstance(snmp_data, dict):
            if _safe_int(snmp_data.get("total_strings")) > 0:
                entry = _clone_cap_entry(
                    "Default SNMP community strings & default credentials in use"
                )
                if entry:
                    snmp_cap_map[
                        "Default SNMP community strings & default credentials in use"
                    ] = entry

        if snmp_cap_map:
            snmp_section["snmp_cap_map"] = snmp_cap_map
        else:
            snmp_section.pop("snmp_cap_map", None)

        if snmp_section:
            existing_cap["snmp"] = snmp_section
        else:
            existing_cap.pop("snmp", None)

        web_section = existing_cap.get("web")
        if isinstance(web_section, dict):
            web_section = dict(web_section)
        else:
            web_section = {}

        web_cap_entries = artifacts.get("web_cap_map")
        if web_cap_entries is None:
            web_cap_entries = artifacts.get("web_cap_entries")
        normalized_web_entries: List[Dict[str, Any]] = []
        if isinstance(web_cap_entries, list):
            for entry in web_cap_entries:
                if not isinstance(entry, dict):
                    continue

                normalized_entry: Dict[str, Any] = {}
                for field in ("issue", "hosts", "action", "ecfirst", "severity"):
                    value = entry.get(field)
                    if value in (None, ""):
                        continue
                    text = str(value).strip()
                    if text:
                        normalized_entry[field] = text

                score_value = entry.get("score")
                if isinstance(score_value, (int, float)):
                    normalized_entry["score"] = int(score_value)
                elif isinstance(score_value, str):
                    score_text = score_value.strip()
                    if score_text:
                        normalized_entry["score"] = score_text

                if normalized_entry:
                    normalized_web_entries.append(normalized_entry)

        if normalized_web_entries:
            web_section["web_cap_map"] = normalized_web_entries
        else:
            web_section.pop("web_cap_map", None)
        # Clean up any legacy key so stored CAP data remains normalized.
        web_section.pop("web_cap_entries", None)

        if web_section:
            existing_cap["web"] = web_section
        else:
            existing_cap.pop("web", None)

        web_response_section = existing_responses.get("web")
        if isinstance(web_response_section, dict):
            web_response_section.pop("web_cap_entries", None)
            web_response_section.pop("web_cap_map", None)

        nexpose_section = existing_cap.get("nexpose")
        if isinstance(nexpose_section, dict):
            nexpose_section = dict(nexpose_section)
        else:
            nexpose_section = {}

        raw_nexpose_entries = nexpose_cap_entries
        normalized_nexpose_entries: List[Dict[str, Any]] = []
        if isinstance(raw_nexpose_entries, list):
            for entry in raw_nexpose_entries:
                if not isinstance(entry, dict):
                    continue
                normalized_entry: Dict[str, Any] = {}
                for key in ("systems", "action", "issue", "ecfirst"):
                    text = _normalize_cap_value(entry.get(key))
                    if text:
                        normalized_entry[key] = text
                score_value = entry.get("score")
                if score_value is None:
                    score_value = entry.get("severity")
                score = coerce_cap_score(score_value)
                if score is not None:
                    normalized_entry["score"] = score
                if normalized_entry:
                    normalized_nexpose_entries.append(normalized_entry)

        if normalized_nexpose_entries:
            nexpose_section["nexpose_cap_map"] = normalized_nexpose_entries
        else:
            nexpose_section.pop("nexpose_cap_map", None)

        if "distilled" in nexpose_section:
            nexpose_section["distilled"] = bool(
                _is_truthy(nexpose_section.get("distilled"))
            )
        else:
            nexpose_section["distilled"] = False

        existing_cap["nexpose"] = nexpose_section

        # CAP data for Burp/Nexpose uploads lives exclusively under ``project.cap``.
        # Remove the intermediate artifacts so ``project.data_artifacts`` only
        # contains fields required by reporting templates and views.
        artifacts.pop("web_cap_map", None)
        artifacts.pop("web_cap_entries", None)
        artifacts.pop("nexpose_cap_map", None)
        artifacts.pop("firewall_cap_findings", None)

        self.data_artifacts = artifacts
        self.data_responses = existing_responses
        self.cap = existing_cap
        self.workbook_data = workbook_payload

        self.save(update_fields=["data_artifacts", "data_responses", "cap", "workbook_data"])


class ProjectDataFile(models.Model):
    """Stores additional data files uploaded to support report generation."""

    project = models.ForeignKey(
        Project,
        related_name="data_files",
        on_delete=models.CASCADE,
    )
    file = models.FileField(
        "Supporting Data File",
        upload_to="project_data/",
        max_length=255,
    )
    description = models.CharField(
        "Description",
        max_length=255,
        blank=True,
        default="",
    )
    requirement_slug = models.CharField(
        "Requirement Key",
        max_length=255,
        blank=True,
        default="",
    )
    requirement_label = models.CharField(
        "Requirement Label",
        max_length=255,
        blank=True,
        default="",
    )
    requirement_context = models.CharField(
        "Requirement Context",
        max_length=255,
        blank=True,
        default="",
    )
    uploaded_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-uploaded_at"]
        verbose_name = "Project data file"
        verbose_name_plural = "Project data files"

    def __str__(self):
        return f"{self.project} - {self.filename}"

    def rebuild_project_artifacts(self) -> None:
        """Rebuild parsed artifacts for the related project."""

        project = self.project
        project.rebuild_data_artifacts(changed_file_ids={self.pk})

    @property
    def filename(self):
        return os.path.basename(self.file.name)


def _project_artifact_upload_to(instance: "ProjectArtifactFile", filename: str) -> str:
    """Return the storage path for a generated (not user-uploaded) project artifact file.

    Namespaced by project and artifact key, with a random suffix so
    re-generating the same artifact (e.g. re-uploading a Nexpose XML) never
    collides with the file it's replacing: that file is kept until a commit
    has kept its replacement (see ``rolodex.artifact_storage``).
    """
    extension = os.path.splitext(filename)[1] or ".xlsx"
    return artifact_storage.project_artifact_name(instance.project_id, instance.artifact_key, extension)


class ProjectArtifactFile(models.Model):
    """Stores a generated (derived, not user-uploaded) file backing a project data artifact.

    Distinct from :model:`rolodex.ProjectDataFile`, which holds the raw
    files a user uploads (iterated by
    ``data_parsers.build_project_artifacts`` and filtered by
    ``requirement_slug`` throughout the supplementals UI) -- a derived
    output like a generated Nexpose XLSX workbook must not enter that input
    set.
    """

    project = models.ForeignKey(
        Project,
        related_name="artifact_files",
        on_delete=models.CASCADE,
    )
    artifact_key = models.CharField(
        "Artifact Key",
        max_length=64,
        help_text="The data_artifacts key this generated file belongs to (e.g. 'internal_nexpose_metrics').",
    )
    file = models.FileField(
        "Generated Artifact File",
        upload_to=_project_artifact_upload_to,
        max_length=255,
    )
    filename = models.CharField(
        "Display Filename",
        max_length=255,
        blank=True,
        default="",
    )
    byte_size = models.BigIntegerField("File Size (bytes)", default=0)
    generated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["project", "artifact_key"]
        unique_together = ("project", "artifact_key")
        verbose_name = "Project artifact file"
        verbose_name_plural = "Project artifact files"

    def __str__(self):
        return f"{self.project} - {self.artifact_key}"


class RetiredSourceFile(models.Model):
    """An uploaded file whose row was replaced or removed, and whose bytes are still to be deleted.

    Written in the transaction that deletes the row (``artifact_storage.retire_source_file``),
    so it exists exactly when that deletion was kept: a rollback takes it back with the row.
    Once committed, the bytes at ``name`` are deleted when no stored row of any project names
    them, and the record goes. Where that fails (storage or the database not reachable), the
    record stays for a later settle of the project, or ``manage.py retry_retired_uploads``, to
    try again (review CW-CC-02-R1).

    ``sha256`` is the digest of the file's bytes, read from the file itself as it was retired: the
    file's identity (review CW-CC-02-R2). A file found at the name with another digest (or size)
    is another file, and is kept. Empty where the file could not be read then: nothing found at
    the name later can be shown to be the file retired, so it is kept, and the record stays for
    someone to check (``retry_retired_uploads`` lists it). ``byte_size`` and ``modified_at`` are
    the file's as it was retired, for whoever checks; a time is no identity.

    ``state`` (review CW-CC-02-R3): ``pending`` until the file is deleted or gone; ``held`` where
    what is at the name could not be shown to be the file retired (no digest, or another file
    written there since: ``last_error`` says which); ``kept`` once someone has checked it and
    chosen to keep it (``retry_retired_uploads --keep``). While a record exists, in any state,
    no cleanup deletes the file at its name but the record's own, by its digest: the sweep of a
    project's staged uploads leaves it too. A record deletes its file only while no other record
    for the name is held or kept (review CW-CC-02-R4). ``retry_retired_uploads --release`` drops
    a record.
    """

    PENDING = "pending"
    HELD = "held"
    KEPT = "kept"
    STATE_CHOICES = [
        (PENDING, "Deleted once shown to be the file retired"),
        (HELD, "Kept for checking: not shown to be the file retired"),
        (KEPT, "Checked and kept: no cleanup deletes it"),
    ]

    project = models.ForeignKey(
        Project,
        related_name="retired_source_files",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
    )
    name = models.CharField("Storage Name", max_length=255)
    byte_size = models.BigIntegerField("File Size (bytes)", null=True, blank=True)
    modified_at = models.DateTimeField("File Modified", null=True, blank=True)
    sha256 = models.CharField("Content Digest (SHA-256)", max_length=64, blank=True, default="")
    state = models.CharField("State", max_length=16, choices=STATE_CHOICES, default=PENDING)
    retired_at = models.DateTimeField(auto_now_add=True)
    attempts = models.PositiveIntegerField("Failed Attempts", default=0)
    last_error = models.CharField("Last Error Type", max_length=100, blank=True, default="")
    last_attempt_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["id"]
        verbose_name = "Retired source file"
        verbose_name_plural = "Retired source files"

    def __str__(self):
        return f"Retired source file {self.pk}"


class ShareFindingsExportLog(models.Model):
    """Records each time the full-path file share findings workbook is produced.

    That workbook is the one document holding the unmasked path of every file
    share finding, so who made one, when, and how many rows it held is kept.
    """

    project = models.ForeignKey(
        Project,
        related_name="share_findings_exports",
        on_delete=models.CASCADE,
    )
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        related_name="share_findings_exports",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
    )
    username = models.CharField(
        "Username",
        max_length=255,
        blank=True,
        default="",
        help_text="The user's name when the export was made, kept if the account is later removed.",
    )
    created = models.DateTimeField("Exported", auto_now_add=True)
    row_count = models.PositiveIntegerField("Rows", default=0)

    class Meta:
        ordering = ["-created"]
        verbose_name = "File share findings export"
        verbose_name_plural = "File share findings exports"

    def __str__(self):
        return f"{self.project} - {self.username or 'unknown'} - {self.created:%Y-%m-%d %H:%M}"


class ProjectRole(models.Model):
    """Stores an individual project role."""

    project_role = models.CharField(
        "Project Role",
        max_length=255,
        unique=True,
        help_text="Enter an operator role used for project assignments",
    )

    class Meta:
        ordering = ["project_role"]
        verbose_name = "Project role"
        verbose_name_plural = "Project roles"

    def __str__(self):
        return f"{self.project_role}"


class ProjectAssignment(models.Model):
    """
    Stores an individual project assignment, related to :model:`users.User`,
    :model:`rolodex.Project`, and :model:`rolodex.ProjectRole`.
    """

    start_date = models.DateField(
        "Start Date",
        null=True,
        blank=True,
        help_text="Enter the start date of the project",
    )
    end_date = models.DateField(
        "End Date",
        null=True,
        blank=True,
        help_text="Enter the end date of the project",
    )
    description = models.TextField(
        "Description",
        default="",
        blank=True,
        help_text="Provide additional information about the project role and assignment",
    )
    # Foreign keys
    operator = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        help_text="Select a user to assign to this project",
    )
    project = models.ForeignKey(Project, on_delete=models.CASCADE, null=False)
    role = models.ForeignKey(
        ProjectRole,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        help_text="Select a role that best describes the selected user's role in this project",
    )

    class Meta:
        ordering = ["project", "start_date", "operator"]
        verbose_name = "Project assignment"
        verbose_name_plural = "Project assignments"

    def get_absolute_url(self):
        return reverse("rolodex:project_detail", args=[str(self.project.id)])

    def __str__(self):
        return f"{self.operator} - {self.project} {self.end_date})"


class ProjectContact(models.Model):
    """Stores an individual point of contact, related to :model:`rolodex.Project`."""

    name = models.CharField("Name", help_text="Enter the contact's full name", max_length=255)
    job_title = models.CharField(
        "Title or Role",
        max_length=255,
        help_text="Enter the contact's job title or project role as you want it to appear in a report",
    )
    email = models.CharField(
        "Email",
        max_length=255,
        help_text="Enter an email address for this contact",
    )
    # The ITU E.164 states phone numbers should not exceed 15 characters
    # We want valid phone numbers, but validating them (here or in forms) is unnecessary
    # Numbers are not used for anything – and any future use would involve human involvement
    # The `max_length` allows for people adding spaces, other chars, and extension numbers
    phone = models.CharField(
        "Phone",
        max_length=50,
        default="",
        blank=True,
        help_text="Enter a phone number for this contact",
    )
    timezone = TimeZoneField(
        "Timezone",
        default="America/Los_Angeles",
        help_text="The contact's timezone",
    )
    description = models.TextField(
        "Description",
        default="",
        blank=True,
        help_text="Provide additional information about the contact",
    )
    primary = models.BooleanField(
        "Primary Contact",
        default=False,
        help_text="Flag this contact as the primary point of contact / report recipient for the project",
    )
    # Foreign keys
    project = models.ForeignKey(Project, on_delete=models.CASCADE, null=False, blank=False)

    class Meta:
        unique_together = ["name", "project"]
        ordering = ["project", "id"]
        verbose_name = "Project POC"
        verbose_name_plural = "Project POCs"

    def __str__(self):
        return f"{self.name}"


class ObjectiveStatus(models.Model):
    """Stores an individual objective status."""

    objective_status = models.CharField(
        "Objective Status",
        max_length=255,
        unique=True,
        help_text="Objective's status",
    )

    class Meta:
        ordering = ["objective_status"]
        verbose_name = "Objective status"
        verbose_name_plural = "Objective status"

    def __str__(self):
        return f"{self.objective_status}"


class ObjectivePriority(models.Model):
    """Stores an individual objective priority category."""

    weight = models.IntegerField(
        "Priority Weight",
        default=1,
        help_text="Weight for sorting this priority when viewing objectives (lower numbers are higher priority)",
    )
    priority = models.CharField(
        "Objective Priority",
        max_length=255,
        unique=True,
        help_text="Objective's priority",
    )

    class Meta:
        ordering = ["weight", "priority"]
        verbose_name = "Objective priority"
        verbose_name_plural = "Objective priorities"

    def __str__(self):
        return f"{self.priority}"


def _get_default_status():
    """Get the default status for the status field."""
    try:
        active_status = ObjectiveStatus.objects.get(objective_status="Active")
        return active_status.id
    except ObjectiveStatus.DoesNotExist:
        return 1


class ProjectObjective(models.Model):
    """
    Stores an individual project objective, related to an individual :model:`rolodex.Project`
    and :model:`rolodex.ObjectiveStatus`.
    """

    objective = models.CharField(
        "Objective",
        max_length=255,
        default="",
        blank=True,
        help_text="Provide a high-level objective – add sub-tasks later for planning or as you discover obstacles",
    )
    description = models.TextField(
        "Description",
        default="",
        blank=True,
        help_text="Provide a more detailed description, purpose, or context",
    )
    complete = models.BooleanField("Completed", default=False, help_text="Mark the objective as complete")
    deadline = models.DateField(
        "Due Date",
        max_length=12,
        null=True,
        blank=True,
        help_text="Objective's deadline/due date",
    )
    marked_complete = models.DateField(
        "Marked Complete",
        null=True,
        blank=True,
        help_text="Date the objective was marked complete",
    )
    position = models.IntegerField(
        "List Position",
        default=1,
    )
    result = models.TextField(
        "Result",
        default="",
        blank=True,
        help_text="Provide a detailed result or outcome for this objective",
    )
    # Foreign Keys
    project = models.ForeignKey(
        Project,
        on_delete=models.CASCADE,
        null=False,
    )
    status = models.ForeignKey(
        ObjectiveStatus,
        on_delete=models.PROTECT,
        default=_get_default_status,
        help_text="Set the status for this objective",
    )
    priority = models.ForeignKey(
        ObjectivePriority,
        on_delete=models.PROTECT,
        null=True,
        help_text="Assign a priority category",
    )

    class Meta:
        ordering = [
            "project",
            "position",
            "complete",
            "priority__weight",
            "deadline",
            "status",
            "objective",
        ]
        verbose_name = "Project objective"
        verbose_name_plural = "Project objectives"

    def __str__(self):
        return f"{self.project} - {self.objective} {self.status})"

    def calculate_status(self):
        """
        Calculate and return a percentage complete estimate based on ``complete`` value
        and any status of related :model:`ProjectSubTask` entries.
        """
        total_tasks = self.projectsubtask_set.all().count()
        completed_tasks = 0
        if self.complete:
            return 100.0

        if total_tasks > 0:
            for task in self.projectsubtask_set.all():
                if task.complete:
                    completed_tasks += 1
            return round(completed_tasks / total_tasks * 100, 1)

        return 0


class ProjectSubTask(models.Model):
    """
    Stores an individual sub-task, related to an individual :model:`rolodex.ProjectObjective`
    and :model:`rolodex.ObjectiveStatus`.
    """

    task = models.TextField("Task", blank=True, default="", help_text="Provide a concise objective")
    complete = models.BooleanField("Completed", default=False, help_text="Mark the objective as complete")
    deadline = models.DateField(
        "Due Date",
        max_length=12,
        null=True,
        blank=True,
        help_text="Provide a deadline for this objective",
    )
    marked_complete = models.DateField(
        "Marked Complete",
        null=True,
        blank=True,
        help_text="Date the task was marked complete",
    )
    # Foreign Keys
    parent = models.ForeignKey(ProjectObjective, on_delete=models.CASCADE, null=False)
    status = models.ForeignKey(
        ObjectiveStatus,
        on_delete=models.PROTECT,
        default=_get_default_status,
        help_text="Set the status for this objective",
    )

    class Meta:
        ordering = ["parent", "complete", "deadline", "status", "task"]
        verbose_name = "Objective sub-task"
        verbose_name_plural = "Objective sub-tasks"

    def __str__(self):
        return f"{self.parent.project} : {self.task} ({self.status})"


class ClientNote(models.Model):
    """Stores an individual note, related to an individual :model:`rolodex.Client` and :model:`users.User`."""

    # This field is automatically filled with the current date
    timestamp = models.DateField("Timestamp", auto_now_add=True, help_text="Creation timestamp")
    note = models.TextField(
        "Notes",
        default="",
        blank=True,
        help_text="Leave the client or related projects",
    )
    # Foreign Keys
    client = models.ForeignKey(Client, on_delete=models.CASCADE, null=False)
    operator = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True)

    class Meta:
        ordering = ["client", "timestamp"]
        verbose_name = "Client note"
        verbose_name_plural = "Client notes"

    def __str__(self):
        return f"{self.client}: {self.timestamp} - {self.note}"


class ProjectNote(models.Model):
    """
    Stores an individual comment, related to :model:`rolodex.Project` and :model:`users.User`.

    While this is named Project "Note" for legacy reasons, it functions more like a comment.
    """

    # This field is automatically filled with the current date
    timestamp = models.DateField("Timestamp", auto_now_add=True, help_text="Creation timestamp")
    note = models.TextField(
        "Notes",
        default="",
        blank=True,
        help_text="Leave a note about the project or related client",
    )
    # Foreign Keys
    project = models.ForeignKey(Project, on_delete=models.CASCADE, null=False)
    operator = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True)

    class Meta:
        ordering = ["project", "timestamp"]
        verbose_name = "Project note"
        verbose_name_plural = "Project notes"

    def __str__(self):
        return f"{self.project}: {self.timestamp} - {self.note}"


class ProjectScope(models.Model):
    """Stores an individual scope list, related to an individual :model:`rolodex.Project`."""

    name = models.CharField(
        "Scope Name",
        max_length=255,
        default="",
        blank=True,
        help_text="Provide a descriptive name for this list (e.g., External IPs, Cardholder Data Environment)",
    )
    scope = models.TextField(
        "Scope",
        default="",
        blank=True,
        help_text="Provide a list of IP addresses, ranges, hostnames, or a mix with each entry on a new line",
    )
    description = models.TextField(
        "Description",
        default="",
        blank=True,
        help_text="Provide a brief description of this list",
    )
    disallowed = models.BooleanField(
        "Disallowed",
        default=False,
        help_text="Flag this list as off limits / not to be touched",
    )
    requires_caution = models.BooleanField(
        "Requires Caution",
        default=False,
        help_text="Flag this list as requiring caution or prior warning before testing",
    )
    # Foreign Keys
    project = models.ForeignKey(Project, on_delete=models.CASCADE, null=False)

    class Meta:
        ordering = ["project", "name"]
        verbose_name = "Project scope list"
        verbose_name_plural = "Project scope lists"

    def __str__(self):
        return f"{self.project}: {self.name}"

    def count_lines(self):
        """Returns the number of lines in the scope list."""
        return len(self.scope.splitlines())

    def count_lines_str(self):
        """Returns the number of lines in the scope list as a string."""
        count = len(self.scope.splitlines())
        if count > 1:
            return f"{count} Lines"
        return f"{count} Line"


class ProjectTarget(models.Model):
    """Stores an individual target host, related to an individual :model:`rolodex.Project`."""

    ip_address = models.CharField(
        "IP Address",
        max_length=45,
        default="",
        blank=True,
        validators=[validate_ip_range],
        help_text="Enter the IP address or range of the target host(s)",
    )
    hostname = models.CharField(
        "Hostname / FQDN",
        max_length=255,
        default="",
        blank=True,
        help_text="Provide the target's hostname, fully qualified domain name, or other identifier",
    )
    description = models.TextField(
        "Description",
        default="",
        blank=True,
        help_text="Provide additional information about the target(s) or the environment",
    )
    compromised = models.BooleanField("Compromised", default=False, help_text="Flag this target as compromised")
    # Foreign Keys
    project = models.ForeignKey(Project, on_delete=models.CASCADE, null=False)

    class Meta:
        ordering = ["project", "compromised", "ip_address", "hostname"]
        verbose_name = "Project target"
        verbose_name_plural = "Project targets"

    def __str__(self):
        return f"{self.hostname} ({self.ip_address})"


class ClientInvite(models.Model):
    """
    Links an individual :model:`users.User` to a :model:`rolodex.Client` to
    which they have been granted access.
    """

    comment = models.TextField(
        "Comment",
        default="",
        blank=True,
        help_text="Optional explanation for this invite",
    )
    # Foreign Keys
    client = models.ForeignKey(Client, on_delete=models.CASCADE, null=False)
    user = models.ForeignKey(User, on_delete=models.CASCADE, null=False)

    class Meta:
        ordering = ["client_id", "user_id"]
        verbose_name = "Client invite"
        verbose_name_plural = "Client invites"

    def __str__(self):
        return f"{self.user} ({self.client})"


class ProjectInvite(models.Model):
    """
    Links an individual :model:`users.User` to a :model:`rolodex.Project` to
    which they have been granted access.
    """

    comment = models.TextField(
        "Comment",
        default="",
        blank=True,
        help_text="Optional explanation for this invite",
    )
    # Foreign Keys
    project = models.ForeignKey(Project, on_delete=models.CASCADE, null=False)
    user = models.ForeignKey(User, on_delete=models.CASCADE, null=False)

    class Meta:
        ordering = ["project_id", "user_id"]
        verbose_name = "Project invite"
        verbose_name_plural = "Project invites"

    def __str__(self):
        return f"{self.user} ({self.project})"


class DeconflictionStatus(models.Model):
    """Stores an individual deconfliction status."""

    status = models.CharField(
        "Status",
        max_length=255,
        unique=True,
        help_text="Status for a deconfliction request (e.g., Undetermined, Confirmed, Unrelated)",
    )
    weight = models.IntegerField(
        "Status Weight",
        default=1,
        help_text="Weight for sorting status",
    )

    class Meta:
        ordering = ["weight", "status"]
        verbose_name = "Deconfliction status"
        verbose_name_plural = "Deconfliction status"

    def __str__(self):
        return f"{self.status}"


class Deconfliction(models.Model):
    """Stores an individual deconfliction, related to an individual :model:`rolodex.Project`."""

    created_at = models.DateTimeField(
        "Timestamp",
        auto_now_add=True,
        help_text="Date and time this deconfliction was created",
    )
    report_timestamp = models.DateTimeField(
        "Report Timestamp",
        help_text="Date and time the client informed you and requested deconfliction",
    )
    alert_timestamp = models.DateTimeField(
        "Alert Timestamp",
        null=True,
        blank=True,
        help_text="Date and time the alert fired",
    )
    response_timestamp = models.DateTimeField(
        "Response Timestamp",
        null=True,
        blank=True,
        help_text="Date and time you responded to the report",
    )
    title = models.CharField(
        "Deconfliction Title",
        max_length=255,
        help_text="Provide a descriptive title or headline for this deconfliction",
    )
    description = models.TextField(
        "Description",
        default="",
        blank=True,
        help_text="Provide a brief description of this deconfliction request",
    )
    alert_source = models.CharField(
        "Alert Source",
        max_length=255,
        default="",
        blank=True,
        help_text="Source of the alert (e.g., user reported, EDR, MDR, etc.)",
    )
    # Foreign Keys
    project = models.ForeignKey(Project, on_delete=models.CASCADE, null=False)
    status = models.ForeignKey(
        "DeconflictionStatus",
        on_delete=models.PROTECT,
        null=True,
        help_text="Select a status that best reflects the current state of this deconfliction (e.g., undetermined, confirmed assessment activity, or unrelated to assessment activity)",
    )

    class Meta:
        ordering = ["project", "-created_at", "status__weight", "title"]
        verbose_name = "Project deconfliction"
        verbose_name_plural = "Project deconflictions"

    @property
    def log_entries(self):
        """Get log entries that precede the alert by one hour."""
        from ghostwriter.oplog.models import OplogEntry
        logs = None
        if self.alert_timestamp:
            one_hour_ago = self.alert_timestamp - timedelta(hours=1)
            logs = OplogEntry.objects.filter(
                models.Q(oplog_id__project=self.project)
                & models.Q(start_date__range=(one_hour_ago, self.alert_timestamp))
            )
        return logs

    def __str__(self):
        return f"{self.project}: {self.title}"


class WhiteCard(models.Model):
    """Stores an individual white card, related to an individual :model:`rolodex.Project`."""

    issued = models.DateTimeField(
        "Issued",
        blank=True,
        null=True,
        help_text="Date and time the client issued this white card",
    )
    title = models.CharField(
        "Title",
        max_length=255,
        blank=True,
        default="",
        help_text="Provide a descriptive headline for this white card (e.g., a username, hostname, or short sentence",
    )
    description = models.TextField(
        "Description",
        blank=True,
        default="",
        help_text="Provide a brief description of this white card",
    )
    # Foreign Keys
    project = models.ForeignKey(Project, on_delete=models.CASCADE, null=False)

    class Meta:
        ordering = ["project", "-issued", "title"]
        verbose_name = "Project white card"
        verbose_name_plural = "Project white cards"

    def __str__(self):
        return f"{self.project}: {self.title}"


# Cloud CIS benchmark results: tables of their own, registered with the app here.
from ghostwriter.rolodex.models_benchmarks import (  # noqa: E402,F401  pylint: disable=wrong-import-position
    BenchmarkCheck,
    BenchmarkCheckEvent,
    BenchmarkCoverageNote,
    BenchmarkCoverageRevision,
    BenchmarkResultFile,
)
