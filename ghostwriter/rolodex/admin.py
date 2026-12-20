"""This contains customizations for displaying the Rolodex application models in the admin panel."""

# Django Imports
from django.contrib import admin

# 3rd Party Libraries
from import_export.admin import ImportExportMixin

# Ghostwriter Libraries
from ghostwriter.rolodex.models import (
    BenchmarkCheckEvent,
    Client,
    ClientContact,
    ClientInvite,
    ClientNote,
    DNSCapMapping,
    DNSSOACapMapping,
    DNSFindingMapping,
    DNSImpactMapping,
    DNSRecommendationMapping,
    ADThresholdMapping,
    GeneralCapMapping,
    OptionScoringMode,
    ScoringRuleRevision,
    PasswordCapMapping,
    VulnerabilityMatrixEntry,
    WebIssueMatrixEntry,
    Deconfliction,
    DeconflictionStatus,
    ObjectivePriority,
    ObjectiveStatus,
    Project,
    ProjectAssignment,
    ProjectContact,
    ProjectInvite,
    ProjectNote,
    ProjectObjective,
    ProjectRole,
    ProjectScope,
    ProjectSubTask,
    ProjectTarget,
    ProjectType,
    ShareFindingsExportLog,
    WhiteCard,
)
from ghostwriter.rolodex.resources import (
    VulnerabilityMatrixEntryResource,
    WebIssueMatrixEntryResource,
)


@admin.register(DNSFindingMapping)
class DNSFindingMappingAdmin(admin.ModelAdmin):
    list_display = ("issue_text", "finding_text")
    search_fields = ("issue_text", "finding_text")


@admin.register(DNSRecommendationMapping)
class DNSRecommendationMappingAdmin(admin.ModelAdmin):
    list_display = ("issue_text", "recommendation_text")
    search_fields = ("issue_text", "recommendation_text")


@admin.register(DNSImpactMapping)
class DNSImpactMappingAdmin(admin.ModelAdmin):
    list_display = ("issue_text", "impact_text")
    search_fields = ("issue_text", "impact_text")


@admin.register(DNSCapMapping)
class DNSCapMappingAdmin(admin.ModelAdmin):
    list_display = ("issue_text", "cap_text", "short_action")
    search_fields = ("issue_text", "cap_text", "short_action")


@admin.register(GeneralCapMapping)
class GeneralCapMappingAdmin(admin.ModelAdmin):
    list_display = ("issue_text", "score", "recommendation_text", "short_action")
    search_fields = ("issue_text", "recommendation_text", "short_action")


@admin.register(DNSSOACapMapping)
class DNSSOACapMappingAdmin(admin.ModelAdmin):
    list_display = ("soa_field", "cap_text")
    search_fields = ("soa_field", "cap_text")


@admin.register(PasswordCapMapping)
class PasswordCapMappingAdmin(admin.ModelAdmin):
    list_display = ("setting", "cap_text")
    search_fields = ("setting", "cap_text")


@admin.register(ADThresholdMapping)
class ADThresholdMappingAdmin(admin.ModelAdmin):
    list_display = ("label", "key", "threshold_type", "value", "weight", "issue_text")
    search_fields = ("label", "issue_text", "key")


@admin.register(OptionScoringMode)
class OptionScoringModeAdmin(admin.ModelAdmin):
    """Move an option between advisory and pre-fill (CA model spec, section 8.4).

    A change takes effect on a project the next time its data is rebuilt.
    """

    list_display = ("area", "option", "mode")
    list_editable = ("mode",)
    list_filter = ("mode", "area")
    search_fields = ("area", "option")


@admin.register(ScoringRuleRevision)
class ScoringRuleRevisionAdmin(admin.ModelAdmin):
    """The rules of each option at each version. Read only."""

    list_display = ("area", "option", "version", "changed_by", "changed_at")
    list_filter = ("area", "option")
    readonly_fields = ("area", "option", "version", "rules", "changed_by", "changed_at")

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(VulnerabilityMatrixEntry)
class VulnerabilityMatrixEntryAdmin(ImportExportMixin, admin.ModelAdmin):
    resource_class = VulnerabilityMatrixEntryResource
    list_display = ("vulnerability", "category", "action_required")
    search_fields = (
        "vulnerability",
        "category",
        "action_required",
        "remediation_impact",
        "vulnerability_threat",
    )


@admin.register(WebIssueMatrixEntry)
class WebIssueMatrixEntryAdmin(ImportExportMixin, admin.ModelAdmin):
    resource_class = WebIssueMatrixEntryResource
    list_display = ("title", "impact", "fix")
    search_fields = ("title", "impact", "fix")


@admin.register(Client)
class ClientAdmin(admin.ModelAdmin):
    list_display = ("name", "short_name", "codename", "tag_list")
    list_filter = ("name", "tags")
    list_display_links = ("name", "short_name", "codename")
    fieldsets = (
        (
            "General Information",
            {"fields": ("name", "short_name", "codename", "timezone", "address")},
        ),
        ("Misc", {"fields": ("description",)}),
    )

    def get_queryset(self, request):
        return super().get_queryset(request).prefetch_related("tags")

    def tag_list(self, obj):
        return ", ".join(o.name for o in obj.tags.all())


@admin.register(ClientContact)
class ClientContactAdmin(admin.ModelAdmin):
    list_display = ("name", "job_title", "client")
    list_filter = ("client",)
    list_display_links = ("name", "job_title", "client")
    fieldsets = (
        (
            "Contact Information",
            {"fields": ("client", "name", "job_title", "email", "phone", "timezone")},
        ),
        ("Misc", {"fields": ("description",)}),
    )


@admin.register(Project)
class ProjectAdmin(admin.ModelAdmin):
    list_display = (
        "client",
        "codename",
        "project_type",
        "start_date",
        "end_date",
        "complete",
        "tags",
    )
    list_filter = ("client", "complete", "tags")
    list_display_links = ("client", "codename")
    fieldsets = (
        ("General Information", {"fields": ("client", "codename", "project_type")}),
        (
            "Execution Dates and Status",
            {
                "fields": (
                    "start_date",
                    "end_date",
                    "start_time",
                    "end_time",
                    "timezone",
                    "complete",
                )
            },
        ),
        ("Misc", {"fields": ("slack_channel", "description")}),
    )

    def get_queryset(self, request):
        return super().get_queryset(request).prefetch_related("tags")

    def tag_list(self, obj):
        return ", ".join(o.name for o in obj.tags.all())


@admin.register(ProjectType)
class ProjectTypeAdmin(admin.ModelAdmin):
    list_display = ("project_type", "is_active")
    list_filter = ("is_active",)
    list_editable = ("is_active",)


@admin.register(ProjectAssignment)
class ProjectAssignmentAdmin(admin.ModelAdmin):
    list_display = ("operator", "project", "start_date", "end_date")
    list_filter = ("operator", "project")
    list_display_links = ("operator", "project")
    fieldsets = (
        ("Operator Information", {"fields": ("operator", "role", "project")}),
        (
            "Assignment Dates",
            {"fields": ("start_date", "end_date")},
        ),
        ("Misc", {"fields": ("description",)}),
    )


@admin.register(ProjectRole)
class ProjectRoleAdmin(admin.ModelAdmin):
    pass


@admin.register(ClientNote)
class ClientNoteAdmin(admin.ModelAdmin):
    list_display = ("operator", "timestamp", "client")
    list_filter = ("client",)
    list_display_links = ("operator", "timestamp", "client")


@admin.register(ProjectNote)
class ProjectNoteAdmin(admin.ModelAdmin):
    list_display = ("operator", "timestamp", "project")
    list_filter = ("project",)
    list_display_links = ("operator", "timestamp", "project")


@admin.register(ObjectiveStatus)
class ObjectiveStatusAdmin(admin.ModelAdmin):
    pass


@admin.register(ProjectObjective)
class ProjectObjectiveAdmin(admin.ModelAdmin):
    pass


@admin.register(ProjectTarget)
class ProjectTargetAdmin(admin.ModelAdmin):
    pass


@admin.register(ProjectScope)
class ProjectScopeAdmin(admin.ModelAdmin):
    pass


@admin.register(ProjectSubTask)
class ProjectSubTaskAdmin(admin.ModelAdmin):
    pass


@admin.register(ObjectivePriority)
class ObjectivePriorityAdmin(admin.ModelAdmin):
    list_display = ("priority", "weight")
    list_display_links = ("priority",)


@admin.register(ProjectInvite)
class ProjectInviteAdmin(admin.ModelAdmin):
    list_display = ("project", "user")
    list_filter = ("project", "user")
    list_display_links = ("project", "user")
    fieldsets = (
        ("Invitation", {"fields": ("user", "project")}),
        ("Misc", {"fields": ("comment",)}),
    )


@admin.register(ClientInvite)
class ClientInviteAdmin(admin.ModelAdmin):
    list_display = ("client", "user")
    list_filter = ("client", "user")
    list_display_links = ("client", "user")
    fieldsets = (
        ("Invitation", {"fields": ("user", "client")}),
        ("Misc", {"fields": ("comment",)}),
    )


@admin.register(DeconflictionStatus)
class DeconflictionStatusAdmin(admin.ModelAdmin):
    pass


@admin.register(Deconfliction)
class DeconflictionAdmin(admin.ModelAdmin):
    list_display = ("project", "status", "title")
    list_filter = ("project", "status")
    list_display_links = ("project", "status", "title")
    fieldsets = (
        (
            "Deconfliction",
            {"fields": ("status", "title", "description", "alert_source", "project")},
        ),
        (
            "Timestamps",
            {
                "fields": (
                    "report_timestamp",
                    "alert_timestamp",
                    "response_timestamp",
                )
            },
        ),
    )


@admin.register(WhiteCard)
class WhiteCardAdmin(admin.ModelAdmin):
    list_display = ("project", "title")
    list_filter = [
        "project__complete",
    ]
    list_display_links = ("project", "title")
    fieldsets = (
        (
            "White Card",
            {"fields": ("issued", "title", "description")},
        ),
    )


@admin.register(ShareFindingsExportLog)
class ShareFindingsExportLogAdmin(admin.ModelAdmin):
    """A record of who produced the full-path file share findings workbook. Read-only."""

    list_display = ("created", "project", "username", "row_count")
    list_filter = ("created",)
    search_fields = ("username", "project__codename")
    readonly_fields = ("project", "user", "username", "created", "row_count")

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(BenchmarkCheckEvent)
class BenchmarkCheckEventAdmin(admin.ModelAdmin):
    """Each final status given to, changed on or taken off a cloud benchmark check. Read-only."""

    list_display = ("at", "project", "platform", "run", "item_number", "action", "from_status", "to_status", "by")
    list_filter = ("platform", "action", "at")
    search_fields = ("by", "project__codename", "run", "item_number", "item")
    readonly_fields = (
        "project",
        "platform",
        "benchmark",
        "area",
        "run",
        "item_number",
        "item",
        "action",
        "from_status",
        "to_status",
        "note",
        "file_sha256",
        "position",
        "from_file_sha256",
        "from_position",
        "evidence_sha256",
        "details_sha256",
        "by",
        "at",
    )

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(ProjectContact)
class ProjectContactAdmin(admin.ModelAdmin):
    list_display = ("name", "job_title", "project", "primary")
    list_filter = ("project",)
    list_display_links = ("name", "job_title", "project")
    fieldsets = (
        (
            "Contact Information",
            {"fields": ("project", "name", "job_title", "email", "phone", "timezone", "primary")},
        ),
        ("Misc", {"fields": ("description",)}),
    )
