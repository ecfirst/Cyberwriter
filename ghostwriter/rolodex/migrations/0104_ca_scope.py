"""Profile, Depth and Size scope for Cybersecurity Assessment projects.

Adds ``Project.ca_scope``, ``ProjectType.is_active``, the "Cybersecurity
Assessment" project type and ``short_action`` on the CAP mapping and matrix
models. No existing project is changed: a project with ``ca_scope`` null
behaves exactly as before.
"""

from django.db import migrations, models

CA_PROJECT_TYPE_NAME = "Cybersecurity Assessment"

SHORT_ACTION_MODELS = (
    "generalcapmapping",
    "dnscapmapping",
    "dnssoacapmapping",
    "passwordcapmapping",
    "vulnerabilitymatrixentry",
    "webissuematrixentry",
)


def add_ca_project_type(apps, schema_editor):
    ProjectType = apps.get_model("rolodex", "ProjectType")
    ProjectType.objects.get_or_create(project_type=CA_PROJECT_TYPE_NAME)


def noop(apps, schema_editor):
    # The type is kept on reverse: projects may already use it.
    pass


def _short_action_field():
    return models.CharField(
        blank=True,
        default="",
        help_text="One line of action for the Express findings summary (140 characters at most)",
        max_length=140,
        verbose_name="Short action",
    )


class Migration(migrations.Migration):

    dependencies = [
        ("rolodex", "0103_aggregate_nexpose_findings"),
    ]

    operations = [
        migrations.AddField(
            model_name="project",
            name="ca_scope",
            field=models.JSONField(
                blank=True,
                default=None,
                help_text="The Profile, Depth and Size scope record. Empty on a project scoped by tier",
                null=True,
                verbose_name="Cybersecurity Assessment Scope",
            ),
        ),
        migrations.AddField(
            model_name="projecttype",
            name="is_active",
            field=models.BooleanField(
                default=True,
                help_text="Clear to keep this type on the projects that have it but stop it being chosen for a new project",
                verbose_name="Active",
            ),
        ),
    ] + [
        migrations.AddField(model_name=model_name, name="short_action", field=_short_action_field())
        for model_name in SHORT_ACTION_MODELS
    ] + [
        migrations.RunPython(add_ca_project_type, noop),
    ]
