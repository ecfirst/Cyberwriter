"""Add the log of full-path file share findings exports."""

import django.db.models.deletion
from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
        ("rolodex", "0105_project_base_manager"),
    ]

    operations = [
        migrations.CreateModel(
            name="ShareFindingsExportLog",
            fields=[
                (
                    "id",
                    models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID"),
                ),
                (
                    "username",
                    models.CharField(
                        blank=True,
                        default="",
                        help_text="The user's name when the export was made, kept if the account is later removed.",
                        max_length=255,
                        verbose_name="Username",
                    ),
                ),
                ("created", models.DateTimeField(auto_now_add=True, verbose_name="Exported")),
                ("row_count", models.PositiveIntegerField(default=0, verbose_name="Rows")),
                (
                    "project",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="share_findings_exports",
                        to="rolodex.project",
                    ),
                ),
                (
                    "user",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="share_findings_exports",
                        to=settings.AUTH_USER_MODEL,
                    ),
                ),
            ],
            options={
                "verbose_name": "File share findings export",
                "verbose_name_plural": "File share findings exports",
                "ordering": ["-created"],
            },
        ),
    ]
