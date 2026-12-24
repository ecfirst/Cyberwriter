"""Add the record of an uploaded file whose bytes are still to be deleted (review CW-CC-02-R1)."""

import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("rolodex", "0119_ad_deferred_checks_cap_mappings"),
    ]

    operations = [
        migrations.CreateModel(
            name="RetiredSourceFile",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("name", models.CharField(max_length=255, verbose_name="Storage Name")),
                ("byte_size", models.BigIntegerField(blank=True, null=True, verbose_name="File Size (bytes)")),
                ("modified_at", models.DateTimeField(blank=True, null=True, verbose_name="File Modified")),
                ("retired_at", models.DateTimeField(auto_now_add=True)),
                ("attempts", models.PositiveIntegerField(default=0, verbose_name="Failed Attempts")),
                (
                    "last_error",
                    models.CharField(blank=True, default="", max_length=100, verbose_name="Last Error Type"),
                ),
                ("last_attempt_at", models.DateTimeField(blank=True, null=True)),
                (
                    "project",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="retired_source_files",
                        to="rolodex.project",
                    ),
                ),
            ],
            options={
                "verbose_name": "Retired source file",
                "verbose_name_plural": "Retired source files",
                "ordering": ["id"],
            },
        ),
    ]
