"""Tables for the cloud CIS benchmark results managed in the app."""

# Django Imports
import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("rolodex", "0112_never_expire_cap_text"),
    ]

    operations = [
        migrations.CreateModel(
            name="BenchmarkResultFile",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("platform", models.CharField(max_length=16)),
                ("benchmark", models.CharField(max_length=32)),
                ("area", models.CharField(max_length=64)),
                ("run", models.CharField(max_length=255)),
                ("file_name", models.CharField(max_length=255)),
                ("sha256", models.CharField(max_length=64)),
                ("row_count", models.PositiveIntegerField(default=0)),
                ("unread_statuses", models.PositiveIntegerField(default=0)),
                ("uploaded_by", models.CharField(blank=True, max_length=150)),
                ("uploaded_at", models.DateTimeField(auto_now_add=True)),
                (
                    "project",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="benchmark_files",
                        to="rolodex.project",
                    ),
                ),
            ],
            options={
                "verbose_name": "Benchmark result file",
                "verbose_name_plural": "Benchmark result files",
                "ordering": ["platform", "run", "benchmark", "id"],
                "unique_together": {("project", "platform", "benchmark", "area", "run")},
            },
        ),
        migrations.CreateModel(
            name="BenchmarkCheck",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("position", models.PositiveIntegerField()),
                ("item", models.TextField()),
                ("item_number", models.CharField(blank=True, max_length=64)),
                ("level", models.CharField(blank=True, max_length=4)),
                ("script_status", models.CharField(max_length=16)),
                ("details", models.TextField(blank=True)),
                ("cis_controls", models.TextField(blank=True)),
                ("external_file_name", models.CharField(blank=True, max_length=255)),
                ("external_details", models.TextField(blank=True)),
                ("review_status", models.CharField(blank=True, max_length=16)),
                ("review_note", models.TextField(blank=True)),
                ("reviewed_by", models.CharField(blank=True, max_length=150)),
                ("reviewed_at", models.DateTimeField(blank=True, null=True)),
                (
                    "result_file",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="checks",
                        to="rolodex.benchmarkresultfile",
                    ),
                ),
            ],
            options={
                "verbose_name": "Benchmark check",
                "verbose_name_plural": "Benchmark checks",
                "ordering": ["result_file_id", "position"],
            },
        ),
        migrations.CreateModel(
            name="BenchmarkCheckEvent",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("platform", models.CharField(max_length=16)),
                ("benchmark", models.CharField(max_length=32)),
                ("area", models.CharField(max_length=64)),
                ("run", models.CharField(max_length=255)),
                ("item_number", models.CharField(blank=True, max_length=64)),
                ("item", models.TextField(blank=True)),
                ("action", models.CharField(max_length=16)),
                ("from_status", models.CharField(blank=True, max_length=16)),
                ("to_status", models.CharField(blank=True, max_length=16)),
                ("note", models.TextField(blank=True)),
                ("by", models.CharField(blank=True, max_length=150)),
                ("at", models.DateTimeField(auto_now_add=True)),
                (
                    "project",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="benchmark_events",
                        to="rolodex.project",
                    ),
                ),
            ],
            options={
                "verbose_name": "Benchmark check event",
                "verbose_name_plural": "Benchmark check events",
                "ordering": ["id"],
            },
        ),
        migrations.AddIndex(
            model_name="benchmarkcheck",
            index=models.Index(fields=["result_file", "script_status"], name="rolodex_ben_result__3f1c6a_idx"),
        ),
        migrations.AddIndex(
            model_name="benchmarkcheckevent",
            index=models.Index(fields=["project", "platform", "run"], name="rolodex_ben_project_9d2b47_idx"),
        ),
    ]
