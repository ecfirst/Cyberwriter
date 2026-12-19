"""Benchmark results: which row an event is about, what the reader was unsure of, and earlier decisions.

Columns are added and nothing is filled in. An event written before this
keeps no file digest and no row number: they are not known, and none is made up.
"""

# Django Imports
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("rolodex", "0113_benchmark_results"),
    ]

    operations = [
        migrations.AddField(
            model_name="benchmarkresultfile",
            name="parse_notes",
            field=models.JSONField(blank=True, default=dict),
        ),
        migrations.AddField(
            model_name="benchmarkcheck",
            name="boundary_doubt",
            field=models.BooleanField(default=False),
        ),
        migrations.AddField(
            model_name="benchmarkcheck",
            name="status_as_read",
            field=models.CharField(blank=True, max_length=16),
        ),
        migrations.AddField(
            model_name="benchmarkcheck",
            name="prior_status",
            field=models.CharField(blank=True, max_length=16),
        ),
        migrations.AddField(
            model_name="benchmarkcheck",
            name="prior_note",
            field=models.TextField(blank=True),
        ),
        migrations.AddField(
            model_name="benchmarkcheck",
            name="prior_by",
            field=models.CharField(blank=True, max_length=150),
        ),
        migrations.AddField(
            model_name="benchmarkcheck",
            name="prior_at",
            field=models.DateTimeField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name="benchmarkcheckevent",
            name="file_sha256",
            field=models.CharField(blank=True, max_length=64),
        ),
        migrations.AddField(
            model_name="benchmarkcheckevent",
            name="position",
            field=models.PositiveIntegerField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name="benchmarkcheckevent",
            name="from_file_sha256",
            field=models.CharField(blank=True, max_length=64),
        ),
        migrations.AddField(
            model_name="benchmarkcheckevent",
            name="from_position",
            field=models.PositiveIntegerField(blank=True, null=True),
        ),
    ]
