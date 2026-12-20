"""Benchmark results: rows checked against the scripts' lists of checks, and coverage records' times.

``list_state`` and ``list_doubt`` are left empty on what is already stored.
Empty means "not checked against a list": nothing is worked out here for a
file read by an earlier version, and such a file says so until it is
uploaded again. ``reconciled_rows`` is left empty for the same reason.

A coverage record's ``at`` becomes the time it was last written, set by the
code that writes it, where it used to be the time the row was created.
"""

# Django Imports
import django.utils.timezone
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("rolodex", "0115_benchmark_evidence"),
    ]

    operations = [
        migrations.AddField(
            model_name="benchmarkresultfile",
            name="reconciled_rows",
            field=models.PositiveIntegerField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name="benchmarkresultfile",
            name="list_state",
            field=models.CharField(blank=True, max_length=16),
        ),
        migrations.AddField(
            model_name="benchmarkcheck",
            name="list_doubt",
            field=models.CharField(blank=True, max_length=16),
        ),
        migrations.AlterField(
            model_name="benchmarkcoveragenote",
            name="at",
            field=models.DateTimeField(default=django.utils.timezone.now),
        ),
    ]
