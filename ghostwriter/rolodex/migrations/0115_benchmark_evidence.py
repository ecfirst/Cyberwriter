"""Benchmark results: evidence digests, file reconciliation and coverage records.

Columns and one table are added. Two things are worked out for rows that
are already stored, and nothing else is filled in:

* a check holding a long-details file is marked as holding usable text when
  that text has something a person can read. A file of nothing but spaces
  or characters that do not show stays stored and stops counting as
  supplied;
* no digest is written for a row or a long-details file stored before this
  migration. What they said in full, before being cut, is not known, and
  none is made up. A decision on such a row is not carried over to a
  changed file, and a file attached again is compared with the stored text.
"""

# Standard Libraries
import unicodedata

# Django Imports
import django.db.models.deletion
from django.db import migrations, models

# Characters that take up room in a line and show nothing.
BLANK_CHARACTERS = frozenset("\u115f\u1160\u2800\u3164\uffa0")


def has_readable_text(text):
    """Whether text holds a letter, a digit, a mark of punctuation or a symbol."""

    for char in str(text or ""):
        if char in BLANK_CHARACTERS:
            continue
        if unicodedata.category(char)[0] in "LNPS":
            return True
    return False


def mark_usable_details(apps, schema_editor):
    check_model = apps.get_model("rolodex", "BenchmarkCheck")
    held = check_model.objects.exclude(external_details="").values_list("pk", "external_details")
    usable = []
    for pk, text in held.iterator(chunk_size=50):
        if has_readable_text(text):
            usable.append(pk)
        if len(usable) >= 500:
            check_model.objects.filter(pk__in=usable).update(external_usable=True)
            usable = []
    if usable:
        check_model.objects.filter(pk__in=usable).update(external_usable=True)


class Migration(migrations.Migration):

    dependencies = [
        ("rolodex", "0114_benchmark_identity"),
    ]

    operations = [
        migrations.AddField(
            model_name="benchmarkresultfile",
            name="reconciled_note",
            field=models.TextField(blank=True),
        ),
        migrations.AddField(
            model_name="benchmarkresultfile",
            name="reconciled_by",
            field=models.CharField(blank=True, max_length=150),
        ),
        migrations.AddField(
            model_name="benchmarkresultfile",
            name="reconciled_at",
            field=models.DateTimeField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name="benchmarkcheck",
            name="evidence_sha256",
            field=models.CharField(blank=True, max_length=64),
        ),
        migrations.AddField(
            model_name="benchmarkcheck",
            name="text_cut",
            field=models.BooleanField(default=False),
        ),
        migrations.AddField(
            model_name="benchmarkcheck",
            name="external_sha256",
            field=models.CharField(blank=True, max_length=64),
        ),
        migrations.AddField(
            model_name="benchmarkcheck",
            name="external_usable",
            field=models.BooleanField(default=False),
        ),
        migrations.AddField(
            model_name="benchmarkcheckevent",
            name="evidence_sha256",
            field=models.CharField(blank=True, max_length=64),
        ),
        migrations.AddField(
            model_name="benchmarkcheckevent",
            name="details_sha256",
            field=models.CharField(blank=True, max_length=64),
        ),
        migrations.CreateModel(
            name="BenchmarkCoverageNote",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("platform", models.CharField(max_length=16)),
                ("run", models.CharField(max_length=255)),
                ("benchmark", models.CharField(max_length=32)),
                ("area", models.CharField(blank=True, max_length=64)),
                ("note", models.TextField()),
                ("by", models.CharField(blank=True, max_length=150)),
                ("at", models.DateTimeField(auto_now_add=True)),
                (
                    "project",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="benchmark_coverage_notes",
                        to="rolodex.project",
                    ),
                ),
            ],
            options={
                "verbose_name": "Benchmark coverage note",
                "verbose_name_plural": "Benchmark coverage notes",
                "ordering": ["platform", "run", "benchmark", "area"],
                "unique_together": {("project", "platform", "run", "benchmark", "area")},
            },
        ),
        migrations.RunPython(mark_usable_details, migrations.RunPython.noop),
    ]
