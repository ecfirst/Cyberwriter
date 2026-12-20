"""Benchmark results: file formats, generations, revisions, and decisions made on files of unknown attribution.

What is already stored is given what the new columns need, and nothing is
made up about it:

* Every stored file gets a ``generation`` of its own, and every tenant or
  account one ``run_generation`` shared by its files. ``source_format`` stays
  empty, which is the scripts' own layout: such a file is relied on only once
  an analyst has recorded that it was compared with the script's file.
* A coverage record is tied to the results its tenant or account holds now.
  A record whose results are gone stays untied and is read for nothing.
* A decision held on a check whose long-details file was kept before files
  were tied to one check (it has no digest) was made on evidence nobody can
  attribute. It stops being the check's status and is kept beside the check
  as an earlier decision, with an entry in the history. Who made it, when
  and with what note are kept as they were; the entry itself names nobody.
  The one exception is a decision whose own history entry says it was made
  without the long-details file: it rests on other evidence and stands.
"""

# Standard Libraries
import uuid

# Django Imports
from django.db import migrations, models

EXTERNAL_MARKER = "See external results"
FINAL_STATUSES = ("Compliant", "Not-Compliant", "N/A")
WITHOUT_DETAILS_NOTE = "[Decided without the check's long-details file.]"
HELD_NOTE = (
    "[No longer the check's status: it was made while a long-details file was held for the check that was kept "
    "before files were tied to one check, so whose file it is was never recorded. The decision has to be made "
    "again once the check's file is attached to it, or expressly without it.]"
)


def fill_generations(apps, schema_editor):
    ResultFile = apps.get_model("rolodex", "BenchmarkResultFile")
    CoverageNote = apps.get_model("rolodex", "BenchmarkCoverageNote")
    runs = {}
    for stored in ResultFile.objects.order_by("id").iterator():
        key = (stored.project_id, stored.platform, stored.run)
        if key not in runs:
            runs[key] = uuid.uuid4()
        stored.generation = uuid.uuid4()
        stored.run_generation = runs[key]
        stored.save(update_fields=["generation", "run_generation"])
    for record in CoverageNote.objects.order_by("id").iterator():
        current = runs.get((record.project_id, record.platform, record.run))
        if current is not None:
            record.run_generation = current
            record.save(update_fields=["run_generation"])


def hold_unattributed_decisions(apps, schema_editor):
    Check = apps.get_model("rolodex", "BenchmarkCheck")
    Event = apps.get_model("rolodex", "BenchmarkCheckEvent")
    affected = Check.objects.filter(
        details=EXTERNAL_MARKER, external_usable=True, external_sha256="", review_status__in=FINAL_STATUSES
    ).select_related("result_file")
    for check in affected.order_by("id").iterator():
        stored = check.result_file
        made = (
            Event.objects.filter(
                project_id=stored.project_id,
                platform=stored.platform,
                benchmark=stored.benchmark,
                area=stored.area,
                run=stored.run,
                file_sha256=stored.sha256,
                position=check.position,
                action__in=("set", "changed"),
            )
            .order_by("-id")
            .first()
        )
        if made is not None and made.to_status == check.review_status and made.note.endswith(WITHOUT_DETAILS_NOTE):
            check.review_without_details = True
            check.save(update_fields=["review_without_details"])
            continue
        before, note = check.review_status, check.review_note
        check.prior_status, check.prior_note = check.review_status, check.review_note
        check.prior_by, check.prior_at = check.reviewed_by, check.reviewed_at
        check.review_status, check.review_note, check.reviewed_by, check.reviewed_at = "", "", "", None
        check.revision = (check.revision or 0) + 1
        check.save(
            update_fields=[
                "prior_status",
                "prior_note",
                "prior_by",
                "prior_at",
                "review_status",
                "review_note",
                "reviewed_by",
                "reviewed_at",
                "revision",
            ]
        )
        Event.objects.create(
            project_id=stored.project_id,
            platform=stored.platform,
            benchmark=stored.benchmark,
            area=stored.area,
            run=stored.run,
            item_number=check.item_number,
            item=check.item,
            action="invalidated",
            from_status=before,
            to_status=check.script_status,
            note=f"{note}\n{HELD_NOTE}",
            by="",
            file_sha256=stored.sha256,
            position=check.position,
            evidence_sha256=check.evidence_sha256,
            details_sha256="",
        )


class Migration(migrations.Migration):

    dependencies = [
        ("rolodex", "0116_benchmark_lists"),
    ]

    operations = [
        migrations.AddField(
            model_name="benchmarkresultfile",
            name="source_format",
            field=models.CharField(blank=True, max_length=16),
        ),
        migrations.AddField(
            model_name="benchmarkresultfile",
            name="producer",
            field=models.CharField(blank=True, max_length=200),
        ),
        migrations.AddField(
            model_name="benchmarkresultfile",
            name="corrected_from",
            field=models.CharField(blank=True, max_length=64),
        ),
        migrations.AddField(
            model_name="benchmarkresultfile",
            name="generation",
            field=models.UUIDField(default=uuid.uuid4, editable=False),
        ),
        migrations.AddField(
            model_name="benchmarkresultfile",
            name="run_generation",
            field=models.UUIDField(default=uuid.uuid4, editable=False),
        ),
        migrations.AddField(
            model_name="benchmarkresultfile",
            name="revision",
            field=models.PositiveIntegerField(default=0),
        ),
        migrations.AddField(
            model_name="benchmarkcheck",
            name="review_without_details",
            field=models.BooleanField(default=False),
        ),
        migrations.AddField(
            model_name="benchmarkcheck",
            name="revision",
            field=models.PositiveIntegerField(default=0),
        ),
        migrations.AddField(
            model_name="benchmarkcoveragenote",
            name="run_generation",
            field=models.UUIDField(blank=True, editable=False, null=True),
        ),
        migrations.AddField(
            model_name="benchmarkcoveragenote",
            name="revision",
            field=models.PositiveIntegerField(default=0),
        ),
        migrations.RunPython(fill_generations, migrations.RunPython.noop),
        migrations.RunPython(hold_unattributed_decisions, migrations.RunPython.noop),
    ]
