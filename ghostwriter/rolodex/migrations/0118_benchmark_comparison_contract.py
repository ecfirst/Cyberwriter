"""Benchmark results: what a comparison covers, what a correction replaces, and coverage that is counted.

What is already stored is given what the new columns need, and nothing is
made up about it:

* A comparison of a stored file with the script's file, recorded before a
  comparison covered each check's Details and CIS Controls, says less than
  is asked now. It is taken back: the file is not verified until it is
  compared again. Who recorded it, when, how many checks they counted and
  what they wrote go into the history, in the entry that takes it back.
* A row set aside in a file of counted records is a record of its own, and
  is marked so. A row set aside in a file of the scripts' own layout is not
  marked: whether its text belongs to another check was never asked.
* A coverage record was tied to the results its tenant or account holds
  (migration 0117) on the name alone. It stays tied only where a result
  file held now was already held when the record was written: then those
  results have been held without a break since, and the record is about
  them. Any other record is untied: nothing says it was made for these
  results and not for earlier ones of the same name. It is kept, is read
  for nothing, and is listed for the analyst to remove or record again. The
  history says so.

The counts a project keeps of its results (``Project.data_artifacts`` and
``Project.workbook_data``) were worked out by the version before, and are
not worked out again here: that takes the application's own code, which a
migration does not run. They are taken out instead, for every project that
holds result files: the summary of the results, and each platform's counts
that came from files, which is then marked provisional and says why. Counts
that were typed, and everything else a project keeps, are left as they are.
What is left carries no mark of the rows it was worked out from, so the
application works the counts out again before it reads them
(``benchmark_results.refresh_projection``), and whatever reads the columns
without the application finds no count where it would have found an old
one.

Going back removes the columns and the table. The records taken back and
untied stay as the history left them, and the counts come back the next
time the application works them out.
"""

# Django Imports
import django.db.models.deletion
from django.db import migrations, models

FORMAT_RECORDS = "records"
STATUS_SET_ASIDE = "Not a check"
COVERAGE_NOT_ASSESSED = "not assessed"
FILE_RECONCILED = "reconciled"
EARLIER_COMPARISON_NOTE = (
    "[The record was taken back: it was recorded{who}{when}{count}, before a comparison covered each check's "
    "Details and CIS Controls. The file is not verified until it is compared again.]"
)
SUMMARY_KEY = "cloud_benchmark_results"
STAMP_KEY = "cloud_benchmark_stamp"
SOURCE_FILES = "files"
PLATFORM_LABELS = {"m365": "Microsoft 365", "azure": "Azure", "aws": "AWS", "oci": "OCI", "gcp": "GCP"}
FILE_COUNT_KEYS = ("pass", "fail", "manual", "not_assessed", "not_applicable", "checked", "unresolved")
WITHHELD_WARNING = (
    "These counts were worked out before the stored benchmark results last changed, and could not be worked "
    "out again just now. They are left out until they can be. Load the page again."
)
UNTIED_NOTE = (
    "[Record no longer in effect: nothing says it was recorded for the results held now and not for earlier "
    "results of the same name. It is kept for the assessor to remove, or to record again.]"
)


def take_back_earlier_comparisons(apps, schema_editor):
    ResultFile = apps.get_model("rolodex", "BenchmarkResultFile")
    Event = apps.get_model("rolodex", "BenchmarkCheckEvent")
    earlier = ResultFile.objects.exclude(reconciled_at=None).filter(reconciled_contract=0)
    for stored in earlier.order_by("id").iterator():
        who = f" by {stored.reconciled_by}" if stored.reconciled_by else ""
        when = f" on {stored.reconciled_at:%Y-%m-%d %H:%M} UTC" if stored.reconciled_at else ""
        count = f", with {stored.reconciled_rows} check(s) counted" if stored.reconciled_rows is not None else ""
        note = f"{stored.reconciled_note}\n{EARLIER_COMPARISON_NOTE.format(who=who, when=when, count=count)}"
        Event.objects.create(
            project_id=stored.project_id,
            platform=stored.platform,
            benchmark=stored.benchmark,
            area=stored.area,
            run=stored.run,
            action="reconciled",
            from_status=FILE_RECONCILED,
            to_status="",
            note=note,
            by="",
            file_sha256=stored.sha256,
        )
        stored.reconciled_note, stored.reconciled_by, stored.reconciled_at = "", "", None
        stored.reconciled_rows = None
        stored.revision = (stored.revision or 0) + 1
        stored.save(
            update_fields=["reconciled_note", "reconciled_by", "reconciled_at", "reconciled_rows", "revision"]
        )


def mark_rows_set_aside_in_records(apps, schema_editor):
    Check = apps.get_model("rolodex", "BenchmarkCheck")
    Check.objects.filter(review_status=STATUS_SET_ASIDE, result_file__source_format=FORMAT_RECORDS).update(
        aside_separate=True
    )


def untie_unsupported_coverage(apps, schema_editor):
    ResultFile = apps.get_model("rolodex", "BenchmarkResultFile")
    CoverageNote = apps.get_model("rolodex", "BenchmarkCoverageNote")
    Event = apps.get_model("rolodex", "BenchmarkCheckEvent")
    # The oldest file each tenant or account still holds.
    oldest = {}
    for project_id, platform, run, uploaded_at in ResultFile.objects.values_list(
        "project_id", "platform", "run", "uploaded_at"
    ).iterator():
        key = (project_id, platform, run)
        if uploaded_at is not None and (key not in oldest or uploaded_at < oldest[key]):
            oldest[key] = uploaded_at
    # A record written since 0117 was written for the results it names (its revision counts those writes).
    tied = CoverageNote.objects.exclude(run_generation=None).filter(revision=0)
    for record in tied.order_by("id").iterator():
        held_since = oldest.get((record.project_id, record.platform, record.run))
        if held_since is not None and record.at is not None and held_since <= record.at:
            continue
        Event.objects.create(
            project_id=record.project_id,
            platform=record.platform,
            benchmark=record.benchmark,
            area=record.area,
            run=record.run,
            action="coverage",
            from_status=COVERAGE_NOT_ASSESSED,
            to_status="",
            note=f"{record.note}\n{UNTIED_NOTE}",
            by="",
        )
        record.run_generation = None
        record.save(update_fields=["run_generation"])


def _from_files(entry):
    return isinstance(entry, dict) and entry.get("source") == SOURCE_FILES


def _without_counts(entry):
    entry = dict(entry)
    for key in FILE_COUNT_KEYS:
        if key in entry:
            entry[key] = None
    if "failed_cis_refs" in entry:
        entry["failed_cis_refs"] = None
    if "failed_cis_refs_list" in entry:
        entry["failed_cis_refs_list"] = []
    entry["provisional"] = True
    entry["stale"] = True
    return entry


def _withheld_area(area):
    """Return the cloud benchmark area without the counts that came from result files, or ``area`` itself."""

    if not isinstance(area, dict):
        return area
    held = dict(area)
    found = set()
    platforms = area.get("platforms")
    if isinstance(platforms, dict):
        kept = {}
        for key, entry in platforms.items():
            if _from_files(entry):
                found.add(key)
                entry = _without_counts(entry)
                entry["result_warnings"] = [WITHHELD_WARNING]
                if "runs" in entry:
                    entry["runs"] = []
            kept[key] = entry
        held["platforms"] = kept
    listed = area.get("benchmarks")
    if isinstance(listed, list):
        found.update(entry.get("platform") for entry in listed if _from_files(entry))
        held["benchmarks"] = [_without_counts(entry) if _from_files(entry) else entry for entry in listed]
    if not found:
        return area
    typed = [entry for entry in held.get("benchmarks") or [] if isinstance(entry, dict)]
    for key in ("pass", "fail"):
        counts = [entry[key] for entry in typed if type(entry.get(key)) is int]
        held[key] = sum(counts) if counts else None
    if "checked" in held:
        known = held["pass"] is not None and held["fail"] is not None
        held["checked"] = held["pass"] + held["fail"] if known else None
    held["stale_platforms"] = [label for key, label in PLATFORM_LABELS.items() if key in found]
    held["provisional_platforms"] = list(held["stale_platforms"])
    return held


def withhold_stored_counts(apps, schema_editor):
    Project = apps.get_model("rolodex", "Project")
    ResultFile = apps.get_model("rolodex", "BenchmarkResultFile")
    holders = ResultFile.objects.order_by().values_list("project_id", flat=True).distinct()
    for project in Project.objects.filter(pk__in=list(holders)).order_by("id").iterator():
        changed = {}
        artifacts = project.data_artifacts
        if isinstance(artifacts, dict) and (SUMMARY_KEY in artifacts or STAMP_KEY in artifacts):
            changed["data_artifacts"] = {
                key: value for key, value in artifacts.items() if key not in (SUMMARY_KEY, STAMP_KEY)
            }
        workbook = project.workbook_data
        if isinstance(workbook, dict):
            area = workbook.get("cloud_config")
            held = _withheld_area(area)
            if held is not area:
                changed["workbook_data"] = dict(workbook, cloud_config=held)
        if changed:
            Project.objects.filter(pk=project.pk).update(**changed)


class Migration(migrations.Migration):
    dependencies = [
        ("rolodex", "0117_benchmark_revisions"),
    ]

    operations = [
        migrations.AddField(
            model_name="benchmarkresultfile",
            name="reconciled_contract",
            field=models.PositiveSmallIntegerField(default=0),
        ),
        migrations.AddField(
            model_name="benchmarkresultfile",
            name="reconciled_digest",
            field=models.CharField(blank=True, max_length=64),
        ),
        migrations.AddField(
            model_name="benchmarkresultfile",
            name="corrected_base",
            field=models.CharField(blank=True, max_length=64),
        ),
        migrations.AddField(
            model_name="benchmarkcheck",
            name="aside_separate",
            field=models.BooleanField(default=False),
        ),
        migrations.CreateModel(
            name="BenchmarkCoverageRevision",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("platform", models.CharField(max_length=16)),
                ("run", models.CharField(max_length=255)),
                ("benchmark", models.CharField(max_length=32)),
                ("area", models.CharField(blank=True, max_length=64)),
                ("revision", models.PositiveIntegerField(default=0)),
                (
                    "project",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="benchmark_coverage_revisions",
                        to="rolodex.project",
                    ),
                ),
            ],
            options={
                "verbose_name": "Benchmark coverage revision",
                "verbose_name_plural": "Benchmark coverage revisions",
                "ordering": ["platform", "run", "benchmark", "area"],
                "unique_together": {("project", "platform", "run", "benchmark", "area")},
            },
        ),
        migrations.RunPython(take_back_earlier_comparisons, migrations.RunPython.noop),
        migrations.RunPython(mark_rows_set_aside_in_records, migrations.RunPython.noop),
        migrations.RunPython(untie_unsupported_coverage, migrations.RunPython.noop),
        migrations.RunPython(withhold_stored_counts, migrations.RunPython.noop),
    ]
