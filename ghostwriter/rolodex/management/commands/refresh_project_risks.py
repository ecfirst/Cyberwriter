"""List, and with ``--apply`` bring up to date, stored project risks that the workbook no longer gives."""

# Standard Libraries
import logging

# Django Imports
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

# Ghostwriter Libraries
from ghostwriter.rolodex.models import Project, ProjectBusyError
from ghostwriter.rolodex.report_card_grades import alias_differences, has_provenance, sync_grade_aliases
from ghostwriter.rolodex.risk import stored_risk_differences

logger = logging.getLogger(__name__)

RISK = "stored risk"
OLD_NAME = "older grade name"
OLD_NAME_KEPT = "older grade name, kept"


def _shown(value):
    return "(none)" if value in (None, "") else str(value)


def project_differences(project):
    """Return what ``project`` has stored that its workbook and scope no longer give.

    One row for each: ``kind``, ``where``, ``stored``, ``current`` and
    ``fixed`` (whether ``--apply`` changes it). A grade kept under an older
    name in a workbook that does not yet record which grades were set by
    hand is listed and never changed: it may be the only place an
    analyst's grade was kept, and the project's next save of grades or
    scores settles it by the usual rule.

    A workbook with no report card holds no grade in it, so each older
    name that holds one is listed against no grade: kept where the
    workbook records nothing yet, and emptied by ``--apply`` where it
    records which grades were set by hand (the report card is then the
    only place a grade is read from, and it has none).
    """

    rows = []
    for key, values in stored_risk_differences(project).items():
        rows.append(
            {
                "kind": RISK,
                "where": f"risks.{key}",
                "stored": values["stored"],
                "current": values["current"],
                "fixed": True,
            }
        )
    workbook = project.workbook_data
    settled = has_provenance(workbook)
    for difference in alias_differences(workbook):
        rows.append(
            {
                "kind": OLD_NAME if settled else OLD_NAME_KEPT,
                "where": difference["where"],
                "stored": difference["stored"],
                "current": difference["report_card"],
                "fixed": settled,
            }
        )
    return rows


def refresh_project(project):
    """Store ``project``'s current risks, and set its out-of-date older grade names. Returns the rows fixed.

    The caller holds the project's data lock, taken before the project was
    read. Nothing else is written: no score, grade, list of grades set by
    hand or history entry changes.
    """

    fixed = [row for row in project_differences(project) if row["fixed"]]
    if not fixed:
        return []
    if any(row["kind"] == OLD_NAME for row in fixed):
        workbook = dict(project.workbook_data)
        sync_grade_aliases(workbook)
        project.workbook_data = workbook
        # A save of the workbook stores the risks it gives with it.
        project.save(update_fields=["workbook_data"])
    else:
        project.update_risks_from_workbook()
        project.save(update_fields=["risks"])
    return fixed


class Command(BaseCommand):
    help = (
        "List the projects whose stored risks are not what their workbook and scope give now, and each grade "
        "an older name in the workbook holds that the report card does not. A project last saved by an older "
        "version of the application keeps what that version worked out until its next save. Reports and the "
        "project's pages work the risks out afresh, so they are not affected; anything that reads the stored "
        "field directly is. Reads only unless --apply is given. With --apply the stored risks are replaced by "
        "the current ones, and an older grade name is set to the report card's grade where the workbook "
        "records which grades were set by hand (emptied where the report card has no such grade, or there "
        "is no report card). No score, grade, list of grades set by hand or history is "
        "changed, and an older grade name in a workbook that records nothing yet is listed for review and "
        "left as it is."
    )

    def add_arguments(self, parser):
        parser.add_argument(
            "--project-id",
            action="append",
            type=int,
            default=[],
            help="A project to look at. May be given more than once.",
        )
        parser.add_argument("--all", action="store_true", help="Look at every project.")
        parser.add_argument(
            "--apply",
            action="store_true",
            help="Store the current values. Without this nothing is changed.",
        )

    def handle(self, *args, **options):
        if not options["all"] and not options["project_id"]:
            raise CommandError("Name the projects with --project-id, or use --all.")
        projects = Project.objects.order_by("pk")
        if not options["all"]:
            projects = projects.filter(pk__in=options["project_id"])
            missing = sorted(set(options["project_id"]) - set(projects.values_list("pk", flat=True)))
            if missing:
                raise CommandError("No such project: " + ", ".join(str(pk) for pk in missing))

        apply = options["apply"]
        differing = changed = kept = 0
        busy = []
        self.stdout.write("project  what                    where                                     stored -> now")
        for pk in list(projects.values_list("pk", flat=True)):
            if apply:
                try:
                    with transaction.atomic():
                        project = Project.objects.get(pk=pk)
                        project.lock_for_data_update()
                        rows = project_differences(project)
                        fixed = refresh_project(project)
                except ProjectBusyError:
                    busy.append(pk)
                    continue
                except Project.DoesNotExist:
                    continue
                if fixed:
                    changed += 1
                    logger.info("Refreshed the stored risks of project %s (%s value(s))", pk, len(fixed))
            else:
                try:
                    project = Project.objects.get(pk=pk)
                except Project.DoesNotExist:
                    continue
                rows = project_differences(project)
            if not rows:
                continue
            differing += 1
            for row in rows:
                kept += 0 if row["fixed"] else 1
                self.stdout.write(
                    "{pk:<8} {kind:<23} {where:<41} {stored} -> {current}".format(
                        pk=pk,
                        kind=row["kind"],
                        where=row["where"],
                        stored=_shown(row["stored"]),
                        current=_shown(row["current"]),
                    )
                )

        self.stdout.write("")
        if apply:
            self.stdout.write(f"{differing} project(s) differed. {changed} brought up to date.")
        else:
            self.stdout.write(
                f"{differing} project(s) differ. Nothing was changed. Run again with --apply to store the "
                "current values."
            )
        if kept:
            self.stdout.write(
                f"{kept} older grade name(s) are in workbooks that do not yet record which grades were set by "
                "hand. They are never changed here: review each in its project, where the next save of "
                "grades or scores settles it."
            )
        if busy:
            self.stdout.write(
                "Skipped, because another request was changing them: "
                + ", ".join(str(pk) for pk in busy)
                + ". Run again for these."
            )
