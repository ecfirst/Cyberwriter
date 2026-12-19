"""Compare computed option scores with the scores analysts typed (CA model spec, section 8.4)."""

# Standard Libraries
import csv

# Django Imports
from django.core.management.base import BaseCommand, CommandError

# Ghostwriter Libraries
from ghostwriter.rolodex.models import Project
from ghostwriter.rolodex.scoring.calibration import (
    AGREEMENT_TARGET,
    COLUMNS,
    compare_project,
    scored_definitions,
    summarise,
)


def _cell(value):
    """Return a value for a CSV cell; text that a spreadsheet would run as a formula is made plain."""

    if value is None:
        return ""
    if isinstance(value, bool):
        return "yes" if value else "no"
    text = str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") and not isinstance(value, (int, float)) else text


class Command(BaseCommand):
    help = (
        "Run each option's scorer over stored projects and compare the result with the score the analyst "
        "typed. Reads only: no project is changed. Use it to decide when an option's computed score can "
        "replace the typed one."
    )

    def add_arguments(self, parser):
        parser.add_argument(
            "--project-id",
            action="append",
            type=int,
            default=[],
            help="A project to compare. May be given more than once.",
        )
        parser.add_argument("--all", action="store_true", help="Compare every project.")
        parser.add_argument(
            "--option",
            action="append",
            default=[],
            help="An option to compare, as area.option (for example iam.ad). May be given more than once. "
            "Default: every option with a scorer.",
        )
        parser.add_argument("--csv", help="Also write one row per project and option to this file.")
        parser.add_argument(
            "--in-scope-only",
            action="store_true",
            help="Leave out options that are not in a project's scope.",
        )

    def handle(self, *args, **options):
        if not options["all"] and not options["project_id"]:
            raise CommandError("Name the projects with --project-id, or use --all.")
        definitions = scored_definitions(options["option"])
        known = {definition.option_id for definition in definitions}
        unknown = [name for name in options["option"] if name not in known]
        if unknown:
            raise CommandError("No scorer for: " + ", ".join(sorted(unknown)))

        projects = Project.objects.order_by("pk")
        if not options["all"]:
            projects = projects.filter(pk__in=options["project_id"])
            missing = sorted(set(options["project_id"]) - set(projects.values_list("pk", flat=True)))
            if missing:
                raise CommandError("No such project: " + ", ".join(str(pk) for pk in missing))

        rows = []
        for project in projects.iterator():
            for row in compare_project(project, definitions):
                if options["in_scope_only"] and not row["in_scope"]:
                    continue
                rows.append(row)

        self.stdout.write(
            "project  option                          computed  typed  diff  source    reference     counted"
        )
        for row in rows:
            if row["computed"] is None and row["typed"] is None:
                continue
            shown = {key: ("" if row[key] is None else row[key]) for key in COLUMNS}
            shown["counted"] = "yes" if row["eligible"] else "no: " + row["excluded"]
            if row.get("partial"):
                # "At least": a rule above the one that applied could not be decided.
                shown["computed"] = f">={shown['computed']}"
            self.stdout.write(
                "{project_id:<8} {option:<31} {computed:<9} {typed:<6} {difference:<5} {typed_source:<9} "
                "{reference:<13} {counted}".format(**shown)
            )

        self.stdout.write("")
        self.stdout.write(
            "Agreement per option (a whole computed score within one point of a score an analyst is on "
            "record as having decided, for options in the project's scope):"
        )
        for summary in summarise(rows):
            left_out = ", ".join(f"{count} {reason}" for reason, count in sorted(summary["excluded"].items()))
            left_out = f" Left out: {left_out}." if left_out else ""
            if not summary["compared"]:
                self.stdout.write(
                    f"  {summary['option']}: nothing to compare, so the target is not met.{left_out}"
                )
                continue
            line = (
                f"  {summary['option']}: {summary['within_one']} of {summary['compared']} "
                f"({summary['agreement']:.0%})"
            )
            line += ", meets the target" if summary["meets_target"] else f", below the {AGREEMENT_TARGET:.0%} target"
            if summary["review"]:
                line += "; differ by two or more: projects " + ", ".join(str(pk) for pk in summary["review"])
            self.stdout.write(line + "." + left_out)

        if options["csv"]:
            with open(options["csv"], "w", newline="", encoding="utf-8") as handle:
                writer = csv.writer(handle)
                writer.writerow(COLUMNS)
                for row in rows:
                    writer.writerow([_cell(row[key]) for key in COLUMNS])
            self.stdout.write(f"Wrote {len(rows)} row(s) to {options['csv']}.")
