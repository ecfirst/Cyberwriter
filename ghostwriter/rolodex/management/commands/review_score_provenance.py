"""List stored option scores that are not shown to be an analyst's (review findings CW-C01 and CW-C08)."""

# Django Imports
from django.core.management.base import BaseCommand

# Ghostwriter Libraries
from ghostwriter.rolodex.models import Project
from ghostwriter.rolodex.scoring.provenance import unattributed_scores


class Command(BaseCommand):
    help = (
        "List the scores, on options that have a scorer, that are stored as an analyst's and are not shown "
        "to be one: typed with no record of who typed them or when, typed by way of an imported workbook and "
        "not confirmed since, overrides with no reason, and scores outside 1 to 6. Before 2026-12 an imported "
        "workbook, or a change of an option's scoring mode, could leave a score marked as typed that no "
        "analyst entered. Those cannot be told from real typed scores by what is stored, so each is listed "
        "for a person to review, and none of them counts in calibrate_scoring until it is settled. Scores set "
        "aside for options outside a project's scope are listed too. Reads only: no project is changed and "
        "no history is written."
    )

    def add_arguments(self, parser):
        parser.add_argument(
            "--project-id",
            action="append",
            type=int,
            default=[],
            help="A project to look at. May be given more than once. Default: every project.",
        )

    def handle(self, *args, **options):
        projects = Project.objects.order_by("pk")
        if options["project_id"]:
            projects = projects.filter(pk__in=options["project_id"])
        found = 0
        self.stdout.write("project  option                          score  computed  mode      why it is listed")
        for project in projects.iterator():
            for row in unattributed_scores(project):
                found += 1
                self.stdout.write(
                    "{project_id:<8} {option:<31} {score!s:<6} {computed!s:<9} {mode:<9} {reason}".format(**row)
                )
        self.stdout.write("")
        self.stdout.write(
            f"{found} score(s) to review. To settle one, open the project's Scoring card: choose Confirm this "
            "score if it is the score you would give, type the right score if it is not, or choose Use "
            "computed where that is offered. A score set aside for an option outside the scope can be "
            "settled once the option is back in scope."
        )
