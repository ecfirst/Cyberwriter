"""List the CAP mappings and matrix entries that have no one-line action yet."""

# Django Imports
from django.core.management.base import BaseCommand

# Ghostwriter Libraries
from ghostwriter.rolodex.models import (
    DNSCapMapping,
    DNSSOACapMapping,
    GeneralCapMapping,
    PasswordCapMapping,
    VulnerabilityMatrixEntry,
    WebIssueMatrixEntry,
)

# model, the field that names the issue
SHORT_ACTION_SOURCES = (
    (GeneralCapMapping, "issue_text"),
    (DNSCapMapping, "issue_text"),
    (DNSSOACapMapping, "soa_field"),
    (PasswordCapMapping, "setting"),
    (VulnerabilityMatrixEntry, "vulnerability"),
    (WebIssueMatrixEntry, "title"),
)


class Command(BaseCommand):
    help = (
        "List every CAP mapping and matrix entry with an empty short_action. "
        "The Express findings summary falls back to the first sentence of the "
        "recommendation for these."
    )

    def add_arguments(self, parser):
        parser.add_argument(
            "--counts",
            action="store_true",
            help="Print only the number missing for each model.",
        )

    def handle(self, *args, **options):
        total_missing = 0
        for model, field in SHORT_ACTION_SOURCES:
            missing = model.objects.filter(short_action="").order_by(field)
            count = missing.count()
            total_missing += count
            self.stdout.write(f"{model.__name__}: {count} of {model.objects.count()} missing")
            if options["counts"]:
                continue
            for value in missing.values_list(field, flat=True):
                text = " ".join(str(value or "").split())
                self.stdout.write(f"  - {text[:160]}")
        self.stdout.write(f"Total missing: {total_missing}")
