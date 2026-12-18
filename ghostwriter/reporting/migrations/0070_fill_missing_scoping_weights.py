from decimal import Decimal

from django.db import migrations
from django.db.models import Max

# Every assessment option and the weight it carries in its area's score, as
# of this migration (CA model spec, section 5.6, with the weights the tier
# model already used for External, Wireless and the three older Cloud options).
#
# The earlier weight migrations each added or changed particular rows, and
# 0069 passed over a category that had no row. A database could therefore be
# left with an option that has no weight, and an option with no weight did
# not count toward its area's score. This creates whatever is missing. It
# never changes a weight that is already stored: those are the
# administrators' to set.
SCOPING_WEIGHTS = (
    (
        "external",
        "External",
        (
            ("nexpose", "Nexpose", Decimal("0.5")),
            ("web", "Web", Decimal("0.4")),
            ("dns", "DNS", Decimal("0.05")),
            ("osint", "OSINT", Decimal("0.05")),
        ),
    ),
    (
        "internal",
        "Internal",
        (
            ("nexpose", "Nexpose", Decimal("0.32")),
            ("endpoint", "Endpoint", Decimal("0.16")),
            ("virt_backup", "Virtualization & Backup", Decimal("0.16")),
            ("shares", "File Shares", Decimal("0.11")),
            ("system_configuration", "System Configuration", Decimal("0.10")),
            ("snmp", "SNMP", Decimal("0.07")),
            ("sql", "SQL", Decimal("0.06")),
            ("iot_iomt", "IoT/IoMT", Decimal("0.02")),
            ("db_benchmark", "Database Benchmark", Decimal("0.0870")),
        ),
    ),
    (
        "iam",
        "IAM",
        (
            ("ad", "AD", Decimal("0.30")),
            ("ad_attack_paths", "AD Attack Paths", Decimal("0.30")),
            ("entra_identity", "Entra Identity", Decimal("0.20")),
            ("password", "Password", Decimal("0.20")),
        ),
    ),
    (
        "wireless",
        "Wireless",
        (
            ("walkthru", "Walkthru", Decimal("0.5")),
            ("segmentation", "Segmentation", Decimal("0.5")),
        ),
    ),
    (
        "firewall",
        "Firewall",
        (
            ("configuration", "Configuration", Decimal("0.40")),
            ("os", "OS", Decimal("0.30")),
            ("rules", "Rule Review", Decimal("0.30")),
        ),
    ),
    (
        "cloud",
        "Cloud",
        (
            ("iam_management", "IAM Management", Decimal("0.4")),
            ("cloud_management", "Cloud Management", Decimal("0.4")),
            ("system_configuration", "System Configuration", Decimal("0.2")),
            ("m365", "Microsoft 365", Decimal("0.2")),
            ("azure", "Azure", Decimal("0.2")),
            ("aws", "AWS", Decimal("0.2")),
            ("oci", "OCI", Decimal("0.2")),
            ("gcp", "GCP", Decimal("0.2")),
        ),
    ),
)


def fill_missing_scoping_weights(apps, schema_editor):
    Category = apps.get_model("reporting", "ScopingWeightCategory")
    Option = apps.get_model("reporting", "ScopingWeightOption")

    next_category_position = (Category.objects.aggregate(top=Max("position")).get("top") or 0) + 1
    for category_key, category_label, options in SCOPING_WEIGHTS:
        category = Category.objects.filter(key=category_key).first()
        if category is None:
            category = Category.objects.create(
                key=category_key, label=category_label, position=next_category_position
            )
            next_category_position += 1
        held = set(Option.objects.filter(category=category).values_list("key", flat=True))
        position = Option.objects.filter(category=category).aggregate(top=Max("position")).get("top") or 0
        for option_key, option_label, weight in options:
            if option_key in held:
                continue
            position += 1
            Option.objects.create(
                category=category, key=option_key, label=option_label, weight=weight, position=position
            )


class Migration(migrations.Migration):
    dependencies = [
        ("reporting", "0069_ca_model_scoping_weights"),
    ]

    operations = [
        migrations.RunPython(fill_missing_scoping_weights, migrations.RunPython.noop),
    ]
