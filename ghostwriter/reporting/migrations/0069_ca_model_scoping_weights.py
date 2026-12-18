from decimal import Decimal

from django.db import migrations
from django.db.models import Max

# The option weights of the Profile, Depth and Size model (CA model spec,
# section 5.6). They replace the weights in use for every project. A project
# keeps the weights it was last saved with until its scoping is saved again.
#
# Internal: the first eight sum to 1. The database benchmark is an add-on;
# 0.0870 is 0.08 of the total once the weights in scope are scaled to sum to 1.
CA_MODEL_WEIGHTS = {
    "internal": (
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
    "iam": (
        ("ad", "AD", Decimal("0.30")),
        ("ad_attack_paths", "AD Attack Paths", Decimal("0.30")),
        ("entra_identity", "Entra Identity", Decimal("0.20")),
        ("password", "Password", Decimal("0.20")),
    ),
    "firewall": (
        ("configuration", "Configuration", Decimal("0.40")),
        ("os", "OS", Decimal("0.30")),
        ("rules", "Rule Review", Decimal("0.30")),
    ),
    "cloud": (
        ("m365", "Microsoft 365", Decimal("0.2")),
        ("azure", "Azure", Decimal("0.2")),
        ("aws", "AWS", Decimal("0.2")),
        ("oci", "OCI", Decimal("0.2")),
        ("gcp", "GCP", Decimal("0.2")),
    ),
}


def apply_ca_model_weights(apps, schema_editor):  # pragma: no cover - data migration
    Category = apps.get_model("reporting", "ScopingWeightCategory")
    Option = apps.get_model("reporting", "ScopingWeightOption")

    for category_key, options in CA_MODEL_WEIGHTS.items():
        try:
            category = Category.objects.get(key=category_key)
        except Category.DoesNotExist:
            continue

        position = Option.objects.filter(category=category).aggregate(
            max_position=Max("position")
        ).get("max_position") or 0
        for option_key, label, weight in options:
            updated = Option.objects.filter(category=category, key=option_key).update(weight=weight)
            if updated:
                continue
            position += 1
            Option.objects.create(
                category=category,
                key=option_key,
                label=label,
                weight=weight,
                position=position,
            )


class Migration(migrations.Migration):
    dependencies = [
        ("reporting", "0068_rebalance_iam_scoping_weights"),
    ]

    operations = [
        migrations.RunPython(apply_ca_model_weights, migrations.RunPython.noop),
    ]
