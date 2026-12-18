from django.db import migrations, models

# The narrative areas added for the Profile, Depth and Size model. The text is
# written out here, not imported, so this migration keeps giving the same
# result if the defaults in rolodex/ai_review_prompts.py change later.
_SUMMARY = "Provide an executive summary in a single paragraph for the "
_CONTEXT = " Use the following project data as context and keep the response concise."
_RISK = "End the paragraph with this risk statement: ecfirst has determined "

NEW_PROMPTS = {
    "entra_identity_rt": (
        _SUMMARY
        + "Microsoft Entra ID identity baseline: multi-factor authentication, legacy authentication, "
        "privileged roles, application permissions and guest access." + _CONTEXT,
        _RISK + "that the deviations from the identity baseline create a {risk} risk to cloud identities.",
    ),
    "shares_rt": (
        _SUMMARY
        + "file share review: shares readable or writable by all users, and credentials or sensitive "
        "information found in them. Do not name files, folders or people." + _CONTEXT,
        _RISK + "that the file share exposures create a {risk} risk of unauthorized access to information.",
    ),
    "virt_backup_rt": (
        _SUMMARY
        + "review of the virtualization platform, its management interfaces and the backup controls that "
        "support recovery from ransomware." + _CONTEXT,
        _RISK
        + "that the weaknesses in the virtualization and backup environment create a {risk} risk to recovery.",
    ),
}
for _key, _label in (
    ("m365", "Microsoft 365"),
    ("azure", "Azure"),
    ("aws", "AWS"),
    ("oci", "OCI"),
    ("gcp", "GCP"),
):
    NEW_PROMPTS[f"{_key}_rt"] = (
        _SUMMARY
        + f"review of the {_label} configuration as compared to the CIS Benchmark recommendations."
        + _CONTEXT,
        _RISK + f"the risk related to the {_label} configuration is {{risk}}.",
    )

SECTION_CHOICES = [
    ("osint_rt", "OSINT"),
    ("dns_rt", "DNS"),
    ("external_nexpose_rt", "External Nexpose"),
    ("web_rt", "Web"),
    ("ad_rt", "AD"),
    ("ad_attack_paths_rt", "AD Attack Paths"),
    ("password_rt", "Password"),
    ("internal_nexpose_rt", "Internal Nexpose"),
    ("iot_iomt_nexpose_rt", "IoT/IoMT Nexpose"),
    ("endpoint_rt", "Endpoint"),
    ("snmp_rt", "SNMP"),
    ("sql_rt", "SQL"),
    ("wireless_rt", "Wireless"),
    ("firewall_rt", "Firewall"),
    ("cloud_management_rt", "Cloud Management"),
    ("iam_management_rt", "IAM Management"),
    ("system_configuration_rt", "System Configuration"),
    ("entra_identity_rt", "Entra Identity"),
    ("shares_rt", "File Shares"),
    ("virt_backup_rt", "Virtualization & Backup"),
    ("m365_rt", "Microsoft 365"),
    ("azure_rt", "Azure"),
    ("aws_rt", "AWS"),
    ("oci_rt", "OCI"),
    ("gcp_rt", "GCP"),
]


def seed_new_prompts(apps, schema_editor):  # pragma: no cover - data migration
    AIReviewPromptTemplate = apps.get_model("commandcenter", "AIReviewPromptTemplate")
    for section_key, (instruction, footer) in NEW_PROMPTS.items():
        AIReviewPromptTemplate.objects.get_or_create(
            section_key=section_key,
            defaults={"instruction": instruction, "footer": footer},
        )


class Migration(migrations.Migration):
    dependencies = [
        ("commandcenter", "0049_openaiconfiguration_prompt_in_code"),
    ]

    operations = [
        migrations.AlterField(
            model_name="aireviewprompttemplate",
            name="section_key",
            field=models.CharField(
                choices=SECTION_CHOICES,
                help_text="AI review area this prompt text applies to",
                max_length=64,
                unique=True,
                verbose_name="Area",
            ),
        ),
        migrations.RunPython(seed_new_prompts, migrations.RunPython.noop),
    ]
