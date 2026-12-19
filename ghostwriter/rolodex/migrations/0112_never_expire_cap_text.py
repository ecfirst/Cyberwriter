"""Replace the 90-day recommendation for accounts whose passwords never expire.

Decided 2026-12-18: the finding is the per-account "password never expires"
flag, which takes an account out from under the password policy. Expiration
is controlled by the applicable policy, so the recommendation no longer names
a 90-day change. A row an administrator has reworded is left as it is.
"""

from django.db import migrations

ISSUE = "Accounts with Passwords that Never Expire"

OLD_TEXT = (
    "Company policy should force users to change their passwords minimally every 90 days. All groups should follow "
    "this policy (except service accounts which should typically force or remind administrators to change these "
    "account passwords every six to twelve months). If service account password expiration dates are handled "
    "differently from user accounts, company policy must dictate that in writing."
    "\r(Account Management policy & procedures)"
)

NEW_TEXT = (
    "Remove the \u201cpassword never expires\u201d setting from these accounts so that their passwords are governed "
    "by the applicable password policy (the domain password policy or a fine-grained password policy). Where a group "
    "of accounts genuinely needs a different expiration rule, such as service accounts, apply a fine-grained password "
    "policy to that group and document the rule and its reason in company policy, rather than exempting accounts one "
    "at a time. Use group managed service accounts where the application supports them, so that service account "
    "passwords are long, random and rotated automatically.\r(Account Management policy & procedures)"
)


def _same_text(left, right):
    return " ".join(str(left or "").split()) == " ".join(str(right or "").split())


def replace_never_expire_text(apps, schema_editor):
    cap_model = apps.get_model("rolodex", "GeneralCapMapping")
    row = cap_model.objects.filter(issue_text=ISSUE).first()
    if row is not None and _same_text(row.recommendation_text, OLD_TEXT):
        row.recommendation_text = NEW_TEXT
        row.save(update_fields=["recommendation_text"])


class Migration(migrations.Migration):
    dependencies = [
        ("rolodex", "0111_upgrade_seeded_scoring_rules"),
    ]

    operations = [
        migrations.RunPython(replace_never_expire_text, migrations.RunPython.noop),
    ]
