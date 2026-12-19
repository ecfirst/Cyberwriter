"""Tests for the Entra identity baseline option (``iam.entra_identity``).

The cases follow section 8 of ``IAM_Audit_ACL_Identity_Scoring_Spec.md`` (the
"Entra baseline" rows), with the fallbacks, the EB-11 permission table, the
CAP entries and their suppression against the M365 benchmark. Every fixture
is made up.
"""

# Standard Libraries
import zlib

# Django Imports
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, SimpleTestCase, TestCase
from django.urls import reverse

# Ghostwriter Libraries
from ghostwriter.factories import MgrFactory
from ghostwriter.rolodex import option_cards, option_uploads
from ghostwriter.rolodex.models import normalize_project_scoping
from ghostwriter.rolodex.scoring import entra_identity
from ghostwriter.rolodex.scoring.entra_identity import (
    APP_PERMISSIONS,
    BASELINE,
    DEFINITIONS,
    ENTRA_IDENTITY_CAP_DEFAULTS,
    ENTRA_IDENTITY_CAP_ISSUES,
    ENTRA_IDENTITY_CHECK_IDS,
    ENTRA_IDENTITY_CHECK_KEYS,
    ENTRA_IDENTITY_CHECK_LABELS,
    NOT_MFA_CAPABLE,
    PRIVILEGED_ROLES,
    cap,
    derive,
    score,
)
from ghostwriter.rolodex.tests.test_scoring_registry import ca_project, registered
from ghostwriter.rolodex.workbook import scoping_option_selected

PASSWORD = "SuperNaturalReporting!"

CHECK_NAMES = {
    "EB-01": "Security defaults state",
    "EB-02": "MFA required for all users",
    "EB-03": "MFA required for administrative roles",
    "EB-04": "Legacy authentication blocked",
    "EB-05": "Device code flow blocked",
    "EB-06": "Member users are MFA capable",
    "EB-07": "Global Administrator count",
    "EB-08": "Privileged roles held by synced accounts",
    "EB-09": "Privileged roles held by guests or service principals",
    "EB-10": "User consent to applications",
    "EB-11": "Applications holding high-privilege Graph application permissions",
    "EB-12": "Directory sync health and password hash sync",
    "EB-13": "Directory Synchronization Accounts role members",
}
CIS_REFS = {
    "EB-02": "5.2.2.2",
    "EB-03": "5.2.2.1",
    "EB-04": "5.2.2.3",
    "EB-05": "5.2.2.12",
    "EB-06": "5.2.3.4",
    "EB-07": "1.1.3",
    "EB-08": "1.1.1",
    "EB-10": "5.1.5.1",
    "EB-12": "5.1.8.1",
}
# A tenant with nothing wrong: EB-01 is always Info, EB-12 is N/A when the tenant is not synced.
CLEAN = {"EB-01": "Info", "EB-09": "Info", "EB-12": "N/A", "EB-13": "Info"}

# The twelve entries of section 6.5, in the order of its table.
CAP_TABLE = [
    (
        "EB-03",
        "Multifactor Authentication Is Not Enforced for Administrative Roles",
        "Require MFA, preferably phishing-resistant, for every directory role through an enforced Conditional "
        "Access policy that covers all applications.",
        10,
    ),
    (
        "EB-08",
        "Privileged Entra Roles Are Held by Accounts Synchronized from On-Premises Active Directory",
        "Assign privileged Entra roles only to cloud-only accounts so that compromise of on-premises Active "
        "Directory does not yield cloud administration.",
        9,
    ),
    (
        "EB-02",
        "Multifactor Authentication Is Not Enforced for All Users",
        "Enforce MFA for all users and all applications through Conditional Access, and move report-only "
        "policies to enforced.",
        9,
    ),
    (
        "EB-04",
        "Legacy Authentication Protocols Are Not Blocked",
        "Block legacy authentication for all users with a Conditional Access policy covering Exchange ActiveSync "
        "and other legacy clients.",
        8,
    ),
    (
        "EB-13",
        "Unexpected Accounts Hold the Directory Synchronization Accounts Role",
        "Remove every account other than the Entra Connect service account from the Directory Synchronization "
        "Accounts role.",
        8,
    ),
    (
        "EB-11",
        "Applications Hold High-Privilege Microsoft Graph Application Permissions",
        "Review each application holding a high-privilege application permission, remove grants without a "
        "documented need, and replace tenant-wide permissions with scoped alternatives.",
        8,
    ),
    (
        "EB-09",
        "Guest Accounts Hold the Global Administrator Role",
        "Remove guest accounts from Global Administrator and grant external administrators access through "
        "governed, time-bound assignments.",
        8,
    ),
    (
        "EB-06",
        "Member Accounts Are Not Registered for Multifactor Authentication",
        "Require registration of MFA methods for all member accounts, starting with administrators.",
        7,
    ),
    (
        "EB-10",
        "Users Can Consent to Applications Accessing Organization Data",
        "Disable user consent to applications, or limit it to verified publishers and low-impact permissions, "
        "and route requests through the admin consent workflow.",
        6,
    ),
    (
        "EB-07",
        "Global Administrator Role Membership Is Outside the Recommended Range",
        "Maintain between two and four Global Administrators and assign narrower roles for day-to-day "
        "administration.",
        5,
    ),
    (
        "EB-12",
        "Directory Synchronization Is Unhealthy or Password Hash Synchronization Is Disabled",
        "Restore directory synchronization and enable password hash synchronization so leaked-credential "
        "detection and cloud authentication fallback are available.",
        5,
    ),
    (
        "EB-05",
        "Device Code Authentication Flow Is Not Blocked",
        "Block the device code flow with Conditional Access for all users except documented exceptions.",
        5,
    ),
]

KEY_BY_ID = {check_id: key for key, check_id in ENTRA_IDENTITY_CHECK_IDS.items()}


def baseline_rows(statuses=None, details=None, default="Compliant"):
    """Return the thirteen baseline rows; ``statuses`` and ``details`` are keyed by check ID."""

    statuses = statuses or {}
    details = details or {}
    return [
        {
            "ID": check_id,
            "Check": name,
            "Status": statuses.get(check_id, default),
            "Detail": details.get(check_id, ""),
            "CISRef": CIS_REFS.get(check_id, "-"),
        }
        for check_id, name in CHECK_NAMES.items()
    ]


def role(role_name, principal, principal_type="User", synced="False", enabled="True", user_type="Member"):
    return {
        "Role": role_name,
        "Principal": principal,
        "PrincipalType": principal_type,
        "OnPremSynced": synced,
        "AccountEnabled": enabled,
        "UserType": user_type,
    }


def app(name, permission, owner="Third-party", enabled="True", resource="Microsoft Graph"):
    return {
        "Application": name,
        "AppId": f"00000000-0000-0000-0000-{zlib.crc32(name.encode()):012d}",
        "Owner": owner,
        "Resource": resource,
        "Permission": permission,
        "Enabled": enabled,
    }


def no_mfa(count, admins=0):
    return [
        {
            "UserPrincipalName": f"user{index}@example.test",
            "IsAdmin": "True" if index < admins else "False",
            "MethodsRegistered": "",
        }
        for index in range(count)
    ]


def artifacts_for(statuses=None, details=None, default="Compliant", **files):
    """Return ``data_artifacts`` holding a baseline and the detail files given by upload key."""

    stored = {"baseline": baseline_rows(statuses, details, default)}
    stored.update(files)
    return {"entra_identity": stored}


def context_for(failed_refs=None, has_ad=False):
    return {
        "is_ca_model": True,
        "depth": "comprehensive",
        "is_express": False,
        "option_flags": {},
        "facts": {"has_ad": has_ad, "has_m365": bool(failed_refs), "m365_failed_cis_refs": failed_refs or []},
    }


def scores_for(artifacts, area=None):
    return score(area or {}, artifacts, context_for())


def tsv(spec, rows):
    """Return ``rows`` as the tool writes them: tab-separated, UTF-16 with a byte order mark."""

    lines = ["\t".join(spec.required_headers)]
    lines.extend("\t".join(str(row.get(header, "")) for header in spec.required_headers) for row in rows)
    return SimpleUploadedFile(
        f"client_AD_{spec.key}.csv", ("\r\n".join(lines) + "\r\n").encode("utf-16"), content_type="text/csv"
    )


class DefinitionTests(SimpleTestCase):
    def setUp(self):
        self.definition = DEFINITIONS[0]

    def test_definition_is_the_iam_entra_identity_option(self):
        self.assertEqual(len(DEFINITIONS), 1)
        self.assertEqual(self.definition.option_id, "iam.entra_identity")
        self.assertEqual(self.definition.workbook_key, "entra_identity")
        self.assertEqual(self.definition.cap_section, "entra_identity")
        self.assertEqual(self.definition.label, "Entra identity baseline")

    def test_thirteen_checks_each_with_an_id_and_a_label(self):
        self.assertEqual(
            ENTRA_IDENTITY_CHECK_KEYS,
            (
                "security_defaults",
                "mfa_all_users",
                "mfa_admins",
                "legacy_auth_blocked",
                "device_code_blocked",
                "mfa_capable",
                "global_admin_count",
                "privileged_synced",
                "privileged_guests",
                "user_consent",
                "high_priv_apps",
                "directory_sync",
                "sync_role_members",
            ),
        )
        self.assertEqual(
            [ENTRA_IDENTITY_CHECK_IDS[key] for key in ENTRA_IDENTITY_CHECK_KEYS],
            [f"EB-{number:02d}" for number in range(1, 14)],
        )
        self.assertEqual(
            {ENTRA_IDENTITY_CHECK_IDS[key]: label for key, label in ENTRA_IDENTITY_CHECK_LABELS.items()},
            CHECK_NAMES,
        )
        self.assertEqual(self.definition.metric_keys, ENTRA_IDENTITY_CHECK_KEYS)
        self.assertEqual(dict(self.definition.metric_labels), ENTRA_IDENTITY_CHECK_LABELS)

    def test_uploads_are_the_four_files_of_the_spec_kept_per_project(self):
        expected = {
            "baseline": ("ID", "Check", "Status", "Detail", "CISRef"),
            "privileged_roles": (
                "Role",
                "Principal",
                "PrincipalType",
                "OnPremSynced",
                "AccountEnabled",
                "UserType",
            ),
            "app_permissions": ("Application", "AppId", "Owner", "Resource", "Permission", "Enabled"),
            "not_mfa_capable": ("UserPrincipalName", "IsAdmin", "MethodsRegistered"),
        }
        self.assertEqual([spec.key for spec in self.definition.uploads], list(expected))
        for spec in self.definition.uploads:
            self.assertEqual(spec.required_headers + spec.optional_headers, expected[spec.key])
            self.assertEqual((spec.artifact_key, spec.artifact_subkey), ("entra_identity", spec.key))
            self.assertIsNone(spec.scope)
            self.assertEqual(spec.required, spec.key == "baseline")
            self.assertFalse(spec.comprehensive_only)

    def test_card_has_uploads_counts_the_checks_table_scores_and_warnings(self):
        sections = option_cards.filtered_sections(self.definition, context_for())
        self.assertEqual(
            sorted(section["type"] for section in sections), ["metrics", "scores", "table", "uploads", "warnings"]
        )
        by_type = {section["type"]: section for section in sections}
        self.assertEqual(
            [item["path"] for item in by_type["metrics"]["items"]],
            [
                "baseline_not_compliant",
                "privileged_synced_accounts",
                "high_priv_apps",
                "not_mfa_capable",
            ],
        )
        self.assertEqual(by_type["table"]["path"], "checks")
        self.assertEqual(
            [column["key"] for column in by_type["table"]["columns"]], ["id", "check", "status", "cis_ref"]
        )
        self.assertEqual(by_type["warnings"]["path"], "warnings")

    def test_utf16_tab_separated_files_are_read_to_the_columns_of_the_spec(self):
        stored = {}
        # A list of pairs: a spec that carries cell rules cannot be a dictionary key.
        files = [
            (BASELINE, baseline_rows({"EB-03": "Not-Compliant"})),
            (PRIVILEGED_ROLES, [role("Global Administrator", "admin@example.test")]),
            (APP_PERMISSIONS, [app("Reporting", "Mail.Read")]),
            (NOT_MFA_CAPABLE, no_mfa(2)),
        ]
        for spec, rows in files:
            parsed = option_uploads.read_upload(tsv(spec, rows), spec)
            self.assertEqual(parsed["rows"], rows)
            option_uploads.store_upload(stored, "iam.entra_identity", spec, parsed, file_name=f"{spec.key}.csv")
        self.assertEqual(sorted(stored["entra_identity"]), sorted(spec.key for spec, _ in files))
        self.assertEqual(scores_for(stored).metric_scores["mfa_admins"], 6)

    def test_file_with_a_column_missing_is_refused_by_name(self):
        upload = SimpleUploadedFile("b.csv", "ID\tCheck\tStatus\tDetail\nEB-01\tx\tInfo\t\n".encode("utf-16"))
        with self.assertRaises(option_uploads.UploadError) as raised:
            option_uploads.read_upload(upload, BASELINE)
        self.assertIn("CISRef", str(raised.exception))


class BaselineScoringTests(SimpleTestCase):
    """Section 8, "Entra baseline" rows, and the score table of section 6.3."""

    def test_all_compliant_info_and_na_scores_every_check_one(self):
        result = scores_for(artifacts_for(CLEAN))
        self.assertEqual(result.metric_scores, {key: 1 for key in ENTRA_IDENTITY_CHECK_KEYS})
        self.assertEqual(result.aggregate, 1.0)
        self.assertEqual(result.not_assessed, [])
        self.assertEqual(sorted(result.explanations), sorted(ENTRA_IDENTITY_CHECK_KEYS))

    def test_mfa_for_admins_not_compliant_scores_six(self):
        result = scores_for(artifacts_for({"EB-03": "Not-Compliant"}))
        self.assertEqual(result.metric_scores["mfa_admins"], 6)
        self.assertEqual(result.aggregate, 6.0)
        self.assertEqual(sum(1 for value in result.metric_scores.values() if value == 1), 12)

    def test_checks_scored_on_status_alone(self):
        expected = {"EB-02": 5, "EB-03": 6, "EB-04": 5, "EB-05": 3, "EB-09": 5, "EB-12": 3, "EB-13": 5}
        for check_id, value in expected.items():
            with self.subTest(check_id):
                result = scores_for(artifacts_for({check_id: "Not-Compliant"}))
                self.assertEqual(result.metric_scores[KEY_BY_ID[check_id]], value)
                self.assertTrue(result.explanations[KEY_BY_ID[check_id]])

    def test_security_defaults_is_never_scored_above_one(self):
        for status in ("Info", "Compliant", "Not-Compliant"):
            with self.subTest(status):
                result = scores_for(artifacts_for({"EB-01": status}))
                self.assertEqual(result.metric_scores["security_defaults"], 1)
        # A check the tool could not read is not scored, this one included.
        self.assertIsNone(scores_for(artifacts_for({"EB-01": "Unknown"})).metric_scores["security_defaults"])

    def test_every_check_unknown_is_not_scored_not_counted_and_warned_about(self):
        # Decided 2026-12-18: Unknown is neither a pass nor a count, it is a warning.
        artifacts = artifacts_for(default="Unknown")
        result = scores_for(artifacts)
        self.assertEqual(result.metric_scores, {key: None for key in ENTRA_IDENTITY_CHECK_KEYS})
        self.assertIsNone(result.aggregate)
        self.assertEqual(result.not_assessed, list(ENTRA_IDENTITY_CHECK_KEYS))
        self.assertEqual(result.extra["unknown"], list(ENTRA_IDENTITY_CHECK_KEYS))
        values = derive({}, artifacts, context_for())
        self.assertIsNone(values["baseline_unknown"])
        self.assertEqual(values["baseline_not_compliant"], 0)
        self.assertEqual(len(values["warnings"]), 1)
        self.assertIn("EB-01", values["warnings"][0])
        self.assertIn("EB-13", values["warnings"][0])
        self.assertIn("not scored and not counted", values["warnings"][0])
        self.assertEqual(cap({}, result, artifacts, context_for()), [])

    def test_one_unknown_check_does_not_score_and_the_rest_score_as_before(self):
        artifacts = artifacts_for(dict(CLEAN, **{"EB-03": "Not-Compliant", "EB-05": "Unknown"}))
        result = scores_for(artifacts)
        key = KEY_BY_ID["EB-05"]
        self.assertIsNone(result.metric_scores[key])
        self.assertEqual(result.not_assessed, [key])
        self.assertIn("not scored", result.explanations[key])
        self.assertEqual(result.metric_scores["mfa_admins"], 6)
        self.assertEqual(result.aggregate, 6.0)
        warnings = derive({}, artifacts, context_for())["warnings"]
        self.assertEqual(len(warnings), 1)
        self.assertIn("EB-05", warnings[0])
        self.assertIn("It is not scored", warnings[0])

    def test_status_is_read_without_regard_to_case_and_spacing(self):
        statuses = {"EB-03": " not-compliant ", "EB-02": "NOT COMPLIANT", "EB-12": "n/a"}
        result = scores_for(artifacts_for(statuses))
        self.assertEqual(result.metric_scores["mfa_admins"], 6)
        self.assertEqual(result.metric_scores["mfa_all_users"], 5)
        self.assertEqual(result.metric_scores["directory_sync"], 1)

    def test_detail_file_does_not_score_a_check_that_is_not_failed(self):
        artifacts = artifacts_for(
            CLEAN,
            privileged_roles=[role("Global Administrator", "sync.admin@example.test", synced="True")],
            app_permissions=[app("Sync tool", "Directory.ReadWrite.All")],
            not_mfa_capable=no_mfa(80, admins=3),
        )
        self.assertEqual(scores_for(artifacts).aggregate, 1.0)

    def test_aggregate_rises_by_half_with_two_checks_at_five_or_above(self):
        self.assertEqual(scores_for(artifacts_for({"EB-02": "Not-Compliant"})).aggregate, 5.0)
        both = scores_for(artifacts_for({"EB-02": "Not-Compliant", "EB-04": "Not-Compliant"}))
        self.assertEqual(both.aggregate, 5.5)
        capped = scores_for(artifacts_for({"EB-03": "Not-Compliant", "EB-02": "Not-Compliant"}))
        self.assertEqual(capped.aggregate, 6.0)

    def test_override_beats_the_computed_score(self):
        artifacts = artifacts_for({"EB-03": "Not-Compliant"})
        result = scores_for(artifacts, {"mfa_admins_score_override": 2, "user_consent_score_override": 4})
        self.assertEqual(result.metric_scores["mfa_admins"], 2)
        self.assertEqual(result.metric_scores["user_consent"], 4)
        self.assertEqual(result.aggregate, 4.0)
        self.assertEqual(result.explanations["mfa_admins"], "Set to 2 by the assessor.")
        # The override changes the score, not what the tool found.
        self.assertEqual(
            cap({}, result, artifacts, context_for()),
            ["Multifactor Authentication Is Not Enforced for Administrative Roles"],
        )


class MfaCapableTests(SimpleTestCase):
    """EB-06."""

    def score_with(self, **files):
        return scores_for(artifacts_for({"EB-06": "Not-Compliant"}, **files))

    def test_three_rows_one_of_them_an_admin_scores_five(self):
        result = self.score_with(not_mfa_capable=no_mfa(3, admins=1))
        self.assertEqual(result.metric_scores["mfa_capable"], 5)
        self.assertNotIn("example.test", result.explanations["mfa_capable"])

    def test_without_an_admin_the_score_follows_the_number_of_accounts(self):
        for count, expected in ((1, 2), (10, 2), (11, 3), (50, 3), (51, 4), (400, 4)):
            with self.subTest(count):
                self.assertEqual(
                    self.score_with(not_mfa_capable=no_mfa(count)).metric_scores["mfa_capable"], expected
                )

    def test_fallback_is_three_when_the_file_is_not_uploaded_or_empty(self):
        for files in ({}, {"not_mfa_capable": []}):
            with self.subTest(files):
                result = self.score_with(**files)
                self.assertEqual(result.metric_scores["mfa_capable"], 3)
                self.assertEqual(result.extra["fallback_used"], ["mfa_capable"])
                self.assertIn("fallback", result.explanations["mfa_capable"])


class GlobalAdminCountTests(SimpleTestCase):
    """EB-07."""

    def admins(self, count):
        return [role("Global Administrator", f"ga{index}@example.test") for index in range(count)]

    def score_with(self, rows):
        return scores_for(artifacts_for({"EB-07": "Not-Compliant"}, privileged_roles=rows))

    def test_score_follows_the_number_of_global_administrators(self):
        for count, expected in ((0, 3), (1, 3), (5, 3), (8, 3), (9, 4), (20, 4)):
            with self.subTest(count):
                result = self.score_with(self.admins(count))
                self.assertEqual(result.metric_scores["global_admin_count"], expected)
                self.assertEqual(result.extra["fallback_used"], [])

    def test_only_distinct_users_holding_global_administrator_are_counted(self):
        rows = self.admins(8)
        rows += [
            role("Global Administrator", "GA0@example.test"),
            role("global administrator", "ga1@example.test", principal_type="User (via group 'Tier 0')"),
            role("Global Administrator", "Tier 0", principal_type="Group", synced="-"),
            role("Global Administrator", "Automation", principal_type="ServicePrincipal", synced="-"),
            role("User Administrator", "helpdesk@example.test"),
        ]
        self.assertEqual(self.score_with(rows).metric_scores["global_admin_count"], 3)
        rows.append(
            role("Global Administrator", "nested@example.test", principal_type="User (via group 'Tier 0')")
        )
        self.assertEqual(self.score_with(rows).metric_scores["global_admin_count"], 4)

    def test_fallback_is_three_without_the_file_or_when_the_file_disagrees(self):
        missing = scores_for(artifacts_for({"EB-07": "Not-Compliant"}))
        self.assertEqual(missing.metric_scores["global_admin_count"], 3)
        self.assertEqual(missing.extra["fallback_used"], ["global_admin_count"])
        inside = self.score_with(self.admins(3))
        self.assertEqual(inside.metric_scores["global_admin_count"], 3)
        self.assertEqual(inside.extra["fallback_used"], ["global_admin_count"])


class PrivilegedSyncedTests(SimpleTestCase):
    """EB-08."""

    def score_with(self, **files):
        return scores_for(artifacts_for({"EB-08": "Not-Compliant"}, **files))

    def test_synced_user_in_global_administrator_scores_six(self):
        rows = [
            role("Global Administrator", "cloud.admin@example.test"),
            role("Global Administrator", "synced.admin@example.test", synced="True"),
        ]
        result = self.score_with(privileged_roles=rows)
        self.assertEqual(result.metric_scores["privileged_synced"], 6)
        self.assertNotIn("synced.admin", result.explanations["privileged_synced"])

    def test_synced_user_in_another_role_scores_five(self):
        rows = [
            role("Global Administrator", "cloud.admin@example.test"),
            role("Exchange Administrator", "synced.admin@example.test", synced="True"),
        ]
        result = self.score_with(privileged_roles=rows)
        self.assertEqual(result.metric_scores["privileged_synced"], 5)
        self.assertEqual(result.extra["fallback_used"], [])

    def test_fallback_is_five_when_privileged_roles_is_not_uploaded(self):
        result = self.score_with()
        self.assertEqual(result.metric_scores["privileged_synced"], 5)
        self.assertEqual(result.extra["fallback_used"], ["privileged_synced"])

    def test_fallback_is_five_when_the_file_lists_no_synced_account(self):
        result = self.score_with(privileged_roles=[role("Global Administrator", "cloud.admin@example.test")])
        self.assertEqual(result.metric_scores["privileged_synced"], 5)
        self.assertEqual(result.extra["fallback_used"], ["privileged_synced"])


class UserConsentTests(SimpleTestCase):
    """EB-10."""

    def test_legacy_default_policy_scores_four_and_anything_else_three(self):
        cases = (
            ("Assigned: ManagePermissionGrantsForSelf.microsoft-user-default-legacy", 4),
            ("assigned: managepermissiongrantsforself.MICROSOFT-USER-DEFAULT-LEGACY", 4),
            ("Assigned: ManagePermissionGrantsForSelf.microsoft-user-default-low", 3),
            ("", 3),
        )
        for detail, expected in cases:
            with self.subTest(detail):
                result = scores_for(artifacts_for({"EB-10": "Not-Compliant"}, {"EB-10": detail}))
                self.assertEqual(result.metric_scores["user_consent"], expected)
                self.assertEqual(result.extra["fallback_used"], [])


class HighPrivilegeAppTests(SimpleTestCase):
    """EB-11 and the permission table of section 6.4."""

    TAKEOVER = (
        "RoleManagement.ReadWrite.Directory",
        "AppRoleAssignment.ReadWrite.All",
        "Application.ReadWrite.All",
        "Directory.ReadWrite.All",
        "UserAuthenticationMethod.ReadWrite.All",
        "Policy.ReadWrite.ConditionalAccess",
        "PrivilegedAccess.ReadWrite.AzureAD",
        "Domain.ReadWrite.All",
    )
    DIRECTORY_WRITE = ("User.ReadWrite.All", "Group.ReadWrite.All", "GroupMember.ReadWrite.All")
    DATA_ACCESS = (
        "Mail.Read",
        "Mail.ReadWrite",
        "Mail.Send",
        "Files.ReadWrite.All",
        "Sites.ReadWrite.All",
        "Sites.FullControl.All",
        "full_access_as_app",
    )

    def score_with(self, rows):
        return scores_for(artifacts_for({"EB-11": "Not-Compliant"}, app_permissions=rows))

    def value(self, rows):
        return self.score_with(rows).metric_scores["high_priv_apps"]

    def test_third_party_app_with_directory_readwrite_all_scores_five(self):
        result = self.score_with([app("Backup Vendor", "Directory.ReadWrite.All")])
        self.assertEqual(result.metric_scores["high_priv_apps"], 5)
        self.assertNotIn("Backup Vendor", result.explanations["high_priv_apps"])

    def test_only_a_tenant_app_with_mail_read_scores_three(self):
        self.assertEqual(self.value([app("Mailroom", "Mail.Read", owner="Tenant")]), 3)

    def test_every_permission_of_the_table_scores_by_class_and_owner(self):
        table = (
            (self.TAKEOVER, 5, 4),
            (self.DIRECTORY_WRITE, 4, 3),
            (self.DATA_ACCESS, 4, 3),
        )
        seen = 0
        for permissions, third_party, tenant in table:
            for permission in permissions:
                seen += 1
                with self.subTest(permission):
                    self.assertEqual(self.value([app("Vendor", permission)]), third_party)
                    self.assertEqual(self.value([app("In house", permission, owner="Tenant")]), tenant)
                    self.assertEqual(self.value([app("Vendor", permission.upper())]), third_party)
        self.assertEqual(seen, 18)

    def test_the_worst_row_decides(self):
        rows = [
            app("Mailroom", "Mail.Read", owner="Tenant"),
            app("In house", "Application.ReadWrite.All", owner="Tenant"),
            app("Vendor", "Mail.Send"),
        ]
        self.assertEqual(self.value(rows), 4)
        rows.append(app("Vendor", "Domain.ReadWrite.All"))
        self.assertEqual(self.value(rows), 5)

    def test_owner_that_cannot_be_told_apart_is_treated_as_third_party(self):
        owner = "Tenant or third-party (tenant ID unavailable)"
        self.assertEqual(self.value([app("Unclear", "Directory.ReadWrite.All", owner=owner)]), 5)
        self.assertEqual(self.value([app("Unclear", "Mail.Read", owner=owner)]), 4)

    def test_microsoft_and_disabled_rows_are_ignored(self):
        rows = [
            app("Microsoft Service", "Directory.ReadWrite.All", owner="Microsoft"),
            app("Retired Vendor", "RoleManagement.ReadWrite.Directory", enabled="False"),
            app("Mailroom", "Mail.Read", owner="Tenant"),
        ]
        self.assertEqual(self.value(rows), 3)

    def test_every_remaining_row_disabled_scores_two(self):
        rows = [
            app("Microsoft Service", "Directory.ReadWrite.All", owner="Microsoft"),
            app("Retired Vendor", "RoleManagement.ReadWrite.Directory", enabled="False"),
            app("Old In house", "Mail.Read", owner="Tenant", enabled="false"),
        ]
        result = self.score_with(rows)
        self.assertEqual(result.metric_scores["high_priv_apps"], 2)
        self.assertEqual(result.extra["fallback_used"], [])

    def test_fallback_is_four_when_the_file_cannot_settle_the_score(self):
        cases = {
            "not uploaded": artifacts_for({"EB-11": "Not-Compliant"}),
            "empty": artifacts_for({"EB-11": "Not-Compliant"}, app_permissions=[]),
            "only Microsoft": artifacts_for(
                {"EB-11": "Not-Compliant"},
                app_permissions=[app("Microsoft Service", "Directory.ReadWrite.All", owner="Microsoft")],
            ),
            "permission not in the table": artifacts_for(
                {"EB-11": "Not-Compliant"}, app_permissions=[app("Vendor", "Calendars.Read")]
            ),
        }
        for name, artifacts in cases.items():
            with self.subTest(name):
                result = scores_for(artifacts)
                self.assertEqual(result.metric_scores["high_priv_apps"], 4)
                self.assertEqual(result.extra["fallback_used"], ["high_priv_apps"])


class DeriveTests(SimpleTestCase):
    def test_nothing_uploaded_gives_none_for_every_value_and_no_score(self):
        for artifacts in ({}, {"entra_identity": {}}, None):
            with self.subTest(artifacts):
                values = derive({}, artifacts, context_for())
                self.assertEqual(
                    values,
                    {
                        "baseline_not_compliant": None,
                        "baseline_unknown": None,
                        "privileged_synced_accounts": None,
                        "high_priv_apps": None,
                        "not_mfa_capable": None,
                        "checks": [],
                        "check_status": {},
                        "hygiene": [],
                        "password_policy": [],
                        "warnings": [],
                    },
                )
                result = score({}, artifacts, context_for())
                self.assertEqual(result.metric_scores, {key: None for key in ENTRA_IDENTITY_CHECK_KEYS})
                self.assertEqual(result.not_assessed, list(ENTRA_IDENTITY_CHECK_KEYS))
                self.assertIsNone(result.aggregate)
                self.assertEqual(cap({}, result, artifacts, context_for()), [])

    def test_detail_files_alone_are_not_scored_or_counted(self):
        artifacts = {
            "entra_identity": {
                "privileged_roles": [role("Global Administrator", "synced.admin@example.test", synced="True")],
                "not_mfa_capable": no_mfa(4, admins=1),
            }
        }
        values = derive({}, artifacts, context_for())
        self.assertIsNone(values["privileged_synced_accounts"])
        self.assertIsNone(values["not_mfa_capable"])
        self.assertEqual(values["checks"], [])
        self.assertEqual(len(values["warnings"]), 1)
        self.assertIn("baseline", values["warnings"][0])
        self.assertIsNone(score({}, artifacts, context_for()).aggregate)
        self.assertEqual(cap({}, None, artifacts, context_for()), [])

    def test_counts_come_from_the_files(self):
        artifacts = artifacts_for(
            {"EB-03": "Not-Compliant", "EB-08": "Not-Compliant", "EB-11": "Not-Compliant", "EB-05": "Unknown"},
            privileged_roles=[
                role("Global Administrator", "cloud.admin@example.test"),
                role("Global Administrator", "synced.admin@example.test", synced="True"),
                role("Exchange Administrator", "Synced.Admin@example.test", synced="True"),
                role("User Administrator", "second.synced@example.test", synced="True"),
                role("Global Reader", "Auditors", principal_type="Group", synced="-"),
            ],
            app_permissions=[
                app("Vendor", "Mail.Read"),
                app("Vendor", "Mail.Send"),
                app("In house", "User.ReadWrite.All", owner="Tenant"),
                app("Retired Vendor", "Mail.Read", enabled="False"),
                app("Microsoft Service", "Directory.ReadWrite.All", owner="Microsoft"),
            ],
            not_mfa_capable=no_mfa(7, admins=2),
        )
        values = derive({}, artifacts, context_for())
        self.assertEqual(values["baseline_not_compliant"], 3)
        self.assertIsNone(values["baseline_unknown"], "unknown checks are warned about, not counted")
        self.assertEqual(values["privileged_synced_accounts"], 2)
        self.assertEqual(values["high_priv_apps"], 3)
        self.assertEqual(values["not_mfa_capable"], 7)
        self.assertEqual(len(values["warnings"]), 1)
        self.assertIn("EB-05", values["warnings"][0])

    def test_count_of_a_detail_file_not_uploaded_is_none_not_zero(self):
        values = derive({}, artifacts_for(CLEAN, not_mfa_capable=[]), context_for())
        self.assertEqual(values["baseline_not_compliant"], 0)
        self.assertIsNone(values["baseline_unknown"])
        self.assertIsNone(values["privileged_synced_accounts"])
        self.assertIsNone(values["high_priv_apps"])
        self.assertEqual(values["not_mfa_capable"], 0)

    def test_checks_table_holds_the_thirteen_checks_and_nothing_from_the_detail_column(self):
        details = {"EB-03": "Policy 'Admins - jane.doe' is report-only", "EB-13": "svc_legacy@example.test"}
        statuses = dict(CLEAN, **{"EB-03": "Not-Compliant", "EB-13": "Not-Compliant", "EB-05": "Unknown"})
        rows = baseline_rows(statuses, details)
        for row in rows:
            row["Check"] = f"{row['Check']} (run by jane.doe)"
        values = derive({}, {"entra_identity": {"baseline": rows}}, context_for())
        checks = values["checks"]
        self.assertEqual([check["id"] for check in checks], list(CHECK_NAMES))
        self.assertEqual([check["check"] for check in checks], list(CHECK_NAMES.values()))
        self.assertEqual([check["key"] for check in checks], list(ENTRA_IDENTITY_CHECK_KEYS))
        self.assertEqual(set(checks[0]), {"id", "key", "check", "status", "cis_ref"})
        self.assertEqual(checks[2]["status"], "Not-Compliant")
        self.assertEqual(checks[2]["cis_ref"], "5.2.2.1")
        self.assertEqual(checks[4]["status"], "Unknown")
        self.assertEqual(checks[0]["status"], "Info")
        self.assertEqual(checks[0]["cis_ref"], "-")
        self.assertEqual(checks[11]["status"], "N/A")
        self.assertEqual(values["check_status"]["mfa_admins"], "Not-Compliant")
        self.assertEqual(list(values["check_status"]), list(ENTRA_IDENTITY_CHECK_KEYS))
        text = repr(values) + repr(score({}, {"entra_identity": {"baseline": rows}}, context_for()))
        self.assertNotIn("jane.doe", text)
        self.assertNotIn("svc_legacy", text)

    def test_typed_values_and_overrides_are_left_alone(self):
        area = {"mfa_admins_score_override": 3, "mfa_admins_score_override_note": "Break-glass only"}
        values = derive(area, artifacts_for({"EB-03": "Not-Compliant"}), context_for())
        self.assertFalse([key for key in values if "override" in key])


class WarningTests(SimpleTestCase):
    def test_fallback_is_reported_only_for_a_failed_check(self):
        clean = derive({}, artifacts_for(CLEAN), context_for())
        self.assertEqual(clean["warnings"], [])
        failed = derive(
            {},
            artifacts_for({"EB-06": "Not-Compliant", "EB-08": "Not-Compliant", "EB-11": "Not-Compliant"}),
            context_for(),
        )
        self.assertEqual(len(failed["warnings"]), 3)
        self.assertEqual([warning[:5] for warning in failed["warnings"]], ["EB-06", "EB-08", "EB-11"])
        self.assertIn("fallback score of 3", failed["warnings"][0])
        self.assertIn("fallback score of 5", failed["warnings"][1])
        self.assertIn("fallback score of 4", failed["warnings"][2])

    def test_status_the_scorer_does_not_know_is_not_assessed_and_reported(self):
        artifacts = artifacts_for({"EB-04": "Partially met", "EB-02": "Not-Compliant"})
        result = scores_for(artifacts)
        self.assertIsNone(result.metric_scores["legacy_auth_blocked"])
        self.assertEqual(result.not_assessed, ["legacy_auth_blocked"])
        self.assertEqual(result.aggregate, 5.0)
        values = derive({}, artifacts, context_for())
        self.assertEqual(values["check_status"]["legacy_auth_blocked"], "Invalid")
        self.assertEqual(len(values["warnings"]), 1)
        self.assertIn("EB-04", values["warnings"][0])
        self.assertNotIn("Partially met", repr(values))
        self.assertEqual(
            cap({}, result, artifacts, context_for()), ["Multifactor Authentication Is Not Enforced for All Users"]
        )

    def test_missing_repeated_and_stray_rows_are_reported(self):
        rows = [row for row in baseline_rows(CLEAN) if row["ID"] not in ("EB-12", "EB-13")]
        rows.append(
            {"ID": "eb-3", "Check": "again", "Status": "Not-Compliant", "Detail": "", "CISRef": "5.2.2.1"}
        )
        rows.append({"ID": "EB-99", "Check": "other", "Status": "Not-Compliant", "Detail": "", "CISRef": "-"})
        rows.append({"ID": "", "Check": "", "Status": "", "Detail": "", "CISRef": ""})
        artifacts = {"entra_identity": {"baseline": rows}}
        result = scores_for(artifacts)
        self.assertEqual(result.not_assessed, ["directory_sync", "sync_role_members"])
        # Of the two rows for EB-03 the failed one is used.
        self.assertEqual(result.metric_scores["mfa_admins"], 6)
        values = derive({}, artifacts, context_for())
        self.assertEqual(values["baseline_not_compliant"], 1)
        self.assertEqual(values["check_status"]["directory_sync"], "Missing")
        warnings = " | ".join(values["warnings"])
        self.assertEqual(len(values["warnings"]), 3)
        self.assertIn("2 rows", warnings)
        self.assertIn("EB-03 more than once", warnings)
        self.assertIn("no row for EB-12, EB-13", warnings)

    def test_permission_outside_the_table_is_reported(self):
        artifacts = artifacts_for(
            {"EB-11": "Not-Compliant"},
            app_permissions=[app("Vendor", "Calendars.Read"), app("Vendor", "Mail.Read")],
        )
        self.assertEqual(scores_for(artifacts).metric_scores["high_priv_apps"], 4)
        warnings = derive({}, artifacts, context_for())["warnings"]
        self.assertEqual(len(warnings), 1)
        self.assertIn("1 row of", warnings[0])
        self.assertNotIn("Vendor", warnings[0])


class CapTests(SimpleTestCase):
    """Sections 6.5 and 6.6."""

    def test_cap_table_is_the_twelve_entries_of_the_spec(self):
        self.assertEqual(
            [(ENTRA_IDENTITY_CHECK_IDS[key], issue) for key, issue in ENTRA_IDENTITY_CAP_ISSUES.items()],
            [(check_id, issue) for check_id, issue, _, _ in CAP_TABLE],
        )
        self.assertEqual(len(ENTRA_IDENTITY_CAP_DEFAULTS), 12)
        for _, issue, recommendation, cap_score in CAP_TABLE:
            with self.subTest(issue):
                entry = ENTRA_IDENTITY_CAP_DEFAULTS[issue]
                self.assertEqual(entry["recommendation"], recommendation)
                self.assertEqual(entry["score"], cap_score)
                self.assertTrue(entry["short_action"])
                self.assertLessEqual(len(entry["short_action"]), 140)
        self.assertNotIn("security_defaults", ENTRA_IDENTITY_CAP_ISSUES)
        self.assertIs(DEFINITIONS[0].cap_defaults, ENTRA_IDENTITY_CAP_DEFAULTS)

    def test_short_action_is_the_recommendation_when_it_fits(self):
        entry = ENTRA_IDENTITY_CAP_DEFAULTS["Device Code Authentication Flow Is Not Blocked"]
        self.assertEqual(entry["short_action"], entry["recommendation"])

    def test_entry_is_raised_for_each_check_not_compliant_in_the_order_of_the_table(self):
        artifacts = artifacts_for(default="Not-Compliant")
        self.assertEqual(
            cap({}, scores_for(artifacts), artifacts, context_for()), [issue for _, issue, _, _ in CAP_TABLE]
        )
        for check_id, issue, _, _ in CAP_TABLE:
            with self.subTest(check_id):
                one = artifacts_for({check_id: "Not-Compliant"})
                self.assertEqual(cap({}, None, one, context_for()), [issue])

    def test_nothing_is_raised_for_compliant_unknown_info_or_na(self):
        for status in ("Compliant", "Unknown", "Info", "N/A"):
            with self.subTest(status):
                self.assertEqual(cap({}, None, artifacts_for(default=status), context_for()), [])
        self.assertEqual(cap({}, None, artifacts_for({"EB-01": "Not-Compliant"}), context_for()), [])

    def test_entry_is_suppressed_when_the_m365_benchmark_reports_the_same_cis_item(self):
        failed = {"EB-03": "Not-Compliant", "EB-02": "Not-Compliant", "EB-09": "Not-Compliant"}
        artifacts = artifacts_for(failed)
        raised = cap({}, None, artifacts, context_for(["5.2.2.1", "9.9.9"]))
        self.assertEqual(
            raised,
            [
                "Multifactor Authentication Is Not Enforced for All Users",
                "Guest Accounts Hold the Global Administrator Role",
            ],
        )
        # The score stays in the IAM grade.
        self.assertEqual(scores_for(artifacts).metric_scores["mfa_admins"], 6)

    def test_cis_references_are_compared_without_regard_to_spaces_and_case(self):
        rows = baseline_rows({"EB-03": "Not-Compliant", "EB-07": "Not-Compliant"})
        for row in rows:
            if row["ID"] == "EB-03":
                row["CISRef"] = " 5.2.2.1 "
        artifacts = {"entra_identity": {"baseline": rows, "privileged_roles": []}}
        self.assertEqual(cap({}, None, artifacts, context_for([" 5.2. 2.1", "1.1.3 "])), [])
        self.assertEqual(len(cap({}, None, artifacts, context_for(["5.2.2.10", "1.1"]))), 2)

    def test_check_with_no_cis_reference_is_never_suppressed(self):
        artifacts = artifacts_for({"EB-13": "Not-Compliant", "EB-11": "Not-Compliant"})
        raised = cap({}, None, artifacts, context_for(["-", "", "5.2.2.1"]))
        self.assertEqual(len(raised), 2)

    def test_context_without_facts_raises_everything(self):
        artifacts = artifacts_for({"EB-03": "Not-Compliant"})
        self.assertEqual(len(cap({}, None, artifacts, {})), 1)
        self.assertEqual(len(cap({}, None, artifacts, {"facts": {"m365_failed_cis_refs": None}})), 1)


class EntraIdentityViewTests(TestCase):
    """The option end to end on a project with no Active Directory domain."""

    @classmethod
    def setUpTestData(cls):
        cls.user = MgrFactory(password=PASSWORD)

    def setUp(self):
        self.client_auth = Client()
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))
        self.project = ca_project("Cloud-Native")
        self.url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": self.project.pk})

    def upload(self, spec, rows):
        return self.client_auth.post(
            self.url, {"option_upload": tsv(spec, rows), "option": "iam.entra_identity", "upload_key": spec.key}
        )

    def test_project_has_no_active_directory(self):
        scoping = normalize_project_scoping(self.project.scoping)
        self.assertFalse(scoping_option_selected(scoping, "iam", "ad"))
        self.assertFalse(scoping_option_selected(scoping, "iam", "ad_attack_paths"))
        self.assertTrue(scoping_option_selected(scoping, "iam", "entra_identity"))
        self.assertFalse(((self.project.workbook_data or {}).get("ad") or {}).get("domains"))

    def test_card_is_drawn_and_nothing_is_scored_before_an_upload(self):
        with registered(*DEFINITIONS):
            card = option_cards.build_option_cards(self.project)["iam.entra_identity"]
            self.project.rebuild_data_artifacts()
        self.assertEqual(
            [upload["key"] for upload in card["uploads"]],
            ["baseline", "privileged_roles", "app_permissions", "not_mfa_capable"],
        )
        self.assertTrue(card["scored"])
        self.project.refresh_from_db()
        area = self.project.workbook_data["entra_identity"]
        self.assertIsNone(area["baseline_not_compliant"])
        self.assertEqual(area["checks"], [])
        grade = self.project.workbook_data["external_internal_grades"]["iam"]["entra_identity"]
        self.assertIsNone(grade["score"])
        self.assertNotIn("entra_identity", self.project.cap or {})

    def test_uploads_are_scored_and_raise_cap_entries(self):
        statuses = dict(CLEAN, **{"EB-03": "Not-Compliant", "EB-08": "Not-Compliant", "EB-05": "Unknown"})
        with registered(*DEFINITIONS):
            response = self.upload(BASELINE, baseline_rows(statuses))
            self.assertEqual(response.status_code, 200, response.content)
            body = response.json()
            self.assertNotIn("entra_identity", body["data_artifacts"])
            area = body["workbook_data"]["entra_identity"]
            self.assertEqual(area["baseline_not_compliant"], 2)
            self.assertIsNone(area["baseline_unknown"])
            self.assertIsNone(area["privileged_synced_accounts"])
            self.assertEqual(len(area["checks"]), 13)
            self.assertEqual(len(area["warnings"]), 2)
            self.assertTrue(any("EB-05" in warning and "Unknown" in warning for warning in area["warnings"]))

            self.project.refresh_from_db()
            grade = self.project.workbook_data["external_internal_grades"]["iam"]["entra_identity"]
            self.assertEqual(grade["metric_scores"]["privileged_synced"], 5)
            self.assertEqual(grade["score"], 6.0)

            response = self.upload(
                PRIVILEGED_ROLES, [role("Global Administrator", "synced.admin@example.test", synced="True")]
            )
            self.assertEqual(response.status_code, 200, response.content)
            area = response.json()["workbook_data"]["entra_identity"]
            self.assertEqual(area["privileged_synced_accounts"], 1)
            # The fallback warning is gone; the Unknown check is still warned about.
            self.assertEqual(len(area["warnings"]), 1)
            self.assertIn("EB-05", area["warnings"][0])

        self.project.refresh_from_db()
        self.assertEqual(len(self.project.data_artifacts["entra_identity"]["baseline"]), 13)
        grade = self.project.workbook_data["external_internal_grades"]["iam"]["entra_identity"]
        self.assertEqual(grade["metric_scores"]["mfa_admins"], 6)
        self.assertEqual(grade["metric_scores"]["privileged_synced"], 6)
        self.assertEqual(grade["score"], 6.0)
        self.assertEqual(grade["score_source"], "computed")
        responses = self.project.data_responses["entra_identity"]
        self.assertEqual(responses["mfa_admins_risk_string"], grade["risk"])
        self.assertEqual(
            sorted(responses), sorted(f"{key}_risk_string" for key in ENTRA_IDENTITY_CHECK_KEYS)
        )
        self.assertEqual(
            self.project.cap["entra_identity"]["entra_identity_cap_map"],
            {
                CAP_TABLE[0][1]: {"recommendation": CAP_TABLE[0][2], "score": 10},
                CAP_TABLE[1][1]: {"recommendation": CAP_TABLE[1][2], "score": 9},
            },
        )
        self.assertNotIn("synced.admin", repr(self.project.workbook_data))

    def test_removing_the_baseline_takes_the_score_and_the_entries_away(self):
        with registered(*DEFINITIONS):
            self.upload(BASELINE, baseline_rows({"EB-03": "Not-Compliant"}))
            response = self.client_auth.post(
                self.url,
                '{"remove_option_upload": {"option": "iam.entra_identity", "upload_key": "baseline"}}',
                content_type="application/json",
            )
        self.assertEqual(response.status_code, 200, response.content)
        self.project.refresh_from_db()
        self.assertIsNone(self.project.workbook_data["entra_identity"]["baseline_not_compliant"])
        grade = self.project.workbook_data["external_internal_grades"]["iam"]["entra_identity"]
        self.assertIsNone(grade["score"])
        self.assertNotIn("entra_identity", self.project.cap or {})


class ModuleSurfaceTests(SimpleTestCase):
    def test_fallback_scores_are_those_of_the_spec(self):
        self.assertEqual(
            entra_identity.ENTRA_IDENTITY_FALLBACK_SCORES,
            {
                "mfa_capable": 3,
                "global_admin_count": 3,
                "privileged_synced": 5,
                "user_consent": 3,
                "high_priv_apps": 4,
            },
        )


# ---------------------------------------------------------------------------
# Review finding CW-B03: evidence that could not be read is neither a finding
# nor a clean result.
# ---------------------------------------------------------------------------


def one_valid_row(spec):
    """Return one row of ``spec``'s file that every cell rule accepts."""

    return {
        "baseline": lambda: baseline_rows({"EB-03": "Not-Compliant"})[2],
        "privileged_roles": lambda: role("Global Administrator", "admin@example.test"),
        "app_permissions": lambda: app("Reporting", "Mail.Read"),
        "not_mfa_capable": lambda: no_mfa(1)[0],
    }[spec.key]()


class UnreadBaselineTests(SimpleTestCase):
    """A status that is blank or misspelt is not the word ``Unknown`` and is not ``Compliant``."""

    def test_blank_or_misspelt_status_is_not_assessed_and_is_not_counted_as_unknown(self):
        for status in ("", "  ", "Unknwon", "Compliant?", "Yes", "Pass", "-"):
            with self.subTest(status):
                artifacts = artifacts_for({"EB-03": status})
                result = scores_for(artifacts)
                self.assertIsNone(result.metric_scores["mfa_admins"])
                self.assertEqual(result.not_assessed, ["mfa_admins"])
                self.assertEqual(result.extra["unknown"], [])
                values = derive({}, artifacts, context_for())
                self.assertIsNone(values["baseline_unknown"])
                self.assertEqual(values["baseline_not_compliant"], 0)
                self.assertEqual(values["check_status"]["mfa_admins"], "Invalid")
                self.assertEqual(len(values["warnings"]), 1)
                self.assertIn("EB-03", values["warnings"][0])

    def test_every_status_blank_scores_nothing(self):
        artifacts = artifacts_for(default="")
        result = scores_for(artifacts)
        self.assertEqual(result.metric_scores, {key: None for key in ENTRA_IDENTITY_CHECK_KEYS})
        self.assertIsNone(result.aggregate)
        self.assertIsNone(derive({}, artifacts, context_for())["baseline_unknown"])
        self.assertEqual(cap({}, result, artifacts, context_for()), [])

    def test_baseline_file_with_no_rows_scores_nothing(self):
        artifacts = {"entra_identity": {"baseline": []}}
        result = scores_for(artifacts)
        self.assertEqual(result.metric_scores, {key: None for key in ENTRA_IDENTITY_CHECK_KEYS})
        self.assertIsNone(result.aggregate)
        values = derive({}, artifacts, context_for())
        self.assertEqual(values["baseline_not_compliant"], 0)
        self.assertEqual(len(values["warnings"]), 1)
        self.assertIn("no row for EB-01", values["warnings"][0])

    def test_failed_check_counts_beside_checks_that_could_not_be_read(self):
        artifacts = artifacts_for({"EB-03": "Not-Compliant", "EB-04": "", "EB-05": "Unknown", "EB-02": "n.a."})
        result = scores_for(artifacts)
        self.assertEqual(result.metric_scores["mfa_admins"], 6)
        self.assertIsNone(result.metric_scores["device_code_blocked"])
        self.assertEqual(result.not_assessed, ["mfa_all_users", "legacy_auth_blocked", "device_code_blocked"])
        self.assertEqual(result.aggregate, 6.0)
        values = derive({}, artifacts, context_for())
        self.assertIsNone(values["baseline_unknown"])
        self.assertEqual(values["baseline_not_compliant"], 1)
        self.assertEqual(cap({}, result, artifacts, context_for()), [CAP_TABLE[0][1]])


class UnreadDetailFileTests(SimpleTestCase):
    """A detail row that leaves out what a rule reads does not settle the rule in the tenant's favour."""

    def test_mfa_rows_that_do_not_say_admin_or_not_use_the_fallback(self):
        rows = no_mfa(4)
        rows[1]["IsAdmin"] = ""
        rows[2]["IsAdmin"] = "maybe"
        artifacts = artifacts_for({"EB-06": "Not-Compliant"}, not_mfa_capable=rows)
        result = scores_for(artifacts)
        # Four accounts and no administrator would be 2; that is not what the rows say.
        self.assertEqual(result.metric_scores["mfa_capable"], 3)
        self.assertEqual(result.extra["fallback_used"], ["mfa_capable"])
        self.assertNotIn("none of them", result.explanations["mfa_capable"])
        warnings = derive({}, artifacts, context_for())["warnings"]
        self.assertTrue(any("2 rows of the file of accounts not capable of MFA" in text for text in warnings))
        self.assertNotIn("maybe", repr(warnings))

    def test_mfa_rows_still_score_on_what_they_do_say(self):
        rows = no_mfa(3, admins=1)
        rows[2]["IsAdmin"] = ""
        result = scores_for(artifacts_for({"EB-06": "Not-Compliant"}, not_mfa_capable=rows))
        self.assertEqual(result.metric_scores["mfa_capable"], 5)
        many = no_mfa(60)
        many[0]["IsAdmin"] = ""
        result = scores_for(artifacts_for({"EB-06": "Not-Compliant"}, not_mfa_capable=many))
        self.assertEqual(result.metric_scores["mfa_capable"], 4)
        self.assertNotIn("none of them", result.explanations["mfa_capable"])
        self.assertEqual(result.extra["fallback_used"], [])

    def test_synced_column_left_blank_is_not_read_as_not_synced(self):
        rows = [
            role("Global Administrator", "ga@example.test", synced=""),
            role("Exchange Administrator", "exo@example.test", synced="-"),
        ]
        artifacts = artifacts_for({"EB-08": "Not-Compliant"}, privileged_roles=rows)
        result = scores_for(artifacts)
        self.assertEqual(result.metric_scores["privileged_synced"], 5)
        self.assertEqual(result.extra["fallback_used"], ["privileged_synced"])
        self.assertIn("do not say whether the account is synchronized", result.explanations["privileged_synced"])
        values = derive({}, artifacts, context_for())
        # No row says "not synchronized", so the count is not 0.
        self.assertIsNone(values["privileged_synced_accounts"])
        self.assertTrue(any("2 rows of the privileged roles file" in text for text in values["warnings"]))

    def test_synced_account_counts_beside_rows_that_could_not_be_read(self):
        rows = [
            role("Global Administrator", "ga@example.test", synced=""),
            role("Exchange Administrator", "exo@example.test", synced="True"),
            role("Global Reader", "Auditors", principal_type="Group", synced="-"),
        ]
        artifacts = artifacts_for({"EB-08": "Not-Compliant"}, privileged_roles=rows)
        result = scores_for(artifacts)
        self.assertEqual(result.metric_scores["privileged_synced"], 5)
        self.assertNotIn("none is a Global Administrator", result.explanations["privileged_synced"])
        values = derive({}, artifacts, context_for())
        self.assertEqual(values["privileged_synced_accounts"], 1)
        self.assertTrue(any("1 row of the privileged roles file" in text for text in values["warnings"]))
        self.assertEqual(cap({}, result, artifacts, context_for()), [CAP_TABLE[1][1]])

    def test_explicit_not_synced_rows_still_count_zero(self):
        rows = [role("Global Administrator", "ga@example.test"), role("Global Reader", "g", "Group", "-")]
        values = derive({}, artifacts_for(CLEAN, privileged_roles=rows), context_for())
        self.assertEqual(values["privileged_synced_accounts"], 0)
        self.assertEqual(values["warnings"], [])
        values = derive({}, artifacts_for(CLEAN, privileged_roles=[]), context_for())
        self.assertEqual(values["privileged_synced_accounts"], 0)

    def test_global_administrator_row_with_no_kind_of_holder_uses_the_fallback(self):
        rows = [role("Global Administrator", "ga@example.test")]
        rows.append(role("Global Administrator", "other@example.test", principal_type=""))
        result = scores_for(artifacts_for({"EB-07": "Not-Compliant"}, privileged_roles=rows))
        self.assertEqual(result.metric_scores["global_admin_count"], 3)
        self.assertEqual(result.extra["fallback_used"], ["global_admin_count"])
        self.assertNotIn("fewer than two", result.explanations["global_admin_count"])
        nine = [role("Global Administrator", f"ga{index}@example.test") for index in range(9)] + rows[1:]
        result = scores_for(artifacts_for({"EB-07": "Not-Compliant"}, privileged_roles=nine))
        self.assertEqual(result.metric_scores["global_admin_count"], 4)

    def test_application_not_known_to_be_disabled_is_scored_as_enabled(self):
        for enabled in ("", "Unknown", "Off"):
            with self.subTest(enabled):
                rows = [app("Vendor", "Directory.ReadWrite.All", enabled=enabled)]
                artifacts = artifacts_for({"EB-11": "Not-Compliant"}, app_permissions=rows)
                self.assertEqual(scores_for(artifacts).metric_scores["high_priv_apps"], 5)
                values = derive({}, artifacts, context_for())
                self.assertEqual(values["high_priv_apps"], 1)
                self.assertTrue(
                    any("1 row of the application permissions file" in text for text in values["warnings"])
                )
        disabled = [app("Vendor", "Directory.ReadWrite.All", enabled="False")]
        artifacts = artifacts_for({"EB-11": "Not-Compliant"}, app_permissions=disabled)
        self.assertEqual(scores_for(artifacts).metric_scores["high_priv_apps"], 2)
        self.assertEqual(derive({}, artifacts, context_for())["warnings"], [])

    def test_application_with_no_owner_is_not_read_as_microsofts_own(self):
        rows = [app("Vendor", "Mail.Read", owner="")]
        artifacts = artifacts_for({"EB-11": "Not-Compliant"}, app_permissions=rows)
        self.assertEqual(scores_for(artifacts).metric_scores["high_priv_apps"], 4)
        self.assertEqual(derive({}, artifacts, context_for())["high_priv_apps"], 1)


class CellRuleTests(SimpleTestCase):
    """What ``read_upload`` refuses for the four files."""

    def read(self, spec, row):
        return option_uploads.read_upload(tsv(spec, [row]), spec)["rows"]

    def test_rules_cover_the_columns_that_decide_a_score_a_count_or_an_entry(self):
        self.assertEqual(
            {spec.key: sorted(spec.cell_rules) for spec in entra_identity.UPLOADS},
            {
                "baseline": ["ID", "Status"],
                "privileged_roles": ["OnPremSynced", "Principal", "PrincipalType", "Role"],
                "app_permissions": ["Enabled", "Owner", "Permission"],
                "not_mfa_capable": ["IsAdmin", "UserPrincipalName"],
            },
        )
        self.assertEqual(
            BASELINE.cell_rules["Status"].choices, ("Compliant", "Not-Compliant", "Unknown", "N/A", "Info")
        )
        self.assertEqual(BASELINE.cell_rules["ID"].choices, tuple(CHECK_NAMES))
        self.assertEqual(BASELINE.free_text_headers, ("Check", "Detail"))
        self.assertEqual(PRIVILEGED_ROLES.cell_rules["OnPremSynced"].choices, ("True", "False", "-"))
        self.assertEqual(NOT_MFA_CAPABLE.cell_rules["IsAdmin"].choices, ("True", "False"))

    def test_every_documented_word_is_accepted(self):
        for spec in entra_identity.UPLOADS:
            for column, rule in spec.cell_rules.items():
                for word in rule.choices:
                    with self.subTest(spec=spec.key, column=column, word=word):
                        row = dict(one_valid_row(spec), **{column: word})
                        self.assertEqual(self.read(spec, row), [row])
        row = dict(one_valid_row(APP_PERMISSIONS), Enabled="")
        self.assertEqual(self.read(APP_PERMISSIONS, row), [row])

    def test_word_outside_the_list_or_a_required_blank_is_refused_for_every_rule(self):
        for spec in entra_identity.UPLOADS:
            for column, rule in spec.cell_rules.items():
                cases = [""] if rule.required else []
                if rule.kind == "choice":
                    cases.append("Partially")
                self.assertTrue(cases, (spec.key, column))
                for value in cases:
                    with self.subTest(spec=spec.key, column=column, value=value):
                        with self.assertRaises(option_uploads.UploadError) as raised:
                            self.read(spec, dict(one_valid_row(spec), **{column: value}))
                        self.assertIn(column, str(raised.exception))
                        self.assertNotIn("Partially", str(raised.exception))

    def test_status_written_another_way_is_refused_at_upload(self):
        for status in ("Non-Compliant", "Failed", "unknown?", "NA."):
            with self.subTest(status):
                with self.assertRaises(option_uploads.UploadError):
                    self.read(BASELINE, dict(one_valid_row(BASELINE), Status=status))

    def test_header_only_files_are_accepted(self):
        for spec in entra_identity.UPLOADS:
            upload = SimpleUploadedFile("f.csv", ("\t".join(spec.required_headers) + "\r\n").encode("utf-16"))
            self.assertEqual(option_uploads.read_upload(upload, spec)["rows"], [])


class RefusedUploadViewTests(TestCase):
    """A refused file changes nothing: the earlier file, its score and its entries stay."""

    @classmethod
    def setUpTestData(cls):
        cls.user = MgrFactory(password=PASSWORD)

    def setUp(self):
        self.client_auth = Client()
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))
        self.project = ca_project("Cloud-Native")
        self.url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": self.project.pk})

    def upload(self, spec, rows):
        return self.client_auth.post(
            self.url, {"option_upload": tsv(spec, rows), "option": "iam.entra_identity", "upload_key": spec.key}
        )

    def test_baseline_with_a_blank_status_is_refused_and_the_earlier_result_stays(self):
        with registered(*DEFINITIONS):
            first = self.upload(BASELINE, baseline_rows(dict(CLEAN, **{"EB-03": "Not-Compliant"})))
            self.assertEqual(first.status_code, 200, first.content)
            self.project.refresh_from_db()
            before = (
                self.project.data_artifacts["entra_identity"],
                self.project.workbook_data["entra_identity"],
                self.project.workbook_data["external_internal_grades"]["iam"]["entra_identity"],
                self.project.cap["entra_identity"],
            )

            # Every check "passes" only if a blank status is read as nothing wrong.
            response = self.upload(BASELINE, baseline_rows(dict(CLEAN, **{"EB-03": ""})))
            self.assertEqual(response.status_code, 400, response.content)
            self.assertIn("Status", response.json()["error"])
        self.project.refresh_from_db()
        after = (
            self.project.data_artifacts["entra_identity"],
            self.project.workbook_data["entra_identity"],
            self.project.workbook_data["external_internal_grades"]["iam"]["entra_identity"],
            self.project.cap["entra_identity"],
        )
        self.assertEqual(after, before)
        self.assertEqual(after[2]["metric_scores"]["mfa_admins"], 6)
        self.assertIn(CAP_TABLE[0][1], after[3]["entra_identity_cap_map"])

    def test_stored_rows_with_a_blank_status_are_not_assessed_end_to_end(self):
        # Rows kept by an earlier version of the upload, before cells were checked.
        rows = baseline_rows(dict(CLEAN, **{"EB-03": "", "EB-02": "Not-Compliant"}))
        self.project.data_artifacts = {"entra_identity": {"baseline": rows}}
        self.project.save()
        with registered(*DEFINITIONS):
            self.project.rebuild_data_artifacts()
        self.project.refresh_from_db()
        grade = self.project.workbook_data["external_internal_grades"]["iam"]["entra_identity"]
        self.assertIsNone(grade["metric_scores"]["mfa_admins"])
        self.assertEqual(grade["metric_scores"]["mfa_all_users"], 5)
        self.assertEqual(grade["score"], 5.0)
        self.assertEqual(
            list(self.project.cap["entra_identity"]["entra_identity_cap_map"]), [CAP_TABLE[2][1]]
        )
        self.assertIsNone(self.project.workbook_data["entra_identity"]["baseline_unknown"])
