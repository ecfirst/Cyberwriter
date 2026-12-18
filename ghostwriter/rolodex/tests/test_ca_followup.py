"""Regression tests for the second review: CW-14, and what was left of CW-02, CW-03 and CW-07."""

# Standard Libraries
import io
import json
from datetime import date
from unittest import mock

# Django Imports
from django.core.exceptions import ValidationError
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, TestCase
from django.urls import reverse

# Ghostwriter Libraries
from ghostwriter.factories import (
    ClientFactory,
    GenerateMockProject,
    ProjectFactory,
    UserFactory,
)
from ghostwriter.reporting.archive import archive_report
from ghostwriter.rolodex import ca_scope, data_parsers
from ghostwriter.rolodex.constants import (
    FIREWALL_AUDITS_KEY,
    FIREWALL_PARSE_ERROR_KEY,
    FIREWALL_SOURCE_KEY,
)
from ghostwriter.rolodex.forms_project import ProjectForm
from ghostwriter.rolodex.models import (
    FirewallArtifactsError,
    Project,
    ProjectDataFile,
    ProjectType,
)
from ghostwriter.rolodex.tests.ca_helpers import (
    apply_scope,
    ca_type,
    store_unchecked,
)
from ghostwriter.rolodex.tests.test_ca_remediation import (
    NIPPER_DOCUMENT,
    NIPPER_REPORT_ROOT,
    REMOVE_RULES,
    answers_for,
    record_for,
    scope_for,
)

PASSWORD = "SuperNaturalReporting!"
ALL_AUDITS = ["VULNAUDIT", "SECURITYAUDIT", "COMPLEXITY"]
TWO_AUDITS = ["VULNAUDIT", "SECURITYAUDIT"]


def tier(name):
    return ProjectType.objects.get_or_create(project_type=name)[0]


def attach_firewall(project, xml=NIPPER_REPORT_ROOT):
    return ProjectDataFile.objects.create(
        project=project,
        file=SimpleUploadedFile("firewall_xml.xml", xml, content_type="application/xml"),
        requirement_label="firewall_xml.xml",
    )


def complexity(project):
    findings = project.data_artifacts.get("firewall_findings") or []
    return [finding for finding in findings if finding.get("Type") == "Complexity"]


def ca_project(depth="comprehensive", adjustments=None, **kwargs):
    project = ProjectFactory(**kwargs)
    apply_scope(project, {"form": answers_for("On-Premises", depth), "adjustments": adjustments or {}})
    project.save()
    return project


# ---------------------------------------------------------------------------
# CW-14: nothing is rebuilt for someone who may not have the report
# ---------------------------------------------------------------------------


class ReportAuthorizationOrderTests(TestCase):
    """A report's project data is only refreshed once the requester is allowed the report."""

    FORMATS = ("generate_json", "generate_docx", "generate_xlsx", "generate_pptx", "generate_all")

    @classmethod
    def setUpTestData(cls):
        cls.org, cls.project, cls.report = GenerateMockProject()
        cls.manager = UserFactory(password=PASSWORD, role="manager")
        cls.outsider = UserFactory(password=PASSWORD, role="user")

    def setUp(self):
        project = Project.objects.get(pk=self.project.pk)
        apply_scope(project, {"form": answers_for("On-Premises", "comprehensive")})
        project.save()
        attach_firewall(project)
        project.rebuild_data_artifacts()
        apply_scope(project, {"form": answers_for("On-Premises", "comprehensive"), "adjustments": REMOVE_RULES})
        project.save()
        self.assertTrue(project.firewall_artifacts_stale)
        self.before = self.stored()

    def stored(self):
        return Project.objects.filter(pk=self.project.pk).values(
            "data_artifacts", "data_responses", "cap", "workbook_data", "risks"
        ).get()

    def client_for(self, user=None):
        client = Client()
        if user is not None:
            self.assertTrue(client.login(username=user.username, password=PASSWORD))
        return client

    def spies(self):
        return (
            mock.patch.object(Project, "refresh_stale_firewall_artifacts", autospec=True),
            mock.patch.object(Project, "rebuild_data_artifacts", autospec=True),
            mock.patch("ghostwriter.rolodex.data_parsers.build_project_artifacts"),
        )

    def assert_nothing_happened(self, client, expected_redirect):
        for name in self.FORMATS:
            with self.subTest(view=name):
                refresh, rebuild, build = self.spies()
                with refresh as refresh_spy, rebuild as rebuild_spy, build as build_spy:
                    response = client.get(reverse(f"reporting:{name}", kwargs={"pk": self.report.pk}))
                self.assertEqual(response.status_code, 302)
                self.assertTrue(response.url.startswith(expected_redirect), response.url)
                refresh_spy.assert_not_called()
                rebuild_spy.assert_not_called()
                build_spy.assert_not_called()
                self.assertEqual(self.stored(), self.before)

    def test_anonymous_request_refreshes_nothing(self):
        self.assert_nothing_happened(self.client_for(), reverse("account_login"))

    def test_user_without_access_to_the_report_refreshes_nothing(self):
        self.assertFalse(self.report.user_can_view(self.outsider))
        client = self.client_for(self.outsider)
        self.assert_nothing_happened(client, reverse("home:dashboard"))
        # Told only that access is refused, not that anything is out of date.
        response = client.get(reverse("reporting:generate_json", kwargs={"pk": self.report.pk}), follow=True)
        shown = [str(message) for message in response.context["messages"]]
        self.assertIn("You do not have permission to access that.", shown)
        self.assertFalse([text for text in shown if "firewall" in text.lower()])

    def test_user_without_access_learns_nothing_from_a_failing_refresh(self):
        client = self.client_for(self.outsider)
        with mock.patch.object(Project, "rebuild_data_artifacts", side_effect=RuntimeError("boom")) as rebuild:
            response = client.get(reverse("reporting:generate_json", kwargs={"pk": self.report.pk}))
        self.assertEqual(response.url, reverse("home:dashboard"))
        rebuild.assert_not_called()

    def test_permission_is_checked_before_the_refresh(self):
        order = []
        real_refresh = Project.refresh_stale_firewall_artifacts

        def refresh(project):
            order.append("refresh")
            return real_refresh(project)

        def can_view(report, user):
            order.append("permission")
            return True

        with mock.patch.object(Project, "refresh_stale_firewall_artifacts", refresh), mock.patch(
            "ghostwriter.reporting.models.Report.user_can_view", can_view
        ):
            response = self.client_for(self.manager).get(
                reverse("reporting:generate_json", kwargs={"pk": self.report.pk})
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(order, ["permission", "refresh"])

    def test_authorized_generation_refreshes_then_generates(self):
        response = self.client_for(self.manager).get(
            reverse("reporting:generate_json", kwargs={"pk": self.report.pk})
        )
        self.assertEqual(response.status_code, 200)
        findings = json.loads(response.content)["project"]["data_artifacts"].get("firewall_findings") or []
        self.assertTrue(findings)
        self.assertEqual([f for f in findings if f.get("Type") == "Complexity"], [])
        self.assertFalse(Project.objects.get(pk=self.project.pk).firewall_artifacts_stale)

    def test_authorized_generation_is_refused_when_the_refresh_fails(self):
        detail = reverse("reporting:report_detail", kwargs={"pk": self.report.pk})
        for name in self.FORMATS:
            with self.subTest(view=name):
                with mock.patch.object(Project, "rebuild_data_artifacts", side_effect=RuntimeError("boom")):
                    response = self.client_for(self.manager).get(
                        reverse(f"reporting:{name}", kwargs={"pk": self.report.pk})
                    )
                self.assertEqual(response.status_code, 302)
                self.assertEqual(response.url, detail)
                self.assertEqual(self.stored(), self.before)

    def test_archive_view_checks_permission_first(self):
        uri = reverse("reporting:archive", kwargs={"pk": self.report.pk})
        for client, target in (
            (self.client_for(), reverse("account_login")),
            (self.client_for(self.outsider), reverse("home:dashboard")),
        ):
            refresh, rebuild, build = self.spies()
            with refresh as refresh_spy, rebuild as rebuild_spy, build as build_spy, mock.patch(
                "ghostwriter.reporting.views2.report.archive_report"
            ) as archive_spy:
                response = client.post(uri)
            self.assertEqual(response.status_code, 302)
            self.assertTrue(response.url.startswith(target), response.url)
            for spy in (refresh_spy, rebuild_spy, build_spy, archive_spy):
                spy.assert_not_called()
            self.assertEqual(self.stored(), self.before)

    def test_archive_is_not_written_from_results_that_cannot_be_refreshed(self):
        report = type(self.report).objects.get(pk=self.report.pk)
        with mock.patch.object(Project, "rebuild_data_artifacts", side_effect=RuntimeError("boom")):
            with self.assertRaises(RuntimeError):
                archive_report(report)
        self.assertEqual(self.stored(), self.before)
        self.assertFalse(type(report).objects.get(pk=report.pk).archived)


# ---------------------------------------------------------------------------
# CW-02: the type and scope rule holds on save, not only in full_clean()
# ---------------------------------------------------------------------------


class ProjectPersistenceGuardTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.ca = ca_type()
        cls.gold = tier("Gold")
        cls.platinum = tier("Platinum")
        cls.client_obj = ClientFactory()
        cls.user = UserFactory(username="analyst.one")

    def create_kwargs(self, **extra):
        kwargs = {
            "client": self.client_obj, "codename": "GUARD", "start_date": date(2026, 12, 1),
            "end_date": date(2026, 12, 20), "project_type": self.gold,
        }
        kwargs.update(extra)
        return kwargs

    def refused(self, action):
        before = Project.objects.count()
        with self.assertRaises(ValidationError) as raised:
            action()
        self.assertEqual(Project.objects.count(), before)
        return raised.exception

    def stored(self, project):
        return Project.objects.filter(pk=project.pk).values_list("project_type_id", "ca_scope").get()

    def test_creating_the_new_type_without_a_valid_scope_is_refused(self):
        self.refused(lambda: Project.objects.create(**self.create_kwargs(project_type=self.ca)))
        self.refused(lambda: Project(**self.create_kwargs(project_type=self.ca)).save())
        self.refused(lambda: ProjectFactory(project_type=self.ca))
        for bad in ({"depth": "invalid", "users": 0}, {"resolved": scope_for()["resolved"]}, {"form": {}}):
            with self.subTest(bad=str(bad)[:30]):
                self.refused(lambda bad=bad: Project.objects.create(
                    **self.create_kwargs(project_type=self.ca, ca_scope=bad)
                ))

    def test_creating_a_tier_project_with_a_scope_is_refused(self):
        error = self.refused(lambda: Project.objects.create(**self.create_kwargs(ca_scope=record_for())))
        self.assertIn("ca_scope", error.message_dict)

    def test_valid_creation_resolves_the_scope_on_the_server(self):
        record = record_for("Hybrid", "comprehensive")
        record["resolved"] = {"band": "XL", "items": [], "item_ids": ["fw-rules"], "scoping": {}}
        project = Project.objects.create(**self.create_kwargs(project_type=self.ca, ca_scope=record))
        stored = self.stored(project)[1]
        self.assertEqual(stored["resolved"], scope_for("Hybrid", "comprehensive")["resolved"])
        self.assertEqual(stored["depth"], "comprehensive")

    def test_a_changed_type_is_refused_on_save_and_on_a_partial_save(self):
        project = ProjectFactory(project_type=self.gold)
        before = self.stored(project)
        project.project_type = self.ca
        self.refused(project.save)
        self.refused(lambda: project.save(update_fields=["project_type"]))
        self.assertEqual(self.stored(project), before)

        scoped = ca_project()
        before = self.stored(scoped)
        scoped.project_type = self.gold
        self.refused(scoped.save)
        self.refused(lambda: scoped.save(update_fields=["project_type"]))
        self.assertEqual(self.stored(scoped), before)

    def test_a_changed_scope_is_refused_on_save_and_on_a_partial_save(self):
        scoped = ca_project()
        before = self.stored(scoped)
        for bad in (None, {}, {"depth": "invalid", "users": 0}, {"form": answers_for(users=0)}):
            with self.subTest(bad=str(bad)[:30]):
                scoped.ca_scope = bad
                self.refused(scoped.save)
                self.refused(lambda: scoped.save(update_fields=["ca_scope"]))
                self.assertEqual(self.stored(scoped), before)

        legacy = ProjectFactory(project_type=self.gold)
        legacy.ca_scope = record_for()
        self.refused(legacy.save)
        self.refused(lambda: legacy.save(update_fields=["ca_scope"]))
        self.assertIsNone(self.stored(legacy)[1])

    def test_a_tampered_result_is_replaced_on_a_direct_save(self):
        scoped = ca_project("express")
        record = json.loads(json.dumps(scoped.ca_scope))
        record["depth"] = "comprehensive"
        record["resolved"]["item_ids"] = []
        scoped.ca_scope = record
        scoped.save()
        stored = self.stored(scoped)[1]
        self.assertEqual(stored["depth"], "comprehensive")
        self.assertEqual(stored["resolved"], scope_for("On-Premises", "comprehensive")["resolved"])

    def test_attribution_cannot_be_forged_through_a_direct_save(self):
        scoped = ca_project()
        record = json.loads(json.dumps(scoped.ca_scope))
        record["adjustments"] = {
            "fw-rules": {"state": "removed", "reason": "Client asked", "by": "ciso@client", "at": "2020-01-01T00:00:00Z"}
        }
        scoped.ca_scope = record
        scoped.save()
        entry = self.stored(scoped)[1]["adjustments"]["fw-rules"]
        self.assertEqual(entry["by"], "")
        self.assertNotEqual(entry["at"], "2020-01-01T00:00:00Z")
        self.assertNotIn("ciso@client", json.dumps(self.stored(scoped)[1]))

    def test_validated_attribution_is_not_stamped_again(self):
        project = ProjectFactory(project_type=self.gold)
        apply_scope(
            project, {"form": answers_for("On-Premises", "comprehensive"), "adjustments": REMOVE_RULES}, user=self.user
        )
        project.save()
        first = self.stored(project)[1]["adjustments"]["fw-rules"]
        self.assertEqual(first["by"], "analyst.one")
        # Saved again as loaded, saved in full, and saved through the model's own check.
        again = Project.objects.get(pk=project.pk)
        again.codename = "RENAMED"
        again.save()
        again.full_clean(exclude=["extra_fields"])
        again.save()
        again.save(update_fields=["ca_scope", "codename"])
        self.assertEqual(self.stored(project)[1]["adjustments"]["fw-rules"], first)

    def test_the_form_saves_once_and_keeps_its_attribution(self):
        form = ProjectForm(
            data={
                "start_date": date(2026, 12, 1), "end_date": date(2026, 12, 20), "project_type": self.ca.pk,
                "client": self.client_obj.pk, "codename": "FORM", "note": "", "timezone": "America/Chicago",
                "ca_scope": json.dumps({
                    "form": answers_for("On-Premises", "comprehensive"),
                    "adjustments": {"fw-rules": {"state": "removed", "reason": "Client asked", "by": "forged"}},
                }),
            },
            user=self.user,
        )
        self.assertTrue(form.is_valid(), form.errors)
        validated = form.cleaned_data["ca_scope"]["adjustments"]["fw-rules"]
        project = form.save()
        self.assertEqual(self.stored(project)[1]["adjustments"]["fw-rules"], validated)
        self.assertEqual(validated["by"], "analyst.one")

    def test_supported_conversions_and_ordinary_edits_work(self):
        project = ProjectFactory(project_type=self.gold)
        project.project_type = self.platinum
        project.save()
        project.codename = "EDITED"
        project.save()
        # Tier to the new type, with its scope.
        apply_scope(project, {"form": answers_for("Hybrid", "express")})
        project.save()
        self.assertEqual(self.stored(project)[0], self.ca.pk)
        # A change of scope.
        apply_scope(project, {"form": answers_for("Hybrid", "comprehensive")})
        project.save(update_fields=["ca_scope", "scoping"])
        self.assertEqual(self.stored(project)[1]["depth"], "comprehensive")
        # And back to a tier, with the scope taken away.
        apply_scope(project, None)
        project.save()
        self.assertEqual(self.stored(project), (project.project_type_id, None))
        self.assertNotEqual(project.project_type_id, self.ca.pk)

    def test_a_manual_scoping_override_is_not_the_scope_rule(self):
        project = ca_project("express")
        project.scoping["wireless"]["segmentation"] = True
        project.save()
        project.refresh_from_db()
        self.assertTrue(project.scoping["wireless"]["segmentation"])
        self.assertFalse(project.ca_scope["resolved"]["scoping"]["wireless"]["segmentation"])

    def test_historical_records_can_still_be_edited_but_not_made_worse(self):
        # A project of the new type from before a scope was required.
        bare = store_unchecked(ProjectFactory(project_type=self.gold), project_type_id=self.ca.pk)
        bare.codename = "STILL-EDITABLE"
        bare.save()
        bare.save(update_fields=["codename", "project_type"])
        bare.full_clean(exclude=["extra_fields"])
        self.assertEqual(self.stored(bare), (self.ca.pk, None))
        bare.ca_scope = {"depth": "invalid"}
        self.refused(bare.save)
        # A tier project left holding a scope.
        left = store_unchecked(ProjectFactory(project_type=self.gold), ca_scope=record_for())
        left.codename = "STILL-EDITABLE"
        left.save()
        left.project_type = self.platinum
        self.refused(left.save)
        left.ca_scope = None
        left.save()
        self.assertEqual(self.stored(left), (self.platinum.pk, None))

    def test_unrelated_partial_saves_are_not_checked(self):
        bare = store_unchecked(ProjectFactory(project_type=self.gold), project_type_id=self.ca.pk)
        with mock.patch.object(Project, "enforce_ca_scope_invariant") as check:
            bare.save(update_fields=["codename"])
            bare.rebuild_data_artifacts()
        check.assert_not_called()

    def test_bulk_writes_cannot_go_round_the_rule(self):
        project = ProjectFactory(project_type=self.gold)
        scoped = ca_project()
        before = (self.stored(project), self.stored(scoped))
        for write in (
            lambda: Project.objects.filter(pk=project.pk).update(project_type=self.ca),
            lambda: Project.objects.filter(pk=project.pk).update(project_type_id=self.ca.pk),
            lambda: Project.objects.filter(pk=project.pk).update(ca_scope=record_for()),
            lambda: Project.objects.all().update(ca_scope=None),
            lambda: self.client_obj.project_set.update(project_type=self.ca),
            lambda: Project.objects.bulk_update([project], ["ca_scope"]),
            lambda: Project.objects.bulk_update([project], ["codename", "project_type"]),
            lambda: Project.objects.bulk_create([Project(**self.create_kwargs(project_type=self.ca))]),
            lambda: Project.objects.bulk_create([Project(**self.create_kwargs(ca_scope=record_for()))]),
        ):
            self.refused(write)
        self.assertEqual((self.stored(project), self.stored(scoped)), before)
        # Other fields, and valid rows, are written as before.
        self.assertEqual(Project.objects.filter(pk=project.pk).update(codename="BULK"), 1)
        project.codename = "BULK-2"
        Project.objects.bulk_update([project], ["codename"])
        made = Project.objects.bulk_create([
            Project(**self.create_kwargs(codename="B1")),
            Project(**self.create_kwargs(codename="B2", project_type=self.ca, ca_scope=record_for())),
        ])
        self.assertEqual(len(made), 2)
        self.assertEqual(
            Project.objects.get(codename="B2").ca_scope["resolved"], scope_for()["resolved"]
        )


# ---------------------------------------------------------------------------
# CW-03: firewall results are current only when they were read, under this policy
# ---------------------------------------------------------------------------


class NipperStrictParseTests(TestCase):
    def test_failures_raise_only_when_asked(self):
        class Unreadable:
            def read(self):
                raise OSError("gone")

        cases = (
            (io.BytesIO(b""), "not valid XML"),
            (io.BytesIO(b"<report><sections>"), "not valid XML"),
            (io.BytesIO(b"\xff\xfe\x00"), "not valid XML"),
            (io.BytesIO(b"<html><body>Sign in</body></html>"), "not a Nipper"),
            (Unreadable(), "could not be read"),
        )
        for file_obj, text in cases:
            with self.subTest(text=text):
                with self.assertRaises(data_parsers.NipperParseError) as raised:
                    data_parsers.parse_nipper_firewall_report(file_obj, project_type="titanium", strict=True)
                self.assertIn(text, str(raised.exception))
                if hasattr(file_obj, "seek"):
                    file_obj.seek(0)
                # Without it, the old behaviour: nothing found.
                self.assertEqual(data_parsers.parse_nipper_firewall_report(file_obj, project_type="titanium"), [])

    def test_a_report_with_nothing_to_find_is_not_a_failure(self):
        for xml in (b"<report><sections></sections></report>", b"<document><information/></document>",
                    b"<root><section ref='OTHER'/></root>"):
            with self.subTest(xml=xml[:20]):
                self.assertEqual(
                    data_parsers.parse_nipper_firewall_report(io.BytesIO(xml), project_type="titanium", strict=True),
                    [],
                )

    def test_both_formats_still_parse_strictly(self):
        for xml in (NIPPER_REPORT_ROOT, NIPPER_DOCUMENT):
            found = data_parsers.parse_nipper_firewall_report(io.BytesIO(xml), audits=ALL_AUDITS, strict=True)
            self.assertIn("Complexity", {finding["Type"] for finding in found})

    def test_effective_audits(self):
        effective = data_parsers.nipper_effective_audits
        self.assertEqual(effective("silver"), ["VULNAUDIT"])
        self.assertEqual(effective("gold"), TWO_AUDITS)
        self.assertEqual(effective("cloudfirst"), TWO_AUDITS)
        self.assertEqual(effective("platinum"), ALL_AUDITS)
        self.assertEqual(effective("titanium"), ALL_AUDITS)
        self.assertEqual(effective("gold", audits=ALL_AUDITS), ALL_AUDITS)
        self.assertEqual(effective("titanium", audits=[]), [])


class FirewallFreshnessTests(TestCase):
    def rebuilt(self, project, xml=NIPPER_REPORT_ROOT):
        attach_firewall(project, xml)
        project.rebuild_data_artifacts()
        project.refresh_from_db()
        return project

    def stored(self, project):
        return Project.objects.filter(pk=project.pk).values(
            "data_artifacts", "data_responses", "cap", "workbook_data"
        ).get()

    def cap_types(self, project):
        entries = ((project.cap or {}).get("firewall") or {}).get("firewall_cap_map") or []
        return sorted({entry.get("type") for entry in entries})

    def test_the_policy_and_source_are_recorded_for_a_scope_and_a_tier(self):
        scoped = self.rebuilt(ca_project("express"))
        self.assertEqual(scoped.data_artifacts[FIREWALL_AUDITS_KEY], TWO_AUDITS)
        self.assertEqual(scoped.data_artifacts[FIREWALL_SOURCE_KEY]["policy"], "scope")
        self.assertEqual(
            scoped.data_artifacts[FIREWALL_SOURCE_KEY]["file_id"], scoped.data_files.get().pk
        )
        legacy = self.rebuilt(ProjectFactory(project_type=tier("Platinum")))
        self.assertEqual(legacy.data_artifacts[FIREWALL_AUDITS_KEY], ALL_AUDITS)
        self.assertEqual(legacy.data_artifacts[FIREWALL_SOURCE_KEY]["policy"], "tier")
        for project in (scoped, legacy):
            self.assertFalse(project.firewall_artifacts_stale)
            self.assertNotIn(FIREWALL_PARSE_ERROR_KEY, project.data_artifacts)

    def test_scope_to_tier_is_noticed_and_rebuilt(self):
        project = self.rebuilt(ca_project("comprehensive"))
        self.assertEqual(len(complexity(project)), 1)
        # To Gold, which reads no complexity audit.
        apply_scope(project, None)
        project.project_type = tier("Gold")
        project.save()
        self.assertIsNone(project.ca_firewall_audits)
        self.assertTrue(project.firewall_artifacts_stale)
        self.assertTrue(project.refresh_stale_firewall_artifacts())
        project.refresh_from_db()
        self.assertEqual(complexity(project), [])
        self.assertEqual(project.data_artifacts[FIREWALL_AUDITS_KEY], TWO_AUDITS)
        self.assertEqual(project.data_artifacts[FIREWALL_SOURCE_KEY]["policy"], "tier")
        self.assertNotIn("Complexity", self.cap_types(project))
        self.assertFalse(project.firewall_artifacts_stale)

    def test_scope_to_a_tier_that_reads_the_same_audits_is_not_rebuilt(self):
        project = self.rebuilt(ca_project("comprehensive"))
        apply_scope(project, None)
        project.project_type = tier("Titanium")
        project.save()
        self.assertFalse(project.firewall_artifacts_stale)

    def test_tier_to_scope_is_noticed_and_rebuilt(self):
        project = self.rebuilt(ProjectFactory(project_type=tier("Titanium")))
        self.assertEqual(len(complexity(project)), 1)
        apply_scope(project, {"form": answers_for("On-Premises", "express")})
        project.save()
        self.assertTrue(project.firewall_artifacts_stale)
        self.assertTrue(project.refresh_stale_firewall_artifacts())
        self.assertEqual(complexity(project), [])
        self.assertEqual(Project.objects.get(pk=project.pk).data_artifacts[FIREWALL_AUDITS_KEY], TWO_AUDITS)

    def test_a_change_of_tier_does_not_reuse_the_other_tiers_results(self):
        project = self.rebuilt(ProjectFactory(project_type=tier("Gold")))
        self.assertEqual(complexity(project), [])
        project.project_type = tier("Platinum")
        project.save()
        self.assertTrue(project.firewall_artifacts_stale)
        with mock.patch(
            "ghostwriter.rolodex.data_parsers.parse_nipper_firewall_report",
            wraps=data_parsers.parse_nipper_firewall_report,
        ) as spy:
            self.assertTrue(project.refresh_stale_firewall_artifacts())
        self.assertEqual(spy.call_count, 1, "a parse cached under Gold must not be reused")
        self.assertEqual(len(complexity(project)), 1)
        self.assertIn("Complexity", self.cap_types(Project.objects.get(pk=project.pk)))
        # And back again: the results follow.
        project.project_type = tier("Silver")
        project.save()
        project.refresh_stale_firewall_artifacts()
        self.assertEqual(Project.objects.get(pk=project.pk).data_artifacts[FIREWALL_AUDITS_KEY], ["VULNAUDIT"])

    def test_tier_results_from_before_the_record_was_kept_are_left_alone(self):
        project = self.rebuilt(ProjectFactory(project_type=tier("Gold")))
        artifacts = dict(project.data_artifacts)
        artifacts.pop(FIREWALL_AUDITS_KEY)
        artifacts.pop(FIREWALL_SOURCE_KEY)
        project = store_unchecked(project, data_artifacts=artifacts)
        self.assertFalse(project.firewall_artifacts_stale)
        self.assertFalse(project.refresh_stale_firewall_artifacts())
        # The same on a scoped project cannot be trusted.
        scoped = self.rebuilt(ca_project("express"))
        scoped = store_unchecked(scoped, data_artifacts=artifacts)
        self.assertTrue(scoped.firewall_artifacts_stale)

    def test_findings_cap_and_metrics_agree_after_a_refresh(self):
        project = self.rebuilt(ca_project("comprehensive"))
        self.assertIn("Complexity", self.cap_types(project))
        apply_scope(project, {"form": answers_for("On-Premises", "comprehensive"), "adjustments": REMOVE_RULES})
        project.save()
        self.assertTrue(project.refresh_stale_firewall_artifacts())
        fresh = Project.objects.get(pk=project.pk)
        for candidate in (project, fresh):
            types = sorted({finding["Type"] for finding in candidate.data_artifacts["firewall_findings"]})
            self.assertEqual(types, ["Config", "Vuln"])
            self.assertEqual(self.cap_types(candidate), ["Config", "Vuln"])
            self.assertEqual(candidate.data_artifacts[FIREWALL_AUDITS_KEY], candidate.effective_firewall_audits)
            self.assertIn("firewall_metrics", candidate.data_artifacts)
        self.assertEqual(fresh.data_files.count(), 1)

    def test_a_report_with_nothing_to_find_is_current(self):
        project = self.rebuilt(ca_project("express"), b"<report><sections></sections></report>")
        self.assertEqual(project.data_artifacts["firewall_findings"], [])
        self.assertEqual(project.data_artifacts[FIREWALL_AUDITS_KEY], TWO_AUDITS)
        self.assertNotIn(FIREWALL_PARSE_ERROR_KEY, project.data_artifacts)
        self.assertFalse(project.firewall_artifacts_stale)
        self.assertFalse(project.refresh_stale_firewall_artifacts())
        self.assertEqual(project.firewall_parse_error, "")

    def test_a_report_that_cannot_be_parsed_is_never_marked_current(self):
        for xml in (b"<report><sections>", b"", b"<html><body>Sign in</body></html>"):
            with self.subTest(xml=xml[:12]):
                project = self.rebuilt(ca_project("express"), xml)
                self.assertNotIn(FIREWALL_AUDITS_KEY, project.data_artifacts)
                self.assertNotIn("firewall_findings", project.data_artifacts)
                self.assertTrue(project.firewall_parse_error)
                self.assertTrue(project.firewall_artifacts_stale)
                before = self.stored(project)
                with self.assertRaises(FirewallArtifactsError):
                    project.refresh_stale_firewall_artifacts()
                self.assertEqual(self.stored(project), before)
                self.assertTrue(Project.objects.get(pk=project.pk).firewall_artifacts_stale)

    def test_a_failed_parse_is_not_cached_as_a_result(self):
        project = self.rebuilt(ca_project("express"), b"<report><sections>")
        data_file = project.data_files.get()
        keys = [key for key in data_parsers._process_local_file_parse_cache  # pylint: disable=protected-access
                if key.startswith(f"firewall_xml:{data_file.pk}:")]
        self.assertEqual(keys, [])
        with mock.patch(
            "ghostwriter.rolodex.data_parsers.parse_nipper_firewall_report",
            wraps=data_parsers.parse_nipper_firewall_report,
        ) as spy:
            project.rebuild_data_artifacts()
            project.rebuild_data_artifacts()
        self.assertEqual(spy.call_count, 2, "a failure is tried again every time, never reused")
        # The same slot with a good report: read, and the error is gone.
        data_file.file.save("firewall_xml.xml", SimpleUploadedFile("firewall_xml.xml", NIPPER_REPORT_ROOT))
        data_file.save()
        project.rebuild_data_artifacts()
        project.refresh_from_db()
        self.assertEqual(project.firewall_parse_error, "")
        self.assertTrue(project.data_artifacts["firewall_findings"])
        self.assertFalse(project.firewall_artifacts_stale)

    def test_a_good_report_replaced_by_a_bad_one_does_not_keep_the_old_results(self):
        project = self.rebuilt(ca_project("express"))
        data_file = project.data_files.get()
        data_file.file.save("firewall_xml.xml", SimpleUploadedFile("firewall_xml.xml", b"<report>"))
        data_file.save()
        # Storage timestamps can be coarse: make sure the replacement reads as newer.
        later = data_file.file.storage.get_modified_time(data_file.file.name).replace(year=2030)
        with mock.patch.object(data_file.file.storage, "get_modified_time", return_value=later):
            project.rebuild_data_artifacts()
        project.refresh_from_db()
        self.assertNotIn("firewall_findings", project.data_artifacts)
        self.assertNotIn(FIREWALL_AUDITS_KEY, project.data_artifacts)
        self.assertTrue(project.firewall_artifacts_stale)

    def test_missing_evidence_keeps_what_was_read_and_blocks_a_refresh(self):
        project = self.rebuilt(ca_project("comprehensive"))
        data_file = project.data_files.get()
        data_file.file.storage.delete(data_file.file.name)
        # The report the results were read from can no longer be found, so
        # they cannot be shown to be current, whatever the scope says.
        self.assertTrue(project.firewall_artifacts_stale)
        apply_scope(project, {"form": answers_for("On-Premises", "comprehensive"), "adjustments": REMOVE_RULES})
        project.save()
        self.assertTrue(project.firewall_artifacts_stale)
        before = self.stored(project)
        with self.assertRaises(FirewallArtifactsError) as raised:
            project.refresh_stale_firewall_artifacts()
        self.assertIn("could not be read", str(raised.exception))
        # Not replaced, not emptied, and still not current.
        self.assertEqual(self.stored(project), before)
        self.assertEqual(len(complexity(Project.objects.get(pk=project.pk))), 1)
        self.assertTrue(Project.objects.get(pk=project.pk).firewall_artifacts_stale)
        self.assertEqual(project.data_files.count(), 1)

    def test_results_left_after_the_report_is_removed_are_cleared(self):
        project = self.rebuilt(ca_project("express"))
        project.data_files.all().delete()
        project = Project.objects.get(pk=project.pk)
        self.assertTrue(project.firewall_artifacts_stale)
        self.assertTrue(project.refresh_stale_firewall_artifacts())
        self.assertNotIn(FIREWALL_AUDITS_KEY, project.data_artifacts)
        self.assertFalse(project.data_artifacts.get("firewall_findings"))
        self.assertFalse(project.firewall_artifacts_stale)

    def test_a_scope_changed_by_someone_else_is_what_the_refresh_reads_under(self):
        project = self.rebuilt(ca_project("comprehensive"))
        stale_copy = Project.objects.get(pk=project.pk)
        apply_scope(project, {"form": answers_for("On-Premises", "express")})
        project.save()
        # ``stale_copy`` still holds the old scope and thinks nothing has changed...
        self.assertFalse(stale_copy.firewall_artifacts_stale)
        # ...while a copy that sees the change refreshes under the stored scope.
        current = Project.objects.get(pk=project.pk)
        current.ca_scope = stale_copy.ca_scope
        self.assertTrue(Project.objects.get(pk=project.pk).refresh_stale_firewall_artifacts())
        stored = Project.objects.get(pk=project.pk)
        self.assertEqual(stored.data_artifacts[FIREWALL_AUDITS_KEY], TWO_AUDITS)
        self.assertEqual(complexity(stored), [])

    def test_saving_the_project_keeps_the_scope_when_the_report_cannot_be_read(self):
        project = self.rebuilt(ca_project("comprehensive"))
        data_file = project.data_files.get()
        data_file.file.storage.delete(data_file.file.name)
        user = UserFactory(password=PASSWORD, role="manager")
        client = Client()
        self.assertTrue(client.login(username=user.username, password=PASSWORD))
        data = {
            "start_date": project.start_date, "end_date": project.end_date, "project_type": project.project_type.pk,
            "client": project.client.pk, "codename": project.codename, "note": "", "timezone": "America/Chicago",
            "scoping": json.dumps(project.scoping),
            "ca_scope": json.dumps({"form": answers_for("On-Premises", "express")}),
            "assign-TOTAL_FORMS": 0, "assign-INITIAL_FORMS": 0, "assign-MIN_NUM_FORMS": 0, "assign-MAX_NUM_FORMS": 1000,
        }
        response = client.post(reverse("rolodex:project_update", kwargs={"pk": project.pk}), data, follow=True)
        self.assertEqual(response.status_code, 200)
        saved = Project.objects.get(pk=project.pk)
        self.assertEqual(saved.ca_depth, "express")
        self.assertTrue(saved.firewall_artifacts_stale)
        self.assertEqual(len(complexity(saved)), 1)
        self.assertTrue([m for m in response.context["messages"] if "out of date" in str(m)])


class StaleEvidenceReleaseTests(TestCase):
    """No report or archive is produced from firewall results that could not be refreshed."""

    @classmethod
    def setUpTestData(cls):
        cls.org, cls.project, cls.report = GenerateMockProject()
        cls.manager = UserFactory(password=PASSWORD, role="manager")

    def setUp(self):
        self.client_mgr = Client()
        self.assertTrue(self.client_mgr.login(username=self.manager.username, password=PASSWORD))
        project = Project.objects.get(pk=self.project.pk)
        apply_scope(project, {"form": answers_for("On-Premises", "express")})
        project.save()
        self.project_now = project

    def generate(self):
        return self.client_mgr.get(reverse("reporting:generate_json", kwargs={"pk": self.report.pk}), follow=True)

    def assert_refused(self, response):
        detail = reverse("reporting:report_detail", kwargs={"pk": self.report.pk})
        self.assertEqual(response.redirect_chain[0][0], detail)
        self.assertTrue([m for m in response.context["messages"] if "out of date" in str(m)])

    def test_malformed_report(self):
        attach_firewall(self.project_now, b"<report><sections>")
        self.project_now.rebuild_data_artifacts()
        self.assert_refused(self.generate())
        report = type(self.report).objects.get(pk=self.report.pk)
        with self.assertRaises(FirewallArtifactsError):
            archive_report(report)
        self.assertFalse(type(report).objects.get(pk=report.pk).archived)
        response = self.client_mgr.post(reverse("reporting:archive", kwargs={"pk": self.report.pk}), follow=True)
        self.assertTrue([m for m in response.context["messages"] if "out of date" in str(m)])

    def test_missing_report_after_a_change_of_scope(self):
        data_file = attach_firewall(self.project_now)
        self.project_now.rebuild_data_artifacts()
        self.assertEqual(self.generate().status_code, 200)
        data_file.file.storage.delete(data_file.file.name)
        apply_scope(self.project_now, {"form": answers_for("On-Premises", "comprehensive")})
        self.project_now.save()
        self.assert_refused(self.generate())

    def test_a_report_with_nothing_to_find_is_generated(self):
        attach_firewall(self.project_now, b"<report><sections></sections></report>")
        self.project_now.rebuild_data_artifacts()
        response = self.generate()
        self.assertEqual(response.redirect_chain, [])
        self.assertEqual(json.loads(response.content)["project"]["data_artifacts"]["firewall_findings"], [])


# ---------------------------------------------------------------------------
# CW-07: the options saved match the answers saved
# ---------------------------------------------------------------------------


class SubmittedScopingTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.client_obj = ClientFactory()
        cls.ca = ca_type()
        cls.user = UserFactory(password=PASSWORD, role="manager")

    def form(self, answers, scoping, applied=None, instance=None):
        submitted = {"form": answers}
        if applied is not None:
            submitted["applied_scoping"] = applied
        data = {
            "start_date": date(2026, 12, 1), "end_date": date(2026, 12, 20), "project_type": self.ca.pk,
            "client": self.client_obj.pk, "codename": "CA-OPTIONS", "note": "", "timezone": "America/Chicago",
            "ca_scope": json.dumps(submitted), "scoping": json.dumps(scoping),
        }
        return ProjectForm(data=data, instance=instance, user=self.user)

    def resolved(self, preset, depth):
        return json.loads(json.dumps(scope_for(preset, depth)["resolved"]["scoping"]))

    def saved(self, form):
        self.assertTrue(form.is_valid(), form.errors)
        project = form.save()
        project.refresh_from_db()
        return project

    def test_options_from_an_older_preview_follow_the_final_answers(self):
        # The boxes were ticked for Express; the answers submitted are Comprehensive.
        express = self.resolved("On-Premises", "express")
        project = self.saved(self.form(answers_for("On-Premises", "comprehensive"), express, applied=express))
        self.assertEqual(project.scoping, self.resolved("On-Premises", "comprehensive"))
        self.assertTrue(project.scoping["firewall"]["rules"])
        self.assertEqual(ca_scope.scoping_differences(project.ca_scope, project.scoping), [])

    def test_no_preview_ever_came_back(self):
        blank = {category: {} for category in self.resolved("Hybrid", "express")}
        project = self.saved(self.form(answers_for("Hybrid", "express"), blank))
        self.assertEqual(project.scoping, self.resolved("Hybrid", "express"))

    def test_a_box_the_analyst_changed_is_kept_either_way(self):
        express = self.resolved("On-Premises", "express")
        posted = json.loads(json.dumps(express))
        posted["wireless"]["segmentation"] = True      # ticked by hand
        posted["external"]["dns"] = False              # unticked by hand
        project = self.saved(self.form(answers_for("On-Premises", "comprehensive"), posted, applied=express))
        full = self.resolved("On-Premises", "comprehensive")
        self.assertTrue(project.scoping["wireless"]["segmentation"])
        self.assertFalse(project.scoping["external"]["dns"])
        # Everything else follows the answers that were saved.
        self.assertEqual(project.scoping["firewall"], full["firewall"])
        differences = {(row["category"], row["option"]) for row in
                       ca_scope.scoping_differences(project.ca_scope, project.scoping)}
        self.assertEqual(differences, {("external", "dns")} if full["wireless"]["segmentation"]
                         else {("external", "dns"), ("wireless", "segmentation")})

    def test_an_existing_project_keeps_its_overrides_when_the_scope_changes(self):
        project = ca_project("express")
        project.scoping["wireless"]["segmentation"] = True
        project.save()
        # Nothing was applied by the panel this time: the stored scope is the base.
        form = self.form(answers_for("On-Premises", "comprehensive"), project.scoping, instance=project)
        saved = self.saved(form)
        self.assertEqual(saved.ca_depth, "comprehensive")
        self.assertTrue(saved.scoping["wireless"]["segmentation"])
        self.assertTrue(saved.scoping["firewall"]["rules"])

    def test_an_unchanged_scope_changes_no_option(self):
        project = ca_project("express")
        project.scoping["wireless"]["segmentation"] = True
        project.scoping["external"]["dns"] = False
        project.save()
        before = json.loads(json.dumps(project.scoping))
        saved = self.saved(self.form(answers_for("On-Premises", "express"), project.scoping, instance=project))
        self.assertEqual(saved.scoping, before)

    def test_a_malformed_base_is_ignored(self):
        for applied in ("x", [1], {"wireless": "yes"}, {"nonsense": {"option": True}}):
            with self.subTest(applied=applied):
                form = self.form(answers_for("Hybrid", "express"), self.resolved("Hybrid", "express"), applied=applied)
                self.assertTrue(form.is_valid(), form.errors)
                self.assertNotIn("applied_scoping", json.dumps(form.cleaned_data["ca_scope"]))

    def test_a_tier_project_is_untouched(self):
        gold = tier("Gold")
        scoping = self.resolved("Hybrid", "express")
        form = ProjectForm(
            data={
                "start_date": date(2026, 12, 1), "end_date": date(2026, 12, 20), "project_type": gold.pk,
                "client": self.client_obj.pk, "codename": "TIER", "note": "", "timezone": "America/Chicago",
                "scoping": json.dumps(scoping),
            },
            user=self.user,
        )
        self.assertTrue(form.is_valid(), form.errors)
        with mock.patch.object(ca_scope, "merge_submitted_scoping") as merge:
            form.full_clean()
        merge.assert_not_called()
