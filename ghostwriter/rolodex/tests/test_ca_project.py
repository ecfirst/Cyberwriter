"""Tests for a project scoped by Profile, Depth and Size: model, form, views, parsers."""

# Standard Libraries
import io
import json
from datetime import date, timedelta

# Django Imports
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, TestCase
from django.urls import reverse

# Ghostwriter Libraries
from ghostwriter.factories import (
    ClientFactory,
    ProjectFactory,
    ProjectTypeFactory,
    UserFactory,
)
from ghostwriter.rolodex import ca_scope, data_parsers
from ghostwriter.rolodex.ca_report_context import (
    CA_CONTEXT_KEYS,
    build_ca_report_context,
    empty_ca_report_context,
)
from ghostwriter.rolodex.forms_project import ProjectForm
from ghostwriter.rolodex.models import ProjectType, default_project_scoping
from ghostwriter.rolodex.workbook import scoping_option_selected
from ghostwriter.rolodex.tests.ca_helpers import apply_scope

PASSWORD = "SuperNaturalReporting!"


def scope_for(preset="Hybrid", depth="express", users=600, adjustments=None, **changes):
    answers = dict(ca_scope.CA_PRESETS[preset])
    answers.update({"depth": depth, "users": users})
    answers.update(changes)
    return ca_scope.build_scope(answers, adjustments)


def ca_type():
    return ProjectType.objects.get_or_create(project_type=ca_scope.CA_PROJECT_TYPE_NAME)[0]


class ProjectCaPropertyTests(TestCase):
    def test_legacy_project_reports_nothing(self):
        project = ProjectFactory()
        self.assertIsNone(project.ca_scope)
        self.assertFalse(project.is_ca_model)
        self.assertIsNone(project.ca_depth)
        self.assertFalse(project.ca_is_express)
        self.assertIsNone(project.ca_band)
        self.assertIsNone(project.ca_users)
        self.assertIsNone(project.ca_profile_label)
        self.assertIsNone(project.ca_engagement_name)
        self.assertIsNone(project.ca_engagement_name_article)
        # Every item is "in scope" on a legacy project, so nothing is hidden.
        self.assertTrue(project.ca_item_in_scope("fw-rules"))
        self.assertIn("cloud_management", project.get_scoping_configuration()["cloud"]["options"])

    def test_apply_scope_sets_the_record_and_the_options(self):
        project = ProjectFactory()
        apply_scope(project, scope_for("Hybrid", "express"))
        project.save()
        project.refresh_from_db()
        self.assertTrue(project.is_ca_model)
        self.assertEqual(project.ca_depth, "express")
        self.assertTrue(project.ca_is_express)
        self.assertEqual(project.ca_band, "M")
        self.assertEqual(project.ca_users, 600)
        self.assertEqual(project.ca_profile_label, "Hybrid")
        self.assertEqual(project.ca_engagement_name, "Express Cybersecurity Assessment")
        self.assertEqual(project.ca_engagement_name_article, "an Express Cybersecurity Assessment")
        self.assertFalse(project.ca_item_in_scope("fw-rules"))
        self.assertTrue(project.ca_item_in_scope("fw-config"))
        self.assertEqual(project.scoping, project.ca_scope["resolved"]["scoping"])
        self.assertTrue(project.scoping["cloud"]["m365"])
        self.assertFalse(project.scoping["wireless"]["segmentation"])
        self.assertIn("m365", project.get_scoping_configuration()["cloud"]["options"])

    def test_comprehensive(self):
        project = ProjectFactory()
        apply_scope(project, scope_for("On-Premises", "comprehensive", users=3000))
        self.assertFalse(project.ca_is_express)
        self.assertEqual(project.ca_band, "L")
        self.assertEqual(project.ca_engagement_name_article, "a Comprehensive Cybersecurity Assessment")
        self.assertTrue(project.ca_item_in_scope("fw-rules"))
        self.assertTrue(project.scoping["firewall"]["rules"])

    def test_clearing_the_scope(self):
        project = ProjectFactory()
        apply_scope(project, scope_for())
        apply_scope(project, None)
        self.assertIsNone(project.ca_scope)
        self.assertFalse(project.is_ca_model)


class ScopingAliasTests(TestCase):
    def test_platform_options_stand_in_for_the_legacy_cloud_sections(self):
        scoping = scope_for("Hybrid")["resolved"]["scoping"]
        self.assertTrue(scoping_option_selected(scoping, "cloud", "cloud_management"))
        self.assertTrue(scoping_option_selected(scoping, "cloud", "iam_management"))

    def test_internal_system_configuration_stands_in_for_the_cloud_one(self):
        scoping = scope_for("On-Premises", "comprehensive")["resolved"]["scoping"]
        self.assertTrue(scoping["internal"]["system_configuration"])
        self.assertTrue(scoping_option_selected(scoping, "cloud", "system_configuration"))
        express = scope_for("On-Premises", "express")["resolved"]["scoping"]
        self.assertFalse(scoping_option_selected(express, "cloud", "system_configuration"))

    def test_legacy_scoping_reads_as_before(self):
        scoping = default_project_scoping()
        self.assertFalse(scoping_option_selected(scoping, "cloud", "cloud_management"))
        scoping["cloud"].update({"selected": True, "cloud_management": True})
        self.assertTrue(scoping_option_selected(scoping, "cloud", "cloud_management"))
        self.assertFalse(scoping_option_selected(scoping, "cloud", "iam_management"))
        scoping["cloud"]["selected"] = False
        self.assertFalse(scoping_option_selected(scoping, "cloud", "cloud_management"))


class ProjectFormCaTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.client_obj = ClientFactory()
        cls.ca_type = ca_type()
        cls.legacy_type = ProjectTypeFactory(project_type="Gold")
        cls.retired_type = ProjectTypeFactory(project_type="Silver", is_active=False)

    def form(self, project_type, instance=None, **extra):
        data = {
            "start_date": date(2026, 12, 1),
            "end_date": date(2026, 12, 20),
            "project_type": project_type.pk,
            "client": self.client_obj.pk,
            "codename": "CA-TEST",
            "note": "",
            "timezone": "America/Chicago",
        }
        data.update(extra)
        return ProjectForm(data=data, instance=instance)

    def test_inactive_types_are_not_offered(self):
        offered = set(ProjectForm().fields["project_type"].queryset)
        self.assertIn(self.ca_type, offered)
        self.assertIn(self.legacy_type, offered)
        self.assertNotIn(self.retired_type, offered)

    def test_a_projects_own_inactive_type_is_still_offered(self):
        project = ProjectFactory(project_type=self.retired_type)
        offered = set(ProjectForm(instance=project).fields["project_type"].queryset)
        self.assertIn(self.retired_type, offered)

    def test_new_type_requires_a_scope(self):
        form = self.form(self.ca_type)
        self.assertFalse(form.is_valid())
        self.assertIn("ca_scope", form.errors)

    def test_scope_is_resolved_again_on_the_server(self):
        scope = json.loads(json.dumps(scope_for("Hybrid")))
        honest = json.loads(json.dumps(scope["resolved"]))
        scope["resolved"] = {"band": "XL", "items": [], "scoping": {}}
        form = self.form(self.ca_type, ca_scope=json.dumps(scope))
        self.assertTrue(form.is_valid(), form.errors)
        self.assertEqual(json.loads(json.dumps(form.cleaned_data["ca_scope"]["resolved"])), honest)

    def test_bad_scope_json_is_rejected(self):
        form = self.form(self.ca_type, ca_scope="{not json")
        self.assertFalse(form.is_valid())
        self.assertIn("ca_scope", form.errors)

    def test_legacy_type_never_keeps_a_scope(self):
        form = self.form(self.legacy_type, ca_scope=json.dumps(scope_for("Hybrid")))
        self.assertTrue(form.is_valid(), form.errors)
        self.assertIsNone(form.cleaned_data["ca_scope"])

    def test_legacy_form_without_scope_is_valid(self):
        form = self.form(self.legacy_type)
        self.assertTrue(form.is_valid(), form.errors)
        self.assertIsNone(form.cleaned_data.get("ca_scope"))

    def test_differences_are_given_to_the_template(self):
        project = ProjectFactory()
        apply_scope(project, scope_for("On-Premises"))
        project.scoping["wireless"]["segmentation"] = True
        project.save()
        form = ProjectForm(instance=project)
        self.assertEqual(
            [(row["category"], row["option"]) for row in form.ca_scope_differences],
            [("wireless", "segmentation")],
        )


class CaScopeViewTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = UserFactory(password=PASSWORD)
        cls.preview_uri = reverse("rolodex:ajax_ca_scope_preview")
        cls.import_uri = reverse("rolodex:ajax_ca_scope_import")

    def setUp(self):
        self.client = Client()
        self.client_auth = Client()
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))

    def answers(self, preset="Hybrid", depth="express"):
        answers = dict(ca_scope.CA_PRESETS[preset])
        answers.update({"depth": depth, "users": 600})
        return answers

    def test_views_require_login_and_post(self):
        for uri in (self.preview_uri, self.import_uri):
            self.assertEqual(self.client.post(uri).status_code, 302)
            self.assertEqual(self.client_auth.get(uri).status_code, 405)

    def test_preview_resolves_answers(self):
        response = self.client_auth.post(
            self.preview_uri, json.dumps({"answers": self.answers()}), content_type="application/json"
        )
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["result"], "success")
        self.assertEqual(data["scope"]["resolved"]["band"], "M")
        self.assertEqual(data["scope"]["resolved"]["profile_label"], "Hybrid")
        self.assertIn("open", data["gates"])
        self.assertNotIn("hours", json.dumps(data))

    def test_preview_rejects_bad_requests(self):
        for body in ("{not json", json.dumps([1, 2]), json.dumps({"answers": "x"})):
            response = self.client_auth.post(self.preview_uri, body, content_type="application/json")
            self.assertEqual(response.status_code, 400, body)
        big = json.dumps({"answers": {}, "pad": "x" * 70000})
        self.assertEqual(
            self.client_auth.post(self.preview_uri, big, content_type="application/json").status_code, 413
        )

    def scoping_file(self, **changes):
        n = ca_scope.normalize(self.answers(depth="comprehensive"))
        data = {"schema": "ecfirst.ca.scoping", "schema_version": 1, "contact": {"organization": "Acme Health"}}
        data.update(ca_scope.record_from_answers(n))
        data.update(changes)
        return SimpleUploadedFile("scoping.json", json.dumps(data).encode(), content_type="application/json")

    def test_import_accepts_a_scoping_file(self):
        response = self.client_auth.post(self.import_uri, {"file": self.scoping_file()})
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["kind"], "scoping_file")
        self.assertEqual(data["organization"], "Acme Health")
        self.assertEqual(data["scope"]["depth"], "comprehensive")
        self.assertEqual(data["scope"]["resolved"]["band"], "M")
        self.assertEqual(data["scope"]["resolved"]["profile_label"], "Hybrid")

    def test_import_rejects_a_bad_schema_and_a_newer_version(self):
        response = self.client_auth.post(self.import_uri, {"file": self.scoping_file(schema="other")})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["result"], "error")
        response = self.client_auth.post(self.import_uri, {"file": self.scoping_file(schema_version=2)})
        self.assertEqual(response.status_code, 400)

    def test_import_rejects_what_is_not_json_and_no_file(self):
        bad = SimpleUploadedFile("scoping.json", b"<html>", content_type="application/json")
        self.assertEqual(self.client_auth.post(self.import_uri, {"file": bad}).status_code, 400)
        self.assertEqual(self.client_auth.post(self.import_uri, {}).status_code, 400)

    def test_import_accepts_an_engagement_package(self):
        scope = scope_for("Hybrid", "comprehensive")
        package = {
            "scope": {key: value for key, value in scope.items() if key != "resolved"},
            "answers": {"WLS-01": "Headquarters"},
        }
        upload = SimpleUploadedFile("package.json", json.dumps(package).encode(), content_type="application/json")
        response = self.client_auth.post(self.import_uri, {"file": upload})
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["kind"], "engagement_package")
        # The client's answers are not echoed back or kept.
        self.assertNotIn("package_answers", data["scope"])
        self.assertNotIn("Headquarters", response.content.decode())


class ProjectDetailCaTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = UserFactory(password=PASSWORD, role="manager")

    def setUp(self):
        self.client_auth = Client()
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))

    def test_express_project_page(self):
        project = ProjectFactory()
        apply_scope(project, scope_for("On-Premises"))
        project.scoping["wireless"]["segmentation"] = True
        project.save()
        response = self.client_auth.get(reverse("rolodex:project_detail", kwargs={"pk": project.pk}))
        self.assertEqual(response.status_code, 200)
        scope = response.context["ca_scope_json"]
        self.assertEqual(scope["depth"], "express")
        self.assertTrue(scope["is_express"])
        self.assertNotIn("fw-rules", scope["item_ids"])
        self.assertEqual(
            [(row["category"], row["option"]) for row in response.context["ca_scope_differences"]],
            [("wireless", "segmentation")],
        )
        self.assertContains(response, "Express Cybersecurity Assessment")

    def test_legacy_project_page_is_unchanged(self):
        project = ProjectFactory()
        response = self.client_auth.get(reverse("rolodex:project_detail", kwargs={"pk": project.pk}))
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.context["ca_scope_json"])
        self.assertEqual(list(response.context["ca_scope_differences"]), [])
        self.assertNotContains(response, "Cybersecurity Assessment</")


class CaReportContextTests(TestCase):
    def test_legacy_project_has_every_key_empty(self):
        context = build_ca_report_context(ProjectFactory())
        self.assertEqual(sorted(context), sorted(CA_CONTEXT_KEYS))
        self.assertEqual(context, empty_ca_report_context())
        self.assertFalse(context["ca_is_express"])
        self.assertEqual(context["express_findings"], {"top": [], "by_area": {}, "unclassified": 0, "identifiers_omitted": 0})

    def test_express(self):
        project = ProjectFactory()
        apply_scope(project, scope_for("Hybrid", "express", q9=True, providers={"azure": True, "gcp": True}))
        project.save()
        context = build_ca_report_context(project)
        self.assertEqual(sorted(context), sorted(CA_CONTEXT_KEYS))
        self.assertEqual(context["ca_depth"], "express")
        self.assertEqual(context["ca_band"], "M")
        self.assertEqual(context["ca_users"], 600)
        self.assertTrue(context["ca_is_express"])
        self.assertEqual(context["ca_engagement_name"], "Express Cybersecurity Assessment")
        self.assertEqual(context["ca_engagement_name_article"], "an Express Cybersecurity Assessment")
        self.assertEqual(context["ca_express_statement"], ca_scope.EXPRESS_STATEMENT)
        self.assertEqual(context["not_performed"], project.ca_scope["resolved"]["not_performed"])
        self.assertTrue(context["not_performed"])
        self.assertEqual(context["backup_evidence"], "self_reported")
        self.assertEqual(context["internal_coverage"]["selection"], "sample")
        self.assertIsNone(context["internal_coverage"]["hosts_scanned"])
        self.assertEqual(context["cis_levels"], [{"platform": "m365", "benchmark": "Microsoft 365", "level": "Level 1"}])
        self.assertEqual(sorted(context["express_findings"]), ["by_area", "identifiers_omitted", "top", "unclassified"])
        self.assertIn("external", context["express_findings"]["by_area"])

    def test_comprehensive(self):
        project = ProjectFactory()
        scope = scope_for(
            "Hybrid",
            "comprehensive",
            adjustments={"int-iot": {"state": "removed", "reason": "Clinical network freeze"}},
            q9=True,
            providers={"azure": True},
            l2={"m365": True},
        )
        apply_scope(project, scope)
        project.save()
        context = build_ca_report_context(project)
        self.assertFalse(context["ca_is_express"])
        self.assertEqual(context["ca_express_statement"], "")
        self.assertEqual(context["not_performed"], [])
        self.assertEqual(context["backup_evidence"], "reviewed")
        self.assertEqual(context["internal_coverage"]["selection"], "full")
        self.assertEqual(context["express_findings"], {"top": [], "by_area": {}, "unclassified": 0, "identifiers_omitted": 0})
        self.assertEqual(len(context["excluded_by_agreement"]), 1)
        self.assertEqual(sorted(context["excluded_by_agreement"][0]), ["item", "reason"])
        self.assertEqual(context["excluded_by_agreement"][0]["reason"], "Clinical network freeze")
        levels = {row["platform"]: row["level"] for row in context["cis_levels"]}
        self.assertEqual(levels["m365"], "Levels 1 and 2")
        self.assertEqual(levels["azure"], "Level 1")

    def test_prior_was_tier(self):
        client = ClientFactory()
        start = date(2026, 6, 1)
        project = ProjectFactory(client=client, start_date=start, end_date=start)
        apply_scope(project, scope_for())
        project.save()
        # No earlier assessment.
        self.assertFalse(build_ca_report_context(project)["ca_prior_was_tier"])
        # An earlier project that is not an assessment does not count.
        earlier = start - timedelta(days=400)
        ProjectFactory(client=client, project_type=ProjectTypeFactory(project_type="Red Team"),
                       start_date=earlier, end_date=earlier)
        self.assertFalse(build_ca_report_context(project)["ca_prior_was_tier"])
        # An earlier tier assessment does.
        ProjectFactory(client=client, project_type=ProjectTypeFactory(project_type="Platinum"),
                       start_date=earlier, end_date=earlier)
        self.assertTrue(build_ca_report_context(project)["ca_prior_was_tier"])
        # A more recent assessment on the new model takes over.
        recent = start - timedelta(days=30)
        newer = ProjectFactory(client=client, start_date=recent, end_date=recent)
        apply_scope(newer, scope_for())
        newer.save()
        self.assertFalse(build_ca_report_context(project)["ca_prior_was_tier"])
        # A later project is not "earlier".
        later = start + timedelta(days=30)
        ProjectFactory(client=client, project_type=ProjectTypeFactory(project_type="Gold"),
                       start_date=later, end_date=later)
        self.assertFalse(build_ca_report_context(project)["ca_prior_was_tier"])


NIPPER_XML = b"""
<root>
  <section ref="COMPLEXITY">
    <section index="4.4" title="Filter Rules Were Configured With No Comments" ref="COMPLEX.RULES.NOCOMMENTS">
      <section index="4.4.1" title="Overview" ref="COMPLEX.RULES.NOCOMMENTS.OVERVIEW">
        <text>Overview text.</text>
      </section>
      <section index="4.4.2" title="DEVICE-NAME Palo Alto Virtual System" ref="COMPLEX.RULES.NOCOMMENTS.10">
        <text>Device-specific text.</text>
        <table>
          <headings>
            <heading>Rule</heading><heading>Action</heading><heading>Source</heading>
            <heading>Destination</heading><heading>Service</heading>
          </headings>
          <tablebody>
            <tablerow>
              <tablecell><item>Test-Rule</item></tablecell>
              <tablecell><item>Allow</item></tablecell>
              <tablecell><item>[Zone] One</item></tablecell>
              <tablecell><item>[Zone] Three</item></tablecell>
              <tablecell><item>Any</item></tablecell>
            </tablerow>
          </tablebody>
        </table>
      </section>
    </section>
  </section>
</root>
"""


class NipperDepthTests(TestCase):
    """Depth, not the project type name, decides which Nipper audits are read."""

    def complexity_rows(self, project_type=None, depth=None):
        findings = data_parsers.parse_nipper_firewall_report(
            io.BytesIO(NIPPER_XML), project_type=project_type, depth=depth
        )
        return [finding for finding in findings if finding.get("Type") == "Complexity"]

    def test_tier_for_depth(self):
        tier = data_parsers._nipper_tier_for_depth  # pylint: disable=protected-access
        self.assertEqual(tier("express"), 2)
        self.assertEqual(tier(" Comprehensive "), 3)
        self.assertIsNone(tier(None))
        self.assertIsNone(tier(""))
        self.assertIsNone(tier("platinum"))

    def test_express_ignores_complexity_whatever_the_type(self):
        self.assertEqual(self.complexity_rows(project_type="titanium", depth="express"), [])
        self.assertEqual(self.complexity_rows(project_type=None, depth="express"), [])

    def test_comprehensive_reads_complexity_whatever_the_type(self):
        self.assertEqual(len(self.complexity_rows(project_type="silver", depth="comprehensive")), 1)

    def test_legacy_tiers_are_unchanged(self):
        self.assertEqual(len(self.complexity_rows(project_type="titanium")), 1)
        self.assertEqual(len(self.complexity_rows(project_type="platinum")), 1)
        self.assertEqual(self.complexity_rows(project_type="gold"), [])
        self.assertEqual(self.complexity_rows(project_type="silver"), [])

    def test_project_depth_reaches_the_parser(self):
        # Local import: the model lives beside the project.
        from ghostwriter.rolodex.models import ProjectDataFile

        for depth, expected in (("express", 0), ("comprehensive", 1)):
            with self.subTest(depth=depth):
                # A tier name that would say the opposite of the depth.
                type_name = "Titanium" if depth == "express" else "Silver"
                project = ProjectFactory(project_type=ProjectTypeFactory(project_type=f"{type_name} {depth}"))
                apply_scope(project, scope_for("On-Premises", depth))
                project.save()
                ProjectDataFile.objects.create(
                    project=project,
                    file=SimpleUploadedFile("firewall_xml.xml", NIPPER_XML, content_type="application/xml"),
                    requirement_label="firewall_xml.xml",
                )
                project.rebuild_data_artifacts()
                project.refresh_from_db()
                findings = project.data_artifacts.get("firewall_findings") or []
                self.assertEqual(len([f for f in findings if f.get("Type") == "Complexity"]), expected)
