"""Tests for the pieces the CA collection additions share (spec section 2).

A value from a file wins over what was typed, without the typing being lost,
and an upload can be kept from the client's supplemental workbook. Every
value here is made up.
"""

# Standard Libraries
from dataclasses import replace

# Django Imports
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import SimpleTestCase, TestCase

# Ghostwriter Libraries
from ghostwriter.reporting.supplemental_export import SupplementalDocumentBuilder
from ghostwriter.rolodex import option_uploads
from ghostwriter.rolodex.models import Project
from ghostwriter.rolodex.scoring import internal_scan
from ghostwriter.rolodex.scoring.common import prefer_file
from ghostwriter.rolodex.tests.test_scoring_registry import ca_project, registered


class PreferFileTests(SimpleTestCase):
    KEYS = ("tested", "confirmed")

    def test_without_a_file_the_typed_values_stand_and_are_copied(self):
        values = prefer_file({"tested": 4, "confirmed": None}, self.KEYS, None, "source")
        self.assertEqual(
            values,
            {"tested": 4, "tested_typed": 4, "confirmed": None, "confirmed_typed": None, "source": "typed"},
        )

    def test_a_file_wins_and_the_typed_values_are_kept_as_they_were(self):
        area = {"tested": 4, "confirmed": 1}
        area.update(prefer_file(area, self.KEYS, {"tested": 9, "confirmed": 3}, "source"))
        self.assertEqual((area["tested"], area["confirmed"], area["source"]), (9, 3, "file"))
        self.assertEqual((area["tested_typed"], area["confirmed_typed"]), (4, 1))
        # Typing over the file's value changes nothing while the file is there.
        area["tested"] = 50
        area.update(prefer_file(area, self.KEYS, {"tested": 9, "confirmed": 3}, "source"))
        self.assertEqual((area["tested"], area["tested_typed"]), (9, 4))

    def test_when_the_file_goes_the_typed_values_come_back(self):
        area = {"tested": 4, "confirmed": 1}
        area.update(prefer_file(area, self.KEYS, {"tested": 9, "confirmed": 3}, "source"))
        area.update(prefer_file(area, self.KEYS, None, "source"))
        self.assertEqual((area["tested"], area["confirmed"], area["source"]), (4, 1, "typed"))
        # And typing is kept again from then on.
        area["tested"] = 6
        area.update(prefer_file(area, self.KEYS, None, "source"))
        self.assertEqual((area["tested"], area["tested_typed"]), (6, 6))

    def test_the_word_for_the_source_can_be_named(self):
        area = {"total": 2}
        area.update(prefer_file(area, ("total",), {"total": 5}, "total_source", file_word="facilities"))
        self.assertEqual(area["total_source"], "facilities")
        area.update(prefer_file(area, ("total",), {"total": 6}, "total_source", file_word="facilities"))
        self.assertEqual((area["total"], area["total_typed"]), (6, 2))

    def test_a_list_value_is_copied_not_shared(self):
        rows = [{"host": "a"}]
        values = prefer_file({"rows": rows}, ("rows",), None, "source")
        values["rows_typed"].append({"host": "b"})
        self.assertEqual(rows, [{"host": "a"}])
        self.assertEqual(values["rows"], [{"host": "a"}])


class ClientExportTests(TestCase):
    """An upload whose ``client_export`` is ``False`` stays out of the option's supplemental workbook."""

    SELECTION = (
        "Order,IP,Hostname,HostClass,Subnet,Bucket,Basis,RiskReasons\n"
        "1,10.20.0.1,dc1.example.test,Server,10.20.0.0/24,Required,DC: AD inventory,\n"
    )

    def store(self, project, spec, text, scope="HQ"):
        upload = SimpleUploadedFile("x.csv", text.encode(), content_type="text/csv")
        parsed = option_uploads.read_upload(upload, spec)
        artifacts = dict(project.data_artifacts or {})
        option_uploads.store_upload(artifacts, internal_scan.OPTION_ID, spec, parsed, file_name="x.csv", scope=scope)
        Project.objects.filter(pk=project.pk).update(data_artifacts=artifacts)
        return Project.objects.get(pk=project.pk)

    def names(self, project):
        return [name for name, _content in SupplementalDocumentBuilder(project).build()]

    def test_the_option_workbook_leaves_out_a_file_kept_from_the_client(self):
        definition = next(
            definition for definition in internal_scan.DEFINITIONS if definition.option_id == "internal.nexpose"
        )
        kept = replace(internal_scan.SAMPLE_SELECTION, client_export=False)
        with registered(replace(definition, uploads=(kept,))):
            project = self.store(ca_project(), kept, self.SELECTION)
            label = f"{definition.export_label}.xlsx"
            self.assertFalse([name for name in self.names(project) if name.endswith(label)])
        with registered(definition):
            project = self.store(ca_project(), internal_scan.SAMPLE_SELECTION, self.SELECTION)
            self.assertTrue([name for name in self.names(project) if name.endswith(label)])
