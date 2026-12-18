"""Tests for the backup questionnaire: cleaning, outcomes, context rows and the card."""

# Standard Libraries
import copy
import hashlib

# Django Imports
from django.test import SimpleTestCase

# Ghostwriter Libraries
from ghostwriter.rolodex import backup_questionnaire as bkq
from ghostwriter.rolodex import option_cards
from ghostwriter.rolodex.scoring.types import OptionDefinition

MEETS = bkq.MEETS
FAILS = bkq.DOES_NOT_MEET
UNSURE = bkq.NOT_SURE
NA = bkq.NOT_APPLICABLE

# The spec's file at the revision that was copied in. When the spec's file
# changes, copy it again and update these three together.
SPEC_VERSION = "2026-12-10.3"
SPEC_SHA256 = "10b0797b7158a8310abfb0946ab56c7650b68fa1bfafa53bf2a3c7cce0b0e3cf"
SPEC_FIELD_COUNT = 55


def meets_all():
    """A complete set of answers in which every control is met."""

    return {
        "BKQ-01": {"product": "veeam", "version": "12.1", "operated_by": "staff"},
        "BKQ-02": {"covered": {"computers": "yes", "m365": "yes", "cloud": "none", "databases": "yes"}},
        "BKQ-03": {"supported": "yes", "updated": "within_12m"},
        "BKQ-04": {"has": "yes", "how": ["immutable"], "period": "30_89d"},
        "BKQ-05": {"has": "yes", "where": ["vendor_cloud"], "deletable": "no"},
        "BKQ-06": {"encrypted": {"stored": "yes", "transit": "yes"}, "keys": ["vault"]},
        "BKQ-07": {"has": "yes", "where": "offsite"},
        "BKQ-08": {"mfa": "yes", "accounts": "separate"},
        "BKQ-09": {"has": "no"},
        "BKQ-10": {"joined": {"servers": "no", "storage": "no"}},
        "BKQ-11": {"has": "yes", "how": ["report"]},
        "BKQ-12": {"when": "within_3m", "what": ["server"], "duration": "1_4h"},
        "BKQ-13": {"has": "yes", "met": "yes"},
        "BKQ-14": {"ad": {"backed_up": "yes", "procedure": "yes"}},
        "BKQ-15": {"has": "yes", "where": ["paper"]},
        "BKQ-16": {"failure": ["person"], "deletion": "yes"},
    }


def answers_with(**changes):
    """``meets_all`` with whole answers replaced: ``answers_with(BKQ_04={...})``."""

    answers = meets_all()
    for name, answer in changes.items():
        question_id = name.replace("_", "-")
        if answer is None:
            del answers[question_id]
        else:
            answers[question_id] = answer
    return answers


def standin_definition():
    """An option whose card is the questionnaire, for checking what the card code accepts."""

    return OptionDefinition(
        area="internal",
        option="standin_backup",
        workbook_key="standin_backup",
        label="Stand-in",
        card={"sections": bkq.card_sections()},
    )


def outcome(control, **changes):
    return bkq.outcomes_from_answers(answers_with(**changes), True, True).get(control)


# (control, answers that replace the met ones, outcome). Section 3.1, row by row.
OUTCOME_TABLE = [
    # BK-01 Supported release
    ("bk_01", {"BKQ_03": {"supported": "no", "updated": "within_12m"}}, FAILS),
    ("bk_01", {"BKQ_03": {"supported": "yes", "updated": "over_12m"}}, FAILS),
    ("bk_01", {"BKQ_03": {"supported": "not_sure", "updated": "within_12m"}}, UNSURE),
    ("bk_01", {"BKQ_03": {"supported": "yes", "updated": "not_sure"}}, UNSURE),
    ("bk_01", {"BKQ_01": {"product": "provider_unknown", "operated_by": "provider"}}, UNSURE),
    ("bk_01", {"BKQ_03": {"supported": "yes", "updated": "within_12m"}}, MEETS),
    ("bk_01", {"BKQ_03": {"supported": "yes", "updated": "vendor_managed"}}, MEETS),
    ("bk_01", {"BKQ_01": {"product": "other", "product_other": "Homegrown"}}, MEETS),
    # BK-02 Immutable or offline copy
    ("bk_02", {"BKQ_04": {"has": "no"}}, FAILS),
    ("bk_02", {"BKQ_04": {"has": "not_sure"}}, UNSURE),
    ("bk_02", {"BKQ_04": {"has": "yes", "how": ["offline"], "period": "not_sure"}}, UNSURE),
    ("bk_02", {"BKQ_04": {"has": "yes", "how": ["offline"], "period": "90d_plus"}}, MEETS),
    ("bk_02", {"BKQ_04": {"has": "yes", "how": ["offline"], "period": "under_7d"}}, MEETS),
    # BK-03 Off-site copy
    ("bk_03", {"BKQ_05": {"has": "no"}}, FAILS),
    ("bk_03", {"BKQ_05": {"has": "yes", "where": ["own_cloud"], "deletable": "yes"}}, FAILS),
    ("bk_03", {"BKQ_05": {"has": "not_sure"}}, UNSURE),
    ("bk_03", {"BKQ_05": {"has": "yes", "where": ["own_cloud"], "deletable": "not_sure"}}, UNSURE),
    ("bk_03", {"BKQ_05": {"has": "yes", "where": ["media"], "deletable": "no"}}, MEETS),
    # BK-04 Encryption
    ("bk_04", {"BKQ_06": {"encrypted": {"stored": "no", "transit": "no"}}}, FAILS),
    ("bk_04", {"BKQ_06": {"encrypted": {"stored": "yes", "transit": "no"}, "keys": ["vault"]}}, FAILS),
    ("bk_04", {"BKQ_06": {"encrypted": {"stored": "yes", "transit": "yes"}, "keys": ["backup_server"]}}, FAILS),
    ("bk_04", {"BKQ_06": {"encrypted": {"stored": "yes", "transit": "not_sure"}, "keys": ["vault"]}}, UNSURE),
    ("bk_04", {"BKQ_06": {"encrypted": {"stored": "yes", "transit": "yes"}, "keys": ["not_sure"]}}, UNSURE),
    ("bk_04", {"BKQ_06": {"encrypted": {"stored": "yes", "transit": "yes"}, "keys": ["kms"]}}, MEETS),
    (
        "bk_04",
        {"BKQ_06": {"encrypted": {"stored": "yes", "transit": "yes"}, "keys": ["backup_server", "paper"]}},
        MEETS,
    ),
    # BK-05 Configuration backup
    ("bk_05", {"BKQ_07": {"has": "no"}}, FAILS),
    ("bk_05", {"BKQ_07": {"has": "yes", "where": "backup_server"}}, FAILS),
    ("bk_05", {"BKQ_07": {"has": "not_sure"}}, UNSURE),
    ("bk_05", {"BKQ_07": {"has": "yes", "where": "not_sure"}}, UNSURE),
    ("bk_05", {"BKQ_07": {"has": "yes", "where": "other_server"}}, MEETS),
    ("bk_05", {"BKQ_07": {"has": "yes", "where": "offsite"}}, MEETS),
    # BK-06 Console protection
    ("bk_06", {"BKQ_08": {"mfa": "no", "accounts": "separate"}}, FAILS),
    ("bk_06", {"BKQ_08": {"mfa": "not_sure", "accounts": "separate"}}, UNSURE),
    ("bk_06", {"BKQ_08": {"mfa": "yes", "accounts": "ad"}}, MEETS),
    # BK-07 Account privileges
    ("bk_07", {"BKQ_09": {"has": "yes", "accounts": "svc-backup"}}, FAILS),
    ("bk_07", {"BKQ_09": {"has": "not_sure"}}, UNSURE),
    ("bk_07", {"BKQ_09": {"has": "no"}}, MEETS),
    # BK-08 Outside the production domain
    ("bk_08", {"BKQ_10": {"joined": {"servers": "yes", "storage": "no"}}}, FAILS),
    ("bk_08", {"BKQ_10": {"joined": {"servers": "no", "storage": "yes"}}}, FAILS),
    ("bk_08", {"BKQ_10": {"joined": {"servers": "no", "storage": "not_sure"}}}, UNSURE),
    ("bk_08", {"BKQ_10": {"joined": {"servers": "no", "storage": "no"}}}, MEETS),
    # BK-09 Recent successful backups
    ("bk_09", {"BKQ_11": {"has": "no", "how": ["report"]}}, FAILS),
    ("bk_09", {"BKQ_11": {"has": "not_sure", "how": ["provider"]}}, UNSURE),
    ("bk_09", {"BKQ_11": {"has": "yes", "how": ["dont_check"]}}, UNSURE),
    ("bk_09", {"BKQ_11": {"has": "yes", "how": ["dashboard", "alert"]}}, MEETS),
    ("bk_09", {"BKQ_11": {"has": "yes", "how": ["other"], "how_other": "Weekly call"}}, MEETS),
    # BK-10 Restore testing
    ("bk_10", {"BKQ_12": {"when": "over_12m", "what": ["files"], "duration": "under_1h"}}, FAILS),
    ("bk_10", {"BKQ_12": {"when": "never"}}, FAILS),
    ("bk_10", {"BKQ_12": {"when": "not_sure"}}, UNSURE),
    ("bk_10", {"BKQ_12": {"when": "within_3m", "what": ["files"], "duration": "under_1h"}}, MEETS),
    ("bk_10", {"BKQ_12": {"when": "3_12m", "what": ["files"], "duration": "under_1h"}}, MEETS),
    # BK-11 Recovery objectives
    ("bk_11", {"BKQ_13": {"has": "no"}}, FAILS),
    ("bk_11", {"BKQ_13": {"has": "yes", "met": "no"}}, FAILS),
    ("bk_11", {"BKQ_13": {"has": "yes", "met": "not_tested"}}, FAILS),
    ("bk_11", {"BKQ_13": {"has": "not_sure"}}, UNSURE),
    ("bk_11", {"BKQ_13": {"has": "yes", "met": "not_sure"}}, UNSURE),
    ("bk_11", {"BKQ_13": {"has": "yes", "met": "yes"}}, MEETS),
    # BK-12 Active Directory recovery
    ("bk_12", {"BKQ_14": {"ad": {"backed_up": "no", "procedure": "yes"}}}, FAILS),
    ("bk_12", {"BKQ_14": {"ad": {"backed_up": "yes", "procedure": "no"}}}, FAILS),
    ("bk_12", {"BKQ_14": {"ad": {"backed_up": "yes", "procedure": "not_sure"}}}, UNSURE),
    ("bk_12", {"BKQ_14": {"ad": {"backed_up": "yes", "procedure": "yes"}}}, MEETS),
    # BK-13 Recovery credentials independent of Active Directory
    ("bk_13", {"BKQ_15": {"has": "no"}}, FAILS),
    ("bk_13", {"BKQ_15": {"has": "yes", "where": ["vault_ad"]}}, FAILS),
    ("bk_13", {"BKQ_15": {"has": "yes", "where": ["vault_ad", "network_file"]}}, FAILS),
    ("bk_13", {"BKQ_15": {"has": "not_sure"}}, UNSURE),
    ("bk_13", {"BKQ_15": {"has": "yes", "where": ["vault_independent"]}}, MEETS),
    ("bk_13", {"BKQ_15": {"has": "yes", "where": ["vault_ad", "provider"]}}, MEETS),
    # BK-14 Alerting
    ("bk_14", {"BKQ_16": {"failure": ["nobody"], "deletion": "no"}}, FAILS),
    ("bk_14", {"BKQ_16": {"failure": ["not_sure"], "deletion": "no"}}, UNSURE),
    ("bk_14", {"BKQ_16": {"failure": ["person"], "deletion": "no"}}, MEETS),
    ("bk_14", {"BKQ_16": {"failure": ["queue", "provider"], "deletion": "not_sure"}}, MEETS),
    # BK-16 Microsoft 365 backup, from the Microsoft 365 row of BKQ-02
    ("bk_16", {"BKQ_02": {"covered": {"m365": "no"}, "m365_how": "native_only"}}, FAILS),
    ("bk_16", {"BKQ_02": {"covered": {"m365": "no"}, "m365_how": "not_backed_up"}}, FAILS),
    ("bk_16", {"BKQ_02": {"covered": {"m365": "no"}, "m365_how": "not_sure"}}, UNSURE),
    ("bk_16", {"BKQ_02": {"covered": {"m365": "yes"}}}, MEETS),
    ("bk_16", {"BKQ_02": {"covered": {"m365": "no"}, "m365_how": "third_party", "m365_product": "afi"}}, MEETS),
    ("bk_16", {"BKQ_02": {"covered": {"m365": "no"}, "m365_how": "m365_backup"}}, MEETS),
]


class VendoredQuestionnaireTests(SimpleTestCase):
    """The copy under ``ca/`` is the spec's file."""

    def test_version_and_question_ids(self):
        self.assertEqual(bkq.QUESTIONNAIRE_VERSION, SPEC_VERSION)
        self.assertEqual(bkq.QUESTIONNAIRE["version"], SPEC_VERSION)
        self.assertEqual(list(bkq.QUESTION_IDS), [f"BKQ-{number:02d}" for number in range(1, 17)])

    def test_file_is_the_spec_file_byte_for_byte(self):
        digest = hashlib.sha256(bkq.QUESTIONNAIRE_PATH.read_bytes()).hexdigest()
        self.assertEqual(digest, SPEC_SHA256)

    def test_field_count(self):
        count = sum(len(question["parts"]) for question in bkq.QUESTIONNAIRE["questions"])
        self.assertEqual(count, SPEC_FIELD_COUNT)

    def test_controls_match_the_json(self):
        from_json = {}
        for question in bkq.QUESTIONNAIRE["questions"]:
            control = question["control"].lower().replace("-", "_")
            from_json.setdefault(control, []).append(question["id"])
        self.assertEqual(
            {control: sorted(ids) for control, ids in from_json.items()},
            {control: sorted(ids) for control, ids in bkq.CONTROL_QUESTIONS.items()},
        )
        self.assertNotIn("bk_15", bkq.CONTROL_QUESTIONS)

    def test_every_show_rule_is_read_and_names_an_earlier_field(self):
        seen = set()
        for question in bkq.QUESTIONNAIRE["questions"]:
            for part in question["parts"]:
                rules = [part.get("show_when")] + [row.get("show_when") for row in part.get("rows", [])]
                for rule in rules:
                    clauses = bkq._parse_rule(rule)
                    self.assertIsNotNone(clauses, rule)
                    for other, field, row, _operator, target in clauses:
                        owner = other or question["id"]
                        self.assertIn((owner, field), seen, rule)
                        named = bkq._part(owner, field)
                        if row is not None:
                            self.assertIn(row, [item["key"] for item in named["rows"]], rule)
                        self.assertIn(target, bkq._values(named), rule)
                seen.add((question["id"], part["key"]))

    def test_outcome_fields_exist(self):
        for question_id, keys in bkq.OUTCOME_FIELDS.items():
            for key in keys:
                self.assertTrue(bkq._part(question_id, key), f"{question_id}.{key}")


class OutcomeTests(SimpleTestCase):
    def test_every_control_met(self):
        outcomes = bkq.outcomes_from_answers(meets_all(), True, True)
        self.assertEqual(list(outcomes), [f"bk_{number:02d}" for number in range(1, 17) if number != 15])
        self.assertEqual(set(outcomes.values()), {MEETS})

    def test_section_3_1_table(self):
        for control, changes, expected in OUTCOME_TABLE:
            with self.subTest(control=control, changes=changes):
                self.assertEqual(outcome(control, **changes), expected)

    def test_table_covers_three_outcomes_for_every_control(self):
        covered = {}
        for control, _changes, expected in OUTCOME_TABLE:
            covered.setdefault(control, set()).add(expected)
        self.assertEqual(set(covered), set(bkq.CONTROL_QUESTIONS))
        for control, outcomes in covered.items():
            self.assertEqual(outcomes, {MEETS, FAILS, UNSURE}, control)

    def test_a_change_to_one_question_leaves_the_other_controls_alone(self):
        outcomes = bkq.outcomes_from_answers(answers_with(BKQ_08={"mfa": "no"}), True, True)
        self.assertEqual(outcomes.pop("bk_06"), FAILS)
        self.assertEqual(set(outcomes.values()), {MEETS})

    def test_does_not_meet_beats_not_sure(self):
        cases = [
            ("bk_01", {"BKQ_03": {"supported": "not_sure", "updated": "over_12m"}}),
            ("bk_01", {"BKQ_03": {"supported": "no", "updated": "not_sure"}}),
            (
                "bk_01",
                {"BKQ_01": {"product": "provider_unknown"}, "BKQ_03": {"supported": "no", "updated": "not_sure"}},
            ),
            ("bk_04", {"BKQ_06": {"encrypted": {"stored": "not_sure", "transit": "no"}}}),
            ("bk_04", {"BKQ_06": {"encrypted": {"stored": "yes", "transit": "no"}, "keys": ["not_sure"]}}),
            ("bk_08", {"BKQ_10": {"joined": {"servers": "not_sure", "storage": "yes"}}}),
            ("bk_12", {"BKQ_14": {"ad": {"backed_up": "not_sure", "procedure": "no"}}}),
            ("bk_14", {"BKQ_16": {"failure": ["nobody", "not_sure"]}}),
        ]
        for control, changes in cases:
            with self.subTest(control=control, changes=changes):
                self.assertEqual(outcome(control, **changes), FAILS)

    def test_not_sure_beats_meets(self):
        self.assertEqual(
            outcome("bk_04", BKQ_06={"encrypted": {"stored": "yes", "transit": "not_sure"}, "keys": ["vault"]}),
            UNSURE,
        )
        self.assertEqual(outcome("bk_12", BKQ_14={"ad": {"backed_up": "yes", "procedure": "not_sure"}}), UNSURE)

    def test_no_active_directory(self):
        failing = answers_with(
            BKQ_09={"has": "yes", "accounts": "svc-backup"},
            BKQ_10={"joined": {"servers": "yes", "storage": "yes"}},
            BKQ_14={"ad": {"backed_up": "no", "procedure": "no"}},
            BKQ_15={"has": "no"},
        )
        outcomes = bkq.outcomes_from_answers(failing, False, True)
        for control in ("bk_07", "bk_08", "bk_12", "bk_13"):
            self.assertEqual(outcomes[control], NA, control)
        for control in ("bk_01", "bk_02", "bk_03", "bk_04", "bk_05", "bk_06", "bk_09", "bk_16"):
            self.assertEqual(outcomes[control], MEETS, control)
        with_ad = bkq.outcomes_from_answers(failing, True, True)
        for control in ("bk_07", "bk_08", "bk_12", "bk_13"):
            self.assertEqual(with_ad[control], FAILS, control)

    def test_no_active_directory_with_nothing_answered(self):
        self.assertEqual(
            bkq.outcomes_from_answers({}, False, True),
            {"bk_07": NA, "bk_08": NA, "bk_12": NA, "bk_13": NA},
        )

    def test_no_microsoft_365(self):
        failing = answers_with(BKQ_02={"covered": {"m365": "no"}, "m365_how": "not_backed_up"})
        self.assertEqual(bkq.outcomes_from_answers(failing, True, False)["bk_16"], NA)
        self.assertEqual(bkq.outcomes_from_answers(failing, True, True)["bk_16"], FAILS)
        self.assertEqual(bkq.outcomes_from_answers({}, True, False), {"bk_16": NA})

    def test_bk_16_reads_only_the_microsoft_365_row(self):
        answer = {
            "covered": {"computers": "no", "m365": "yes", "cloud": "no", "databases": "no"},
            "computers_how": "not_backed_up",
            "cloud_how": "not_sure",
            "databases_how": "not_backed_up",
        }
        self.assertEqual(outcome("bk_16", BKQ_02=answer), MEETS)

    def test_bk_16_left_to_the_assessor_when_the_client_says_it_has_no_microsoft_365(self):
        self.assertIsNone(outcome("bk_16", BKQ_02={"covered": {"m365": "none"}}))
        self.assertIsNone(outcome("bk_16", BKQ_02={"covered": {"m365": "no"}}))

    def test_bk_15_is_never_set(self):
        for has_ad in (True, False):
            for has_m365 in (True, False):
                self.assertNotIn("bk_15", bkq.outcomes_from_answers(meets_all(), has_ad, has_m365))
        self.assertNotIn("bk_15", bkq.outcomes_from_answers({}, False, False))

    def test_unanswered_questions_set_nothing(self):
        self.assertEqual(bkq.outcomes_from_answers({}, True, True), {})
        self.assertEqual(bkq.outcomes_from_answers(None, True, True), {})
        outcomes = bkq.outcomes_from_answers({"BKQ-08": {"mfa": "yes"}}, True, True)
        self.assertEqual(outcomes, {"bk_06": MEETS})

    def test_half_an_answer_is_not_a_meets(self):
        self.assertIsNone(outcome("bk_02", BKQ_04={"has": "yes"}))
        self.assertIsNone(outcome("bk_03", BKQ_05={"has": "yes"}))
        self.assertIsNone(outcome("bk_05", BKQ_07={"has": "yes"}))
        self.assertIsNone(outcome("bk_09", BKQ_11={"has": "yes"}))
        self.assertIsNone(outcome("bk_11", BKQ_13={"has": "yes"}))
        self.assertIsNone(outcome("bk_13", BKQ_15={"has": "yes"}))
        self.assertIsNone(outcome("bk_08", BKQ_10={"joined": {"servers": "no"}}))
        self.assertIsNone(outcome("bk_12", BKQ_14={"ad": {"backed_up": "yes"}}))
        self.assertIsNone(outcome("bk_04", BKQ_06={"encrypted": {"stored": "yes"}, "keys": ["vault"]}))
        self.assertIsNone(outcome("bk_04", BKQ_06={"encrypted": {"stored": "yes", "transit": "yes"}}))
        self.assertIsNone(outcome("bk_01", BKQ_03={"supported": "yes"}))
        # BK-01 is read from two questions: with the product unanswered it is not met.
        self.assertIsNone(outcome("bk_01", BKQ_01=None))
        self.assertEqual(outcome("bk_01", BKQ_01=None, BKQ_03={"supported": "no"}), FAILS)

    def test_cloud_service_configuration_does_not_apply(self):
        self.assertEqual(outcome("bk_05", BKQ_07={"has": "na"}), NA)

    def test_other_that_decides_a_control_is_left_to_the_assessor(self):
        self.assertIsNone(outcome("bk_13", BKQ_15={"has": "yes", "where": ["other"], "where_other": "A binder"}))
        self.assertIsNone(outcome("bk_13", BKQ_15={"has": "yes", "where": ["vault_ad", "other"]}))
        rows = {"stored": "yes", "transit": "yes"}
        self.assertIsNone(outcome("bk_04", BKQ_06={"encrypted": rows, "keys": ["other"]}))
        self.assertIsNone(outcome("bk_04", BKQ_06={"encrypted": rows, "keys": ["backup_server", "other"]}))

    def test_encryption_in_transit_is_not_asked_without_an_off_site_copy(self):
        answers = answers_with(
            BKQ_05={"has": "no"},
            BKQ_06={"encrypted": {"stored": "yes", "transit": "no"}, "keys": ["vault"]},
        )
        outcomes = bkq.outcomes_from_answers(answers, True, True)
        self.assertEqual(outcomes["bk_03"], FAILS)
        self.assertEqual(outcomes["bk_04"], MEETS)
        self.assertEqual(bkq.clean_answers(answers)["BKQ-06"]["encrypted"], {"stored": "yes"})

    def test_outcomes_read_card_shaped_answers(self):
        card = bkq.answers_for_card(answers_with(BKQ_16={"failure": ["nobody"]}))
        outcomes = bkq.outcomes_from_answers(card, True, True)
        self.assertEqual(outcomes["bk_14"], FAILS)
        self.assertEqual(outcomes["bk_02"], MEETS)


class CleanAnswersTests(SimpleTestCase):
    def test_a_complete_set_is_kept_as_it_is(self):
        self.assertEqual(bkq.clean_answers(meets_all()), meets_all())

    def test_cleaning_twice_changes_nothing(self):
        messy = answers_with(BKQ_04={"has": "no", "how": ["immutable"], "period": "30_89d", "extra": 1})
        once = bkq.clean_answers(messy)
        self.assertEqual(bkq.clean_answers(once), once)

    def test_garbage_gives_nothing(self):
        deep = current = {}
        for _ in range(200):
            current["BKQ-01"] = {}
            current = current["BKQ-01"]
        for garbage in (
            None,
            "",
            "BKQ-01",
            0,
            3.5,
            True,
            [],
            ["BKQ-01"],
            [{"BKQ-01": {"product": "veeam"}}],
            {},
            {1: 2, None: 3, ("a",): 4},
            {"BKQ-01": None},
            {"BKQ-01": "veeam"},
            {"BKQ-01": ["product", "veeam"]},
            {"BKQ-01": 7},
            {"BKQ-01": {}},
            {"BKQ-01": {"product": None}},
            {"BKQ-01": {"product": ["veeam"]}},
            {"BKQ-01": {"product": {"veeam": True}}},
            {"BKQ-01": {"product": 1}},
            {"BKQ-02": {"covered": "yes"}},
            {"BKQ-02": {"covered": ["yes"]}},
            {"BKQ-02": {"covered": {"computers": ["yes"], "m365": {"x": 1}, "cloud": None}}},
            {"BKQ-04": {"has": {"yes": True}}},
            {"BKQ-16": {"failure": "nobody"}},
            {"BKQ-16": {"failure": [["nobody"], {"a": 1}, None, 4]}},
            {"BKQ-16": {"failure": {"nobody": "true", "person": 1}}},
            {"BKQ-01": {"more_products": float("nan")}},
            {"BKQ-01": {"more_products": ["a"]}},
            {"BKQ-01": {"version_unknown": "true"}},
            deep,
        ):
            with self.subTest(garbage=repr(garbage)[:60]):
                self.assertEqual(bkq.clean_answers(garbage), {})
                self.assertEqual(bkq.outcomes_from_answers(garbage, True, True), {})
                self.assertEqual(bkq.context_rows(garbage), [])
                self.assertEqual(bkq.answers_from_package(garbage), {})

    def test_unknown_questions_are_dropped(self):
        answers = {
            "BKQ-00": {"has": "yes"},
            "BKQ-17": {"has": "yes"},
            "BKQ-1": {"has": "yes"},
            "CVM-02": {"has": "yes"},
            "__class__": {"has": "yes"},
            "BKQ-08": {"mfa": "yes"},
        }
        self.assertEqual(bkq.clean_answers(answers), {"BKQ-08": {"mfa": "yes"}})

    def test_unknown_fields_are_dropped(self):
        answers = {"BKQ-08": {"mfa": "yes", "password": "hunter2", "has": "yes", "MFA": "no", "": "x"}}
        self.assertEqual(bkq.clean_answers(answers), {"BKQ-08": {"mfa": "yes"}})

    def test_unknown_stored_values_are_dropped(self):
        answers = {
            "BKQ-01": {"product": "Veeam", "operated_by": "nobody"},
            "BKQ-03": {"supported": "Yes", "updated": "within_12m "},
            "BKQ-04": {"has": "yes", "how": ["immutable", "magic", "IMMUTABLE"], "period": "forever"},
            "BKQ-07": {"has": "maybe"},
            "BKQ-10": {"joined": {"servers": "no", "storage": "perhaps", "tapes": "no"}},
            "BKQ-13": {"has": "na"},
        }
        self.assertEqual(
            bkq.clean_answers(answers),
            {"BKQ-04": {"has": "yes", "how": ["immutable"]}, "BKQ-10": {"joined": {"servers": "no"}}},
        )

    def test_a_choice_list_is_read_with_its_extra_options(self):
        self.assertEqual(bkq.clean_answers({"BKQ-01": {"product": "other"}}), {"BKQ-01": {"product": "other"}})
        answer = {"covered": {"m365": "no"}, "m365_how": "third_party", "m365_product": "keepit"}
        self.assertEqual(bkq.clean_answers({"BKQ-02": answer}), {"BKQ-02": answer})
        # "keepit" is a Microsoft 365 product, not a server product.
        self.assertEqual(bkq.clean_answers({"BKQ-01": {"product": "keepit"}}), {})

    def test_text_is_trimmed_and_capped(self):
        answers = {
            "BKQ-01": {
                "product": "other",
                "product_other": "  Homegrown\tscripts\x00\n ",
                "version": "v" * 5000,
                "more_products": "   ",
            }
        }
        cleaned = bkq.clean_answers(answers)["BKQ-01"]
        self.assertEqual(cleaned["product_other"], "Homegrown scripts")
        self.assertEqual(cleaned["version"], "v" * bkq.TEXT_MAX)
        self.assertEqual(bkq.TEXT_MAX, 500)
        self.assertNotIn("more_products", cleaned)

    def test_text_cut_at_the_cap_does_not_end_in_a_space(self):
        cleaned = bkq.clean_answers({"BKQ-01": {"more_products": "a" * 499 + " " + "b" * 50}})
        self.assertEqual(cleaned["BKQ-01"]["more_products"], "a" * 499)

    def test_a_number_typed_for_text_is_kept_as_text(self):
        cleaned = bkq.clean_answers({"BKQ-01": {"version": 12, "more_products": True}})
        self.assertEqual(cleaned, {"BKQ-01": {"version": "12"}})

    def test_markup_is_kept_as_plain_text_and_never_as_anything_else(self):
        text = "<script>alert(1)</script>{{ 7*7 }}"
        cleaned = bkq.clean_answers({"BKQ-01": {"more_products": text}})
        self.assertEqual(cleaned["BKQ-01"]["more_products"], text)
        self.assertIsInstance(cleaned["BKQ-01"]["more_products"], str)

    def test_checkbox_keeps_only_a_tick(self):
        self.assertEqual(
            bkq.clean_answers({"BKQ-01": {"version_unknown": True}}), {"BKQ-01": {"version_unknown": True}}
        )
        for value in (False, 1, "yes", "on", None):
            self.assertEqual(bkq.clean_answers({"BKQ-01": {"version_unknown": value}}), {})

    def test_hidden_follow_ups_are_dropped(self):
        answers = {
            "BKQ-01": {
                "product": "provider_unknown",
                "product_other": "Hidden",
                "version": "12",
                "version_unknown": True,
                "operated_by": "provider",
            },
            "BKQ-03": {"supported": "yes", "updated": "within_12m", "blocker": ["time"], "blocker_other": "x"},
            "BKQ-04": {"has": "no", "how": ["immutable"], "how_other": "x", "period": "30_89d"},
            "BKQ-05": {"has": "not_sure", "where": ["media"], "where_other": "x", "deletable": "no"},
            "BKQ-06": {
                "encrypted": {"stored": "no", "transit": "not_sure"},
                "keys": ["vault"],
                "keys_other": "x",
            },
            "BKQ-07": {"has": "no", "where": "offsite"},
            "BKQ-09": {"has": "no", "accounts": "svc-backup", "why": ["convenience"], "why_other": "x"},
            "BKQ-11": {"has": "yes", "how": ["report"], "how_other": "x"},
            "BKQ-12": {"when": "never", "what": ["files"], "what_other": "x", "duration": "1_4h"},
            "BKQ-13": {"has": "no", "met": "yes"},
            "BKQ-15": {"has": "no", "where": ["paper"], "where_other": "x"},
        }
        self.assertEqual(
            bkq.clean_answers(answers),
            {
                "BKQ-01": {"product": "provider_unknown", "operated_by": "provider"},
                "BKQ-03": {"supported": "yes", "updated": "within_12m"},
                "BKQ-04": {"has": "no"},
                "BKQ-05": {"has": "not_sure"},
                "BKQ-06": {"encrypted": {"stored": "no", "transit": "not_sure"}},
                "BKQ-07": {"has": "no"},
                "BKQ-09": {"has": "no"},
                "BKQ-11": {"has": "yes", "how": ["report"]},
                "BKQ-12": {"when": "never"},
                "BKQ-13": {"has": "no"},
                "BKQ-15": {"has": "no"},
            },
        )

    def test_shown_follow_ups_are_kept(self):
        answers = {
            "BKQ-03": {
                "supported": "yes",
                "updated": "over_12m",
                "blocker": ["time", "other"],
                "blocker_other": "Change freeze",
            },
            "BKQ-06": {
                "encrypted": {"stored": "no", "transit": "yes"},
                "keys": ["other"],
                "keys_other": "With the owner",
            },
            "BKQ-09": {"has": "yes", "accounts": "svc-backup", "why": ["other"], "why_other": "Unknown"},
            "BKQ-12": {"when": "over_12m", "what": ["files", "other"], "what_other": "A mailbox", "duration": "1_4h"},
        }
        self.assertEqual(bkq.clean_answers(answers), answers)

    def test_a_follow_up_hidden_by_a_dropped_follow_up_is_dropped(self):
        chain = {
            "covered": {"m365": "yes"},
            "m365_how": "third_party",
            "m365_product": "other",
            "m365_product_other": "Homegrown",
        }
        self.assertEqual(bkq.clean_answers({"BKQ-02": chain}), {"BKQ-02": {"covered": {"m365": "yes"}}})
        chain["covered"] = {"m365": "no"}
        self.assertEqual(bkq.clean_answers({"BKQ-02": chain}), {"BKQ-02": chain})
        chain["m365_how"] = "bogus"
        self.assertEqual(bkq.clean_answers({"BKQ-02": chain}), {"BKQ-02": {"covered": {"m365": "no"}}})

    def test_a_follow_up_cannot_show_itself_by_coming_first(self):
        answer = {"period": "30_89d", "how": ["immutable"], "has": "no"}
        self.assertEqual(list(answer)[0], "period")
        self.assertEqual(bkq.clean_answers({"BKQ-04": answer}), {"BKQ-04": {"has": "no"}})

    def test_multi_is_stored_once_each_in_the_questionnaire_order(self):
        cleaned = bkq.clean_answers({"BKQ-05": {"has": "yes", "where": ["media", "vendor_cloud", "media"]}})
        self.assertEqual(cleaned["BKQ-05"]["where"], ["vendor_cloud", "media"])
        self.assertEqual(bkq.clean_answers({"BKQ-05": {"has": "yes", "where": []}}), {"BKQ-05": {"has": "yes"}})

    def test_an_exclusive_choice_clears_the_others(self):
        cleaned = bkq.clean_answers(
            {
                "BKQ-06": {
                    "encrypted": {"stored": "yes"},
                    "keys": ["vault", "not_sure", "other"],
                    "keys_other": "x",
                },
                "BKQ-11": {"has": "yes", "how": ["report", "dont_check"]},
                "BKQ-16": {"failure": ["person", "nobody", "not_sure"]},
            }
        )
        self.assertEqual(cleaned["BKQ-06"], {"encrypted": {"stored": "yes"}, "keys": ["not_sure"]})
        self.assertEqual(cleaned["BKQ-11"]["how"], ["dont_check"])
        self.assertEqual(cleaned["BKQ-16"]["failure"], ["nobody", "not_sure"])

    def test_multi_typed_on_a_card_is_read(self):
        answer = {"has": "yes", "how": {"immutable": True, "offline": False, "other": True, "magic": True}}
        cleaned = bkq.clean_answers({"BKQ-04": dict(answer, how_other="Vaulted tape")})
        self.assertEqual(
            cleaned, {"BKQ-04": {"has": "yes", "how": ["immutable", "other"], "how_other": "Vaulted tape"}}
        )
        self.assertEqual(bkq.clean_answers({"BKQ-04": {"has": "yes", "how": {"immutable": False}}}), {
            "BKQ-04": {"has": "yes"}
        })

    def test_a_very_long_list_is_not_read_to_the_end(self):
        cleaned = bkq.clean_answers({"BKQ-05": {"has": "yes", "where": ["x"] * 100000 + ["media"]}})
        self.assertEqual(cleaned, {"BKQ-05": {"has": "yes"}})

    def test_both_spellings_of_a_question_id_are_read(self):
        for name in ("BKQ-08", "bkq_08", "BKQ_08", "bkq-08"):
            self.assertEqual(bkq.clean_answers({name: {"mfa": "no"}}), {"BKQ-08": {"mfa": "no"}}, name)
        both = {"bkq_08": {"mfa": "no"}, "BKQ-08": {"mfa": "yes"}}
        self.assertEqual(bkq.clean_answers(both), {"BKQ-08": {"mfa": "yes"}})

    def test_input_is_not_changed(self):
        answers = answers_with(BKQ_04={"has": "no", "how": ["immutable"], "junk": [1]})
        before = copy.deepcopy(answers)
        cleaned = bkq.clean_answers(answers)
        cleaned["BKQ-06"]["encrypted"]["stored"] = "changed"
        self.assertEqual(answers, before)


class PackageAnswersTests(SimpleTestCase):
    def test_a_mapping_keyed_by_question_id(self):
        package_answers = dict(meets_all(), **{"CVM-02": "list", "ORG-01": True})
        self.assertEqual(bkq.answers_from_package(package_answers), meets_all())

    def test_a_whole_package(self):
        package = {"scope": {"depth": "express", "answers": {"q2": True}}, "answers": meets_all()}
        self.assertEqual(bkq.answers_from_package(package), meets_all())

    def test_questions_grouped_one_level_down(self):
        grouped = {"4.8": {"CVM-02": "list"}, "4.9": meets_all()}
        self.assertEqual(bkq.answers_from_package(grouped), meets_all())
        self.assertEqual(bkq.answers_from_package({"answers": {"backup": meets_all()}}), meets_all())

    def test_the_nearest_answer_wins(self):
        package = {"BKQ-08": {"mfa": "no"}, "answers": {"BKQ-08": {"mfa": "yes"}, "BKQ-09": {"has": "no"}}}
        self.assertEqual(
            bkq.answers_from_package(package), {"BKQ-08": {"mfa": "no"}, "BKQ-09": {"has": "no"}}
        )

    def test_answers_are_cleaned(self):
        package = {
            "BKQ-08": {"mfa": "yes", "password": "hunter2"},
            "BKQ-99": {"mfa": "yes"},
            "bkq_09": {"has": "no"},
        }
        self.assertEqual(
            bkq.answers_from_package(package), {"BKQ-08": {"mfa": "yes"}, "BKQ-09": {"has": "no"}}
        )

    def test_nothing_found(self):
        for package in (None, [], "x", {}, {"answers": None}, {"answers": {"CVM-02": "list"}}, {"scope": {}}):
            self.assertEqual(bkq.answers_from_package(package), {})


class ContextRowsTests(SimpleTestCase):
    def test_backup_coverage_rows(self):
        answers = {
            "BKQ-02": {
                "covered": {"computers": "no", "m365": "no", "cloud": "none", "databases": "yes"},
                "computers_how": "other_product",
                "computers_product": "Laptop Vault",
                "m365_how": "third_party",
                "m365_product": "other",
                "m365_product_other": "Mail Keeper",
            }
        }
        self.assertEqual(
            bkq.context_rows(answers),
            [
                {"question": "BKQ-02", "label": "Staff computers (laptops and desktops)", "value": "No"},
                {
                    "question": "BKQ-02",
                    "label": "Microsoft 365 (email, SharePoint, OneDrive, Teams)",
                    "value": "No",
                },
                {
                    "question": "BKQ-02",
                    "label": "Other cloud services that hold your data (for example Google Workspace, "
                    "Salesforce, a hosted records system)",
                    "value": "We do not have these",
                },
                {"question": "BKQ-02", "label": "Databases", "value": "Yes"},
                {
                    "question": "BKQ-02",
                    "label": "Staff computers: what protects them?",
                    "value": "A different backup product",
                },
                {"question": "BKQ-02", "label": "Which product?", "value": "Laptop Vault"},
                {
                    "question": "BKQ-02",
                    "label": "Microsoft 365: what protects it?",
                    "value": "A separate backup product that keeps a copy outside Microsoft 365",
                },
                {"question": "BKQ-02", "label": "Which product?", "value": "Other"},
                {"question": "BKQ-02", "label": "Product name", "value": "Mail Keeper"},
            ],
        )

    def test_other_context_fields_in_questionnaire_order(self):
        answers = answers_with(
            BKQ_01={"product": "veeam", "version_unknown": True, "operated_by": "both"},
            BKQ_09={"has": "yes", "accounts": "svc-backup", "why": ["vendor_guide", "convenience"]},
        )
        rows = bkq.context_rows(answers)
        self.assertEqual(
            [(row["question"], row["label"], row["value"]) for row in rows if row["question"] != "BKQ-02"],
            [
                ("BKQ-01", "Which product backs up your servers?", "Veeam Backup & Replication"),
                ("BKQ-01", "I do not know the version", "Yes"),
                ("BKQ-01", "Who runs your backups day to day?", "Both"),
                (
                    "BKQ-04",
                    "How is it protected?",
                    "Immutable storage (object lock, a hardened or locked repository, or the vendor's "
                    "immutable cloud)",
                ),
                ("BKQ-05", "Where is it?", "The backup vendor's cloud"),
                (
                    "BKQ-08",
                    "Which accounts do backup administrators sign in with?",
                    "Separate accounts used only for backups",
                ),
                ("BKQ-09", "Which accounts? Names only, never passwords.", "svc-backup"),
                (
                    "BKQ-09",
                    "Why do they have those rights?",
                    "The product's setup guide called for it; It was the quickest way to get it working",
                ),
                ("BKQ-12", "What was restored?", "A whole server or virtual machine"),
                ("BKQ-12", "How long did the restore take?", "1 to 4 hours"),
                (
                    "BKQ-16",
                    "Is anyone alerted when a backup is deleted or backup settings are changed?",
                    "Yes",
                ),
            ],
        )

    def test_the_fields_the_spec_names_as_context_are_context(self):
        named = [
            ("BKQ-01", "operated_by"),
            ("BKQ-08", "accounts"),
            ("BKQ-09", "why"),
            ("BKQ-12", "what"),
            ("BKQ-12", "duration"),
            ("BKQ-16", "deletion"),
        ]
        for question_id, key in named:
            self.assertNotIn(key, bkq.OUTCOME_FIELDS.get(question_id, ()), f"{question_id}.{key}")
        self.assertNotIn("BKQ-02", bkq.OUTCOME_FIELDS)

    def test_rows_hold_only_strings_and_only_cleaned_answers(self):
        answers = answers_with(BKQ_08={"mfa": "yes", "accounts": "bogus", "password": "hunter2"})
        rows = bkq.context_rows(answers)
        for row in rows:
            self.assertEqual(set(row), {"question", "label", "value"})
            for value in row.values():
                self.assertIsInstance(value, str)
                self.assertTrue(value)
        self.assertNotIn("BKQ-08", [row["question"] for row in rows])

    def test_display_value(self):
        self.assertEqual(bkq.display_value("BKQ-04", "period", "under_7d"), "Less than 7 days")
        self.assertEqual(bkq.display_value("BKQ-01", "product", "windows_server_backup"), "Windows Server Backup")
        self.assertEqual(
            bkq.display_value("BKQ-16", "failure", ["person", "provider"]), "A named person; Our IT provider"
        )
        self.assertEqual(
            bkq.display_value("BKQ-10", "joined", {"servers": "no", "storage": "not_sure"}),
            "Backup servers: No; Backup storage (repositories, storage appliances, NAS): Not sure",
        )
        self.assertEqual(bkq.display_value("BKQ-01", "version", " 12 "), "12")
        for question_id, key, value in (
            ("BKQ-04", "period", "forever"),
            ("BKQ-04", "period", ["under_7d"]),
            ("BKQ-04", "nothing", "yes"),
            ("BKQ-99", "has", "yes"),
            ("BKQ-16", "failure", "person"),
            ("BKQ-10", "joined", "no"),
            ("BKQ-01", "version_unknown", "yes"),
        ):
            self.assertEqual(bkq.display_value(question_id, key, value), "", f"{question_id}.{key}")


class CardTests(SimpleTestCase):
    FIELD_TYPES = {"select", "text", "checkbox"}

    def setUp(self):
        self.sections = bkq.card_sections()
        self.fields = [field for section in self.sections[1:] for field in section["fields"]]
        self.by_path = {field["path"]: field for field in self.fields}

    def test_notice_comes_first(self):
        self.assertEqual(
            self.sections[0],
            {
                "type": "notice",
                "text": "Never record backup encryption passwords, stored credentials or keys here.",
            },
        )

    def test_one_fields_section_per_question(self):
        questions = bkq.QUESTIONNAIRE["questions"]
        self.assertEqual(len(self.sections), 1 + len(questions))
        for section, question in zip(self.sections[1:], questions):
            self.assertEqual(section["type"], "fields")
            self.assertEqual(section["title"], question["text"])
            self.assertEqual(section.get("help"), question.get("help"))
            prefix = f"backup.questionnaire.answers.{question['id']}."
            self.assertTrue(section["fields"])
            for field in section["fields"]:
                self.assertTrue(field["path"].startswith(prefix), field["path"])

    def test_every_json_field_has_its_inputs(self):
        expected = []
        for question in bkq.QUESTIONNAIRE["questions"]:
            for part in question["parts"]:
                path = f"backup.questionnaire.answers.{question['id']}.{part['key']}"
                if part["type"] == "multi":
                    expected.extend((f"{path}.{value}", "checkbox") for value in bkq._values(part))
                elif part["type"] == "grid":
                    expected.extend((f"{path}.{row['key']}", "select") for row in part["rows"])
                elif part["type"] in ("select", "choice"):
                    expected.append((path, "select"))
                else:
                    expected.append((path, part["type"]))
        self.assertEqual([(field["path"], field["type"]) for field in self.fields], expected)
        self.assertEqual(len(self.by_path), len(self.fields))

    def test_field_types_labels_and_choices_are_valid(self):
        for field in self.fields:
            with self.subTest(path=field["path"]):
                self.assertIn(field["type"], self.FIELD_TYPES)
                self.assertTrue(field["label"])
                known = {"path", "label", "type", "choices", "show_if", "help", "max_length"}
                self.assertLessEqual(set(field), known)
                if field["type"] == "select":
                    self.assertTrue(field["choices"])
                    for choice in field["choices"]:
                        self.assertEqual(len(choice), 2)
                        self.assertTrue(all(isinstance(item, str) and item for item in choice))
                    values = [choice[0] for choice in field["choices"]]
                    self.assertEqual(len(values), len(set(values)))
                else:
                    self.assertNotIn("choices", field)
                if field["type"] == "text":
                    self.assertEqual(field["max_length"], 500)

    def test_select_choices_are_the_stored_values_with_their_labels(self):
        product = self.by_path["backup.questionnaire.answers.BKQ-01.product"]
        self.assertEqual(len(product["choices"]), 22)
        self.assertEqual(product["choices"][0], ["acronis", "Acronis Cyber Protect"])
        self.assertEqual(product["choices"][-1], ["other", "Other"])
        self.assertEqual(product["label"], "Which product backs up your servers?")
        row = self.by_path["backup.questionnaire.answers.BKQ-02.covered.m365"]
        self.assertEqual(row["choices"], [["yes", "Yes"], ["no", "No"], ["none", "We do not have these"]])
        self.assertEqual(row["label"], "Microsoft 365 (email, SharePoint, OneDrive, Teams)")
        tick = self.by_path["backup.questionnaire.answers.BKQ-16.failure.nobody"]
        self.assertEqual(tick["label"], "Who is alerted when a backup job fails? Nobody")

    def test_show_if_is_built_from_the_show_rule(self):
        base = "backup.questionnaire.answers"
        cases = {
            "BKQ-01.product_other": {"path": f"{base}.BKQ-01.product", "equals": "other"},
            "BKQ-02.computers_how": {"path": f"{base}.BKQ-02.covered.computers", "equals": "no"},
            "BKQ-02.m365_product_other": {"path": f"{base}.BKQ-02.m365_product", "equals": "other"},
            "BKQ-03.blocker_other": {"path": f"{base}.BKQ-03.blocker.other", "equals": True},
            "BKQ-04.how.immutable": {"path": f"{base}.BKQ-04.has", "equals": "yes"},
            "BKQ-04.how_other": {"path": f"{base}.BKQ-04.how.other", "equals": True},
            "BKQ-06.encrypted.transit": {"path": f"{base}.BKQ-05.has", "in": ["yes", "not_sure"]},
            "BKQ-12.duration": {"path": f"{base}.BKQ-12.when", "in": ["within_3m", "3_12m", "over_12m"]},
            "BKQ-12.what.files": {"path": f"{base}.BKQ-12.when", "in": ["within_3m", "3_12m", "over_12m"]},
        }
        for name, rule in cases.items():
            self.assertEqual(self.by_path[f"{base}.{name}"].get("show_if"), rule, name)
        version = self.by_path[f"{base}.BKQ-01.version"]["show_if"]
        self.assertEqual(version["path"], f"{base}.BKQ-01.product")
        self.assertEqual(len(version["in"]), 21)
        self.assertNotIn("provider_unknown", version["in"])
        for name in ("BKQ-01.product", "BKQ-01.operated_by", "BKQ-06.encrypted.stored", "BKQ-16.failure.person"):
            self.assertNotIn("show_if", self.by_path[f"{base}.{name}"], name)

    def test_every_show_if_names_a_field_of_the_card(self):
        for field in self.fields:
            rule = field.get("show_if")
            if rule is None:
                continue
            with self.subTest(path=field["path"]):
                self.assertIn(rule["path"], self.by_path)
                self.assertEqual(len(rule), 2)
                target = self.by_path[rule["path"]]
                if "equals" in rule and rule["equals"] is True:
                    self.assertEqual(target["type"], "checkbox")
                else:
                    wanted = rule["in"] if "in" in rule else [rule["equals"]]
                    self.assertLessEqual(set(wanted), {choice[0] for choice in target["choices"]})

    def test_rules_a_card_cannot_say_leave_the_field_shown(self):
        # "this field or that field": a card rule reads one path.
        base = "backup.questionnaire.answers"
        unsaid = [
            path
            for path, field in self.by_path.items()
            if "show_if" not in field and self._rule_for(path[len(base) + 1 :]) is not None
        ]
        self.assertEqual(
            sorted({".".join(path[len(base) + 1 :].split(".")[:2]) for path in unsaid}),
            ["BKQ-03.blocker", "BKQ-06.keys"],
        )

    @staticmethod
    def _rule_for(name):
        question_id, key = name.split(".")[:2]
        return bkq._part(question_id, key).get("show_when")

    def test_base_path(self):
        sections = bkq.card_sections("bkq")
        self.assertEqual(sections[1]["fields"][0]["path"], "bkq.BKQ-01.product")
        self.assertEqual(sections[1]["fields"][1]["show_if"], {"path": "bkq.BKQ-01.product", "equals": "other"})

    def test_sections_are_built_fresh(self):
        bkq.card_sections()[1]["fields"][0]["choices"].append(["x", "X"])
        self.assertEqual(len(bkq.card_sections()[1]["fields"][0]["choices"]), 22)

    def test_what_the_card_posts_is_checked_and_read(self):
        """A question ID is a path segment: the card code must cope with the hyphen."""

        definition = standin_definition()
        posted = {
            "BKQ-04": {
                "has": "yes",
                "how": {"immutable": True, "offline": "false", "other": "on", "magic": True},
                "how_other": "  Vaulted tape  ",
                "period": "forever",
            },
            "BKQ-06": {"encrypted": {"stored": "yes", "transit": "nope"}, "keys": {"vault": True}},
            "BKQ-08": {"mfa": " no ", "password": "hunter2"},
            "BKQ-99": {"has": "yes"},
        }
        payload = {"backup": {"questionnaire": {"answers": posted}}}
        values = option_cards.normalize_card_payload(
            definition, payload, {}, {"is_ca_model": True, "is_express": True}
        )
        stored = values["backup"]["questionnaire"]["answers"]
        self.assertEqual(sorted(stored), ["BKQ-04", "BKQ-06", "BKQ-08"])
        self.assertEqual(
            stored["BKQ-04"],
            {
                "has": "yes",
                "how": {"immutable": True, "offline": False, "other": True},
                "how_other": "Vaulted tape",
                "period": None,
            },
        )
        self.assertEqual(stored["BKQ-08"], {"mfa": "no"})
        self.assertEqual(
            bkq.clean_answers(stored),
            {
                "BKQ-04": {"has": "yes", "how": ["immutable", "other"], "how_other": "Vaulted tape"},
                "BKQ-06": {"encrypted": {"stored": "yes"}, "keys": ["vault"]},
                "BKQ-08": {"mfa": "no"},
            },
        )

    def test_answers_for_card(self):
        card = bkq.answers_for_card(
            {
                "BKQ-04": {"has": "yes", "how": ["offline"], "period": "7_29d", "junk": 1},
                "BKQ-10": {"joined": {"servers": "no"}},
                "BKQ-99": {"has": "yes"},
            }
        )
        self.assertEqual(
            card,
            {
                "BKQ-04": {
                    "has": "yes",
                    "how": {"immutable": False, "offline": True, "other": False},
                    "period": "7_29d",
                },
                "BKQ-10": {"joined": {"servers": "no"}},
            },
        )
        self.assertEqual(bkq.answers_for_card(None), {})

    def test_card_shape_reads_back_as_the_same_answers(self):
        answers = answers_with(
            BKQ_03={
                "supported": "no",
                "updated": "over_12m",
                "blocker": ["contract", "other"],
                "blocker_other": "x",
            },
            BKQ_16={"failure": ["queue", "provider"], "deletion": "not_sure"},
        )
        card = bkq.answers_for_card(answers)
        self.assertEqual(bkq.clean_answers(card), bkq.clean_answers(answers))
        self.assertEqual(bkq.answers_for_card(card), card)
        # Every value sits at a path the card defines.
        values = option_cards.normalize_card_payload(
            standin_definition(),
            {"backup": {"questionnaire": {"answers": card}}},
            {},
            {"is_ca_model": True, "is_express": False},
        )
        self.assertEqual(values["backup"]["questionnaire"]["answers"], card)
