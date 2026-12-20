"""Cloud CIS benchmark results: the files a script wrote, their checks, and what an analyst decided.

Kept in tables of their own, not in ``Project.data_artifacts``: a check's
text can be long, an analyst's decision needs a history, and nothing here
belongs in the context a report template is rendered with. The rebuild puts
a summary of the counts in ``data_artifacts`` for the cards and the scores
(:mod:`ghostwriter.rolodex.benchmark_results`).
"""

# Standard Libraries
import uuid

# Django Imports
from django.db import models
from django.utils import timezone

STATUS_COMPLIANT = "Compliant"
STATUS_NOT_COMPLIANT = "Not-Compliant"
STATUS_NA = "N/A"
STATUS_UNKNOWN = "Unknown"
STATUS_MANUAL = "Manual"

# What a script can write, in the order the workbook's legend lists them.
SCRIPT_STATUSES = (STATUS_COMPLIANT, STATUS_NOT_COMPLIANT, STATUS_NA, STATUS_UNKNOWN, STATUS_MANUAL)
# A check the script could not decide. Only these can be given a status by an analyst.
REVIEWABLE_STATUSES = (STATUS_UNKNOWN, STATUS_MANUAL)
# What an analyst can decide.
FINAL_STATUSES = (STATUS_COMPLIANT, STATUS_NOT_COMPLIANT, STATUS_NA)
# What an analyst records for a row of a result file that is no check at all:
# text of another check's details that the file's layout made look like a row.
# The row is kept, with who set it aside and why, and is on no tab and in no count.
STATUS_SET_ASIDE = "Not a check"
# What a script writes in Details when it moved the text to a file of its own.
EXTERNAL_MARKER = "See external results"
# Everything an analyst can record against a row.
DECISION_STATUSES = FINAL_STATUSES + (STATUS_SET_ASIDE,)

# How a stored file's rows stand against the list of checks its benchmark's
# script can write (:mod:`ghostwriter.rolodex.benchmark_checklists`).
# Empty: the file was stored before rows were checked against a list.
LIST_UNCHECKED = ""
# Every row is a check of the list, and none is there twice.
LIST_LISTED = "listed"
# A row is not on the list, or two rows carry one number.
LIST_DIFFERS = "differs"
# No list is held for the benchmark.
LIST_NONE = "none"
# Why one row is not taken as a check of the list.
DOUBT_UNLISTED = "unlisted"
DOUBT_REPEATED = "repeated"
# Its title is a check of the benchmark, of another area than the file's.
DOUBT_AREA = "other area"

# What an analyst's comparison of a stored file with the script's file covers,
# as a number that goes up whenever it covers more. A comparison recorded
# under an earlier one says less than is asked now, and is not relied on.
#   1: each kept row's number, title and status, and the analyst's own count.
#   2: as 1, and the whole of each kept row's Details and CIS Controls; no
#      row may stand set aside whose text is part of another check.
RECONCILE_CONTRACT = 2

# How a result file is written.
# The scripts' own layout: tab-separated text whose Details are not escaped.
# Nothing in such a file says for certain where one check ends and the next
# begins, so it is never relied on as read: an analyst compares it with the
# script's file and records that.
FORMAT_TEXT = ""
# One record a line, each a whole check, with a count of them in the header
# (:func:`ghostwriter.rolodex.benchmark_results.parse_records_text`).
FORMAT_RECORDS = "records"

EVENT_SET = "set"
EVENT_CHANGED = "changed"
EVENT_RESET = "reset"
EVENT_CARRIED = "carried over"
EVENT_DROPPED = "dropped"
# A decision that could not be given to a check of the new file: the check's
# evidence changed, or the file holds more than one check it could belong to.
EVENT_HELD = "not carried"
# A long-details file was kept against a check, or replaced.
EVENT_DETAILS = "details file"
# A decision stopped being the check's status because the evidence it was made
# on was replaced: the check's long-details file changed, or was first supplied.
EVENT_INVALIDATED = "invalidated"
# An analyst recorded that a result file was compared with the script's own
# file, or took that record back. About a file, not one check.
EVENT_RECONCILED = "reconciled"
# An analyst recorded that an area or a benchmark with no result file was not
# part of the assessment, or the record was taken back.
EVENT_COVERAGE = "coverage"
# Entries of the history were written to a file and removed, by an administrator.
EVENT_ARCHIVED = "archived"
# A result file written by a person, as a correction of one the scripts wrote, was stored.
EVENT_CORRECTION = "correction"
EVENT_ACTIONS = (
    EVENT_SET,
    EVENT_CHANGED,
    EVENT_RESET,
    EVENT_CARRIED,
    EVENT_DROPPED,
    EVENT_HELD,
    EVENT_DETAILS,
    EVENT_INVALIDATED,
    EVENT_RECONCILED,
    EVENT_COVERAGE,
    EVENT_ARCHIVED,
    EVENT_CORRECTION,
)


class BenchmarkResultFile(models.Model):
    """One result file of one benchmark area, for one run of a platform."""

    project = models.ForeignKey("rolodex.Project", on_delete=models.CASCADE, related_name="benchmark_files")
    platform = models.CharField(max_length=16)
    benchmark = models.CharField(max_length=32)
    area = models.CharField(max_length=64)
    # Whose environment the script ran against, as the file name gives it.
    run = models.CharField(max_length=255)
    file_name = models.CharField(max_length=255)
    sha256 = models.CharField(max_length=64)
    row_count = models.PositiveIntegerField(default=0)
    # Rows whose status was not one a script writes. They are held as Unknown.
    unread_statuses = models.PositiveIntegerField(default=0)
    # What the reader could not be sure of in this file: counts only, never
    # the file's text. Kept with the file so the card, the review, the
    # preview and the workbook can all say so, not only the upload's answer.
    parse_notes = models.JSONField(default=dict, blank=True)
    uploaded_by = models.CharField(max_length=150, blank=True)
    uploaded_at = models.DateTimeField(auto_now_add=True)
    # An analyst's record that this file was compared with the file the
    # script wrote, where the reader was unsure of something in it. The
    # reader's notes stay: this says they were looked into, by whom and how.
    reconciled_note = models.TextField(blank=True)
    reconciled_by = models.CharField(max_length=150, blank=True)
    reconciled_at = models.DateTimeField(null=True, blank=True)
    # How many checks the analyst counted in the script's file when that was
    # recorded. It has to be the number of rows kept here as checks.
    reconciled_rows = models.PositiveIntegerField(null=True, blank=True)
    # What the comparison covered (``RECONCILE_CONTRACT`` when it was made;
    # 0 with no record), and the digest of the rows it was about
    # (``benchmark_results.rows_identity``). The record is relied on only
    # while it covers what a comparison covers now.
    reconciled_contract = models.PositiveSmallIntegerField(default=0)
    reconciled_digest = models.CharField(max_length=64, blank=True)
    # How the rows stand against the list of checks the benchmark's script
    # can write (``LIST_*``). Empty on a file stored before that was looked
    # at: nothing is known about such a file's rows, and it says so.
    list_state = models.CharField(max_length=16, blank=True)
    # How the file is written (``FORMAT_*``), and what its header says wrote it.
    source_format = models.CharField(max_length=16, blank=True)
    producer = models.CharField(max_length=200, blank=True)
    # For a file a person wrote as a correction: the digest of the result
    # file it corrects. Such a file says what its author read, so it is
    # relied on only once an analyst has recorded the comparison.
    corrected_from = models.CharField(max_length=64, blank=True)
    # For a correction: the digest of the stored file it took the place of,
    # which is the file it was written from. ``corrected_from`` is where the
    # line of corrections started; this is the step before this one.
    corrected_base = models.CharField(max_length=64, blank=True)
    # This stored file, and no other: a new value every time a file is
    # stored, also when the same bytes are stored again. Never used twice.
    generation = models.UUIDField(default=uuid.uuid4, editable=False)
    # The results a tenant or account holds, from its first file to the
    # removal of its last. Every file of one tenant or account carries the
    # same value; results uploaded after all were removed carry a new one.
    run_generation = models.UUIDField(default=uuid.uuid4, editable=False)
    # Counts every change to the file's rows or to what is recorded about
    # it. What a page was shown is told from what is held by this.
    revision = models.PositiveIntegerField(default=0)

    class Meta:
        ordering = ["platform", "run", "benchmark", "id"]
        unique_together = (("project", "platform", "benchmark", "area", "run"),)
        verbose_name = "Benchmark result file"
        verbose_name_plural = "Benchmark result files"

    def __str__(self):
        return f"{self.project_id}: {self.file_name}"

    @property
    def record_in_effect(self) -> bool:
        """An analyst's comparison is held for this file, and it covers what a comparison covers now."""

        return bool(self.reconciled_at) and self.reconciled_contract == RECONCILE_CONTRACT


class BenchmarkCheck(models.Model):
    """One check of a result file, as the script wrote it, and the analyst's decision on it."""

    result_file = models.ForeignKey(BenchmarkResultFile, on_delete=models.CASCADE, related_name="checks")
    position = models.PositiveIntegerField()
    item = models.TextField()
    # The CIS recommendation number the item starts with. It is what a
    # decision is carried over on when the file is replaced.
    item_number = models.CharField(max_length=64, blank=True)
    level = models.CharField(max_length=4, blank=True)
    script_status = models.CharField(max_length=16)
    # Where this check starts or ends in the file could not be told for
    # certain. Its status is then held as Unknown, whatever the row said,
    # and ``status_as_read`` keeps what was read for the analyst to see.
    boundary_doubt = models.BooleanField(default=False)
    status_as_read = models.CharField(max_length=16, blank=True)
    # Why the row is not taken as a check of the script's list (``DOUBT_*``):
    # its title is not on it, or another row of the file carries its number.
    # Such a row is held as Unknown too. Empty for a row that is on the list,
    # and for one stored before rows were checked against a list.
    list_doubt = models.CharField(max_length=16, blank=True)
    details = models.TextField(blank=True)
    cis_controls = models.TextField(blank=True)
    # A digest of the whole row as the file held it (title, status, details
    # and CIS Controls), taken before any of it was cut to what is kept. Two
    # rows say the same only when this is the same. Empty on a row stored
    # before it was kept: what such a row said in full is not known.
    evidence_sha256 = models.CharField(max_length=64, blank=True)
    # Part of the row was longer than is kept and was cut.
    text_cut = models.BooleanField(default=False)
    # A check whose details the script wrote to a file of its own.
    external_file_name = models.CharField(max_length=255, blank=True)
    external_details = models.TextField(blank=True)
    # A digest of that file's whole text, taken before it was cut. Empty for
    # a file kept before the digest was, whose whole text is not known.
    external_sha256 = models.CharField(max_length=64, blank=True)
    # The file held has text a person can read. A name with no text, or text
    # of nothing but spaces and characters that do not show, is no evidence.
    external_usable = models.BooleanField(default=False)
    review_status = models.CharField(max_length=16, blank=True)
    review_note = models.TextField(blank=True)
    reviewed_by = models.CharField(max_length=150, blank=True)
    reviewed_at = models.DateTimeField(null=True, blank=True)
    # A decision made on this check in the file this one replaced, where the
    # script's evidence has changed since. It is shown to the analyst and is
    # not the check's status: only saving a decision again makes it one.
    prior_status = models.CharField(max_length=16, blank=True)
    prior_note = models.TextField(blank=True)
    prior_by = models.CharField(max_length=150, blank=True)
    prior_at = models.DateTimeField(null=True, blank=True)
    # The decision was made, and said to be made, without the check's
    # long-details file: it rests on other evidence, named in its note.
    review_without_details = models.BooleanField(default=False)
    # For a row set aside as no check: the script's file holds it as a row
    # of its own (the same check written twice, say), so no other check's
    # text is in it. Without this the row's text is taken to belong to
    # another check, which is then kept here without it: such a file is put
    # right with a corrected file, not by a comparison.
    aside_separate = models.BooleanField(default=False)
    # Counts every change to the row: a decision set, changed or taken off,
    # an earlier decision offered, a long-details file kept. It only goes
    # up, so a value seen once never comes back for the same row.
    revision = models.PositiveIntegerField(default=0)

    class Meta:
        ordering = ["result_file_id", "position"]
        indexes = [models.Index(fields=["result_file", "script_status"], name="rolodex_ben_result__3f1c6a_idx")]
        verbose_name = "Benchmark check"
        verbose_name_plural = "Benchmark checks"

    def __str__(self):
        return self.item[:80]

    @property
    def reviewable(self) -> bool:
        return self.script_status in REVIEWABLE_STATUSES

    @property
    def details_unattributed(self) -> bool:
        """A long-details file is held that was never tied to this check.

        It was kept before files were tied to one check, on its name alone,
        and has no digest. Whose file it is was never recorded.
        """

        return bool(self.external_usable) and not self.external_sha256 and self.details == EXTERNAL_MARKER

    @property
    def decision_untrusted(self) -> bool:
        """The decision held was made while a file of unknown attribution stood for the check's details.

        Nothing says the decision was made on this check's own evidence, so
        it is not the check's status. One made expressly without the file
        (``review_without_details``) rests on other evidence and stands.
        """

        return (
            self.review_status in FINAL_STATUSES and self.details_unattributed and not self.review_without_details
        )

    @property
    def final_status(self) -> str:
        """The status the workbook shows: the analyst's where there is one, else the script's."""

        if self.review_status == STATUS_SET_ASIDE:
            return STATUS_SET_ASIDE
        if self.reviewable and self.review_status in FINAL_STATUSES and not self.decision_untrusted:
            return self.review_status
        return self.script_status

    @property
    def unresolved(self) -> bool:
        return self.final_status in REVIEWABLE_STATUSES


class BenchmarkCheckEvent(models.Model):
    """What was decided about a check, by whom and when.

    Not tied to a file row: replacing a file replaces its checks, and the
    history of the decisions made on them has to outlast that.
    """

    project = models.ForeignKey("rolodex.Project", on_delete=models.CASCADE, related_name="benchmark_events")
    platform = models.CharField(max_length=16)
    benchmark = models.CharField(max_length=32)
    area = models.CharField(max_length=64)
    run = models.CharField(max_length=255)
    item_number = models.CharField(max_length=64, blank=True)
    item = models.TextField(blank=True)
    action = models.CharField(max_length=16)
    from_status = models.CharField(max_length=16, blank=True)
    to_status = models.CharField(max_length=16, blank=True)
    note = models.TextField(blank=True)
    by = models.CharField(max_length=150, blank=True)
    at = models.DateTimeField(auto_now_add=True)
    # Which row of which file the event is about, and for a decision moved
    # from one file to the next, which row of which file it came from. The
    # digest and the row number say so after the file itself is gone. Empty
    # on events written before these were kept.
    file_sha256 = models.CharField(max_length=64, blank=True)
    position = models.PositiveIntegerField(null=True, blank=True)
    from_file_sha256 = models.CharField(max_length=64, blank=True)
    from_position = models.PositiveIntegerField(null=True, blank=True)
    # What the check's evidence was when the event was written: the digest
    # of its row, and of its long-details file where it has one. A decision
    # can be read against the evidence it was made on after both are gone.
    evidence_sha256 = models.CharField(max_length=64, blank=True)
    details_sha256 = models.CharField(max_length=64, blank=True)

    class Meta:
        ordering = ["id"]
        indexes = [models.Index(fields=["project", "platform", "run"], name="rolodex_ben_project_9d2b47_idx")]
        verbose_name = "Benchmark check event"
        verbose_name_plural = "Benchmark check events"

    def __str__(self):
        return f"{self.action}: {self.item_number or self.item[:40]}"


class BenchmarkCoverageNote(models.Model):
    """An analyst's record that an area, or a whole benchmark, was not part of a run's assessment.

    The result files cannot say why one is missing: not assessed, or not
    uploaded. Until someone records which, the workbook says its coverage is
    not verified. ``area`` is empty for a whole benchmark.

    A record is about the result files a tenant or account holds: it lasts
    while that tenant or account has files and the area or benchmark has
    none. It is retired, with an entry in the history, when either stops
    being so. ``by`` and ``at`` are who last wrote it and when.
    """

    project = models.ForeignKey("rolodex.Project", on_delete=models.CASCADE, related_name="benchmark_coverage_notes")
    platform = models.CharField(max_length=16)
    run = models.CharField(max_length=255)
    benchmark = models.CharField(max_length=32)
    area = models.CharField(max_length=64, blank=True)
    note = models.TextField()
    by = models.CharField(max_length=150, blank=True)
    at = models.DateTimeField(default=timezone.now)
    # The results the record was made for (``BenchmarkResultFile.run_generation``).
    # A record is read only for those: results uploaded under the same name
    # after all were removed are other results. Empty on a record whose
    # results were gone before this was kept.
    run_generation = models.UUIDField(null=True, blank=True, editable=False)
    # Counts every time the record is written.
    revision = models.PositiveIntegerField(default=0)

    class Meta:
        ordering = ["platform", "run", "benchmark", "area"]
        unique_together = (("project", "platform", "run", "benchmark", "area"),)
        verbose_name = "Benchmark coverage note"
        verbose_name_plural = "Benchmark coverage notes"

    def __str__(self):
        return f"{self.project_id}: {self.platform} {self.run} {self.benchmark} {self.area}".strip()


class BenchmarkCoverageRevision(models.Model):
    """How often what is held about one area or benchmark of a tenant's or account's results has changed.

    A coverage record is deleted when it is taken back, and a result file
    when it is removed, so neither can say that something was there in
    between. This counts every such change and only goes up: a coverage
    record written, changed or taken back for the area or benchmark
    (``area`` empty for a whole benchmark), and, on the benchmark's own
    row, every result file of the benchmark stored or removed. A value a
    page was shown for an area or benchmark is therefore never its value
    again after a change. The rows of a tenant or account go when its last
    result file does: the results uploaded after that are other results.

    One row at most for each area and benchmark of a tenant or account,
    and no text: it counts against nothing a project keeps.
    """

    project = models.ForeignKey(
        "rolodex.Project", on_delete=models.CASCADE, related_name="benchmark_coverage_revisions"
    )
    platform = models.CharField(max_length=16)
    run = models.CharField(max_length=255)
    benchmark = models.CharField(max_length=32)
    area = models.CharField(max_length=64, blank=True)
    revision = models.PositiveIntegerField(default=0)

    class Meta:
        ordering = ["platform", "run", "benchmark", "area"]
        unique_together = (("project", "platform", "run", "benchmark", "area"),)
        verbose_name = "Benchmark coverage revision"
        verbose_name_plural = "Benchmark coverage revisions"

    def __str__(self):
        return f"{self.project_id}: {self.platform} {self.run} {self.benchmark} {self.area} #{self.revision}".strip()
