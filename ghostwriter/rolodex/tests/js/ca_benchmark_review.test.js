/*
 * The parts of the cloud benchmark dialogs and card section that decide
 * what is sent and what is said, without a page to draw on.
 *
 * Run with: node --test ghostwriter/rolodex/tests/js/
 */
const test = require('node:test');
const assert = require('node:assert/strict');

const review = require('../../../static/js/ca_benchmark_review.js');
const cards = require('../../../static/js/ca_option_cards.js');

const FINAL = ['Compliant', 'Not-Compliant', 'N/A'];
const open = {id: 7, review_status: '', review_note: '', evidence: 'e7'};
const decided = {id: 8, review_status: 'Compliant', review_note: 'Seen in the portal', evidence: 'e8'};

test('a row nobody touched is not sent', () => {
  assert.deepEqual(review.reviewEntry(open, '', '', FINAL), {skip: true});
  assert.deepEqual(review.reviewEntry(decided, 'Compliant', ' Seen in the portal ', FINAL), {skip: true});
});

test('a decision needs both a final status and a note', () => {
  assert.match(review.reviewEntry(open, 'Compliant', '   ', FINAL).error, /evidence or the reason/);
  assert.match(review.reviewEntry(open, '', 'looked at it', FINAL).error, /final status/);
  assert.match(review.reviewEntry(open, 'Unknown', 'looked at it', FINAL).error, /final status/);
  assert.match(review.reviewEntry(open, 'N/A', 'x'.repeat(review.NOTE_MAX + 1), FINAL).error, /2000/);
});

test('a decision is sent trimmed, and clearing a decided row resets it', () => {
  assert.deepEqual(review.reviewEntry(open, 'N/A', '  No such feature  ', FINAL), {
    entry: {check: 7, status: 'N/A', note: 'No such feature', evidence: 'e7'},
  });
  assert.deepEqual(review.reviewEntry(decided, '', 'Seen in the portal', FINAL), {
    entry: {check: 8, reset: true, evidence: 'e8'},
  });
  assert.deepEqual(review.reviewEntry(decided, 'Not-Compliant', 'Two found', FINAL), {
    entry: {check: 8, status: 'Not-Compliant', note: 'Two found', evidence: 'e8'},
  });
});

test('one page of rows becomes one request, and a bad row is named', () => {
  const payload = review.reviewPayload(
    [
      {check: open, status: 'Compliant', note: 'Checked'},
      {check: decided, status: 'Compliant', note: 'Seen in the portal'},
      {check: {id: 9, review_status: '', review_note: ''}, status: 'N/A', note: ''},
    ],
    FINAL
  );
  assert.deepEqual(payload.reviews, [{check: 7, status: 'Compliant', note: 'Checked', evidence: 'e7'}]);
  assert.deepEqual(payload.errors.map((problem) => problem.check), [9]);
});

test('a filter is encoded and an empty one left out', () => {
  assert.equal(review.queryString({state: 'all', page: 2, run: ''}), '?state=all&page=2');
  assert.equal(review.queryString({run: 'Example--123--2026 & co'}), '?run=Example--123--2026%20%26%20co');
  assert.equal(review.queryString({}), '');
});

test('each status has its own badge and an unknown one a plain badge', () => {
  assert.equal(review.statusBadge('Not-Compliant'), 'badge-danger');
  assert.equal(review.statusBadge('Manual'), review.statusBadge('Unknown'));
  assert.equal(review.statusBadge('<b>'), 'badge-light');
});

test('an upload says what was kept, what was refused and why', () => {
  const lines = cards.benchmarkUploadLines({
    accepted: [{file: 'a.tsv', notes: ['1 row(s) held as Unknown']}, {file: 'b.tsv', notes: []}],
    refused: [{file: 'notes.tsv', reason: 'Not a result file.'}],
    skipped: [{file: 'scope.log', reason: 'It holds no check, so it is not kept.'}],
  });
  assert.deepEqual(lines.map((line) => line.style), ['success', 'warning', 'danger', 'muted']);
  assert.equal(lines[0].text, '2 file(s) kept.');
  assert.match(lines[2].text, /notes\.tsv\. Not a result file\./);
  assert.deepEqual(cards.benchmarkUploadLines(null), []);
  assert.deepEqual(cards.benchmarkUploadLines({error: 'Too large.'}), [{style: 'danger', text: 'Too large.'}]);
});

test('counts name what is left to decide only when something is', () => {
  assert.equal(cards.benchmarkCounts({compliant: 3, not_compliant: 1, na: 2}), '3 compliant, 1 not compliant, 2 N/A');
  assert.equal(
    cards.benchmarkCounts({compliant: 3, not_compliant: 1, na: 0, unknown: 2, manual: 1}),
    '3 compliant, 1 not compliant, 0 N/A, 3 to decide'
  );
  assert.equal(cards.benchmarkCounts(undefined), '0 compliant, 0 not compliant, 0 N/A');
});

test('a row not read with certainty says so, with the status that was read', () => {
  assert.equal(review.doubtLine({boundary_doubt: false, status_as_read: 'Compliant'}), '');
  assert.equal(review.doubtLine(null), '');
  const line = review.doubtLine({boundary_doubt: true, status_as_read: 'Compliant'});
  assert.match(line, /could not be read with certainty/);
  assert.match(line, /status read from it was Compliant/);
  assert.match(line, /held as Unknown/);
  assert.doesNotMatch(review.doubtLine({boundary_doubt: true, status_as_read: ''}), /status read/);
});

test('an earlier decision is offered in words and is never the status', () => {
  assert.equal(review.priorLine({prior_status: ''}), '');
  const line = review.priorLine({
    prior_status: 'Compliant',
    prior_by: 'A. Analyst',
    prior_at: '2026-12-01T10:00:00+00:00',
    prior_note: 'Reviewed the list',
  });
  assert.match(line, /^Decided as Compliant by A\. Analyst on 2026-12-01, before the evidence for this check changed/);
  assert.match(line, /its result file or its long-details file was replaced/);
  assert.match(line, /no longer the check\u2019s status\. The note was: Reviewed the list$/);
  assert.match(review.priorLine({prior_status: 'N/A'}), /no longer the check\u2019s status\.$/);
  // Offering it sends nothing: the row is as untouched as any other.
  const check = {
    id: 9, review_status: '', review_note: '', prior_status: 'Compliant', prior_note: 'Reviewed the list',
  };
  assert.deepEqual(review.reviewEntry(check, '', '', FINAL), {skip: true});
});

test('a check whose details are in a file says whether the file is held', () => {
  assert.deepEqual(review.detailsFileState({wants_details_file: false}), {owed: false, text: ''});
  const owed = review.detailsFileState({
    wants_details_file: true, has_details_file: false, external_file_name: 'x.txt',
  });
  assert.equal(owed.owed, true);
  assert.match(owed.text, /has not been uploaded/);
  assert.deepEqual(
    review.detailsFileState({wants_details_file: true, has_details_file: true, external_file_name: 'EC2.txt'}),
    {owed: false, text: 'From EC2.txt:'}
  );
});

test('a decision says which evidence it was made on', () => {
  const check = {id: 11, review_status: '', review_note: '', evidence: 'abc123'};
  assert.equal(review.reviewEntry(check, 'Compliant', 'Seen', FINAL).entry.evidence, 'abc123');
  // Taking a decision off says it too: someone else may have decided the check since the page was loaded.
  const taken = review.reviewEntry({...check, review_status: 'N/A', review_note: 'x'}, '', '', FINAL);
  assert.deepEqual(taken, {entry: {check: 11, reset: true, evidence: 'abc123'}});
});

test('a check whose long-details file is not held is decided only by saying so', () => {
  const owed = {
    id: 12, review_status: '', review_note: '', evidence: 'e12', wants_details_file: true, has_details_file: false,
  };
  assert.equal(review.detailsOwed(owed), true);
  assert.match(review.reviewEntry(owed, 'Compliant', 'Seen', FINAL).error, /rests on other evidence/);
  assert.deepEqual(review.reviewEntry(owed, 'Compliant', 'Seen', FINAL, true), {
    entry: {check: 12, status: 'Compliant', note: 'Seen', evidence: 'e12', without_details: true},
  });
  // With its file held the tick is neither asked for nor sent.
  const held = {...owed, has_details_file: true};
  assert.equal(review.detailsOwed(held), false);
  assert.deepEqual(review.reviewEntry(held, 'Compliant', 'Seen', FINAL, true), {
    entry: {check: 12, status: 'Compliant', note: 'Seen', evidence: 'e12'},
  });
  assert.equal(review.detailsOwed({wants_details_file: false}), false);
  const payload = review.reviewPayload(
    [
      {check: owed, status: 'N/A', note: 'Not licensed', withoutDetails: true},
      {check: owed, status: 'N/A', note: 'x'},
    ],
    FINAL
  );
  assert.equal(payload.reviews.length, 1);
  assert.equal(payload.errors.length, 1);
});

test('a file kept before files were tied to one check is still owed', () => {
  const check = {
    wants_details_file: true, has_details_file: true, details_unverified: true, external_file_name: 'a.txt',
  };
  assert.equal(review.detailsOwed(check), true);
  const state = review.detailsFileState(check);
  assert.equal(state.owed, true);
  assert.match(state.text, /whose file it is was never recorded/);
});

test('a result file read with doubt says whether it was compared with the script\u2019s', () => {
  assert.equal(review.fileLine(null), '');
  assert.equal(
    review.fileLine({reconciled: false}), 'Not verified: not yet compared with the file the script wrote.');
  assert.equal(
    review.fileLine({
      reconciled: true,
      reconciled_by: 'A. Analyst',
      reconciled_at: '2026-12-19T09:00:00+00:00',
      reconciled_note: '12 checks',
    }),
    'Compared with the file the script wrote by A. Analyst on 2026-12-19: 12 checks'
  );
  assert.equal(review.fileLine({reconciled: true}), 'Compared with the file the script wrote.');
});

test('a record needs a note saying what it rests on', () => {
  assert.match(review.recordNote('   ').error, /what the record rests on/);
  assert.match(review.recordNote('x'.repeat(review.NOTE_MAX + 1)).error, /2000/);
  assert.deepEqual(review.recordNote('  Not purchased  '), {note: 'Not purchased'});
});

test('a row that is no check of the script is set aside, and only such a row', () => {
  const listed = {id: 20, review_status: '', review_note: '', evidence: 'e20', reviewable: true};
  const unlisted = {...listed, id: 21, evidence: 'e21', can_set_aside: true, list_doubt: 'unlisted'};
  assert.match(review.reviewEntry(listed, review.SET_ASIDE, 'Text of 1.1', FINAL).error, /final status/);
  assert.deepEqual(review.reviewEntry(unlisted, review.SET_ASIDE, ' Text of 1.1 ', FINAL), {
    entry: {check: 21, status: 'Not a check', note: 'Text of 1.1', evidence: 'e21'},
  });
  assert.match(review.reviewEntry(unlisted, review.SET_ASIDE, '', FINAL).error, /evidence or the reason/);
  // A row the script decided, in a file with no list to check it against: it can be set aside, not decided.
  const fixed = {...unlisted, id: 22, evidence: 'e22', reviewable: false, list_doubt: ''};
  assert.equal(review.reviewEntry(fixed, review.SET_ASIDE, 'One row too many', FINAL).entry.status, 'Not a check');
  assert.match(review.reviewEntry(fixed, 'Compliant', 'x', FINAL).error, /final status/);
  // Setting a row aside is not a decision on its details: no long-details file is asked for.
  const owed = {...unlisted, id: 23, evidence: 'e23', wants_details_file: true, has_details_file: false};
  assert.equal(review.reviewEntry(owed, review.SET_ASIDE, 'Text of 1.1', FINAL).entry.without_details, undefined);
  // And it is taken back like any decision.
  const aside = {...unlisted, review_status: 'Not a check', review_note: 'Text of 1.1'};
  assert.deepEqual(review.reviewEntry(aside, '', '', FINAL), {entry: {check: 21, reset: true, evidence: 'e21'}});
});

test('a row that is not on the script\u2019s list says why', () => {
  assert.equal(review.listLine({}), '');
  assert.equal(review.listLine(null), '');
  assert.match(review.listLine({list_doubt: 'unlisted'}), /does not carry the title of a check/);
  assert.match(review.listLine({list_doubt: 'repeated'}), /carries the same CIS number/);
  assert.match(review.listLine({list_doubt: 'repeated'}), /set it aside if it is not\.$/);
});

test('a comparison is recorded with the analyst\u2019s own count of the script\u2019s checks', () => {
  assert.deepEqual(review.recordCount(' 12 '), {rows: 12});
  assert.deepEqual(review.recordCount(0), {rows: 0});
  for (const bad of ['', null, undefined, '-1', '1.5', 'twelve', '1e3', '1234567']) {
    assert.match(review.recordCount(bad).error, /how many checks/);
  }
  assert.equal(
    review.fileLine({reconciled: true, reconciled_by: 'A. Analyst', reconciled_rows: 12, reconciled_note: 'ok'}),
    'Compared with the file the script wrote by A. Analyst (12 checks counted): ok'
  );
  // A file read by an earlier version is uploaded again: no comparison settles it.
  assert.equal(review.fileLine({can_reconcile: false, reconciled: true}), 'Not verified.');
});

test('a row of another area than its file is said to be so', () => {
  assert.match(review.listLine({list_doubt: 'other area'}), /another area of the benchmark/);
});

test('a comparison is sent with the tick, the count and what the page showed for the file', () => {
  const file = {id: 7, token: 'abc'};
  assert.match(review.reconcileBody(file, 'Compared', 3, false).error, /A count alone is not that/);
  assert.deepEqual(review.reconcileBody(file, 'Compared', 3, true), {
    body: {reconcile: {file: 7, note: 'Compared', rows: 3, compared: true, contract: 2, token: 'abc'}},
  });
  assert.deepEqual(review.reconcileBody(file, 'Compared', 3, true, 2).body.reconcile.contract, 2);
});

test('the comparison says it covers every field of a check, and an older page cannot record one', () => {
  assert.equal(review.COMPARISON_CONTRACT, 2);
  assert.match(review.COMPARED_LABEL, /number, title and status, and the whole of its Details and CIS Controls/);
  // The server asks for more than this page knows to ask the analyst.
  assert.match(review.reconcileBody({id: 7, token: 'abc'}, 'Compared', 3, true, 3).error, /Load the page again/);
});

test('a file with a row set aside as text of another check is corrected, not compared', () => {
  const file = {id: 7, token: 'abc', misplaced: 1, reconciled: false};
  assert.match(review.misplacedLine(file), /^1 row\(s\) set aside here are text of another check/);
  assert.match(review.misplacedLine(file), /upload that file in this one\u2019s place\.$/);
  assert.equal(review.reconcileBody(file, 'Compared', 2, true, 2).error, review.misplacedLine(file));
  assert.equal(review.fileLine(file), 'Not verified: a check of this file is kept without part of its own text.');
  assert.equal(review.misplacedLine({misplaced: 0}), '');
  assert.equal(review.misplacedLine(null), '');
});

test('setting a row of a script-layout file aside says what the row is', () => {
  const check = {
    id: 5, can_set_aside: true, aside_asks_kind: true, evidence: 'e1', review_status: '', review_note: '',
  };
  const aside = review.SET_ASIDE;
  assert.deepEqual(review.reviewEntry(check, aside, 'A line of 1.1.1', [], false, false).entry, {
    check: 5, status: aside, note: 'A line of 1.1.1', evidence: 'e1', separate: false,
  });
  assert.equal(review.reviewEntry(check, aside, 'Written twice', [], false, true).entry.separate, true);
  // Changing only what the row is said to be is a change.
  const held = Object.assign({}, check, {review_status: aside, review_note: 'Written twice', aside_separate: true});
  assert.deepEqual(review.reviewEntry(held, aside, 'Written twice', [], false, true), {skip: true});
  assert.equal(review.reviewEntry(held, aside, 'Written twice', [], false, false).entry.separate, false);
  // A record of a counted-records file is a row of its own: nothing is asked or sent.
  const record = Object.assign({}, check, {aside_asks_kind: false});
  assert.equal('separate' in review.reviewEntry(record, aside, 'Not a check', [], false, true).entry, false);
  const payload = review.reviewPayload([{check: check, status: aside, note: 'x', separate: true}], []);
  assert.equal(payload.reviews[0].separate, true);
});

test('a coverage record is sent with what the preview showed for the area', () => {
  const gap = {benchmark: 'foundations', area: 'networking', token: 't1', label: 'Networking'};
  assert.deepEqual(review.coverageBody('Run A', gap, 'Not purchased'), {
    coverage: {run: 'Run A', benchmark: 'foundations', area: 'networking', token: 't1', note: 'Not purchased'},
  });
  assert.deepEqual(review.coverageBody('Run A', gap, null), {
    coverage: {run: 'Run A', benchmark: 'foundations', area: 'networking', token: 't1', reset: true},
  });
});

test('the rows a file was read as are listed for the comparison', () => {
  assert.equal(review.rowsLine(null), '');
  assert.equal(review.rowsLine({rows: []}), '');
  const file = {
    rows: [
      {number: '1.1.1', status: 'Not-Compliant', set_aside: false},
      {number: '1.1.2', status: 'Compliant', set_aside: true, separate: false},
      {number: '1.1.2', status: 'Compliant', set_aside: true, separate: true},
      {number: '', status: 'Unknown', set_aside: false},
    ],
    rows_total: 6,
  };
  assert.equal(
    review.rowsLine(file),
    'Rows read from this file (2 set aside): 1.1.1 Not-Compliant; ' +
      '1.1.2 Compliant [set aside: text of another check]; 1.1.2 Compliant [set aside: a row of its own]; ' +
      '(no number) Unknown \u2026 and 2 more, in All checks.'
  );
  assert.equal(review.asideMark({set_aside: false}), '');
});

test('a decision held on a file of unknown attribution is said to be held, and is never unchanged', () => {
  assert.equal(review.heldLine({review_status: 'Compliant'}), '');
  const check = {
    id: 3,
    reviewable: true,
    review_status: 'Compliant',
    review_note: 'Approved apps only',
    reviewed_by: 'earlier.analyst',
    decision_untrusted: true,
    wants_details_file: true,
    has_details_file: true,
    details_unverified: true,
    evidence: 'e1',
  };
  assert.match(review.heldLine(check), /held and is not the check\u2019s status/);
  const statuses = ['Compliant', 'Not-Compliant', 'N/A'];
  // The same status and note are not "nothing changed": the decision has to be made again.
  assert.match(review.reviewEntry(check, 'Compliant', 'Approved apps only', statuses, false).error, /other evidence/);
  assert.deepEqual(review.reviewEntry(check, 'Compliant', 'Approved apps only', statuses, true).entry, {
    check: 3,
    status: 'Compliant',
    note: 'Approved apps only',
    evidence: 'e1',
    without_details: true,
  });
});
