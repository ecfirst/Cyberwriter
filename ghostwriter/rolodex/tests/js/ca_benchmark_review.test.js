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
const open = {id: 7, review_status: '', review_note: ''};
const decided = {id: 8, review_status: 'Compliant', review_note: 'Seen in the portal'};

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
    entry: {check: 7, status: 'N/A', note: 'No such feature'},
  });
  assert.deepEqual(review.reviewEntry(decided, '', 'Seen in the portal', FINAL), {entry: {check: 8, reset: true}});
  assert.deepEqual(review.reviewEntry(decided, 'Not-Compliant', 'Two found', FINAL), {
    entry: {check: 8, status: 'Not-Compliant', note: 'Two found'},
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
  assert.deepEqual(payload.reviews, [{check: 7, status: 'Compliant', note: 'Checked'}]);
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
