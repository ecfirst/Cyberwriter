/*
 * The Scoring card's own area total (review finding CW-01).
 *
 * The page works a total out as the scores are typed, with its own copy of
 * weighted_power_mean (rolodex/workbook_entry.py). This takes that function
 * out of templates/rolodex/project_detail.html as it is written there and
 * runs it on the cases the server is tested with
 * (rolodex/tests/test_ca_part_c_review.py, ZeroWeightTests), so the two
 * cannot give different totals. Also the AD threshold check the page uses
 * to mark a field (finding CW-C06).
 *
 * Run with `node --test ghostwriter/rolodex/tests/js/`.
 */
'use strict';

const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const TEMPLATE = path.join(__dirname, '..', '..', 'templates', 'rolodex', 'project_detail.html');
const SOURCE = fs.readFileSync(TEMPLATE, 'utf8');

function take(name, endMarker) {
  const start = SOURCE.indexOf('const ' + name + ' = function(');
  assert.ok(start > 0, name + ' is in the page');
  const end = SOURCE.indexOf(endMarker, start);
  assert.ok(end > start, 'the end of ' + name + ' was found');
  return SOURCE.slice(start, end);
}

const sandbox = {};
vm.createContext(sandbox);
vm.runInContext(
  'const toPositiveNumber = function(value, fallback) {'
  + '  const parsed = parseFloat(value); return Number.isNaN(parsed) ? fallback : parsed; };\n'
  + take('weightedPowerMean', '// Per-area weights for the overall grade.')
  + '\nthis.weightedPowerMean = weightedPowerMean;',
  sandbox
);

// As the page builds them: one entry per score box that holds a number,
// and whether any option in scope carries a weight.
function mean(scores, weights, exponent) {
  const entries = [];
  Object.keys(scores).forEach(function (option) {
    if (scores[option] === null) { return; }
    const weight = weights[option];
    entries.push({value: scores[option], weight: typeof weight === 'number' ? weight : 0});
  });
  const anyWeighted = Object.keys(weights).some(function (option) { return weights[option] > 0; });
  return sandbox.weightedPowerMean(entries, exponent || 1, anyWeighted);
}

test('a zero-weight score alone is not a total while a weighted option waits', function () {
  [1, 6, 3.5].forEach(function (score) {
    assert.strictEqual(mean({os: null, configuration: score}, {os: 1, configuration: 0}), null);
  });
});

test('a zero-weight score does not move a weighted one', function () {
  [1, 6].forEach(function (other) {
    assert.strictEqual(mean({os: 4, configuration: other}, {os: 1, configuration: 0}), 4);
    assert.strictEqual(mean({os: 4, configuration: other}, {os: 1, configuration: 0}, 3), 4);
  });
});

test('weighted scores are renormalised over those assessed', function () {
  const weights = {a: 0.5, b: 0.3, c: 0.2, z: 0};
  assert.strictEqual(mean({a: 2, b: 4, c: null, z: 6}, weights), 2.8);
  assert.strictEqual(mean({a: null, b: 4, c: 2, z: 1}, weights), 3.2);
  assert.strictEqual(mean({a: 2, b: 4, c: 6, z: null}, weights), 3.4);
});

test('all weights zero is equal shares', function () {
  assert.strictEqual(mean({a: 2, b: 4}, {a: 0, b: 0}), 3);
  assert.strictEqual(mean({a: 2, b: null}, {a: 0, b: 0}), 2);
});

test('nothing scored is nothing', function () {
  assert.strictEqual(mean({a: null}, {a: 1}), null);
  assert.strictEqual(mean({}, {a: 1}), null);
});

/* ---- the AD threshold marker ---- */

const flagSandbox = {};
vm.createContext(flagSandbox);
vm.runInContext(
  'const normalizeNumber = function(value) {'
  + '  if (value === null || typeof value === "undefined" || value === "") { return null; }'
  + '  const number = Number(value); return Number.isFinite(number) ? number : null; };\n'
  + 'const adFieldThresholdMap = {generic_accounts: "generic_accounts_pct", total_accounts: "min_enabled_ratio"};\n'
  + 'const thresholds = {generic_accounts_pct: {value: 0.05, type: "percent_of_enabled"},'
  + '  min_enabled_ratio: {value: 0.75, type: "min_ratio"}};\n'
  + 'const resolveAdThreshold = function(key) { return thresholds[key]; };\n'
  + take('shouldFlagAdField', 'const normalizeComplianceValue')
  + '\nthis.shouldFlagAdField = shouldFlagAdField;',
  flagSandbox
);
const flag = flagSandbox.shouldFlagAdField;

test('a count with no enabled accounts to set it against is not marked', function () {
  assert.strictEqual(flag({generic_accounts: 2}, 'generic_accounts'), false);
  assert.strictEqual(flag({generic_accounts: 2, enabled_accounts: 0}, 'generic_accounts'), false);
  assert.strictEqual(flag({generic_accounts: 60, enabled_accounts: 1000}, 'generic_accounts'), true);
  assert.strictEqual(flag({generic_accounts: 50, enabled_accounts: 1000}, 'generic_accounts'), false);
  assert.strictEqual(
    flag({generic_accounts: 60, enabled_accounts: 1000, total_accounts: 900}, 'generic_accounts'), false);
});

test('the enabled ratio needs both totals, and they must agree', function () {
  assert.strictEqual(flag({total_accounts: 100}, 'total_accounts'), false);
  assert.strictEqual(flag({total_accounts: 100, enabled_accounts: 120}, 'total_accounts'), false);
  assert.strictEqual(flag({total_accounts: 100, enabled_accounts: 75}, 'total_accounts'), false);
  assert.strictEqual(flag({total_accounts: 100, enabled_accounts: 74}, 'total_accounts'), true);
  assert.strictEqual(flag({total_accounts: 100, enabled_accounts: 0}, 'total_accounts'), true);
});

/* ---- a typed score nobody is on record as having decided (finding CW-C08) ---- */

const confirmSandbox = {};
vm.createContext(confirmSandbox);
vm.runInContext(
  take('scoreNeedsConfirming', 'const buildConfirmScoreNote')
  + '\nthis.scoreNeedsConfirming = scoreNeedsConfirming;'
  + '\nthis.pendingConfirmation = pendingConfirmation;',
  confirmSandbox
);
const needsConfirming = confirmSandbox.scoreNeedsConfirming;
const pendingConfirmation = confirmSandbox.pendingConfirmation;

test('the page offers to confirm the scores the server leaves out of calibration', function () {
  const typed = {score: 3, score_source: 'typed', score_typed_by: 'analyst', score_typed_at: '2026-12-01T10:00:00'};
  // As rolodex/scoring/provenance.py judges them (ScoreReferenceTests).
  assert.strictEqual(needsConfirming({score: 3, score_source: 'typed'}), true);
  assert.strictEqual(needsConfirming({score: 3, score_source: 'typed', score_typed_by: 'analyst'}), true);
  assert.strictEqual(needsConfirming(Object.assign({}, typed, {score_typed_via: 'import'})), true);
  assert.strictEqual(needsConfirming(typed), false);
  assert.strictEqual(needsConfirming(Object.assign({}, typed, {score_typed_via: 'confirmed'})), false);
  assert.strictEqual(needsConfirming({score: null, score_source: 'typed'}), false);
  assert.strictEqual(needsConfirming({score: 3, score_source: 'computed'}), false);
  assert.strictEqual(needsConfirming({score: 3, score_source: 'override'}), false);
  assert.strictEqual(needsConfirming(null), false);
});

test('a confirmation is sent for the score the page showed, and only while the box still holds it', function () {
  // Review round 3, CW-C08. The server checks it again against what is stored
  // (ConfirmationHelperTests); this is what the page sends, and when it sends nothing.
  assert.strictEqual(pendingConfirmation('4', '4', false), 4);
  assert.strictEqual(pendingConfirmation('4', '4.0', false), 4);
  assert.strictEqual(pendingConfirmation('2.5', '2.5', false), 2.5);
  // The box was changed after the score was confirmed: a change is saved, nothing is confirmed.
  assert.strictEqual(pendingConfirmation('4', '2', false), null);
  assert.strictEqual(pendingConfirmation('4', '', false), null);
  assert.strictEqual(pendingConfirmation('4', '4.1', false), null);
  // Handed back to the computed score: nothing is confirmed, whatever the box holds.
  assert.strictEqual(pendingConfirmation('4', '4', true), null);
  // Nothing was confirmed.
  assert.strictEqual(pendingConfirmation(null, '4', false), null);
  assert.strictEqual(pendingConfirmation('', '', false), null);
  assert.strictEqual(pendingConfirmation('x', 'x', false), null);
});

test('the page posts each confirmation with its score, and withdraws one the server refused', function () {
  const collect = SOURCE.slice(
    SOURCE.indexOf('const collectScoreConfirmations = function('),
    SOURCE.indexOf('const buildAdvisoryScoreNote = function(')
  );
  assert.ok(collect.includes('confirmed[category][option] = score;'), 'the score goes with the option');
  assert.ok(!collect.includes('.push(option)'), 'no confirmation by name alone');
  const note = take('buildConfirmScoreNote', 'const buildConfirmedScoreNote');
  assert.ok(note.includes("input.setAttribute('data-confirmed', String(entry.score))"),
    'what is confirmed is the stored score the page showed');
  assert.ok(note.includes("'workbook:confirmation-refused'"), 'a refusal withdraws the pending confirmation');
  assert.ok(!/Recorded as confirmed/.test(SOURCE), 'nothing is called recorded before the server has it');
  assert.ok(SOURCE.includes("error.field.indexOf('score_confirmations') === 0"),
    'the save handler tells the note when the confirmation was refused');
});

/* ---- a page older than the stored scores does not type over them ---- */

const boxSandbox = {};
vm.createContext(boxSandbox);
vm.runInContext(
  take('scoreFromBox', '// The option\'s own stored score') + '\nthis.scoreFromBox = scoreFromBox;',
  boxSandbox
);
const scoreFromBox = boxSandbox.scoreFromBox;

test('what a box showed is read the same way as what it posts', function () {
  // rolodex/tests/test_stale_score_page.py has what the server does with the two.
  assert.strictEqual(scoreFromBox('4'), 4);
  assert.strictEqual(scoreFromBox('3.5'), 3.5);
  assert.strictEqual(scoreFromBox(''), null);
  assert.strictEqual(scoreFromBox(null), null);
  assert.strictEqual(scoreFromBox('x'), null);
  assert.strictEqual(scoreFromBox('9'), 6);
  assert.strictEqual(scoreFromBox('-1'), 0);
  const posted = take('getScoresFromInputs', '// What each score box held');
  const shown = take('getScoresShown', 'const updateTotalsAndGrades');
  assert.ok(posted.includes('scoreFromBox(input.value)'), 'the posted score');
  assert.ok(shown.includes("scoreFromBox(input.getAttribute('data-shown'))"), 'the shown score');
  assert.ok(SOURCE.includes('scores_shown: getScoresShown(),'), 'it is sent with the scores');
  // Set where the box is drawn from the option's own stored score, and not from its earlier name.
  assert.ok(SOURCE.includes("input.setAttribute('data-shown', input.value);"));
  assert.ok(SOURCE.includes("typeof scoreValue !== 'number' || getOwnScoreValue(categoryKey, optionKey) !== null"));
});
