/*
 * Draw the project page's Grades dialog from what the page was given, apply
 * each workbook answer in turn as the page does (handleWorkbookUpdateResponse),
 * and print what the dialog shows after each: for a Django test to run on the
 * answers the server really gives (test_ad_deferred_checks.py).
 *
 *   node replay_workbook_answers.js <input.json>
 *
 * The input: {"risk_score_map": ..., "scoping": ..., "workbook": ..., "answers": [...]},
 * the first three as the page's context holds them. The output, on one line:
 * one entry for the page as drawn and one for each answer, each giving the
 * IAM and overall grades shown ("" for none) and whether each says it is not
 * available because of an earlier version.
 */
'use strict';

const fs = require('node:fs');
const harness = require('./page_harness');

const input = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const shown = harness.page({
  workbook: input.workbook,
  scoping: input.scoping,
  riskScoreMap: input.risk_score_map,
});

function read() {
  const entry = {};
  ['iam', 'overall'].forEach((key) => {
    const select = shown.select(key);
    entry[key] = select ? select.value : null;
    entry[key + '_withheld'] = Boolean(select && /earlier version/.test(shown.hint(key)));
  });
  return entry;
}

const seen = [read()];
input.answers.forEach((answer) => {
  shown.answer(answer);
  seen.push(read());
});
process.stdout.write(JSON.stringify(seen) + '\n');
