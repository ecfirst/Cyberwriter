/*
 * The Grades dialog when the AD attack path results were worked out by an
 * earlier version and could not be worked out again (review CW-AD-02,
 * round 4).
 *
 * The server leaves out the Attack Paths score, the IAM grade and the
 * overall grade, and says which on the option's entry
 * (withhold_stale_attack_paths, rolodex/ad_attack_paths_scoring.py). This
 * takes the page's own functions out of templates/rolodex/project_detail.html
 * as they are written there, draws the Scoring groups and the Grades dialog
 * on a small stand-in for the page, and reads the selects they leave: no
 * grade is worked out from part of the evidence, by the dialog or by
 * Adjust Overall, and a grade or score an analyst gave is kept. An answer
 * that does not say its attack-path values are current does not bring back
 * values the page holds as withheld (round 5).
 *
 * Run with `node --test ghostwriter/rolodex/tests/js/`.
 */
'use strict';

const assert = require('node:assert');
const test = require('node:test');
const harness = require('./page_harness');

// The page with an IAM group (Attack Paths and one other option) and an Internal group of one option.
function page(state) {
  return harness.page(Object.assign({}, state, {
    boxes: (category) => (category === 'iam' ? [['mfa', String(state.otherIamScore)]] : [['os', '1']]),
  }));
}

// What the server's withheld copy holds (withhold_stale_attack_paths).
function withheldState(changes) {
  const options = changes || {};
  const attackPaths = Object.assign(
    {projection_withheld: true, score: null, risk: null, score_withheld: true, grades_withheld: ['iam', 'overall']},
    options.attackPaths || {}
  );
  return {
    workbook: {
      external_internal_grades: {
        iam: {ad_attack_paths: attackPaths, total: null, grade: null},
        internal: {total: 1, grade: 'Low'},
      },
      report_card: Object.assign({iam: null, internal: 'Low', overall: null}, options.reportCard || {}),
      report_card_manual: options.manual || [],
    },
    scoping: {iam: {selected: true}, internal: {selected: true}},
    otherIamScore: options.otherIamScore === undefined ? 2 : options.otherIamScore,
  };
}

test('a withheld IAM contribution leaves no IAM total and no overall grade worked out from the rest', () => {
  const shown = page(withheldState());
  assert.strictEqual(shown.total('iam'), '—');
  assert.strictEqual(shown.total('internal'), '1.0');
  assert.strictEqual(shown.select('iam').value, '');
  assert.strictEqual(shown.select('internal').value, 'Low');
  assert.strictEqual(shown.select('overall').value, '');
  assert.strictEqual(shown.select('overall').options[0].textContent, 'Not available');
  assert.match(shown.hint('overall'), /worked out by an earlier version/);
  assert.match(shown.hint('iam'), /worked out by an earlier version/);
  // What the page would have worked out without the server's word: an area
  // that was not assessed is left out, as it always has been.
  assert.strictEqual(shown.sandbox.computeOverallFromGrades({iam: null, internal: 'Low'}), 'Low');
});

test('an unrelated save posts the withheld grades blank and marks nothing as set by hand', () => {
  const shown = page(withheldState());
  assert.deepStrictEqual(JSON.parse(JSON.stringify(shown.sandbox.gradesPayload())), {
    grades: {iam: null, internal: 'Low', overall: null},
    grades_edited: [],
  });
});

test('Adjust Overall works out nothing while the IAM grade is missing, and nothing is marked changed', () => {
  const shown = page(withheldState());
  assert.strictEqual(shown.sandbox.adjustOverallGrade(), null);
  assert.strictEqual(shown.select('overall').value, '');
  assert.strictEqual(shown.select('overall').getAttribute('data-grade-edited'), null);
  assert.deepStrictEqual(Array.from(shown.sandbox.gradesPayload().grades_edited), []);
});

test('a grade the analyst chooses is theirs: Adjust Overall then counts it, and the save says so', () => {
  const shown = page(withheldState());
  shown.choose('iam', 'High');
  assert.strictEqual(shown.sandbox.adjustOverallGrade(), 'Medium');
  assert.strictEqual(shown.select('overall').value, 'Medium');
  const payload = shown.sandbox.gradesPayload();
  assert.deepStrictEqual(Array.from(payload.grades_edited).sort(), ['iam', 'overall']);
  // Or the overall grade chosen directly.
  const other = page(withheldState());
  other.choose('overall', 'High');
  assert.deepStrictEqual(JSON.parse(JSON.stringify(other.sandbox.gradesPayload())), {
    grades: {iam: null, internal: 'Low', overall: 'High'},
    grades_edited: ['overall'],
  });
});

test('an overall grade set by hand is kept, and said to be', () => {
  const shown = page(withheldState({
    attackPaths: {grades_withheld: ['iam']}, reportCard: {overall: 'High'}, manual: ['overall'],
  }));
  assert.strictEqual(shown.select('overall').value, 'High');
  assert.match(shown.hint('overall'), /Set by hand/);
  assert.doesNotMatch(shown.hint('overall'), /earlier version/);
  assert.strictEqual(shown.select('iam').value, '');
});

test('an IAM grade set by hand is kept while the overall grade stays not available', () => {
  const shown = page(withheldState({
    attackPaths: {grades_withheld: ['overall']}, reportCard: {iam: 'Medium'}, manual: ['iam'],
  }));
  assert.strictEqual(shown.select('iam').value, 'Medium');
  assert.strictEqual(shown.select('overall').value, '');
  assert.match(shown.hint('overall'), /earlier version/);
});

test('an analyst score for Attack Paths is kept and counts toward the area', () => {
  const shown = page(withheldState({
    attackPaths: {
      score: 5, risk: 'High', score_source: 'override', score_withheld: undefined, grades_withheld: undefined,
    },
    reportCard: {iam: null, overall: null},
  }));
  const box = shown.document.getElementById('score-iam-ad_attack_paths');
  assert.strictEqual(box.value, '5');
  assert.strictEqual(box.getAttribute('data-withheld'), null);
  // (5³ + 2³) / 2, cube root, to one place.
  assert.strictEqual(shown.total('iam'), '4.1');
  assert.strictEqual(shown.select('iam').value, 'High');
  assert.strictEqual(shown.select('overall').value, 'Medium');
});

test('a score that was blank before the projection went stale counts as blank always did', () => {
  const shown = page(withheldState({
    attackPaths: {score_withheld: undefined, grades_withheld: undefined},
    reportCard: {iam: null, overall: null},
  }));
  assert.strictEqual(shown.document.getElementById('score-iam-ad_attack_paths').getAttribute('data-withheld'), null);
  assert.strictEqual(shown.total('iam'), '2.0');
  assert.strictEqual(shown.select('iam').value, 'Medium');
  // (2² + 1²) / 2, square root: 1.6.
  assert.strictEqual(shown.select('overall').value, 'Low');
});

test('what a save answers with, worked out again, clears the withheld state', () => {
  const state = withheldState();
  const shown = page(state);
  assert.strictEqual(shown.select('overall').value, '');
  // As handleWorkbookUpdateResponse applies the answer, then draws again.
  Object.assign(state.workbook, {
    external_internal_grades: {
      iam: {ad_attack_paths: {score: 6, risk: 'High'}, total: 4.6, grade: 'High'},
      internal: {total: 1, grade: 'Low'},
    },
    report_card: {iam: 'High', internal: 'Low', overall: 'Medium'},
  });
  const redrawn = page(state);
  assert.strictEqual(redrawn.select('iam').value, 'High');
  assert.strictEqual(redrawn.select('overall').value, 'Medium');
  assert.doesNotMatch(redrawn.hint('overall'), /earlier version/);
  assert.strictEqual(redrawn.sandbox.adjustOverallGrade(), 'Medium');
});

test('with nothing withheld, an area with no scores is left out of the overall grade as before', () => {
  const state = withheldState({otherIamScore: ''});
  state.workbook.external_internal_grades.iam = {total: null, grade: null};
  const shown = page(state);
  assert.strictEqual(shown.total('iam'), '—');
  assert.strictEqual(shown.select('overall').value, 'Low');
  assert.strictEqual(shown.select('overall').getAttribute('data-withheld'), null);
});

/* ---- applying a workbook answer (handleWorkbookUpdateResponse), round 5 ---- */

// The whole workbook an upload answers with, as stored: the Attack Paths score and the
// grades of the earlier rules, no withheld marks.
function storedWorkbook(changes) {
  const options = changes || {};
  return {
    external_internal_grades: {
      iam: {ad_attack_paths: {score: 6, risk: 'High', score_source: 'computed'}, total: 6, grade: 'High'},
      internal: {total: options.internalTotal || 1, grade: options.internalGrade || 'Low'},
    },
    report_card: {iam: 'High', internal: options.internalGrade || 'Low', overall: 'High'},
    report_card_manual: [],
    ad_attack_paths: {domains: [{domain: 'corp.example.test', pre_win2000_access: 1}]},
  };
}

function withheldPage() {
  const shown = page(withheldState());
  shown.sandbox.workbookState.ad_attack_paths = {
    domains: [{domain: 'corp.example.test', pre_win2000_access: null, pre_win2000_access_state: 'not available'}],
  };
  return shown;
}

function assertWithheld(shown) {
  assert.strictEqual(shown.select('iam').value, '');
  assert.strictEqual(shown.select('overall').value, '');
  assert.match(shown.hint('iam'), /earlier version/);
  assert.match(shown.hint('overall'), /earlier version/);
  assert.strictEqual(shown.total('iam'), '—');
}

test('an answer that withholds the values keeps the grades not available', () => {
  const shown = withheldPage();
  const answer = withheldState().workbook;
  answer.report_card.internal = 'Medium';
  answer.external_internal_grades.internal = {total: 3, grade: 'Medium'};
  shown.answer({workbook_data: answer, attack_paths_current: false});
  assertWithheld(shown);
  // The rest of the answer is applied.
  assert.strictEqual(shown.select('internal').value, 'Medium');
});

test('an answer that says nothing of the values does not bring back those of the earlier rules', () => {
  const shown = withheldPage();
  shown.answer({workbook_data: storedWorkbook({internalTotal: 3, internalGrade: 'Medium'})});
  assertWithheld(shown);
  const state = shown.sandbox.workbookState;
  assert.strictEqual(state.external_internal_grades.iam.ad_attack_paths.score, null);
  assert.strictEqual(state.report_card.iam, null);
  assert.strictEqual(state.report_card.overall, null);
  assert.strictEqual(state.ad_attack_paths.domains[0].pre_win2000_access, null);
  // What else it holds is applied.
  assert.strictEqual(shown.select('internal').value, 'Medium');
  assert.strictEqual(state.report_card.internal, 'Medium');
  // Nor does an answer that says they are not current but carries no marks.
  const other = withheldPage();
  other.answer({workbook_data: storedWorkbook(), attack_paths_current: false});
  assertWithheld(other);
});

test('an answer whose values were worked out again shows its grades', () => {
  const shown = withheldPage();
  const answer = storedWorkbook();
  answer.external_internal_grades.iam = {ad_attack_paths: {score: 3, risk: 'Medium'}, total: 3, grade: 'Medium'};
  answer.report_card = {iam: 'Medium', internal: 'Low', overall: 'Low'};
  shown.answer({workbook_data: answer, attack_paths_current: true});
  assert.strictEqual(shown.select('iam').value, 'Medium');
  assert.strictEqual(shown.select('overall').value, 'Low');
  assert.doesNotMatch(shown.hint('overall'), /earlier version/);
  assert.strictEqual(shown.sandbox.workbookState.ad_attack_paths.domains[0].pre_win2000_access, 1);
  // After it, a later answer applies as answers always have.
  shown.answer({workbook_data: {report_card: {iam: 'High', internal: 'Low', overall: 'Medium'}}});
  assert.strictEqual(shown.select('overall').value, 'Medium');
});

test('with nothing withheld an answer applies as it always has', () => {
  const state = withheldState({otherIamScore: ''});
  state.workbook.external_internal_grades.iam = {total: null, grade: null};
  const shown = page(state);
  shown.answer({workbook_data: storedWorkbook()});
  assert.strictEqual(shown.select('iam').value, 'High');
  assert.strictEqual(shown.select('overall').value, 'High');
});
