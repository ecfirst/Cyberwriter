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
 * Adjust Overall, and a grade or score an analyst gave is kept.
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

// `const name = function(...) {...};` as the page writes it, braces matched.
function take(name) {
  const start = SOURCE.indexOf('const ' + name + ' = function(');
  assert.ok(start > 0, name + ' is in the page');
  let depth = 0;
  for (let index = SOURCE.indexOf('{', start); index < SOURCE.length; index += 1) {
    if (SOURCE[index] === '{') {
      depth += 1;
    } else if (SOURCE[index] === '}') {
      depth -= 1;
      if (depth === 0) {
        return SOURCE.slice(start, index + 1) + ';\n';
      }
    }
  }
  throw new Error('the end of ' + name + ' was not found');
}

function takeBetween(first, next) {
  const start = SOURCE.indexOf('const ' + first + ' =');
  const end = SOURCE.indexOf('const ' + next + ' =', start);
  assert.ok(start > 0 && end > start, first + ' is in the page');
  return SOURCE.slice(start, end);
}

/* ---- a small stand-in for the page ---- */

class Element {
  constructor(tag) {
    this.tagName = tag.toUpperCase();
    this.attributes = {};
    this.children = [];
    this.parentNode = null;
    this.className = '';
    this.textContent = '';
    this.id = '';
    this.listeners = {};
    this.selected = false;
    this.rawValue = '';
  }

  setAttribute(name, value) { this.attributes[name] = String(value); }

  getAttribute(name) { return name in this.attributes ? this.attributes[name] : null; }

  removeAttribute(name) { delete this.attributes[name]; }

  appendChild(child) {
    if (child.tagName === 'FRAGMENT') {
      child.children.slice().forEach((grandchild) => this.appendChild(grandchild));
      child.children = [];
      return child;
    }
    child.parentNode = this;
    this.children.push(child);
    return child;
  }

  insertBefore(child, reference) {
    child.parentNode = this;
    const index = reference ? this.children.indexOf(reference) : -1;
    if (index < 0) {
      this.children.push(child);
    } else {
      this.children.splice(index, 0, child);
    }
    return child;
  }

  get firstChild() { return this.children[0] || null; }

  set innerHTML(_value) { this.children = []; }

  addEventListener(type, handler) { (this.listeners[type] = this.listeners[type] || []).push(handler); }

  dispatch(type) { (this.listeners[type] || []).forEach((handler) => handler({target: this})); }

  get options() { return this.children.filter((child) => child.tagName === 'OPTION'); }

  get value() {
    if (this.tagName !== 'SELECT') {
      return this.rawValue;
    }
    let chosen = null;
    this.options.forEach((option) => { if (option.selected) { chosen = option; } });
    return (chosen || this.options[0] || {value: ''}).value;
  }

  set value(value) {
    if (this.tagName !== 'SELECT') {
      this.rawValue = String(value);
      return;
    }
    let found = false;
    this.options.forEach((option) => {
      option.selected = !found && option.value === value;
      found = found || option.selected;
    });
  }

  matches(selector) {
    const parsed = /^((?:\.[\w-]+)*)((?:\[[\w-]+\])*)$/.exec(selector);
    assert.ok(parsed, 'a selector the stand-in reads: ' + selector);
    const classes = parsed[1].split('.').filter(Boolean);
    const attributes = (parsed[2].match(/[\w-]+/g) || []);
    const own = this.className.split(/\s+/);
    return classes.every((name) => own.includes(name)) && attributes.every((name) => name in this.attributes);
  }

  querySelectorAll(selector) {
    const found = [];
    const walk = (node) => node.children.forEach((child) => {
      if (child.matches(selector)) { found.push(child); }
      walk(child);
    });
    walk(this);
    return found;
  }

  querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }

  // What a reader sees: its own text and that of everything in it.
  get text() { return [this.textContent].concat(this.children.map((child) => child.text)).join(' '); }
}

function page(state) {
  const body = new Element('body');
  const document = {
    body: body,
    createElement: (tag) => new Element(tag),
    createDocumentFragment: () => new Element('fragment'),
    querySelectorAll: (selector) => body.querySelectorAll(selector),
    getElementById: (id) => {
      const walk = (node) => {
        for (const child of node.children) {
          if (child.id === id) { return child; }
          const found = walk(child);
          if (found) { return found; }
        }
        return null;
      };
      return walk(body);
    },
  };
  const sandbox = {
    document: document,
    workbookState: state.workbook,
    scopingState: state.scoping,
    scopingWeights: {},
    scopingConfig: {iam: {label: 'IAM'}, internal: {label: 'Internal'}},
    riskScoreMap: {Low: {min: 0, max: 1.9}, Medium: {min: 2, max: 3.9}, High: {min: 4, max: 6}},
    riskLabels: ['Low', 'Medium', 'High'],
    areaScoreExponent: 3,
    overallScoreExponent: 2,
    wirelessOverallWeight: 0.9,
    ATTACK_PATHS_METRICS: [],
    optionScoring: {},
    updateWorkbookCardProgress: () => {},
  };
  vm.createContext(sandbox);
  vm.runInContext(
    take('toPositiveNumber')
    + take('scopeSelected')
    + take('titleize')
    + take('scoreToRisk')
    + take('weightedPowerMean')
    + take('buildOverallAreaWeights')
    + take('updateTotalsAndGrades')
    + take('buildAttackPathsScoreBlock')
    + take('computeOverallFromGrades')
    + take('manualGradeHint')
    + take('withheldGradeKeys')
    + takeBetween('WITHHELD_GRADE_TEXT', 'withheldGradeHint')
    + take('withheldGradeHint')
    + take('renderGradeFields')
    + take('adjustOverallGrade')
    + take('gradesPayload')
    + 'this.buildAttackPathsScoreBlock = buildAttackPathsScoreBlock;'
    + 'this.renderGradeFields = renderGradeFields;'
    + 'this.adjustOverallGrade = adjustOverallGrade;'
    + 'this.gradesPayload = gradesPayload;'
    + 'this.computeOverallFromGrades = computeOverallFromGrades;',
    sandbox
  );

  // The Scoring card's groups, as renderScoringGroups draws them: IAM with the
  // Attack Paths block and one other option, Internal with one option.
  function scoreBox(category, option, value) {
    const input = new Element('input');
    input.className = 'form-control workbook-score-input';
    input.setAttribute('data-category', category);
    input.setAttribute('data-option', option);
    input.value = value;
    return input;
  }
  function group(category, boxes) {
    const card = new Element('div');
    card.className = 'card mb-2 workbook-score-group';
    card.setAttribute('data-category', category);
    boxes.forEach((box) => card.appendChild(box));
    ['workbook-score-total', 'workbook-score-grade'].forEach((name) => {
      const display = new Element('div');
      display.className = name;
      card.appendChild(display);
    });
    return card;
  }
  body.appendChild(group('iam', [
    sandbox.buildAttackPathsScoreBlock('iam', 'ad_attack_paths'),
    scoreBox('iam', 'mfa', String(state.otherIamScore)),
  ]));
  body.appendChild(group('internal', [scoreBox('internal', 'os', '1')]));
  const grades = new Element('div');
  grades.id = 'workbook-grades-fields';
  body.appendChild(grades);
  sandbox.renderGradeFields();

  const select = (key) => document.getElementById('grade-' + key);
  return {
    sandbox: sandbox,
    document: document,
    select: select,
    total: (key) => body.querySelectorAll('.workbook-score-group')
      .find((card) => card.getAttribute('data-category') === key)
      .querySelector('.workbook-score-total').textContent,
    hint: (key) => select(key).parentNode.text,
    choose: (key, value) => { select(key).value = value; select(key).dispatch('change'); },
  };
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
