/*
 * A small stand-in for the project page, for the tests of its Scoring
 * groups, its Grades dialog and how it applies a workbook answer.
 *
 * The page's own functions are taken out of
 * templates/rolodex/project_detail.html as they are written there and run
 * on a few stand-in elements, so a test reads what the page itself would
 * draw. Used by withheld_grades.test.js and by replay_workbook_answers.js,
 * which a Django test runs on the answers the server really gives.
 */
'use strict';

const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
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

function newDocument() {
  const body = new Element('body');
  return {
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
}

const DEFAULT_RISK_SCORE_MAP = {Low: {min: 0, max: 1.9}, Medium: {min: 2, max: 3.9}, High: {min: 4, max: 6}};

// The score boxes besides Attack Paths: each option's stored score, as renderScoringGroups draws them.
function storedBoxes(workbook, category) {
  const grades = (workbook.external_internal_grades || {})[category] || {};
  return Object.keys(grades)
    .filter((key) => key !== 'ad_attack_paths' && grades[key] && typeof grades[key] === 'object')
    .filter((key) => typeof grades[key].score === 'number')
    .map((key) => [key, String(grades[key].score)]);
}

/*
 * The page with `state`: {workbook, scoping, riskScoreMap?, boxes?}. `boxes(category)`
 * gives the score boxes besides Attack Paths as [option, value] pairs; by default the
 * options' stored scores. The Scoring groups and the Grades dialog are drawn again
 * whenever the page would draw them again (refreshWorkbookUi).
 */
function page(state) {
  const document = newDocument();
  const body = document.body;
  const riskScoreMap = state.riskScoreMap || DEFAULT_RISK_SCORE_MAP;
  const sandbox = {
    document: document,
    workbookState: state.workbook,
    scopingState: state.scoping,
    scopingWeights: {},
    scopingConfig: {iam: {label: 'IAM'}, internal: {label: 'Internal'}},
    riskScoreMap: riskScoreMap,
    riskLabels: Object.keys(riskScoreMap),
    areaScoreExponent: 3,
    overallScoreExponent: 2,
    wirelessOverallWeight: 0.9,
    ATTACK_PATHS_METRICS: [],
    optionScoring: {},
    optionCardSchemas: {},
    updateWorkbookCardProgress: () => {},
    updateDataArtifactsState: () => {},
    refreshProjectDataTabs: () => {},
    refreshWorkbookUi: () => draw(),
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
    + take('heldWithheldAttackPaths')
    + take('keepWithheldAttackPaths')
    + take('handleWorkbookUpdateResponse')
    + 'this.buildAttackPathsScoreBlock = buildAttackPathsScoreBlock;'
    + 'this.renderGradeFields = renderGradeFields;'
    + 'this.adjustOverallGrade = adjustOverallGrade;'
    + 'this.gradesPayload = gradesPayload;'
    + 'this.computeOverallFromGrades = computeOverallFromGrades;'
    + 'this.handleWorkbookUpdateResponse = handleWorkbookUpdateResponse;',
    sandbox
  );

  const boxes = state.boxes || ((category) => storedBoxes(sandbox.workbookState, category));

  function scoreBox(category, option, value) {
    const input = new Element('input');
    input.className = 'form-control workbook-score-input';
    input.setAttribute('data-category', category);
    input.setAttribute('data-option', option);
    input.value = value;
    return input;
  }
  function group(category) {
    const card = new Element('div');
    card.className = 'card mb-2 workbook-score-group';
    card.setAttribute('data-category', category);
    if (category === 'iam') {
      card.appendChild(sandbox.buildAttackPathsScoreBlock('iam', 'ad_attack_paths'));
    }
    boxes(category).forEach(([option, value]) => card.appendChild(scoreBox(category, option, value)));
    ['workbook-score-total', 'workbook-score-grade'].forEach((name) => {
      const display = new Element('div');
      display.className = name;
      card.appendChild(display);
    });
    return card;
  }
  // The Scoring card's groups, then the Grades dialog, as the page draws them.
  function draw() {
    body.children = [];
    Object.keys(state.scoping)
      .filter((category) => state.scoping[category] && state.scoping[category].selected)
      .forEach((category) => body.appendChild(group(category)));
    const grades = new Element('div');
    grades.id = 'workbook-grades-fields';
    body.appendChild(grades);
    sandbox.renderGradeFields();
  }
  draw();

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
    // As the page applies a workbook answer (handleWorkbookUpdateResponse), drawing again.
    answer: (data) => sandbox.handleWorkbookUpdateResponse(JSON.parse(JSON.stringify(data)), {}),
  };
}

module.exports = {page, take, takeBetween, Element};
