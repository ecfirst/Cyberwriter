/*
 * Behaviour tests for static/js/ca_scope_panel.js (review finding CW-07).
 *
 * Run by ghostwriter/rolodex/tests/test_ca_remediation.py with `node --test`.
 * The script is loaded into a small stand-in for the page: enough of the DOM
 * for the panel to read and write its inputs, a fetch whose answers the test
 * releases in whatever order it likes, and timers the test runs by hand.
 */
'use strict';

const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const SCRIPT = process.env.PANEL_SCRIPT ||
  path.join(__dirname, '..', '..', '..', 'static', 'js', 'ca_scope_panel.js');
const SOURCE = fs.readFileSync(SCRIPT, 'utf8');

/* ---- a stand-in for the page ---- */

function camel(name) {
  return name.replace(/^data-/, '').replace(/-([a-z])/g, function (_m, c) { return c.toUpperCase(); });
}

function matchesOne(el, selector) {
  const parts = selector.trim().match(/^([a-zA-Z]+)?((?:\.[\w-]+)*)((?:\[[^\]]+\])*)$/);
  if (!parts) { return false; }
  if (parts[1] && el.tagName !== parts[1].toUpperCase()) { return false; }
  const classes = parts[2] ? parts[2].split('.').filter(Boolean) : [];
  for (const name of classes) {
    if ((' ' + el.className + ' ').indexOf(' ' + name + ' ') < 0) { return false; }
  }
  const attrs = parts[3] ? parts[3].match(/\[[^\]]+\]/g) : [];
  for (const raw of attrs) {
    const pair = raw.slice(1, -1).match(/^([\w-]+)(?:="([^"]*)")?$/);
    if (!pair) { return false; }
    let actual;
    if (pair[1].indexOf('data-') === 0) {
      actual = el.dataset[camel(pair[1])];
    } else if (pair[1] === 'for') {
      actual = el.htmlFor;
    } else {
      actual = el[pair[1]];
    }
    if (actual === undefined || actual === null) { return false; }
    if (pair[2] !== undefined && String(actual) !== pair[2]) { return false; }
  }
  return true;
}

function matches(el, selector) {
  return selector.split(',').some(function (one) { return matchesOne(el, one); });
}

function makeElement(tag, props) {
  const el = {
    tagName: tag.toUpperCase(),
    className: '',
    dataset: {},
    children: [],
    listeners: {},
    value: '',
    checked: false,
    disabled: false,
    _text: '',
    classList: {
      toggle: function (name, on) {
        const has = (' ' + el.className + ' ').indexOf(' ' + name + ' ') >= 0;
        if (on && !has) { el.className = (el.className + ' ' + name).trim(); }
        if (!on && has) { el.className = el.className.split(' ').filter(function (n) { return n !== name; }).join(' '); }
      }
    },
    appendChild: function (child) { el.children.push(child); return child; },
    addEventListener: function (type, fn) { (el.listeners[type] = el.listeners[type] || []).push(fn); },
    matches: function (selector) { return matches(el, selector); },
    querySelectorAll: function (selector) {
      const found = [];
      (function walk(node) {
        node.children.forEach(function (child) {
          if (matches(child, selector)) { found.push(child); }
          walk(child);
        });
      })(el);
      return found;
    },
    querySelector: function (selector) { return el.querySelectorAll(selector)[0] || null; },
    fire: function (type, event) {
      (el.listeners[type] || []).forEach(function (fn) { fn(event || { target: el }); });
    }
  };
  Object.defineProperty(el, 'textContent', {
    get: function () { return el._text; },
    set: function (text) { el._text = text; if (text === '') { el.children = []; } }
  });
  Object.assign(el, props || {});
  return el;
}

const NUMBERS = ['users', 'facilities', 'adDomains', 'hvPlatforms', 'wifiSites', 'firewalls', 'iotAddresses',
  'extraSites', 'extDomains', 'footholds', 'cisSystems', 'servers', 'dbEngines', 'dbInstances'];
const CHECKS = ['q1', 'q2', 'q3', 'q4', 'q5', 'q6', 'q7', 'q8', 'q9', 'q10', 'q11', 'otherProvider', 'secondL1'];
const SELECTS = ['depth', 'extAddr', 'expressPick', 'includedProvider'];

function makePage(initial, options) {
  options = options || {};
  const byId = {};
  function add(id, el) { el.id = id; byId[id] = el; return el; }

  const form = makeElement('form');
  const field = add('id_ca_scope', makeElement('input', { type: 'hidden', form: form }));
  const panel = add('project-ca-scope', makeElement('div', {
    dataset: { previewUrl: '/preview', importUrl: '/import' }
  }));
  const inputs = {};
  NUMBERS.forEach(function (key) {
    inputs[key] = panel.appendChild(makeElement('input', { type: 'number', dataset: { ca: key } }));
  });
  CHECKS.forEach(function (key) {
    inputs[key] = panel.appendChild(makeElement('input', { type: 'checkbox', dataset: { ca: key } }));
  });
  SELECTS.forEach(function (key) {
    inputs[key] = panel.appendChild(makeElement('select', { dataset: { ca: key } }));
  });
  ['azure', 'aws'].forEach(function (id) {
    inputs['provider-' + id] = panel.appendChild(makeElement('input', {
      type: 'checkbox', value: id, dataset: { caMap: 'providers' }
    }));
  });
  ['ca-scope-extra-providers', 'ca-scope-l2', 'ca-scope-result', 'ca-scope-name', 'ca-scope-profile',
    'ca-scope-band', 'ca-scope-differences', 'ca-scope-messages', 'ca-scope-errors', 'ca-scope-apply',
    'ca-scope-file'].forEach(function (id) { panel.appendChild(add(id, makeElement('div'))); });
  add('project-scoping', makeElement('div'));
  add('id_scoping', makeElement('input', { value: '{}' }));
  add('project-ca-scope-initial', makeElement('script', { _text: JSON.stringify(initial || {}) }));
  add('project-ca-scope-differences', makeElement('script', { _text: '[]' }));

  const state = { isCa: options.isCa !== false, applied: [] };
  const calls = [];
  const timers = [];
  const typeListeners = [];

  const window = {
    caScopeForm: {
      isCaProjectType: function () { return state.isCa; },
      scopingHasExisting: false,
      applyScopingState: function (scoping) { state.applied.push(scoping); }
    },
    setTimeout: function (fn) { timers.push(fn); return timers.length; },
    clearTimeout: function (id) { if (id) { timers[id - 1] = null; } },
    jQuery: function () {
      return { on: function (_name, fn) { typeListeners.push(fn); } };
    }
  };
  const document = {
    getElementById: function (id) { return byId[id] || null; },
    querySelector: function () { return null; },
    createElement: function (tag) { return makeElement(tag); }
  };
  function fetch(url, request) {
    let release;
    const promise = new Promise(function (resolve, reject) { release = { resolve: resolve, reject: reject }; });
    const call = {
      url: url,
      body: request && typeof request.body === 'string' ? JSON.parse(request.body) : null,
      answer: function (data) { release.resolve({ json: function () { return Promise.resolve(data); } }); },
      fail: function () { release.reject(new Error('network')); }
    };
    calls.push(call);
    return promise;
  }
  function FormData() { this.append = function () {}; }

  vm.runInNewContext(SOURCE, { window: window, document: document, fetch: fetch, FormData: FormData });

  return {
    field: field,
    form: form,
    panel: panel,
    inputs: inputs,
    byId: byId,
    calls: calls,
    state: state,
    submitted: function () { return field.value ? JSON.parse(field.value) : null; },
    runTimers: function () {
      timers.splice(0).forEach(function (fn) { if (fn) { fn(); } });
    },
    type: function (key, value) {
      inputs[key].value = value;
      panel.fire('input', { target: inputs[key] });
    },
    tick: function (key, on) {
      inputs[key].checked = on;
      panel.fire('change', { target: inputs[key] });
    },
    setType: function (isCa) {
      state.isCa = isCa;
      typeListeners.forEach(function (fn) { fn({}, isCa); });
    },
    chooseFile: function () {
      const target = byId['ca-scope-file'];
      target.files = [{ name: 'scope.json' }];
      panel.fire('change', { target: target });
    },
    messages: function (id) {
      return (byId[id || 'ca-scope-messages'].children || []).map(function (node) { return node.textContent; });
    }
  };
}

function reply(name, extra) {
  return Object.assign({
    result: 'success',
    scope: {
      depth: 'express',
      cloud: {},
      adjustments: {},
      resolved: { engagement_name: name, scoping: { external: { selected: true } }, l1: [], items: [] }
    },
    gates: { open: {}, locked_yes: [], internal: true, platforms: [], providers: [] },
    errors: []
  }, extra || {});
}

function settle() {
  return new Promise(function (resolve) { setImmediate(resolve); });
}

const SAVED = { depth: 'comprehensive', users: 600, q1: true, facilities: 2, cisSystems: 0, servers: 0, extAddr: '64' };

/* ---- the tests ---- */

test('what is typed is what is submitted, without waiting for the preview', async function () {
  const page = makePage({ answers: SAVED });
  assert.strictEqual(page.calls.length, 1, 'one preview when the panel opens');
  page.type('users', '750');
  page.inputs.depth.value = 'express';
  page.panel.fire('change', { target: page.inputs.depth });
  /* No timer has run and no preview has answered. */
  assert.strictEqual(page.submitted().form.users, '750');
  assert.strictEqual(page.submitted().form.depth, 'express');
  /* A value that changed without an event is still caught as the form goes. */
  page.inputs.users.value = '900';
  page.form.fire('submit', {});
  assert.strictEqual(page.submitted().form.users, '900');
  /* The old preview answering afterwards changes nothing that is saved. */
  page.calls[0].answer(reply('stale'));
  await settle();
  assert.strictEqual(page.submitted().form.users, '900');
  assert.ok(!('resolved' in page.submitted()), 'the browser never submits a resolved scope');
});

test('answers that arrive out of order cannot replace newer ones', async function () {
  const page = makePage({ answers: SAVED });
  page.type('users', '700');
  page.runTimers();
  page.type('users', '800');
  page.runTimers();
  assert.strictEqual(page.calls.length, 3);
  assert.strictEqual(page.calls[2].body.answers.users, '800');
  page.calls[2].answer(reply('newest'));
  await settle();
  page.calls[1].answer(reply('older'));
  page.calls[0].answer(reply('oldest'));
  await settle();
  assert.strictEqual(page.byId['ca-scope-name'].textContent, 'newest');
  assert.strictEqual(page.submitted().form.users, '800');
});

test('a failed or slow preview does not leave older answers to be saved', async function () {
  const page = makePage({ answers: SAVED });
  page.calls[0].answer(reply('first'));
  await settle();
  page.type('users', '810');
  page.runTimers();
  page.calls[1].fail();
  await settle();
  assert.strictEqual(page.submitted().form.users, '810');
  assert.match(page.messages()[0], /could not be resolved/);
  /* Still slow: nothing has answered, and the field is already current. */
  page.type('users', '820');
  assert.strictEqual(page.submitted().form.users, '820');
});

test('what a save would refuse is shown', async function () {
  const page = makePage({});
  assert.strictEqual(page.submitted().form.users, '');
  assert.strictEqual(page.submitted().form.depth, '', 'no depth is chosen for a new project');
  page.calls[0].answer(reply('x', { errors: ['Enter the number of enabled users.'] }));
  await settle();
  assert.deepStrictEqual(page.messages('ca-scope-errors'), ['Enter the number of enabled users.']);
});

test('a count of zero is kept when a saved scope is opened again', function () {
  const page = makePage({ answers: SAVED });
  assert.strictEqual(page.inputs.cisSystems.value, 0);
  assert.strictEqual(page.inputs.servers.value, 0);
  assert.strictEqual(page.submitted().form.cisSystems, 0);
  assert.strictEqual(page.inputs.facilities.value, 2);
  /* A missing answer still takes the default. */
  assert.strictEqual(page.inputs.footholds.value, 1);
});

test('switching the project type back and forth', async function () {
  const page = makePage({ answers: SAVED });
  page.type('users', '640');
  page.runTimers();
  page.setType(false);
  assert.strictEqual(page.field.value, '', 'a legacy type submits no scope');
  /* Everything asked for before the switch is now out of date. */
  page.calls.forEach(function (call) { call.answer(reply('late')); });
  await settle();
  assert.strictEqual(page.field.value, '');
  assert.notStrictEqual(page.byId['ca-scope-name'].textContent, 'late');
  page.form.fire('submit', {});
  assert.strictEqual(page.field.value, '');
  page.setType(true);
  assert.strictEqual(page.submitted().form.users, '640');
  page.setType(false);
  page.setType(true);
  page.setType(false);
  page.setType(true);
  const last = page.calls[page.calls.length - 1];
  page.calls.slice(0, -1).forEach(function (call) { call.answer(reply('late')); });
  last.answer(reply('current'));
  await settle();
  assert.strictEqual(page.byId['ca-scope-name'].textContent, 'current');
  assert.strictEqual(page.submitted().form.users, '640');
});

test('an import is only called loaded once its scope is resolved', async function () {
  const page = makePage({ answers: SAVED });
  page.calls[0].answer(reply('first'));
  await settle();
  page.chooseFile();
  const upload = page.calls[page.calls.length - 1];
  assert.strictEqual(upload.url, '/import');
  upload.answer(reply('imported', {
    kind: 'engagement_package',
    warnings: [],
    answers: { depth: 'express', users: 1200, cisSystems: 0 },
    scope: Object.assign(reply('imported').scope, {
      adjustments: {
        'fw-rules': { state: 'added', reason: 'Agreed', by: 'x', at: 'y', imported: { by: 'tracer', at: 't', verified: false } }
      }
    })
  }));
  await settle();
  assert.deepStrictEqual(page.messages(), ['Reading the file...']);
  assert.strictEqual(page.submitted().form.users, 1200);
  /* Who and when is the server's to say. */
  assert.deepStrictEqual(page.submitted().adjustments['fw-rules'], {
    state: 'added', reason: 'Agreed', imported: { by: 'tracer', at: 't', verified: false }
  });
  const preview = page.calls[page.calls.length - 1];
  assert.strictEqual(preview.url, '/preview');
  assert.ok(!('package_answers' in preview.body), 'the package is never sent back');
  preview.answer(reply('imported'));
  await settle();
  assert.deepStrictEqual(page.messages(), ['Engagement package loaded.']);
});

test('a failed import says so and leaves the answers as they were', async function () {
  const page = makePage({ answers: SAVED });
  page.chooseFile();
  page.calls[page.calls.length - 1].answer({ result: 'error', message: 'The file is too large.' });
  await settle();
  assert.match(page.messages()[0], /The file is too large\. Nothing was loaded/);
  assert.strictEqual(page.submitted().form.users, 600);
  assert.strictEqual(page.submitted().form.depth, 'comprehensive');
});

test('an import that answers after a newer edit is dropped', async function () {
  const page = makePage({ answers: SAVED });
  page.chooseFile();
  const upload = page.calls[page.calls.length - 1];
  page.type('users', '955');
  page.runTimers();
  upload.answer(reply('imported', { kind: 'scoping_file', answers: { depth: 'express', users: 5 }, warnings: [] }));
  await settle();
  assert.strictEqual(page.submitted().form.users, '955');
  assert.strictEqual(page.inputs.depth.value, 'comprehensive');
  assert.deepStrictEqual(page.messages(), []);
});

/* ---- second review (CW-07): out of date at once, not when the wait ends ---- */

test('a newer edit invalidates outstanding import immediately, before debounce', async function () {
  const page = makePage({ answers: SAVED });
  page.chooseFile();
  const upload = page.calls[page.calls.length - 1];
  page.type('users', '955');
  /* Deliberately do not call page.runTimers(). */
  upload.answer(reply('imported', {
    kind: 'scoping_file',
    answers: { depth: 'express', users: 5 },
    warnings: []
  }));
  await settle();
  assert.strictEqual(page.submitted().form.users, '955');
  assert.strictEqual(page.inputs.depth.value, 'comprehensive');
  assert.deepStrictEqual(page.messages(), [], 'nothing is said to be loaded');
});

test('a newer edit invalidates an outstanding preview immediately, before debounce', async function () {
  const page = makePage({ answers: SAVED });
  page.calls[0].answer(reply('first'));
  await settle();
  page.type('users', '700');
  page.runTimers();
  const pending = page.calls[page.calls.length - 1];
  const applied = page.state.applied.length;
  const fieldBefore = page.inputs.extAddr.dataset.wanted;
  page.type('users', '955');
  /* The wait has not run: the request for 955 has not even been sent. */
  pending.answer(reply('stale', {
    errors: ['An old complaint.'],
    gates: { open: {}, locked_yes: ['q1'], internal: false, platforms: [], providers: [] }
  }));
  await settle();
  assert.strictEqual(page.byId['ca-scope-name'].textContent, 'first', 'the old result is not drawn');
  assert.deepStrictEqual(page.messages('ca-scope-errors'), []);
  assert.strictEqual(page.state.applied.length, applied, 'no options are ticked from it');
  assert.strictEqual(page.inputs.extAddr.dataset.wanted, fieldBefore, 'no control is rebuilt from it');
  assert.strictEqual(page.submitted().form.users, '955');
  /* The request that replaces it still goes, and its answer is used. */
  page.runTimers();
  const latest = page.calls[page.calls.length - 1];
  assert.strictEqual(latest.body.answers.users, '955');
  latest.answer(reply('current'));
  await settle();
  assert.strictEqual(page.byId['ca-scope-name'].textContent, 'current');
});

test('a failed request that is out of date shows no error', async function () {
  const page = makePage({ answers: SAVED });
  page.calls[0].answer(reply('first'));
  await settle();
  page.chooseFile();
  const upload = page.calls[page.calls.length - 1];
  page.tick('q2', true);
  upload.fail();
  await settle();
  assert.deepStrictEqual(page.messages(), []);
  page.type('users', '701');
  page.runTimers();
  const pending = page.calls[page.calls.length - 1];
  page.type('users', '702');
  pending.fail();
  await settle();
  assert.deepStrictEqual(page.messages(), []);
  assert.strictEqual(page.submitted().form.users, '702');
});

test('choosing a second file makes the first out of date', async function () {
  const page = makePage({ answers: SAVED });
  page.chooseFile();
  const first = page.calls[page.calls.length - 1];
  page.chooseFile();
  const second = page.calls[page.calls.length - 1];
  first.answer(reply('one', { kind: 'scoping_file', answers: { depth: 'express', users: 11 }, warnings: [] }));
  await settle();
  assert.strictEqual(page.submitted().form.users, 600);
  second.answer(reply('two', { kind: 'scoping_file', answers: { depth: 'express', users: 22 }, warnings: [] }));
  await settle();
  assert.strictEqual(page.submitted().form.users, 22);
});

test('the options the panel ticked are sent, so the server can tell them from the analyst\'s', async function () {
  const page = makePage({});
  assert.ok(!('applied_scoping' in page.submitted()), 'nothing has been ticked from a scope yet');
  const first = reply('first');
  first.scope.resolved.scoping = { external: { selected: true, dns: true } };
  page.calls[0].answer(first);
  await settle();
  assert.deepStrictEqual(page.state.applied, [{ external: { selected: true, dns: true } }]);
  assert.deepStrictEqual(page.submitted().applied_scoping, { external: { selected: true, dns: true } });
  /* A later edit whose preview never comes back: the answers are current,
     and what was ticked is still said to come from the older scope. */
  page.type('users', '955');
  page.form.fire('submit', {});
  assert.strictEqual(page.submitted().form.users, '955');
  assert.deepStrictEqual(page.submitted().applied_scoping, { external: { selected: true, dns: true } });
  /* An existing project is not ticked on opening, and sends no base. */
  const saved = makePage({ answers: SAVED });
  saved.state.scopingHasExisting = true;
  saved.calls[0].answer(reply('saved'));
  await settle();
  assert.ok(!('applied_scoping' in saved.submitted()));
  page.setType(false);
  assert.strictEqual(page.field.value, '');
});
