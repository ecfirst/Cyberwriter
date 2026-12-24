/*
 * What a cloud platform's card draws for its benchmark result files, in
 * each state the server can hand it. The card is drawn by the script the
 * page loads, on a stand-in for the page that keeps what was appended.
 *
 * Run with: node --test ghostwriter/rolodex/tests/js/
 */
const test = require('node:test');
const assert = require('node:assert/strict');

/* ---- a page to draw on: elements that remember their children, text, attributes and listeners ---- */

function matches(node, selector) {
  const attribute = /^\[([\w-]+)\]$/.exec(selector);
  return Boolean(attribute) && node.hasAttribute(attribute[1]);
}

function makeNode(tag) {
  const attributes = {};
  const listeners = {};
  const node = {
    tagName: String(tag).toUpperCase(),
    className: '',
    textContent: '',
    children: [],
    style: {},
    disabled: false,
    appendChild(child) { node.children.push(child); return child; },
    removeChild(child) { node.children.splice(node.children.indexOf(child), 1); return child; },
    setAttribute(name, value) { attributes[name] = String(value); },
    getAttribute(name) { return name in attributes ? attributes[name] : null; },
    hasAttribute(name) { return name in attributes; },
    addEventListener(name, handler) { (listeners[name] = listeners[name] || []).push(handler); },
    click() { (listeners.click || []).forEach((handler) => handler()); },
    querySelectorAll(selector) {
      const found = [];
      const walk = (parent) => parent.children.forEach((child) => {
        if (matches(child, selector)) { found.push(child); }
        walk(child);
      });
      walk(node);
      return found;
    },
  };
  return node;
}

global.document = {createElement: makeNode};
const cards = require('../../../static/js/ca_option_cards.js');

function texts(node) {
  // An element's own text, then its children's: the stand-in keeps the two apart.
  return [node.textContent].concat(...node.children.map(texts)).filter((text) => text !== '');
}

function buttons(node) {
  const found = node.tagName === 'BUTTON' ? [node] : [];
  return found.concat(...node.children.map(buttons));
}

/* ---- the card, as the server lays it out for Microsoft 365, and what it is drawn from ---- */

const CARD = {
  area: 'cloud',
  option: 'm365',
  workbook_key: 'cloud_config',
  sections: [
    {
      type: 'benchmark_results', title: 'Benchmark result files', platform: 'm365', path: 'platforms.m365',
      max_files: 60,
    },
    {type: 'warnings', title: 'Before the report goes out', path: 'platforms.m365.result_warnings'},
  ],
};
const STALE_WARNING =
  'These counts were worked out before the stored benchmark results last changed, and could not be worked ' +
  'out again just now. They are left out until they can be. Load the page again.';

/* What scoring.benchmarks.withhold_file_counts leaves of a platform when its counts could not be refreshed. */
function withheldArea() {
  return {
    pass: null,
    fail: null,
    stale_platforms: ['Microsoft 365'],
    platforms: {
      m365: {
        source: 'files', pass: null, fail: null, manual: null, not_assessed: null, not_applicable: null,
        checked: null, unresolved: null, failed_cis_refs: null, provisional: true, stale: true, runs: [],
        result_warnings: [STALE_WARNING],
      },
    },
  };
}

function currentArea() {
  return {
    platforms: {
      m365: {
        source: 'files', pass: 1, fail: 0, unresolved: 2, provisional: false, result_warnings: [],
        runs: [{
          run: 'example.test', token: 't1', compliant: 1, not_compliant: 0, na: 0, unresolved: 2,
          benchmarks: [{
            name: 'CIS Microsoft 365 Foundations Benchmark', version: '5.0.0', missing_areas: [],
            areas: [{label: 'Entra', file_id: 9, file_name: 'example.test-M365_CIS_Benchmark-5Entra.tsv', rows: 3}],
          }],
        }],
      },
    },
  };
}

function draw(area, summary) {
  const calls = [];
  const api = {
    upload: (...args) => { calls.push(['upload', ...args]); },
    remove: (...args) => { calls.push(['remove', ...args]); },
    workbook: (...args) => { calls.push(['workbook', ...args]); },
    review: (...args) => { calls.push(['review', ...args]); },
    preview: (...args) => { calls.push(['preview', ...args]); },
  };
  const holder = makeNode('div');
  cards.render(holder, CARD, {area: area, benchmarks: api, benchmarkSummary: summary});
  const said = texts(holder);
  const labels = buttons(holder).map((button) => button.textContent);
  const press = (label) => buttons(holder).find((button) => button.textContent === label).click();
  return {said, labels, press, calls, text: said.join('\n')};
}

const HELD_MARKER = {m365: {unavailable: true}};

test('the state of a platform\'s files is one of three, and held-without-details is the server\'s word', () => {
  const state = cards.benchmarkFilesState;
  assert.equal(state(currentArea().platforms.m365, {}, 'm365'), 'held');
  assert.equal(state(withheldArea().platforms.m365, HELD_MARKER, 'm365'), 'unavailable');
  assert.equal(state({runs: []}, {}, 'm365'), 'absent');
  // An entry last filled from files says nothing of whether the files are still there.
  assert.equal(state(withheldArea().platforms.m365, {}, 'm365'), 'absent');
  assert.equal(state(withheldArea().platforms.m365, undefined, 'm365'), 'absent');
  // Another platform's marker, or a marker that is not exactly true, is not this platform's.
  assert.equal(state({runs: []}, {aws: {unavailable: true}}, 'm365'), 'absent');
  assert.equal(state({runs: []}, {m365: {unavailable: 'yes'}}, 'm365'), 'absent');
  assert.equal(state({runs: []}, {m365: true}, 'm365'), 'absent');
  assert.equal(state(null, HELD_MARKER, 'm365'), 'unavailable');
  // Details the card was given are the card's: a marker beside them changes nothing.
  assert.equal(state(currentArea().platforms.m365, HELD_MARKER, 'm365'), 'held');
});

test('files held whose counts could not be worked out are said to be held, with the live actions', () => {
  const card = draw(withheldArea(), HELD_MARKER);
  assert.ok(card.said.includes(cards.BENCHMARK_FILES_UNAVAILABLE));
  assert.match(cards.BENCHMARK_FILES_UNAVAILABLE, /^Result files are held for this platform\./);
  assert.ok(!card.said.includes(cards.BENCHMARK_FILES_ABSENT));
  assert.doesNotMatch(card.text, /No result file is uploaded|counts are typed/);
  assert.ok(card.said.includes(STALE_WARNING));
  assert.deepEqual(card.labels, ['Upload more or replace', 'Review checks', 'Preview report']);
  // No tenant, file, count or removal: none was given to the page.
  assert.doesNotMatch(card.text, /example\.test|\.tsv|to decide|\d+ compliant|Remove|Download workbook/i);
  card.press('Review checks');
  card.press('Preview report');
  assert.deepEqual(card.calls, [['review', 'm365'], ['preview', 'm365']]);
});

test('a summary the upgrade took out, replaced by the marker of the files held, draws the same card', () => {
  // The stored entry may be as the migration left it, or one that was never filled from files.
  for (const entry of [withheldArea().platforms.m365, {source: 'files', pass: null, runs: [], stale: true}, {}]) {
    const card = draw({platforms: {m365: entry}}, HELD_MARKER);
    assert.ok(card.said.includes(cards.BENCHMARK_FILES_UNAVAILABLE));
    assert.deepEqual(card.labels, ['Upload more or replace', 'Review checks', 'Preview report']);
  }
});

test('a platform that holds no file says so, whatever its entry was last filled from', () => {
  const typed = {platforms: {m365: {source: 'typed', pass: 80, fail: 20, runs: [], result_warnings: []}}};
  const stale = withheldArea();
  for (const [area, summary] of [[typed, {}], [typed, undefined], [stale, {}], [stale, {aws: {unavailable: true}}]]) {
    const card = draw(area, summary);
    assert.ok(card.said.includes(cards.BENCHMARK_FILES_ABSENT));
    assert.ok(!card.said.includes(cards.BENCHMARK_FILES_UNAVAILABLE));
    assert.deepEqual(card.labels, ['Upload result files']);
  }
});

test('files held with their details draw every tenant, file and action as before', () => {
  const card = draw(currentArea(), {m365: {runs: [{run: 'example.test'}], compliant: 1}});
  assert.ok(!card.said.includes(cards.BENCHMARK_FILES_UNAVAILABLE));
  assert.ok(!card.said.includes(cards.BENCHMARK_FILES_ABSENT));
  assert.ok(card.said.includes('example.test'));
  assert.deepEqual(card.labels, [
    'Upload more or replace', 'Download workbook', 'Add long-details files', 'Remove all', 'Remove',
    'Review checks (2 to decide)', 'Preview report',
  ]);
  assert.ok(card.text.includes('example.test-M365_CIS_Benchmark-5Entra.tsv'));
  card.press('Download workbook');
  card.press('Review checks (2 to decide)');
  assert.deepEqual(card.calls, [['workbook', 'm365', 'example.test'], ['review', 'm365']]);
});

test('once the counts are worked out again the card is the usual one, with no warning', () => {
  const before = draw(withheldArea(), HELD_MARKER);
  assert.ok(before.said.includes(STALE_WARNING));
  // What the page holds after the next answer from the server: the summary with its tenants, no marker.
  const after = draw(currentArea(), {m365: {runs: [{run: 'example.test'}], compliant: 1}});
  assert.ok(!after.said.includes(STALE_WARNING));
  assert.ok(!after.said.includes(cards.BENCHMARK_FILES_UNAVAILABLE));
  assert.ok(after.labels.includes('Review checks (2 to decide)'));
  assert.ok(after.labels.includes('Remove all'));
});

test('show_if not_equals shows the item unless the value is the one named, a value not there yet included', () => {
  const rule = {path: 'validation_source', not_equals: 'file'};
  assert.equal(cards.showIfMatches(rule, {validation_source: 'typed'}), true);
  assert.equal(cards.showIfMatches(rule, {}), true);
  assert.equal(cards.showIfMatches(rule, {validation_source: null}), true);
  assert.equal(cards.showIfMatches(rule, {validation_source: 'file'}), false);
  assert.equal(cards.showIfMatches({path: 'validation_source', equals: 'file'}, {validation_source: 'file'}), true);
});

test('a facility file is chosen from the facility list, and a file from before is read as one record', () => {
  const area = {facilities: [{name: ' HQ '}, {name: 'Annex'}, {name: ''}, 'junk', {name: 'HQ'}]};
  assert.deepEqual(cards.facilityNames(area), ['HQ', 'Annex']);
  assert.deepEqual(cards.facilityNames({}), []);
  assert.deepEqual(cards.facilityNames(null), []);
  assert.equal(cards.isLegacyRecord({file_name: 'x_Rogue-Validation.csv', rows: 3}), true);
  assert.equal(cards.isLegacyRecord({HQ: {file_name: 'x_Rogue-Validation.csv'}}), false);
  assert.equal(cards.isLegacyRecord(null), false);
});

/* ---- review CW-CC-05: a file held for no listed facility is assigned to one, never uploaded again ---- */

const ROGUE_CARD = {
  area: 'wireless',
  option: 'walkthru',
  workbook_key: 'wireless',
  uploads: [{key: 'rogue_validation', label: 'Rogue validation', scope: 'facility'}],
  sections: [{type: 'uploads', title: 'Files'}],
};

function selects(node) {
  const found = node.tagName === 'SELECT' ? [node] : [];
  return found.concat(...node.children.map(selects));
}

function drawFacilityFiles(files, facilities) {
  const calls = [];
  const holder = makeNode('div');
  cards.render(holder, ROGUE_CARD, {
    area: {facilities: facilities.map((name) => ({name}))},
    files: {rogue_validation: files},
    upload: (...args) => { calls.push(['upload', ...args]); },
    remove: (...args) => { calls.push(['remove', ...args]); },
    assign: (...args) => { calls.push(['assign', ...args]); },
  });
  const assignSelect = selects(holder).find(
    (node) => node.getAttribute('aria-label') === 'Facility to assign this file to'
  );
  const press = (label) => buttons(holder).find((button) => button.textContent === label).click();
  return {holder, calls, assignSelect, press, text: texts(holder).join('\n')};
}

test('the facility key is the storage key the server gives a name', () => {
  assert.equal(cards.facilityKey(' Main/Campus '), 'maincampus');
  assert.equal(cards.facilityKey('HQ'), cards.facilityKey('hq'));
  assert.equal(cards.facilityKey(null), '');
});

test('a file from before, held under "not stated", is assigned with the record it was drawn from', () => {
  const record = {file_name: 'old.csv', rows: 1, upload_id: 'u-old'};
  const files = {'not stated': record, HQ: {file_name: 'hq.csv', rows: 2, upload_id: 'u-hq'}};
  const drawn = drawFacilityFiles(files, ['HQ', 'Annex']);
  assert.match(drawn.text, /Uploaded before files were kept per facility: old\.csv/);
  assert.doesNotMatch(drawn.text, /Upload it again/);
  assert.ok(drawn.assignSelect, 'an Assign control is drawn for the file from before');
  // One control only: HQ's own file is on the list.
  assert.equal(buttons(drawn.holder).filter((button) => button.textContent === 'Assign').length, 1);
  drawn.assignSelect.value = 'Annex';
  drawn.press('Assign');
  assert.deepEqual(drawn.calls, [['assign', 'rogue_validation', 'not stated', 'u-old', 'Annex']]);
});

test('a file of a renamed facility is marked and can be assigned; a listed one cannot', () => {
  const drawn = drawFacilityFiles({South: {file_name: 's.csv', upload_id: 'u-s'}, hq: {file_name: 'h.csv'}}, ['HQ']);
  assert.match(drawn.text, /South \(not on the facility list\): s\.csv/);
  assert.equal(buttons(drawn.holder).filter((button) => button.textContent === 'Assign').length, 1);
  drawn.assignSelect.value = 'HQ';
  drawn.press('Assign');
  assert.deepEqual(drawn.calls, [['assign', 'rogue_validation', 'South', 'u-s', 'HQ']]);
});

test('a record kept from before facilities is assigned by no facility name, and only when there is a choice', () => {
  const legacy = {file_name: 'old.csv', rows: 1, upload_id: 'u-old'};
  const two = drawFacilityFiles(legacy, ['HQ', 'Annex']);
  two.assignSelect.value = 'HQ';
  two.press('Assign');
  assert.deepEqual(two.calls, [['assign', 'rogue_validation', '', 'u-old', 'HQ']]);
  const one = drawFacilityFiles(legacy, ['HQ']);
  assert.equal(one.assignSelect, undefined);
});

/* ---- the facility list: each stored row keeps its identity, a row added here has none (CW-CC-04-R1) ---- */

const FACILITY_CARD = {
  area: 'wireless',
  option: 'walkthru',
  workbook_key: 'wireless',
  sections: [{
    type: 'list', title: 'Facilities', path: 'facilities', unique: 'name', identity: 'row_id',
    fields: [
      {path: 'name', label: 'Facility', type: 'text'},
      {path: 'open_count_typed', label: 'Open', type: 'number'},
    ],
  }],
};

function drawFacilities(rows) {
  const holder = makeNode('div');
  cards.render(holder, FACILITY_CARD, {area: {facilities: rows}});
  const press = (label) => buttons(holder).filter((button) => button.textContent === label);
  return {holder, press};
}

test('a facility row posts back the identity it was drawn with', () => {
  const drawn = drawFacilities([{name: 'HQ', open_count_typed: 6, row_id: 'r-hq'}, {name: 'Annex', row_id: 'r-an'}]);
  assert.deepEqual(cards.serialize(drawn.holder).facilities, [
    {name: 'HQ', open_count_typed: 6, row_id: 'r-hq'},
    {name: 'Annex', open_count_typed: null, row_id: 'r-an'},
  ]);
});

test('a row added where one was removed posts a null identity, so it takes nothing of the removed row', () => {
  const drawn = drawFacilities([{name: 'HQ', row_id: 'r-hq'}, {name: 'Annex', row_id: 'r-an'}]);
  drawn.press('Remove')[0].click();
  drawn.press('Add row')[0].click();
  const posted = cards.serialize(drawn.holder).facilities;
  assert.deepEqual(posted, [
    {name: 'Annex', open_count_typed: null, row_id: 'r-an'},
    {name: null, open_count_typed: null, row_id: null},
  ]);
  // The key is there, as null: a row without it is one from a page that predates identities (CW-CC-04-R2).
  assert.ok('row_id' in posted[1]);
});

test('a facility removed and added again under its own name posts as a new row', () => {
  const drawn = drawFacilities([{name: 'HQ', open_count_typed: 6, row_id: 'r-hq'}]);
  drawn.press('Remove')[0].click();
  drawn.press('Add row')[0].click();
  const name = drawn.holder.querySelectorAll('[data-oc-item-field]')[0];
  name.value = 'HQ';
  assert.deepEqual(cards.serialize(drawn.holder).facilities, [{name: 'HQ', open_count_typed: null, row_id: null}]);
});

test('a list without identities posts its rows as before', () => {
  const card = JSON.parse(JSON.stringify(FACILITY_CARD));
  delete card.sections[0].identity;
  const holder = makeNode('div');
  cards.render(holder, card, {area: {facilities: [{name: 'HQ', row_id: 'r-hq'}]}});
  assert.deepEqual(cards.serialize(holder).facilities, [{name: 'HQ', open_count_typed: null}]);
});
