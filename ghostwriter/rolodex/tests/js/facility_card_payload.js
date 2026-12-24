/*
 * Draw an option card from what the page is given, change its facility list as
 * a user would, and print what the card posts: for a Django test to send to
 * the server as the page does (test_collection_remediation_r2.py, review
 * CW-CC-04-R2).
 *
 *   node facility_card_payload.js <input.json>
 *
 * The input: {"card": ..., "area": ..., "files": ..., "steps": [...]}: the
 * card's layout and the area as the page holds them, and the changes in turn:
 * {"remove": <row index>} presses that row's Remove button; {"add": {<field>:
 * <value>}} presses Add row and types the values into the new row; {"set":
 * <row index>, "values": {...}} types into a drawn row. The output, on one line:
 * the card's values as ``caOptionCards.serialize`` gives them.
 */
'use strict';

const fs = require('node:fs');

function matches(node, selector) {
  const attribute = /^\[([\w-]+)(?:="([^"]*)")?\]$/.exec(selector);
  if (!attribute || !node.hasAttribute(attribute[1])) { return false; }
  return attribute[2] === undefined || node.getAttribute(attribute[1]) === attribute[2];
}

function makeNode(tag) {
  const attributes = {};
  const listeners = {};
  const node = {
    tagName: String(tag).toUpperCase(),
    className: '',
    textContent: '',
    value: '',
    checked: false,
    children: [],
    childNodes: [],
    style: {},
    disabled: false,
    appendChild(child) { node.children.push(child); return child; },
    insertBefore(child) { node.children.push(child); return child; },
    removeChild(child) { node.children.splice(node.children.indexOf(child), 1); return child; },
    setAttribute(name, value) { attributes[name] = String(value); },
    removeAttribute(name) { delete attributes[name]; },
    getAttribute(name) { return name in attributes ? attributes[name] : null; },
    hasAttribute(name) { return name in attributes; },
    addEventListener(name, handler) { (listeners[name] = listeners[name] || []).push(handler); },
    dispatchEvent() { return true; },
    click() { (listeners.click || []).forEach((handler) => handler({preventDefault() {}})); },
    querySelectorAll(selector) {
      const found = [];
      const walk = (parent) => parent.children.forEach((child) => {
        if (matches(child, selector)) { found.push(child); }
        walk(child);
      });
      walk(node);
      return found;
    },
    querySelector(selector) { return node.querySelectorAll(selector)[0] || null; },
  };
  node.classList = {
    add() {}, remove() {}, toggle() {}, contains() { return false; },
  };
  return node;
}

function makeText(text) {
  const node = makeNode('#text');
  node.textContent = String(text);
  return node;
}

global.document = {createElement: makeNode, createTextNode: makeText};
const cards = require('../../../static/js/ca_option_cards.js');

function buttons(node, label) {
  const found = node.tagName === 'BUTTON' && node.textContent === label ? [node] : [];
  return found.concat(...node.children.map((child) => buttons(child, label)));
}

function type(row, values) {
  row.querySelectorAll('[data-oc-item-field]').forEach((input) => {
    const path = input.getAttribute('data-oc-item-field');
    if (!(path in values)) { return; }
    if (input.type === 'checkbox') { input.checked = Boolean(values[path]); } else { input.value = values[path]; }
  });
}

const input = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const holder = makeNode('div');
cards.render(holder, input.card, {area: input.area || {}, files: input.files || {}});
const list = holder.querySelectorAll('[data-oc-list="facilities"]')[0];
const section = input.card.sections.find((entry) => entry.path === 'facilities');

/* The list's own Add button: a child of the innermost element that holds both it and the list. */
function addButton() {
  const label = section.add_label || 'Add row';
  let found = null;
  const walk = (node) => {
    const own = node.children.find((child) => child.tagName === 'BUTTON' && child.textContent === label);
    if (own && node.querySelectorAll('[data-oc-list="facilities"]').length) { found = own; }
    node.children.forEach(walk);
  };
  walk(holder);
  return found;
}
const rows = () => list.querySelectorAll('[data-oc-item]');
(input.steps || []).forEach((step) => {
  if ('remove' in step) {
    buttons(rows()[step.remove], 'Remove')[0].click();
  } else if ('add' in step) {
    const before = rows().length;
    addButton().click();
    type(rows()[before], step.add);
  } else if ('set' in step) {
    type(rows()[step.set], step.values);
  }
});
process.stdout.write(JSON.stringify(cards.serialize(holder)));
