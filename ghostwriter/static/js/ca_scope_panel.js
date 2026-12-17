/*
 * Scope panel for a Cybersecurity Assessment scoped by Profile, Depth and Size.
 *
 * The panel holds the answers; the rules are on the server. Every change posts
 * the answers to the preview view (ghostwriter/rolodex/views_ca_scope.py) and
 * draws what comes back: the engagement name, the band, what is in scope, the
 * Not Performed list and the scoping options the scope resolves to. The scope
 * record goes into the hidden ca_scope field, and the server resolves it again
 * when the project is saved.
 */
(function () {
  'use strict';

  var panel = document.getElementById('project-ca-scope');
  if (!panel || !window.caScopeForm) {
    return;
  }

  var form = window.caScopeForm;
  var field = document.getElementById('id_ca_scope');
  var previewUrl = panel.dataset.previewUrl;
  var importUrl = panel.dataset.importUrl;
  var initial = readJson('project-ca-scope-initial') || {};
  var savedDifferences = readJson('project-ca-scope-differences') || [];
  var providers = initial.providers || [];
  var presets = initial.presets || {};
  var adjustments = initial.adjustments || {};
  var packageAnswers = initial.package_answers || null;
  var lastScope = null;
  var requestNumber = 0;
  var timer = null;

  var DEFAULTS = {
    depth: 'express', users: '', extDomains: 1, extAddr: '16', footholds: 1, cisSystems: 8, servers: 0,
    facilities: 1, adDomains: 1, hvPlatforms: 1, wifiSites: 1, firewalls: 1, iotAddresses: 8, extraSites: 1,
    dbEngines: 0, dbInstances: 0
  };
  var AREA_ORDER = ['External', 'Internal', 'IAM', 'Wireless', 'Firewall', 'Cloud'];

  function readJson(id) {
    var element = document.getElementById(id);
    if (!element) { return null; }
    try { return JSON.parse(element.textContent); } catch (error) { return null; }
  }

  function csrfToken() {
    var input = document.querySelector('input[name="csrfmiddlewaretoken"]');
    return input ? input.value : '';
  }

  function platformName(id) {
    if (id === 'm365') { return 'Microsoft 365'; }
    for (var i = 0; i < providers.length; i++) {
      if (providers[i].id === id) { return providers[i].name; }
    }
    return id;
  }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) { node.className = className; }
    if (text !== undefined && text !== null) { node.textContent = text; }
    return node;
  }

  function inputs(selector) {
    return Array.prototype.slice.call(panel.querySelectorAll(selector));
  }

  /* ---- answers in and out of the inputs ---- */

  function readAnswers() {
    var answers = {};
    inputs('[data-ca]').forEach(function (input) {
      var key = input.dataset.ca;
      if (input.type === 'checkbox') {
        answers[key] = input.checked;
      } else {
        answers[key] = input.value;
      }
    });
    ['providers', 'extraProviders', 'l2'].forEach(function (map) {
      answers[map] = {};
      inputs('[data-ca-map="' + map + '"]').forEach(function (input) {
        if (input.checked) { answers[map][input.value] = true; }
      });
    });
    if (!answers.q11) { answers.extraSites = 0; }
    return answers;
  }

  function writeAnswers(answers) {
    answers = answers || {};
    inputs('[data-ca]').forEach(function (input) {
      var key = input.dataset.ca;
      var value = answers[key];
      if (input.type === 'checkbox') {
        input.checked = !!value;
      } else if (input.tagName === 'SELECT') {
        input.dataset.wanted = value === null || value === undefined ? '' : String(value);
        if (value !== null && value !== undefined) { input.value = String(value); }
      } else {
        input.value = (value === null || value === undefined || value === 0 && DEFAULTS[key]) ? (DEFAULTS[key] !== undefined ? DEFAULTS[key] : '') : value;
      }
    });
    var q11 = panel.querySelector('[data-ca="q11"]');
    if (q11) { q11.checked = !!answers.q11 || parseInt(answers.extraSites, 10) > 0; }
    var providerMap = answers.providers || {};
    inputs('[data-ca-map="providers"]').forEach(function (input) {
      input.checked = Array.isArray(providerMap) ? providerMap.indexOf(input.value) >= 0 : !!providerMap[input.value];
    });
    panel.dataset.wantedExtra = JSON.stringify(answers.extraProviders || {});
    panel.dataset.wantedL2 = JSON.stringify(answers.l2 || {});
  }

  /* ---- controls that depend on the answers ---- */

  function wantedMap(name) {
    try { return JSON.parse(panel.dataset[name] || '{}'); } catch (error) { return {}; }
  }

  function rebuildChecks(containerId, map, ids, wanted) {
    var container = document.getElementById(containerId);
    if (!container) { return; }
    var current = {};
    inputs('[data-ca-map="' + map + '"]').forEach(function (input) { current[input.value] = input.checked; });
    container.textContent = '';
    if (!ids.length) {
      container.appendChild(el('small', 'text-muted', 'None available'));
      return;
    }
    ids.forEach(function (id) {
      var wrapper = el('div', 'form-check form-check-inline');
      var input = el('input', 'form-check-input');
      input.type = 'checkbox';
      input.id = 'ca-' + map + '-' + id;
      input.value = id;
      input.dataset.caMap = map;
      input.checked = current[id] !== undefined ? current[id] : !!wanted[id];
      var label = el('label', 'form-check-label', platformName(id));
      label.htmlFor = input.id;
      wrapper.appendChild(input);
      wrapper.appendChild(label);
      container.appendChild(wrapper);
    });
  }

  function rebuildSelect(select, ids, value) {
    var wanted = value || select.dataset.wanted || select.value;
    select.textContent = '';
    if (!ids.length) {
      var none = el('option', null, 'None');
      none.value = '';
      select.appendChild(none);
      select.disabled = true;
      return;
    }
    select.disabled = false;
    ids.forEach(function (id) {
      var option = el('option', null, platformName(id));
      option.value = id;
      select.appendChild(option);
    });
    if (ids.indexOf(wanted) >= 0) { select.value = wanted; }
  }

  function applyGates(gates, scope) {
    var open = (gates && gates.open) || {};
    var locked = (gates && gates.locked_yes) || [];
    var answers = scope.answers || {};
    inputs('.ca-question').forEach(function (row) {
      var question = row.dataset.question;
      var isOpen = open[question] !== false;
      var box = row.querySelector('[data-ca="' + question + '"]');
      var isLocked = locked.indexOf(question) >= 0;
      if (box) {
        box.disabled = !isOpen && !isLocked ? true : isLocked;
        if (isLocked) { box.checked = true; }
      }
      row.classList.toggle('text-muted', !isOpen && !isLocked);
      var yes = box ? box.checked && (isOpen || isLocked) : false;
      Array.prototype.slice.call(row.querySelectorAll('[data-needs]')).forEach(function (input) {
        input.disabled = !yes;
      });
    });
    inputs('[data-internal]').forEach(function (input) { input.disabled = !(gates && gates.internal); });
    var express = scope.depth !== 'comprehensive';
    var platforms = (gates && gates.platforms) || [];
    var chosenProviders = (gates && gates.providers) || [];
    var cloud = scope.cloud || {};
    rebuildSelect(panel.querySelector('[data-ca="expressPick"]'), express ? platforms : [], cloud.expressPick);
    rebuildSelect(panel.querySelector('[data-ca="includedProvider"]'), chosenProviders, cloud.includedProvider);
    var second = panel.querySelector('[data-ca="secondL1"]');
    var resolved = scope.resolved || {};
    if (second) {
      second.disabled = !resolved.second_allowed;
      var secondLabel = panel.querySelector('label[for="ca-second-l1"]');
      if (secondLabel) {
        secondLabel.textContent = 'Second CIS Level 1 benchmark at Express' + (resolved.second_allowed && resolved.second_name ? ': ' + resolved.second_name : '');
      }
    }
    var extra = express ? [] : chosenProviders.filter(function (id) { return id !== cloud.includedProvider; });
    rebuildChecks('ca-scope-extra-providers', 'extraProviders', extra, wantedMap('wantedExtra'));
    rebuildChecks('ca-scope-l2', 'l2', resolved.l1 || [], wantedMap('wantedL2'));
    var cis = panel.querySelector('[data-ca="cisSystems"]');
    var servers = panel.querySelector('[data-ca="servers"]');
    if (cis) { cis.disabled = cis.disabled || express; }
    if (servers) { servers.disabled = servers.disabled || express; }
    void answers;
  }

  /* ---- the result ---- */

  function list(title, rows, className) {
    var wrapper = el('div', 'mb-2');
    wrapper.appendChild(el('strong', className || null, title));
    var ul = el('ul', 'mb-0 pl-3');
    rows.forEach(function (row) { ul.appendChild(el('li', null, row)); });
    wrapper.appendChild(ul);
    return wrapper;
  }

  function renderResult(scope) {
    var resolved = scope.resolved || {};
    var target = document.getElementById('ca-scope-result');
    target.textContent = '';
    document.getElementById('ca-scope-name').textContent = resolved.engagement_name || '';
    document.getElementById('ca-scope-profile').textContent = resolved.profile_label || '';
    var band = 'Band ' + (resolved.band || '');
    if (scope.depth !== 'comprehensive' && (resolved.item_ids || []).indexOf('int-sample') >= 0) {
      band += ', scanning sample of ' + resolved.sample + ' hosts';
    }
    document.getElementById('ca-scope-band').textContent = band;

    (resolved.custom || []).forEach(function (text) {
      target.appendChild(el('div', 'alert alert-warning py-1 mb-2', 'Custom scope: ' + text));
    });
    var row = el('div', 'row');
    var left = el('div', 'col-md-7');
    var right = el('div', 'col-md-5');
    var byArea = {};
    (resolved.items || []).concat(resolved.cloud || []).forEach(function (item) {
      (byArea[item.area] = byArea[item.area] || []).push(item.name + (item.added ? ' (added)' : ''));
    });
    AREA_ORDER.forEach(function (area) {
      if (byArea[area]) { left.appendChild(list(area, byArea[area])); }
    });
    var extras = (resolved.units || []).concat(resolved.addons || []).map(function (line) {
      return line.name + (line.qty > 1 ? ' (' + line.qty + ')' : '');
    });
    if (extras.length) { left.appendChild(list('Extra units and add-ons', extras)); }
    if ((resolved.not_performed || []).length) {
      right.appendChild(list('Not Performed', resolved.not_performed));
    }
    if ((resolved.excluded_by_agreement || []).length) {
      right.appendChild(list('Excluded by agreement', resolved.excluded_by_agreement.map(function (entry) {
        return entry.item + ': ' + entry.reason;
      })));
    }
    if ((resolved.not_assessed || []).length) {
      right.appendChild(list('Cloud providers in use but not assessed', resolved.not_assessed));
    }
    if ((resolved.notes || []).length) { right.appendChild(list('Notes', resolved.notes)); }
    if ((resolved.dropped_adjustments || []).length) {
      right.appendChild(list('Adjustments that no longer apply', resolved.dropped_adjustments, 'text-danger'));
    }
    row.appendChild(left);
    row.appendChild(right);
    target.appendChild(row);
  }

  function currentScoping() {
    var value = document.getElementById('id_scoping');
    try { return JSON.parse(value.value); } catch (error) { return {}; }
  }

  function renderDifferences(scope) {
    var target = document.getElementById('ca-scope-differences');
    target.textContent = '';
    var expected = (scope.resolved || {}).scoping || {};
    var actual = currentScoping();
    var rows = [];
    Object.keys(expected).forEach(function (category) {
      Object.keys(expected[category]).forEach(function (option) {
        if (option === 'selected') { return; }
        var sold = !!expected[category][option];
        var ticked = !!((actual[category] || {}).selected && (actual[category] || {})[option]);
        if (sold !== ticked) {
          var label = document.querySelector('label[for="scoping-' + category + '-' + option + '"]');
          var name = category + ': ' + (label ? label.textContent : option);
          rows.push(name + (sold ? ' is in the scope but not ticked' : ' is ticked but not in the scope'));
        }
      });
    });
    if (rows.length) {
      target.appendChild(list('The scoping options differ from the scope', rows, 'text-danger'));
    }
  }

  function showMessages(messages, className) {
    var target = document.getElementById('ca-scope-messages');
    target.textContent = '';
    (messages || []).forEach(function (text) {
      target.appendChild(el('div', 'alert ' + (className || 'alert-info') + ' py-1 mb-2', text));
    });
  }

  /* ---- talking to the server ---- */

  function useScope(data, applyOptions) {
    lastScope = data.scope;
    field.value = JSON.stringify(data.scope);
    applyGates(data.gates, data.scope);
    renderResult(data.scope);
    if (applyOptions) {
      form.applyScopingState(data.scope.resolved.scoping);
    }
    renderDifferences(data.scope);
  }

  function preview(applyOptions) {
    var number = ++requestNumber;
    var body = { answers: readAnswers(), adjustments: adjustments, package_answers: packageAnswers };
    fetch(previewUrl, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'X-CSRFToken': csrfToken(), 'Accept': 'application/json' },
      body: JSON.stringify(body)
    }).then(function (response) {
      return response.json();
    }).then(function (data) {
      if (number !== requestNumber) { return; }
      if (data.result !== 'success') {
        showMessages([data.message || 'The scope could not be resolved.'], 'alert-danger');
        return;
      }
      useScope(data, applyOptions);
      /* A control that was rebuilt (a newly offered add-on) may now hold a wanted value. */
      if (JSON.stringify(readAnswers()) !== JSON.stringify(body.answers)) { preview(applyOptions); }
    }).catch(function () {
      if (number === requestNumber) {
        showMessages(['The scope could not be resolved. Check the connection and try again.'], 'alert-danger');
      }
    });
  }

  function schedule(applyOptions) {
    window.clearTimeout(timer);
    timer = window.setTimeout(function () { preview(applyOptions); }, 250);
  }

  function importFile(file) {
    var data = new FormData();
    data.append('file', file);
    fetch(importUrl, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'X-CSRFToken': csrfToken(), 'Accept': 'application/json' },
      body: data
    }).then(function (response) {
      return response.json();
    }).then(function (result) {
      if (result.result !== 'success') {
        showMessages([result.message || 'The file could not be read.'], 'alert-danger');
        return;
      }
      adjustments = result.scope.adjustments || {};
      packageAnswers = result.scope.package_answers || null;
      writeAnswers(result.answers);
      var loaded = result.kind === 'engagement_package' ? 'Engagement package loaded.' : 'Scoping file loaded' + (result.organization ? ' for ' + result.organization : '') + '.';
      showMessages([loaded].concat(result.warnings || []), (result.warnings || []).length ? 'alert-warning' : 'alert-success');
      preview(true);
    }).catch(function () {
      showMessages(['The file could not be read.'], 'alert-danger');
    });
  }

  /* ---- wiring ---- */

  function show(isCa) {
    panel.classList.toggle('d-none', !isCa);
    if (!isCa) {
      field.value = '';
      return;
    }
    preview(!form.scopingHasExisting && !lastScope && !initial.answers);
  }

  panel.addEventListener('change', function (event) {
    if (event.target.id === 'ca-scope-file') {
      if (event.target.files && event.target.files[0]) { importFile(event.target.files[0]); }
      event.target.value = '';
      return;
    }
    if (event.target.matches('[data-ca], [data-ca-map]')) {
      if (event.target.tagName === 'SELECT') { event.target.dataset.wanted = event.target.value; }
      schedule(true);
    }
  });
  panel.addEventListener('input', function (event) {
    if (event.target.matches('input[type="number"][data-ca]')) { schedule(true); }
  });
  inputs('.ca-scope-preset').forEach(function (button) {
    button.addEventListener('click', function () {
      var preset = presets[button.dataset.preset];
      if (!preset) { return; }
      var answers = readAnswers();
      Object.keys(preset).forEach(function (key) { answers[key] = preset[key]; });
      answers.providers = preset.providers || {};
      writeAnswers(answers);
      preview(true);
    });
  });
  document.getElementById('ca-scope-apply').addEventListener('click', function () {
    if (lastScope) {
      form.applyScopingState(lastScope.resolved.scoping);
      renderDifferences(lastScope);
    }
  });
  document.getElementById('project-scoping').addEventListener('change', function () {
    if (lastScope && form.isCaProjectType()) {
      window.setTimeout(function () { renderDifferences(lastScope); }, 0);
    }
  });
  if (window.jQuery) {
    window.jQuery(document).on('ca-scope:type-changed', function (event, isCa) { show(isCa); });
  }

  // A new project has no answers yet. DEFAULTS only fills the count boxes; passing
  // it as answers would tick Q11, because its extraSites is 1.
  writeAnswers(initial.answers || {});
  if (savedDifferences.length && !lastScope) {
    var saved = document.getElementById('ca-scope-differences');
    saved.appendChild(list('The scoping options differ from the scope', savedDifferences.map(function (row) {
      return row.label + (row.in_scope ? ' is in the scope but not ticked' : ' is ticked but not in the scope');
    }), 'text-danger'));
  }
  show(form.isCaProjectType());
})();
