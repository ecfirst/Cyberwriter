/*
 * Cards for the scoping options described in ghostwriter/rolodex/scoring.
 *
 * A card's layout comes from the server (ghostwriter/rolodex/option_cards.py)
 * as a list of sections. This script draws the sections and reads the typed
 * values back as a nested object for the project page to post. The server
 * checks what is posted against the same layout, so nothing here decides
 * what a card may hold.
 *
 * Everything is written with textContent: a file name, a host name or a
 * value from an uploaded file is never treated as markup.
 */
(function (root) {
  'use strict';

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) { node.className = className; }
    if (text !== undefined && text !== null) { node.textContent = String(text); }
    return node;
  }

  function isObject(value) {
    return value !== null && typeof value === 'object' && !Array.isArray(value);
  }

  function getPath(data, path) {
    var current = data;
    var parts = String(path || '').split('.');
    for (var i = 0; i < parts.length; i += 1) {
      if (!isObject(current) || !(parts[i] in current)) { return undefined; }
      current = current[parts[i]];
    }
    return current;
  }

  function setPath(data, path, value) {
    var parts = String(path).split('.');
    var current = data;
    for (var i = 0; i < parts.length - 1; i += 1) {
      if (!isObject(current[parts[i]])) { current[parts[i]] = {}; }
      current = current[parts[i]];
    }
    current[parts[parts.length - 1]] = value;
  }

  function merge(target, source) {
    var result = isObject(target) ? target : {};
    Object.keys(source || {}).forEach(function (key) {
      if (isObject(source[key]) && isObject(result[key])) {
        result[key] = merge(result[key], source[key]);
      } else {
        result[key] = source[key];
      }
    });
    return result;
  }

  function display(value) {
    if (value === undefined || value === null || value === '') { return '\u2014'; }
    if (value === true) { return 'Yes'; }
    if (value === false) { return 'No'; }
    if (Array.isArray(value)) {
      return value.length ? value.map(function (item) {
        return isObject(item) ? JSON.stringify(item) : String(item);
      }).join(', ') : '\u2014';
    }
    if (isObject(value)) { return JSON.stringify(value); }
    return String(value);
  }

  function choicePairs(choices) {
    return (choices || []).map(function (choice) {
      return Array.isArray(choice) ? [String(choice[0]), String(choice.length > 1 ? choice[1] : choice[0])]
        : [String(choice), String(choice)];
    });
  }

  /* ---- inputs ---- */

  function buildInput(field, value) {
    var type = field.type || 'text';
    var input;
    if (type === 'select' || type === 'yesno') {
      input = el('select', 'custom-select custom-select-sm');
      var pairs = type === 'yesno' ? [['Yes', 'Yes'], ['No', 'No']] : choicePairs(field.choices);
      var blank = el('option', null, field.placeholder || '');
      blank.value = '';
      input.appendChild(blank);
      pairs.forEach(function (pair) {
        var option = el('option', null, pair[1]);
        option.value = pair[0];
        input.appendChild(option);
      });
      input.value = value === undefined || value === null ? '' : String(value);
    } else if (type === 'checkbox') {
      input = el('input');
      input.type = 'checkbox';
      input.checked = value === true;
    } else if (type === 'textarea') {
      input = el('textarea', 'form-control form-control-sm');
      input.rows = field.rows || 2;
      input.value = value === undefined || value === null ? '' : String(value);
    } else {
      input = el('input', 'form-control form-control-sm');
      input.type = type === 'number' || type === 'decimal' ? 'number' : (type === 'date' ? 'date' : 'text');
      if (type === 'number' || type === 'decimal') {
        input.min = field.min === undefined ? '0' : String(field.min);
        if (field.max !== undefined) { input.max = String(field.max); }
        input.step = type === 'decimal' ? 'any' : '1';
      }
      input.value = value === undefined || value === null ? '' : String(value);
    }
    if (field.placeholder && type !== 'select' && type !== 'yesno' && type !== 'checkbox') {
      input.placeholder = field.placeholder;
    }
    if (field.readonly) {
      input.disabled = true;
    }
    input.setAttribute('data-oc-type', type);
    return input;
  }

  function readInput(input) {
    var type = input.getAttribute('data-oc-type') || 'text';
    if (type === 'checkbox') { return !!input.checked; }
    var raw = (input.value || '').trim();
    if (raw === '') { return null; }
    if (type === 'number' || type === 'decimal') {
      var number = Number(raw);
      return Number.isNaN(number) ? null : number;
    }
    return raw;
  }

  function showIfMatches(rule, values) {
    if (!rule || !rule.path) { return true; }
    var actual = values[rule.path];
    if (Array.isArray(rule['in'])) {
      return rule['in'].map(String).indexOf(String(actual)) >= 0;
    }
    if ('equals' in rule) {
      return rule.equals === true || rule.equals === false ? actual === rule.equals : String(actual) === String(rule.equals);
    }
    return !!actual;
  }

  /* ---- sections ---- */

  function sectionShell(section) {
    var wrapper = el('div', 'ca-option-card-section mb-3');
    if (section.title) { wrapper.appendChild(el('h6', 'font-weight-bold', section.title)); }
    if (section.help) { wrapper.appendChild(el('p', 'small text-muted mb-2', section.help)); }
    if (section.show_if) { wrapper.setAttribute('data-oc-show-if', JSON.stringify(section.show_if)); }
    return wrapper;
  }

  function fileSummary(meta) {
    var parts = [meta.file_name || 'Uploaded file'];
    if (typeof meta.rows === 'number') { parts.push(meta.rows + (meta.rows === 1 ? ' row' : ' rows')); }
    if (meta.uploaded_by) { parts.push('by ' + meta.uploaded_by); }
    if (meta.uploaded_at) { parts.push(String(meta.uploaded_at).slice(0, 10)); }
    return parts.join(' \u00b7 ');
  }

  function uploadControls(upload, scope, ctx, replaceLabel) {
    var holder = el('span', 'd-inline-flex align-items-center');
    var picker = el('input');
    picker.type = 'file';
    picker.style.display = 'none';
    var button = el('button', 'btn btn-outline-primary btn-sm', replaceLabel);
    button.type = 'button';
    button.addEventListener('click', function () {
      var scopeValue = typeof scope === 'function' ? scope() : scope;
      if (upload.scope && !scopeValue) {
        root.alert('Enter the ' + upload.scope + ' name before choosing a file.');
        return;
      }
      picker.click();
    });
    picker.addEventListener('change', function () {
      var file = picker.files && picker.files[0];
      if (!file) { return; }
      var scopeValue = typeof scope === 'function' ? scope() : scope;
      button.disabled = true;
      button.textContent = 'Uploading\u2026';
      Promise.resolve(ctx.upload(upload.key, file, scopeValue || null)).then(function () {
        button.disabled = false;
        button.textContent = replaceLabel;
        picker.value = '';
      });
    });
    holder.appendChild(picker);
    holder.appendChild(button);
    return holder;
  }

  function removeButton(upload, scope, ctx) {
    var button = el('button', 'btn btn-outline-danger btn-sm ml-2', 'Remove');
    button.type = 'button';
    button.addEventListener('click', function () {
      if (!root.confirm('Remove this file and the values worked out from it?')) { return; }
      button.disabled = true;
      Promise.resolve(ctx.remove(upload.key, scope || null)).then(function () { button.disabled = false; });
    });
    return button;
  }

  function renderUploads(section, card, ctx) {
    var wrapper = sectionShell(section);
    var files = ctx.files || {};
    var uploads = (card.uploads || []).filter(function (upload) {
      return !Array.isArray(section.keys) || section.keys.indexOf(upload.key) >= 0;
    });
    if (!uploads.length) { return null; }
    // One block per file: what it is, then where it stands and what can be
    // done with it. Blocks stack, so the section reads the same in a narrow
    // column as in a wide one.
    var list = el('div', 'ca-option-card-uploads');
    uploads.forEach(function (upload) {
      var block = el('div', 'border-bottom py-2');
      var head = el('div', 'd-flex justify-content-between align-items-start flex-wrap');
      var nameCell = el('div', 'pr-2 mb-1');
      nameCell.style.flex = '1 1 14rem';
      nameCell.style.minWidth = '0';
      nameCell.appendChild(el('div', 'font-weight-bold', upload.label + (upload.required ? ' (required)' : '')));
      if (upload.file_hint) { nameCell.appendChild(el('div', 'small text-muted text-break', upload.file_hint)); }
      if (upload.help_text) { nameCell.appendChild(el('div', 'small text-muted', upload.help_text)); }
      var actionCell = el('div', 'd-flex flex-wrap align-items-center mb-1');
      var statusCell = el('div', 'small');
      var meta = files[upload.key];
      if (upload.scope) {
        var scopes = isObject(meta) ? Object.keys(meta).sort() : [];
        scopes.forEach(function (scopeName) {
          var line = el('div', 'mb-1 d-flex flex-wrap align-items-center');
          line.appendChild(el('span', 'mr-2', scopeName + ': ' + fileSummary(meta[scopeName] || {})));
          line.appendChild(removeButton(upload, scopeName, ctx));
          statusCell.appendChild(line);
        });
        if (!scopes.length) { statusCell.appendChild(el('span', 'text-muted', 'Not uploaded')); }
        var scopeInput = el('input', 'form-control form-control-sm mr-2 mb-1');
        scopeInput.type = 'text';
        scopeInput.style.width = '9rem';
        scopeInput.placeholder = upload.scope.charAt(0).toUpperCase() + upload.scope.slice(1) + ' name';
        scopeInput.setAttribute('aria-label', scopeInput.placeholder);
        actionCell.appendChild(scopeInput);
        actionCell.appendChild(uploadControls(upload, function () { return scopeInput.value.trim(); }, ctx, 'Upload'));
      } else if (isObject(meta) && (meta.file_name || meta.uploaded_at)) {
        statusCell.appendChild(el('span', null, fileSummary(meta)));
        if (meta.unparsed) {
          statusCell.appendChild(el('div', 'small text-danger', meta.unparsed + ' row(s) could not be read whole.'));
        }
        actionCell.appendChild(uploadControls(upload, null, ctx, 'Replace'));
        actionCell.appendChild(removeButton(upload, null, ctx));
      } else {
        statusCell.appendChild(el('span', 'text-muted', 'Not uploaded'));
        actionCell.appendChild(uploadControls(upload, null, ctx, 'Upload'));
      }
      head.appendChild(nameCell);
      head.appendChild(actionCell);
      block.appendChild(head);
      block.appendChild(statusCell);
      list.appendChild(block);
    });
    wrapper.appendChild(list);
    return wrapper;
  }

  function renderMetrics(section, card, ctx) {
    var wrapper = sectionShell(section);
    var table = el('table', 'table table-sm mb-0');
    var body = el('tbody');
    (section.items || []).forEach(function (item) {
      var row = el('tr');
      row.appendChild(el('td', 'w-50 text-left', item.label));
      row.appendChild(el('td', null, display(getPath(ctx.area, item.path))));
      body.appendChild(row);
    });
    table.appendChild(body);
    wrapper.appendChild(table);
    return wrapper;
  }

  // A token is posted back unseen: it carries what the card showed when it
  // was drawn (the value at ``value_path``), so the server can tell a save
  // made from a page that is out of date.
  function tokenInput(field, area) {
    var input = el('input');
    input.type = 'hidden';
    var seen = getPath(area, field.value_path);
    input.value = seen === undefined || seen === null ? '' : String(seen);
    input.setAttribute('data-oc-type', 'text');
    input.setAttribute('data-oc-path', field.path);
    return input;
  }

  function fieldGroup(field, value) {
    var group = el('div', 'form-group mb-2');
    var input = buildInput(field, value);
    input.setAttribute('data-oc-path', field.path);
    if (field.type === 'checkbox') {
      group.className = 'form-check mb-2';
      input.className = 'form-check-input';
      var checkLabel = el('label', 'form-check-label', field.label);
      group.appendChild(input);
      group.appendChild(checkLabel);
    } else {
      group.appendChild(el('label', 'small font-weight-bold mb-1', field.label));
      group.appendChild(input);
    }
    if (field.help) { group.appendChild(el('small', 'form-text text-muted', field.help)); }
    if (field.show_if) { group.setAttribute('data-oc-show-if', JSON.stringify(field.show_if)); }
    return group;
  }

  function renderFields(section, card, ctx) {
    var wrapper = sectionShell(section);
    (section.fields || []).forEach(function (field) {
      if (field.type === 'token') {
        wrapper.appendChild(tokenInput(field, ctx.area));
        return;
      }
      wrapper.appendChild(fieldGroup(field, getPath(ctx.area, field.path)));
    });
    return wrapper;
  }

  function renderGrid(section, card, ctx) {
    var wrapper = sectionShell(section);
    var holder = el('div', 'table-responsive');
    var table = el('table', 'table table-sm mb-0');
    var head = el('tr');
    head.appendChild(el('th', null, section.row_label || ''));
    (section.columns || []).forEach(function (column) { head.appendChild(el('th', null, column.label)); });
    var thead = el('thead');
    thead.appendChild(head);
    table.appendChild(thead);
    var body = el('tbody');
    (section.rows || []).forEach(function (rowSpec) {
      var row = el('tr');
      var labelCell = el('td');
      labelCell.appendChild(el('div', null, rowSpec.label));
      if (rowSpec.help) { labelCell.appendChild(el('div', 'small text-muted', rowSpec.help)); }
      row.appendChild(labelCell);
      (section.columns || []).forEach(function (column) {
        var path = (section.path_prefix || '') + rowSpec.key + (column.suffix || '');
        var cell = el('td');
        var input = buildInput(column, getPath(ctx.area, path));
        input.setAttribute('data-oc-path', path);
        input.setAttribute('aria-label', rowSpec.label + ': ' + column.label);
        cell.appendChild(input);
        row.appendChild(cell);
      });
      body.appendChild(row);
    });
    table.appendChild(body);
    holder.appendChild(table);
    wrapper.appendChild(holder);
    return wrapper;
  }

  function renderList(section, card, ctx) {
    var wrapper = sectionShell(section);
    var fields = section.fields || [];
    var holder = el('div', 'table-responsive');
    var table = el('table', 'table table-sm mb-2');
    var head = el('tr');
    fields.forEach(function (field) { head.appendChild(el('th', null, field.label)); });
    head.appendChild(el('th'));
    var thead = el('thead');
    thead.appendChild(head);
    table.appendChild(thead);
    var body = el('tbody');
    body.setAttribute('data-oc-list', section.path);
    var addRow = function (item) {
      var row = el('tr');
      row.setAttribute('data-oc-item', '1');
      fields.forEach(function (field) {
        var cell = el('td');
        var input = buildInput(field, item ? item[field.path] : undefined);
        input.setAttribute('data-oc-item-field', field.path);
        input.setAttribute('aria-label', field.label);
        cell.appendChild(input);
        row.appendChild(cell);
      });
      var actions = el('td', 'text-right');
      var remove = el('button', 'btn btn-outline-danger btn-sm', 'Remove');
      remove.type = 'button';
      remove.addEventListener('click', function () { body.removeChild(row); });
      actions.appendChild(remove);
      row.appendChild(actions);
      body.appendChild(row);
    };
    var existing = getPath(ctx.area, section.path);
    (Array.isArray(existing) ? existing : []).forEach(function (item) { addRow(isObject(item) ? item : {}); });
    table.appendChild(body);
    holder.appendChild(table);
    wrapper.appendChild(holder);
    var add = el('button', 'btn btn-outline-primary btn-sm', section.add_label || 'Add row');
    add.type = 'button';
    add.addEventListener('click', function () { addRow(null); });
    wrapper.appendChild(add);
    return wrapper;
  }

  function renderTable(section, card, ctx) {
    var wrapper = sectionShell(section);
    var rows = getPath(ctx.area, section.path);
    rows = Array.isArray(rows) ? rows : [];
    if (!rows.length) {
      wrapper.appendChild(el('p', 'text-muted mb-0', section.empty || 'Nothing to show yet.'));
      return wrapper;
    }
    var limit = section.limit || 50;
    var holder = el('div', 'table-responsive');
    var table = el('table', 'table table-sm mb-0');
    var head = el('tr');
    (section.columns || []).forEach(function (column) { head.appendChild(el('th', null, column.label)); });
    var thead = el('thead');
    thead.appendChild(head);
    table.appendChild(thead);
    var body = el('tbody');
    rows.slice(0, limit).forEach(function (item) {
      var row = el('tr');
      (section.columns || []).forEach(function (column) {
        row.appendChild(el('td', null, display(isObject(item) ? item[column.key] : item)));
      });
      body.appendChild(row);
    });
    table.appendChild(body);
    holder.appendChild(table);
    wrapper.appendChild(holder);
    if (rows.length > limit) {
      wrapper.appendChild(el('p', 'small text-muted mb-0', 'and ' + (rows.length - limit) + ' more'));
    }
    return wrapper;
  }

  function renderScores(section, card, ctx) {
    var wrapper = sectionShell(section);
    var grade = ctx.grade || {};
    var metricScores = grade.metric_scores || {};
    var explanations = grade.explanations || {};
    var notAssessed = grade.not_assessed || [];
    var notScored = grade.not_scored || [];
    var keys = Array.isArray(section.metric_keys) ? section.metric_keys : (card.metric_keys || []);
    // Advisory: the computed score is shown beside the score the analyst
    // types on the Scoring card. Nothing here can be overridden.
    var advisory = card.score_mode === 'advisory';
    var summary = (advisory ? 'Computed score (advisory): ' : 'Computed score: ') + display(grade.computed_score);
    if (grade.score_source === 'override') {
      summary += ' \u00b7 option score set by the assessor to ' + display(grade.score);
      if (grade.score_override_by) { summary += ' (' + grade.score_override_by + ')'; }
    }
    wrapper.appendChild(el('p', 'mb-2', summary));
    if (grade.score_source === 'override') {
      wrapper.appendChild(el(
        'p',
        'small mb-2 ' + (grade.score_override_note ? 'text-muted' : 'text-danger'),
        grade.score_override_note
          ? 'Reason: ' + grade.score_override_note
          : 'No reason is recorded for the option score override. Give one in the Scoring dialog.'
      ));
    }
    wrapper.appendChild(el(
      'p',
      'small text-muted mb-2',
      advisory
        ? 'This score is advisory. The option\u2019s score is the one typed on the Scoring card.'
        : 'An override needs a reason. A change without one is not saved.'
    ));
    var holder = el('div', 'table-responsive');
    var table = el('table', 'table table-sm mb-0');
    var head = el('tr');
    var headings = advisory
      ? ['Metric', 'Score', 'Why']
      : ['Metric', 'Score', 'Why', 'Override', 'Reason for the override'];
    headings.forEach(function (label) {
      head.appendChild(el('th', null, label));
    });
    var thead = el('thead');
    thead.appendChild(head);
    table.appendChild(thead);
    var body = el('tbody');
    keys.forEach(function (key) {
      var row = el('tr');
      row.appendChild(el('td', null, (card.metric_labels || {})[key] || key));
      var scoreText = display(metricScores[key]);
      if (notScored.indexOf(key) >= 0) { scoreText = 'Not scored'; }
      else if (notAssessed.indexOf(key) >= 0 || metricScores[key] === undefined || metricScores[key] === null) {
        scoreText = 'Not assessed';
      }
      row.appendChild(el('td', 'text-nowrap', scoreText));
      var why = el('td', 'small', explanations[key] || '');
      var by = getPath(ctx.area, key + '_score_override_by');
      var at = getPath(ctx.area, key + '_score_override_at');
      if (by || at) {
        why.appendChild(el('div', 'text-muted', 'Override' + (by ? ' by ' + by : '') + (at ? ' on ' + String(at).slice(0, 10) : '')));
      }
      var storedOverride = getPath(ctx.area, key + '_score_override');
      var storedNote = getPath(ctx.area, key + '_score_override_note');
      if (storedOverride !== undefined && storedOverride !== null && !storedNote) {
        why.appendChild(el('div', 'text-danger', 'No reason is recorded for this override.'));
      }
      row.appendChild(why);
      if (advisory) {
        body.appendChild(row);
        return;
      }
      var overrideCell = el('td');
      var override = buildInput(
        {type: 'select', choices: ['1', '2', '3', '4', '5', '6']},
        getPath(ctx.area, key + '_score_override')
      );
      override.setAttribute('data-oc-type', 'number');
      override.setAttribute('data-oc-path', key + '_score_override');
      override.setAttribute('aria-label', 'Override for ' + key);
      overrideCell.appendChild(override);
      row.appendChild(overrideCell);
      var noteCell = el('td');
      var note = buildInput({type: 'text'}, getPath(ctx.area, key + '_score_override_note'));
      note.setAttribute('data-oc-path', key + '_score_override_note');
      note.setAttribute('aria-label', 'Reason for the override of ' + key);
      note.maxLength = 2000;
      // The reason is required as soon as there is an override to explain.
      var syncRequired = function () { note.required = (override.value || '') !== ''; };
      override.addEventListener('change', syncRequired);
      syncRequired();
      noteCell.appendChild(note);
      row.appendChild(noteCell);
      body.appendChild(row);
    });
    table.appendChild(body);
    holder.appendChild(table);
    wrapper.appendChild(holder);
    return wrapper;
  }

  function renderWarnings(section, card, ctx) {
    var items = getPath(ctx.area, section.path);
    items = Array.isArray(items) ? items.filter(Boolean) : [];
    if (!items.length) { return null; }
    var wrapper = sectionShell(section);
    var box = el('div', 'alert alert-warning mb-0');
    var list = el('ul', 'mb-0 pl-3');
    items.forEach(function (item) { list.appendChild(el('li', null, display(item))); });
    box.appendChild(list);
    wrapper.appendChild(box);
    return wrapper;
  }

  function renderNotice(section) {
    var wrapper = sectionShell({show_if: section.show_if});
    wrapper.appendChild(el('div', 'alert alert-' + (section.style || 'info') + ' mb-0', section.text || ''));
    return wrapper;
  }

  function renderDownload(section, card, ctx) {
    var wrapper = sectionShell({title: section.title, show_if: section.show_if});
    var url = (card.actions || {})[section.action];
    if (section.text) {
      wrapper.appendChild(el('p', 'small text-muted mb-2', section.text));
    }
    var button = el('button', 'btn btn-sm btn-outline-secondary', section.label || 'Download');
    button.type = 'button';
    button.disabled = !url || typeof ctx.download !== 'function';
    button.addEventListener('click', function () {
      if (url && typeof ctx.download === 'function') {
        ctx.download(url);
      }
    });
    wrapper.appendChild(button);
    return wrapper;
  }

  var RENDERERS = {
    uploads: renderUploads,
    metrics: renderMetrics,
    fields: renderFields,
    grid: renderGrid,
    list: renderList,
    table: renderTable,
    scores: renderScores,
    warnings: renderWarnings,
    notice: renderNotice,
    download: renderDownload
  };

  /* ---- the card ---- */

  function currentValues(cardRoot) {
    var values = {};
    cardRoot.querySelectorAll('[data-oc-path]').forEach(function (input) {
      values[input.getAttribute('data-oc-path')] = readInput(input);
    });
    return values;
  }

  function applyShowIf(cardRoot, area) {
    var values = currentValues(cardRoot);
    cardRoot.querySelectorAll('[data-oc-show-if]').forEach(function (node) {
      var rule;
      try { rule = JSON.parse(node.getAttribute('data-oc-show-if')); } catch (error) { rule = null; }
      if (rule && rule.path && !(rule.path in values)) { values[rule.path] = getPath(area, rule.path); }
      node.style.display = showIfMatches(rule, values) ? '' : 'none';
    });
  }

  /*
   * ctx: {area, grade, files, upload(uploadKey, file, scope), remove(uploadKey, scope)}
   * area is the option's workbook values, grade its entry under
   * external_internal_grades, files its entry under option_upload_files.
   */
  function render(container, card, ctx) {
    var cardRoot = el('div', 'ca-option-card text-left');
    cardRoot.setAttribute('data-option-id', card.area + '.' + card.option);
    cardRoot.setAttribute('data-workbook-key', card.workbook_key);
    ctx = ctx || {};
    ctx.area = isObject(ctx.area) ? ctx.area : {};
    if (card.intro) { cardRoot.appendChild(el('p', 'text-muted', card.intro)); }
    (card.sections || []).forEach(function (section) {
      var renderer = RENDERERS[section.type];
      var node = renderer ? renderer(section, card, ctx) : null;
      if (node) { cardRoot.appendChild(node); }
    });
    cardRoot.addEventListener('change', function () { applyShowIf(cardRoot, ctx.area); });
    container.appendChild(cardRoot);
    applyShowIf(cardRoot, ctx.area);
    return cardRoot;
  }

  /* The typed values of a card, nested as their paths say. */
  function serialize(cardRoot) {
    var result = {};
    if (!cardRoot) { return result; }
    cardRoot.querySelectorAll('[data-oc-path]').forEach(function (input) {
      if (input.disabled) { return; }
      setPath(result, input.getAttribute('data-oc-path'), readInput(input));
    });
    cardRoot.querySelectorAll('[data-oc-list]').forEach(function (list) {
      var items = [];
      list.querySelectorAll('[data-oc-item]').forEach(function (row) {
        var item = {};
        row.querySelectorAll('[data-oc-item-field]').forEach(function (input) {
          item[input.getAttribute('data-oc-item-field')] = readInput(input);
        });
        items.push(item);
      });
      setPath(result, list.getAttribute('data-oc-list'), items);
    });
    return result;
  }

  var api = {render: render, serialize: serialize, merge: merge, getPath: getPath};
  if (typeof module !== 'undefined' && module.exports) { module.exports = api; }
  root.caOptionCards = api;
})(typeof window !== 'undefined' ? window : globalThis);
