/*
 * The two dialogs of a cloud benchmark's result files
 * (ghostwriter/rolodex/views_benchmarks.py):
 *
 *  - Review checks: the checks a script left Unknown or Manual, each given a
 *    final status and a note saying what it rests on. A check the script
 *    decided is shown and cannot be changed. A result file in the scripts'
 *    own layout is compared here with the file the script wrote, row by
 *    row: a row that is no check is set aside, and the comparison recorded.
 *  - Preview report: the summary and every tab of the workbook, as the
 *    supplemental documents will hold them.
 *
 * The server decides what may be saved; nothing here does. Everything is
 * written with textContent: a check's details come from a tenant and are
 * never treated as markup.
 */
(function (root) {
  'use strict';

  var NOTE_MAX = 2000;
  // What a row that is no check at all is recorded as (models_benchmarks.STATUS_SET_ASIDE).
  var SET_ASIDE = 'Not a check';

  var STATUS_BADGES = {
    'Compliant': 'badge-success',
    'Not-Compliant': 'badge-danger',
    'N/A': 'badge-secondary',
    'Unknown': 'badge-warning',
    'Manual': 'badge-warning'
  };

  function statusBadge(status) {
    return STATUS_BADGES[status] || 'badge-light';
  }

  /*
   * What one row of the review list asks to save, or why it cannot be.
   * Returns {entry} to send, {skip: true} when nothing was changed, or
   * {error} with the words to show beside the row.
   */
  function reviewEntry(check, chosen, note, finalStatuses, withoutDetails, separate) {
    var status = String(chosen || '');
    var text = String(note || '').trim();
    // In a file of the scripts' own layout a row is set aside as one of two
    // things: a row of its own in the script's file, or text of another check.
    var asksKind = status === SET_ASIDE && Boolean(check.aside_asks_kind);
    var kindChanged = asksKind && Boolean(separate) !== Boolean(check.aside_separate);
    // A decision that is held, not the check's status, is never "unchanged": it has to be made again.
    var unchanged = status === String(check.review_status || '') && text === String(check.review_note || '') &&
      !check.decision_untrusted && !kindChanged;
    if (unchanged) { return {skip: true}; }
    if (!status) {
      // Taking a decision off is a change like any other: it says what the
      // page showed, and is refused when the check has changed since.
      if (check.review_status) { return {entry: {check: check.id, reset: true, evidence: check.evidence}}; }
      return text ? {error: 'Choose a final status for this check.'} : {skip: true};
    }
    var setAside = status === SET_ASIDE;
    if (setAside ? !check.can_set_aside : (check.reviewable === false || (finalStatuses || []).indexOf(status) < 0)) {
      return {error: 'Choose a final status for this check.'};
    }
    if (!text) { return {error: 'Give the evidence or the reason for this status.'}; }
    if (text.length > NOTE_MAX) { return {error: 'Keep the note to ' + NOTE_MAX + ' characters.'}; }
    // What the page showed for the check: the server refuses the change
    // when the check's result file or long-details file has been replaced
    // since, or someone else has decided it.
    var entry = {check: check.id, status: status, note: text, evidence: check.evidence};
    // A row set aside as no check is not a decision on its details.
    if (setAside) {
      if (asksKind) { entry.separate = Boolean(separate); }
      return {entry: entry};
    }
    if (detailsOwed(check)) {
      if (!withoutDetails) {
        return {error: 'Attach the long-details file, or tick that the decision rests on other evidence.'};
      }
      entry.without_details = true;
    }
    return {entry: entry};
  }

  /* Whether a check says its details are in a file of their own and no such file is held for it. */
  function detailsOwed(check) {
    return Boolean(check && check.wants_details_file && (!check.has_details_file || check.details_unverified));
  }

  /* Every changed row as one request body, or the rows that cannot be sent. */
  function reviewPayload(rows, finalStatuses) {
    var reviews = [];
    var errors = [];
    (rows || []).forEach(function (row) {
      var result = reviewEntry(row.check, row.status, row.note, finalStatuses, row.withoutDetails, row.separate);
      if (result.error) { errors.push({check: row.check.id, error: result.error}); }
      if (result.entry) { reviews.push(result.entry); }
    });
    return {reviews: reviews, errors: errors};
  }

  /**
   * What to say about a check whose row could not be read with certainty,
   * or '' for any other check.
   */
  var LEAVE_QUESTION = 'The decisions on this page are not saved. Leave them?';

  /**
   * Why a row is not taken as a check of the benchmark's script, as a
   * sentence, or '' for a row that is one.
   */
  function listLine(check) {
    if (!check || !check.list_doubt) { return ''; }
    var why = 'This row does not carry the title of a check the benchmark\u2019s script writes.';
    if (check.list_doubt === 'repeated') {
      why = 'Another row of this file carries the same CIS number, and a script writes each check once.';
    } else if (check.list_doubt === 'other area') {
      why = 'This row carries the title of a check of another area of the benchmark than this file\u2019s.';
    }
    return why + ' It may be text of the check before it. Decide it if it is a check; set it aside if it is not.';
  }

  function doubtLine(check) {
    if (!check || !check.boundary_doubt) { return ''; }
    return 'This row of the result file could not be read with certainty' +
      (check.status_as_read ? ' (the status read from it was ' + check.status_as_read + ')' : '') +
      '. It is held as Unknown. Compare it with the script\u2019s file before deciding it.';
  }

  /**
   * An earlier decision that was not carried over to this check, as a
   * sentence, or '' when there is none. It is an offer, not the status.
   */
  function priorLine(check) {
    if (!check || !check.prior_status) { return ''; }
    return 'Decided as ' + check.prior_status +
      (check.prior_by ? ' by ' + check.prior_by : '') +
      (check.prior_at ? ' on ' + String(check.prior_at).slice(0, 10) : '') +
      ', before the evidence for this check changed (its result file or its long-details file was replaced). ' +
      'The decision is no longer the check\u2019s status' +
      (check.prior_note ? '. The note was: ' + check.prior_note : '.');
  }

  /** What the long-details line of a check says, and whether a file is still owed. */
  function detailsFileState(check) {
    if (!check || !check.wants_details_file) { return {owed: false, text: ''}; }
    if (check.has_details_file && check.details_unverified) {
      return {
        owed: true,
        text: 'A file was kept for this check before files were tied to one check, so whose file it is was ' +
          'never recorded. Attach this check\u2019s file to it again.',
      };
    }
    if (check.has_details_file) {
      return {owed: false, text: 'From ' + (check.external_file_name || 'the long-details file') + ':'};
    }
    return {
      owed: true,
      text: 'The script wrote this check\u2019s details to a file of their own, and it has not been uploaded.',
    };
  }

  /**
   * A decision that is held because the file standing for the check's
   * details was never tied to the check, as a sentence, or ''.
   */
  function heldLine(check) {
    if (!check || !check.decision_untrusted) { return ''; }
    return 'Decided as ' + check.review_status + (check.reviewed_by ? ' by ' + check.reviewed_by : '') +
      ' while a long-details file was held that was never tied to this check. The decision is held and is ' +
      'not the check\u2019s status: attach the check\u2019s file and decide it again, or tick that the ' +
      'decision rests on other evidence and save it.';
  }

  /* How a row that is set aside is marked in a list of rows, or '' for a row kept as a check. */
  function asideMark(row) {
    if (!row || !row.set_aside) { return ''; }
    return row.separate ? ' [set aside: a row of its own]' : ' [set aside: text of another check]';
  }

  /* Why a file's rows have to be put right in a corrected file before anything is recorded, or ''. */
  function misplacedLine(file) {
    var count = file && typeof file.misplaced === 'number' ? file.misplaced : 0;
    if (!count) { return ''; }
    return count + ' row(s) set aside here are text of another check. That check is kept without it, so its ' +
      'Details or CIS Controls are not what the script wrote. Download the rows as counted records, put the ' +
      'text back where it belongs, and upload that file in this one\u2019s place.';
  }

  /* The rows a file was read as, for holding against the script's file: "1.1.1 Compliant; 1.1.2 ...". */
  function rowsLine(file) {
    var rows = (file && file.rows) || [];
    if (!rows.length) { return ''; }
    var kept = rows.filter(function (row) { return !row.set_aside; });
    var total = typeof file.rows_total === 'number' ? file.rows_total : rows.length;
    var text = rows.map(function (row) {
      return (row.number || '(no number)') + ' ' + row.status + asideMark(row);
    }).join('; ');
    var more = total > rows.length ? ' \u2026 and ' + (total - rows.length) + ' more, in All checks.' : '';
    var aside = rows.length - kept.length;
    return 'Rows read from this file' + (aside ? ' (' + aside + ' set aside)' : '') + ': ' + text + more;
  }

  /*
   * What a comparison of a file with the script's file covers. The server
   * names the one it asks for; a page that knows only an older one cannot
   * record a comparison, and is told to load again.
   */
  var COMPARISON_CONTRACT = 2;
  var COMPARED_LABEL = 'Each row kept here was compared with the script\u2019s file: its number, title and ' +
    'status, and the whole of its Details and CIS Controls.';

  /* What recording a comparison sends, or why it cannot be sent. */
  function reconcileBody(file, note, rows, compared, contract) {
    var misplaced = misplacedLine(file);
    if (misplaced) { return {error: misplaced}; }
    if (typeof contract === 'number' && contract !== COMPARISON_CONTRACT) {
      return {error: 'This page is older than the server it talks to. Load the page again, then compare the file.'};
    }
    if (!compared) {
      return {error: 'Tick that each row was compared with the script\u2019s file, in every field. ' +
        'A count alone is not that.'};
    }
    return {
      body: {
        reconcile: {
          file: file.id, note: note, rows: rows, compared: true, contract: COMPARISON_CONTRACT, token: file.token
        }
      }
    };
  }

  /* What a coverage record sends for an area or benchmark the preview lists. */
  function coverageBody(run, entry, note) {
    var coverage = {run: run, benchmark: entry.benchmark, area: entry.area, token: entry.token};
    if (note === null) { coverage.reset = true; } else { coverage.note = note; }
    return {coverage: coverage};
  }

  /* A result file that cannot be relied on as read, as one sentence about where it stands. */
  function fileLine(file) {
    if (!file) { return ''; }
    if (file.can_reconcile === false) { return 'Not verified.'; }
    if (!file.reconciled) {
      return misplacedLine(file) ? 'Not verified: a check of this file is kept without part of its own text.' :
        'Not verified: not yet compared with the file the script wrote.';
    }
    var counted = typeof file.reconciled_rows === 'number' ? ' (' + file.reconciled_rows + ' checks counted)' : '';
    return 'Compared with the file the script wrote' +
      (file.reconciled_by ? ' by ' + file.reconciled_by : '') +
      (file.reconciled_at ? ' on ' + String(file.reconciled_at).slice(0, 10) : '') + counted +
      (file.reconciled_note ? ': ' + file.reconciled_note : '.');
  }

  /* How many checks the script's file holds, as typed: a whole number, or why it cannot be sent. */
  function recordCount(value) {
    var text = String(value === null || value === undefined ? '' : value).trim();
    if (!/^\d{1,6}$/.test(text)) { return {error: 'Say how many checks the script\u2019s file holds.'}; }
    return {rows: parseInt(text, 10)};
  }

  /* What a record sends: the note, checked, or why it cannot be sent. */
  function recordNote(note) {
    var text = String(note || '').trim();
    if (!text) { return {error: 'Say what the record rests on.'}; }
    if (text.length > NOTE_MAX) { return {error: 'Keep the note to ' + NOTE_MAX + ' characters.'}; }
    return {note: text};
  }

  function queryString(params) {
    var parts = [];
    Object.keys(params || {}).forEach(function (key) {
      var value = params[key];
      if (value === undefined || value === null || value === '') { return; }
      parts.push(encodeURIComponent(key) + '=' + encodeURIComponent(value));
    });
    return parts.length ? '?' + parts.join('&') : '';
  }

  var logic = {
    reviewEntry: reviewEntry,
    reviewPayload: reviewPayload,
    queryString: queryString,
    statusBadge: statusBadge,
    doubtLine: doubtLine,
    priorLine: priorLine,
    detailsFileState: detailsFileState,
    detailsOwed: detailsOwed,
    fileLine: fileLine,
    listLine: listLine,
    heldLine: heldLine,
    rowsLine: rowsLine,
    asideMark: asideMark,
    misplacedLine: misplacedLine,
    COMPARISON_CONTRACT: COMPARISON_CONTRACT,
    COMPARED_LABEL: COMPARED_LABEL,
    reconcileBody: reconcileBody,
    coverageBody: coverageBody,
    recordCount: recordCount,
    SET_ASIDE: SET_ASIDE,
    recordNote: recordNote,
    NOTE_MAX: NOTE_MAX
  };
  if (typeof module !== 'undefined' && module.exports) { module.exports = logic; }
  if (typeof document === 'undefined') { return; }

  /* ---- drawing ---- */

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) { node.className = className; }
    if (text !== undefined && text !== null) { node.textContent = String(text); }
    return node;
  }

  function clear(node) {
    while (node.firstChild) { node.removeChild(node.firstChild); }
  }

  function button(className, text, onClick) {
    var node = el('button', className, text);
    node.type = 'button';
    if (onClick) { node.addEventListener('click', onClick); }
    return node;
  }

  function preBlock(text, cut) {
    var box = el('pre', 'small border rounded bg-light p-2 mb-1 text-left');
    box.style.whiteSpace = 'pre-wrap';
    box.style.wordBreak = 'break-word';
    box.style.maxHeight = '14rem';
    box.style.overflowY = 'auto';
    box.textContent = String(text || '') +
      (cut ? '\n[Longer than is shown here. The workbook, or a file beside it, holds all of it.]' : '');
    return box;
  }

  /* One dialog node per id, built once and reused. */
  function dialog(id, title) {
    var modal = document.getElementById(id);
    if (!modal) {
      modal = el('div', 'modal fade');
      modal.id = id;
      modal.tabIndex = -1;
      modal.setAttribute('role', 'dialog');
      modal.setAttribute('aria-labelledby', id + '-label');
      var shell = el('div', 'modal-dialog modal-xl modal-dialog-scrollable');
      shell.setAttribute('role', 'document');
      var content = el('div', 'modal-content');
      var header = el('div', 'modal-header');
      var heading = el('h5', 'modal-title');
      heading.id = id + '-label';
      var close = el('button', 'close');
      close.type = 'button';
      close.setAttribute('data-dismiss', 'modal');
      close.setAttribute('aria-label', 'Close');
      close.appendChild(el('span', null, '\u00d7'));
      header.appendChild(heading);
      header.appendChild(close);
      var body = el('div', 'modal-body text-left');
      var footer = el('div', 'modal-footer');
      content.appendChild(header);
      content.appendChild(body);
      content.appendChild(footer);
      shell.appendChild(content);
      modal.appendChild(shell);
      document.body.appendChild(modal);
    }
    modal.querySelector('.modal-title').textContent = title;
    var parts = {
      modal: modal,
      body: modal.querySelector('.modal-body'),
      footer: modal.querySelector('.modal-footer')
    };
    clear(parts.body);
    clear(parts.footer);
    return parts;
  }

  function show(modal, onClosed) {
    var $ = root.jQuery;
    $(modal).off('hidden.bs.modal.caBenchmark').one('hidden.bs.modal.caBenchmark', function () {
      if (typeof onClosed === 'function') { onClosed(); }
    });
    $(modal).modal('show');
  }

  function readJson(response, fallback) {
    return response.text().then(function (text) {
      var data = null;
      try { data = text ? JSON.parse(text) : null; } catch (error) { data = null; }
      if (!response.ok || data === null) {
        var failure = new Error((data && data.error) || fallback);
        failure.data = data;
        failure.status = response.status;
        throw failure;
      }
      return data;
    });
  }

  function getJson(url, params, fallback) {
    return fetch(url + queryString(params), {headers: {'Accept': 'application/json'}, credentials: 'same-origin'})
      .then(function (response) { return readJson(response, fallback); });
  }

  function postJson(url, csrf, body, fallback) {
    return root.fetch(url, {
      method: 'POST',
      credentials: 'same-origin',
      headers: {'Content-Type': 'application/json', 'X-CSRFToken': csrf || ''},
      body: JSON.stringify(body)
    }).then(function (response) { return readJson(response, fallback); });
  }

  /*
   * A button that opens a note box. Nothing is recorded without a note
   * saying what the record rests on. With countLabel a number is asked
   * for as well, and with confirmLabel a tick. send(note, rows, ticked)
   * returns a promise. onOpen(node) is called when the form is opened, to
   * draw what the record is about above it.
   */
  function recordControl(label, placeholder, send, countLabel, confirmLabel, onOpen) {
    var holder = el('div', 'mt-1');
    var shown = el('div');
    var open = button('btn btn-sm btn-outline-secondary', label, function () {
      open.style.display = 'none';
      form.style.display = '';
      // What the record is about, fetched when it is asked for.
      if (onOpen) { onOpen(shown); }
      note.focus();
    });
    var form = el('div');
    form.style.display = 'none';
    form.appendChild(shown);
    var note = el('textarea', 'form-control form-control-sm mb-1');
    note.rows = 2;
    note.maxLength = NOTE_MAX;
    note.placeholder = placeholder;
    note.setAttribute('aria-label', placeholder);
    var problem = el('div', 'small text-danger');
    var count = null;
    if (countLabel) {
      count = el('input', 'form-control form-control-sm mb-1');
      count.type = 'number';
      count.min = '0';
      count.step = '1';
      count.placeholder = countLabel;
      count.setAttribute('aria-label', countLabel);
      count.style.maxWidth = '24rem';
    }
    var confirmBox = null;
    var confirmRow = null;
    if (confirmLabel) {
      confirmRow = el('div', 'form-check mb-1');
      confirmBox = el('input', 'form-check-input');
      confirmBox.type = 'checkbox';
      recordControl.count = (recordControl.count || 0) + 1;
      confirmBox.id = 'ca-benchmark-confirm-' + recordControl.count;
      var confirmText = el('label', 'form-check-label', confirmLabel);
      confirmText.setAttribute('for', confirmBox.id);
      confirmRow.appendChild(confirmBox);
      confirmRow.appendChild(confirmText);
    }
    var save = button('btn btn-sm btn-primary mr-1', 'Record', function () {
      var checked = recordNote(note.value);
      var counted = count && !checked.error ? recordCount(count.value) : {};
      problem.textContent = checked.error || counted.error || '';
      if (checked.error || counted.error) { return; }
      save.disabled = true;
      Promise.resolve().then(function () {
        return send(checked.note, counted.rows, Boolean(confirmBox && confirmBox.checked));
      }).then(function () {
        save.disabled = false;
      }, function (error) {
        save.disabled = false;
        problem.textContent = error.message || 'Unable to record that.';
      });
    });
    var cancel = button('btn btn-sm btn-link', 'Cancel', function () {
      form.style.display = 'none';
      open.style.display = '';
      problem.textContent = '';
    });
    form.appendChild(note);
    if (count) { form.appendChild(count); }
    if (confirmRow) { form.appendChild(confirmRow); }
    form.appendChild(problem);
    form.appendChild(save);
    form.appendChild(cancel);
    holder.appendChild(open);
    holder.appendChild(form);
    return holder;
  }

  /* ---- review ---- */

  /*
   * options: {label, urls: {checks, reviews, files}, csrf(): string, onClose(data)}.
   * onClose gets the last saved answer of the server, or null when nothing
   * was saved, so the page can draw the card again.
   */
  function openReview(options) {
    var parts = dialog('ca-benchmark-review-modal', options.label + ': review checks');
    var state = {list: 'unresolved', page: 1, run: '', saved: null, rows: [], data: null};

    var toolbar = el('div', 'd-flex flex-wrap align-items-center mb-2');
    var tabs = el('div', 'btn-group btn-group-sm mr-3 mb-1');
    var runSelect = el('select', 'form-control form-control-sm mb-1');
    runSelect.style.maxWidth = '24rem';
    runSelect.setAttribute('aria-label', 'Tenant or account');
    var message = el('div', 'small mb-2');
    var reading = el('div');
    var list = el('div');
    var pager = el('div', 'd-flex align-items-center justify-content-between mt-2');
    toolbar.appendChild(tabs);
    toolbar.appendChild(runSelect);
    parts.body.appendChild(el('p', 'small text-muted',
      'Give each check the script left Unknown or Manual a final status and a note saying what it rests on. ' +
      'The note is added to the check\u2019s Details in the client workbook. ' +
      'A check the script decided cannot be changed.'));
    parts.body.appendChild(toolbar);
    parts.body.appendChild(message);
    parts.body.appendChild(reading);
    parts.body.appendChild(list);
    parts.body.appendChild(pager);

    var save = button('btn btn-primary', 'Save decisions', function () { submit(); });
    parts.footer.appendChild(button('btn btn-secondary', 'Close', function () {
      root.jQuery(parts.modal).modal('hide');
    }));
    parts.footer.appendChild(save);

    function say(text, style) {
      message.className = 'small mb-2 text-' + (style || 'muted');
      message.textContent = text || '';
    }

    function drawTabs(counts) {
      clear(tabs);
      [['unresolved', 'To decide'], ['resolved', 'Decided here'], ['all', 'All checks']].forEach(function (pair) {
        var count = counts ? counts[pair[0]] : null;
        var tab = button('btn ' + (state.list === pair[0] ? 'btn-primary' : 'btn-outline-primary'),
          pair[1] + (count === null || count === undefined ? '' : ' (' + count + ')'), function () {
            move(function () {
              state.list = pair[0];
              state.page = 1;
            });
          });
        tabs.appendChild(tab);
      });
    }

    function drawRuns(runs) {
      var chosen = state.run;
      clear(runSelect);
      var every = el('option', null, 'Every tenant or account');
      every.value = '';
      runSelect.appendChild(every);
      (runs || []).forEach(function (run) {
        var option = el('option', null, run);
        option.value = run;
        runSelect.appendChild(option);
      });
      runSelect.value = chosen;
      runSelect.style.display = (runs || []).length > 1 ? '' : 'none';
    }

    runSelect.addEventListener('change', function () {
      var chosen = runSelect.value;
      if (!move(function () {
        state.run = chosen;
        state.page = 1;
      })) {
        runSelect.value = state.run;
      }
    });

    function drawCheck(check, data) {
      var card = el('div', 'border rounded p-2 mb-2');
      card.setAttribute('data-check', check.id);
      var head = el('div', 'd-flex flex-wrap justify-content-between align-items-start');
      var title = el('div', 'font-weight-bold text-break pr-2', check.item);
      title.style.flex = '1 1 20rem';
      var badges = el('div', 'mb-1');
      badges.appendChild(
        el('span', 'badge mr-1 ' + statusBadge(check.script_status), 'Script: ' + check.script_status));
      if (check.review_status) {
        badges.appendChild(el('span', 'badge ' + statusBadge(check.final_status), 'Final: ' + check.final_status));
      }
      head.appendChild(title);
      head.appendChild(badges);
      card.appendChild(head);
      card.appendChild(el('div', 'small text-muted mb-1',
        [check.run, check.benchmark, check.area].filter(Boolean).join(' \u2014 ')));
      var listed = listLine(check);
      if (listed) { card.appendChild(el('div', 'alert alert-danger py-1 px-2 small mb-1', listed)); }
      var doubt = doubtLine(check);
      if (doubt) { card.appendChild(el('div', 'alert alert-warning py-1 px-2 small mb-1', doubt)); }
      var held = heldLine(check);
      if (held) { card.appendChild(el('div', 'alert alert-danger py-1 px-2 small mb-1', held)); }
      card.appendChild(preBlock(check.details, check.details_cut));
      if (check.text_cut) {
        card.appendChild(el('div', 'small text-muted',
          'Part of this check\u2019s row was longer than Cyberwriter keeps and was cut where the text says so.'));
      }
      var file = detailsFileState(check);
      if (file.text) {
        card.appendChild(el('div', 'small ' + (file.owed ? 'text-danger' : 'text-muted'), file.text));
      }
      if (check.has_details_file) {
        card.appendChild(preBlock(check.external_details, check.external_cut));
      }
      if (check.wants_details_file && data.can_edit && options.urls.files) {
        // The analyst says which check a file is for: no name has to match.
        var picker = el('input');
        picker.type = 'file';
        picker.accept = '.txt';
        picker.className = 'd-none';
        picker.addEventListener('change', function () {
          var chosen = picker.files && picker.files[0];
          picker.value = '';
          if (chosen) { attach(check, chosen); }
        });
        card.appendChild(picker);
        card.appendChild(button('btn btn-sm btn-outline-secondary mb-1',
          check.has_details_file ? 'Replace its long-details file' : 'Attach its long-details file',
          function () { if (!dirty() || root.confirm(LEAVE_QUESTION)) { picker.click(); } }));
      }
      if (check.cis_controls) {
        var controls = el('div', 'small text-muted mb-1', check.cis_controls);
        controls.style.whiteSpace = 'pre-wrap';
        card.appendChild(controls);
      }
      // A check the script decided is not changed. A row that may be no
      // check at all can still be set aside, whatever status it was read with.
      var aside = data.set_aside_status || SET_ASIDE;
      if (!check.reviewable && !check.can_set_aside && check.review_status !== aside) { return card; }

      var form = el('div', 'form-row align-items-start mt-2');
      var statusCol = el('div', 'col-12 col-md-3 mb-1');
      var select = el('select', 'form-control form-control-sm');
      select.setAttribute('aria-label', 'Final status');
      var blank = el('option', null, check.review_status ? 'Back to ' + check.script_status : 'Not decided');
      blank.value = '';
      select.appendChild(blank);
      (check.reviewable ? data.final_statuses || [] : []).forEach(function (status) {
        var option = el('option', null, status);
        option.value = status;
        select.appendChild(option);
      });
      if (check.can_set_aside || check.review_status === aside) {
        var asideOption = el('option', null, 'Not a check: set this row aside');
        asideOption.value = aside;
        select.appendChild(asideOption);
      }
      select.value = check.review_status || '';
      statusCol.appendChild(select);
      var noteCol = el('div', 'col-12 col-md-9 mb-1');
      var note = el('textarea', 'form-control form-control-sm');
      note.rows = 2;
      note.maxLength = NOTE_MAX;
      note.placeholder = 'Evidence or reason (required)';
      note.setAttribute('aria-label', 'Evidence or reason');
      note.value = check.review_note || '';
      noteCol.appendChild(note);
      var problem = el('div', 'small text-danger');
      noteCol.appendChild(problem);
      if (check.reviewed_by) {
        noteCol.appendChild(el('div', 'small text-muted',
          'Decided by ' + check.reviewed_by +
          (check.reviewed_at ? ' on ' + String(check.reviewed_at).slice(0, 10) : '')));
      }
      var without = null;
      if (detailsOwed(check)) {
        // Deciding a check whose details nobody here has seen is said out loud, and recorded.
        var tick = el('div', 'form-check small');
        without = el('input', 'form-check-input');
        without.type = 'checkbox';
        without.id = 'ca-benchmark-without-' + check.id;
        var tickLabel = el('label', 'form-check-label',
          'The decision rests on other evidence than this check\u2019s long-details file, which is not held.');
        tickLabel.setAttribute('for', without.id);
        tick.appendChild(without);
        tick.appendChild(tickLabel);
        noteCol.appendChild(tick);
      }
      var separate = null;
      if (check.aside_asks_kind && (check.can_set_aside || check.review_status === aside)) {
        // Setting a row aside mends the count. Whether the check before it
        // is whole is another question, asked here.
        var kind = el('div', 'form-check small');
        separate = el('input', 'form-check-input');
        separate.type = 'checkbox';
        separate.id = 'ca-benchmark-separate-' + check.id;
        separate.checked = Boolean(check.aside_separate) && check.review_status === aside;
        var kindLabel = el('label', 'form-check-label',
          'The script\u2019s file holds this as a row of its own (the same check written twice, for example). ' +
          'Leave this unticked when the row is text of another check\u2019s Details or CIS Controls: that ' +
          'check is then kept without it, and its file has to be corrected before it can be verified.');
        kindLabel.setAttribute('for', separate.id);
        kind.appendChild(separate);
        kind.appendChild(kindLabel);
        var showKind = function () { kind.style.display = select.value === aside ? '' : 'none'; };
        select.addEventListener('change', showKind);
        showKind();
        noteCol.appendChild(kind);
      }
      if (!data.can_edit) {
        select.disabled = true;
        note.disabled = true;
        if (without) { without.disabled = true; }
        if (separate) { separate.disabled = true; }
      }
      var prior = priorLine(check);
      if (prior) {
        var offer = el('div', 'alert alert-info py-1 px-2 small mt-2 mb-0');
        var words = el('span', null, prior + ' ');
        words.style.whiteSpace = 'pre-wrap';
        offer.appendChild(words);
        if (data.can_edit) {
          // Filled in for the analyst to read against the new details; nothing is saved until they save.
          offer.appendChild(button('btn btn-sm btn-link p-0 align-baseline', 'Fill it in', function () {
            select.value = check.prior_status;
            note.value = check.prior_note || '';
          }));
        }
        card.appendChild(offer);
      }
      form.appendChild(statusCol);
      form.appendChild(noteCol);
      card.appendChild(form);
      state.rows.push(
        {check: check, select: select, note: note, problem: problem, without: without, separate: separate});
      return card;
    }

    function drawPager(data) {
      clear(pager);
      pager.appendChild(el('span', 'small text-muted',
        data.total ? 'Page ' + data.page + ' of ' + data.pages + ' (' + data.total + ' checks)' : ''));
      var buttons = el('div');
      var previous = button('btn btn-sm btn-outline-secondary mr-1', 'Previous', function () {
        move(function () { state.page = Math.max(1, state.page - 1); });
      });
      previous.disabled = data.page <= 1;
      var next = button('btn btn-sm btn-outline-secondary', 'Next', function () {
        move(function () { state.page = state.page + 1; });
      });
      next.disabled = data.page >= data.pages;
      buttons.appendChild(previous);
      buttons.appendChild(next);
      if (data.pages > 1) { pager.appendChild(buttons); }
    }

    function record(body, done) {
      return postJson(options.urls.records, options.csrf(), body, 'Unable to record that.').then(function (data) {
        if (data.workbook_data) { state.saved = data; }
        return load().then(function () { say(done, 'success'); });
      }, function (error) {
        if (error.status !== 409) { throw error; }
        // What the page showed is not what is held any more: show what is, and say why nothing was saved.
        return load().then(function () {
          say(error.message || 'This changed after the page was loaded. Nothing was saved.', 'danger');
        });
      });
    }

    /*
     * What the reader was unsure of, then each file it was unsure of: who
     * compared it with the script's own file, or a way to record that.
     */
    function drawLeftover(records, canEdit) {
      if (!(records || []).length) { return; }
      var box = el('div', 'alert alert-secondary py-2 small');
      box.appendChild(el('div', 'font-weight-bold', 'Coverage records left by results that were removed'));
      box.appendChild(el('div', null,
        'These were recorded for result files that are no longer held. They are read for nothing: not by the ' +
        'card, the preview or the workbook.'));
      records.forEach(function (entry) {
        var row = el('div', 'border-top mt-1 pt-1');
        var words = el('div', null, [entry.run, entry.benchmark, entry.area].filter(Boolean).join(' \u2014 ') +
          ': recorded as not part of the assessment' + (entry.by ? ' by ' + entry.by : '') +
          (entry.at ? ' on ' + String(entry.at).slice(0, 10) : '') + (entry.note ? ': ' + entry.note : '.'));
        words.style.whiteSpace = 'pre-wrap';
        row.appendChild(words);
        if (canEdit && options.urls.records) {
          row.appendChild(button('btn btn-sm btn-link p-0', 'Remove this record', function () {
            if (dirty() && !root.confirm(LEAVE_QUESTION)) { return; }
            record({coverage: {record: entry.id, token: entry.token, reset: true}}, 'The record was removed.')
              .catch(function (error) { say(error.message || 'Unable to record that.', 'danger'); });
          }));
        }
        box.appendChild(row);
      });
      reading.appendChild(box);
    }

    /*
     * Every row of one file in full, for holding against the script's
     * file: what the comparison is of. The record then names the file as
     * it stood when these rows were fetched.
     */
    function drawComparison(node, file, compared) {
      clear(node);
      if (!options.urls.fileRows) {
        node.appendChild(el('div', 'text-muted mb-1',
          'Each row\u2019s Details and CIS Controls are under All checks.'));
        return;
      }
      node.appendChild(el('div', 'text-muted', 'Loading the rows\u2026'));
      getJson(options.urls.fileRows, {file: file.id}, 'Unable to load the rows.').then(function (data) {
        clear(node);
        compared.file = data.file || file;
        node.appendChild(el('div', 'mb-1',
          'Open the file the script wrote beside this list. It is the file that was uploaded when its ' +
          'SHA-256 is ' + (compared.file.sha256 || 'the one shown on upload') + '.'));
        var box = el('div', 'border rounded bg-white p-1 mb-1');
        box.style.maxHeight = '24rem';
        box.style.overflowY = 'auto';
        (data.rows || []).forEach(function (entry) {
          var item = el('div', 'border-bottom py-1' + (entry.set_aside ? ' text-muted' : ''));
          item.appendChild(el('div', 'font-weight-bold text-break',
            'Row ' + (Number(entry.position) + 1) + ': ' + entry.title));
          item.appendChild(el('div', null, 'Status: ' + entry.status + asideMark(entry)));
          item.appendChild(el('div', 'text-muted', 'Details'));
          item.appendChild(preBlock(entry.details, false));
          item.appendChild(el('div', 'text-muted', 'CIS Controls'));
          item.appendChild(preBlock(entry.cis_controls, false));
          if (entry.cut) {
            item.appendChild(el('div', 'text-danger',
              'Part of this row is longer in the script\u2019s file than is kept here: it is cut where the ' +
              'text says so, and the workbook says so too.'));
          }
          box.appendChild(item);
        });
        node.appendChild(box);
      }, function (error) {
        clear(node);
        node.appendChild(el('div', 'text-danger', error.message || 'Unable to load the rows.'));
      });
    }

    function drawReading(lines, files, canEdit) {
      clear(reading);
      if (!(lines || []).length && !(files || []).length) { return; }
      var open = (files || []).some(function (file) { return !file.reconciled; });
      var box = el('div', 'alert py-2 small ' + (open ? 'alert-warning' : 'alert-secondary'));
      box.appendChild(el('div', 'font-weight-bold', 'How the result files were read'));
      // File by file where the files are listed; the same notes added up are said once, not twice.
      if (!(files || []).length) {
        (lines || []).forEach(function (line) { box.appendChild(el('div', null, line)); });
      }
      (files || []).forEach(function (file) {
        var row = el('div', 'border-top mt-2 pt-1');
        row.setAttribute('data-file', file.id);
        row.appendChild(el('div', 'font-weight-bold text-break', file.file_name));
        (file.notes || []).forEach(function (line) { row.appendChild(el('div', null, line)); });
        var where = el('div', file.reconciled ? 'text-success' : 'text-danger', fileLine(file));
        where.style.whiteSpace = 'pre-wrap';
        row.appendChild(where);
        var misplaced = file.reconciled ? '' : misplacedLine(file);
        if (misplaced) { row.appendChild(el('div', 'text-danger', misplaced)); }
        var read = rowsLine(file);
        if (read && !file.reconciled) {
          var rowsBox = el('div', 'text-muted text-break', read);
          rowsBox.style.maxHeight = '8rem';
          rowsBox.style.overflowY = 'auto';
          row.appendChild(rowsBox);
        }
        if (canEdit && options.urls.records) {
          if (file.reconciled) {
            row.appendChild(button('btn btn-sm btn-link p-0', 'Take that record back', function () {
              if (dirty() && !root.confirm(LEAVE_QUESTION)) { return; }
              record({reconcile: {file: file.id, reset: true, token: file.token}}, 'The record was taken back.')
                .catch(function (error) { say(error.message || 'Unable to record that.', 'danger'); });
            }));
          } else if (file.can_reconcile !== false && !misplaced) {
            // The count is the analyst's own, from the script's file. It is
            // not offered here: it has to agree with the rows kept as checks.
            // What is compared is every row in full, fetched when the form
            // is opened; the record is of the file as it stood then.
            var compared = {file: file};
            row.appendChild(recordControl('Compare it with the script\u2019s file',
              'What was compared, and what was found (required)', function (note, rows, ticked) {
                var sending = reconcileBody(compared.file, note, rows, ticked, state.data.comparison_contract);
                if (sending.error) { return Promise.reject(new Error(sending.error)); }
                if (dirty() && !root.confirm(LEAVE_QUESTION)) { return Promise.reject(new Error('Not recorded.')); }
                return record(sending.body, 'The comparison was recorded.');
              }, 'Checks in the script\u2019s file (count them there)', COMPARED_LABEL,
              function (node) { drawComparison(node, file, compared); }));
          }
          if (!file.reconciled && !file.records && options.urls.fileRecords) {
            // For rows that setting one aside does not mend: a check kept without
            // part of its own text, or two checks read as one. The download names
            // this stored file, and is kept only while this is still the file held.
            var link = el('a', 'btn btn-sm btn-link p-0 mt-1',
              'Download these rows as counted records, to correct by hand and upload in this file\u2019s place');
            link.href = options.urls.fileRecords + queryString({file: file.id});
            row.appendChild(link);
          }
        }
        box.appendChild(row);
      });
      reading.appendChild(box);
    }

    function attach(check, chosen) {
      var formData = new FormData();
      formData.append('files', chosen);
      formData.append('check', String(check.id));
      say('Uploading\u2026');
      root.fetch(options.urls.files, {
        method: 'POST',
        headers: {'X-CSRFToken': options.csrf() || ''},
        body: formData,
      }).then(function (response) {
        return readJson(response, 'Unable to upload the file.');
      }).then(function (data) {
        if (!data.workbook_data) {
          var refused = (data.refused || [])[0];
          throw new Error((refused && refused.reason) || data.error || 'Unable to upload the file.');
        }
        state.saved = data;
        // What became of a decision made on the check before this file is said, not left to be found.
        var kept = (data.accepted || [])[0];
        var notes = (kept && kept.notes) || [];
        return load().then(function () {
          say(['The file was kept against the check.'].concat(notes).join(' '), notes.length ? 'danger' : 'success');
        });
      }).catch(function (error) {
        say(error.message || 'Unable to upload the file.', 'danger');
      });
    }

    function draw(data) {
      state.data = data;
      state.rows = [];
      drawTabs(data.counts);
      drawRuns(data.runs);
      drawReading(data.reading_notes, data.files, data.can_edit);
      drawLeftover(data.leftover_records, data.can_edit);
      clear(list);
      if (!data.checks.length) {
        list.appendChild(el('p', 'text-muted mb-0',
          state.list === 'unresolved' ? 'Nothing is left to decide.' : 'No check to show.'));
      }
      data.checks.forEach(function (check) { list.appendChild(drawCheck(check, data)); });
      drawPager(data);
      save.style.display = data.can_edit && state.rows.length ? '' : 'none';
    }

    function unsaved() {
      return reviewPayload(state.rows.map(function (row) {
        return {
          check: row.check,
          status: row.select.value,
          note: row.note.value,
          withoutDetails: Boolean(row.without && row.without.checked),
          separate: Boolean(row.separate && row.separate.checked),
        };
      }), state.data ? state.data.final_statuses : []);
    }

    function dirty() {
      var pending = state.data ? unsaved() : {reviews: [], errors: []};
      return pending.reviews.length > 0 || pending.errors.length > 0;
    }

    /*
     * Go to another list, page or tenant. Asked first, and only then is
     * anything changed: a refusal leaves the dialog exactly where it was.
     * Returns whether it went.
     */
    function move(change) {
      if (dirty() && !root.confirm(LEAVE_QUESTION)) {
        return false;
      }
      change();
      load();
      return true;
    }

    function load() {
      say('Loading\u2026');
      return getJson(options.urls.checks, {state: state.list, page: state.page, run: state.run},
        'Unable to load the checks.').then(function (data) {
        say('');
        state.page = data.page;
        draw(data);
      }).catch(function (error) {
        say(error.message || 'Unable to load the checks.', 'danger');
      });
    }

    function submit() {
      state.rows.forEach(function (row) { row.problem.textContent = ''; });
      var payload = unsaved();
      if (payload.errors.length) {
        payload.errors.forEach(function (problem) {
          state.rows.forEach(function (row) {
            if (row.check.id === problem.check) { row.problem.textContent = problem.error; }
          });
        });
        say('Some decisions cannot be saved yet. Nothing was saved.', 'danger');
        return;
      }
      if (!payload.reviews.length) {
        say('Nothing was changed.');
        return;
      }
      save.disabled = true;
      fetch(options.urls.reviews, {
        method: 'POST',
        credentials: 'same-origin',
        headers: {'Content-Type': 'application/json', 'X-CSRFToken': options.csrf() || ''},
        body: JSON.stringify({reviews: payload.reviews})
      }).then(function (response) {
        return readJson(response, 'Unable to save the decisions.');
      }).then(function (data) {
        save.disabled = false;
        if (data.workbook_data) { state.saved = data; }
        return load().then(function () { say((data.saved || 0) + ' decision(s) saved.', 'success'); });
      }).catch(function (error) {
        save.disabled = false;
        var failed = error.data && error.data.check;
        if (error.status === 409 && failed) {
          // The check is not what this page showed: someone replaced its
          // evidence or decided it. What is held now is shown, with why.
          return load().then(function () {
            say((error.message || 'A check changed after the page was loaded.') +
              ' Nothing was saved, and the list now shows what is held. Decisions typed on this page ' +
              'have to be entered again.', 'danger');
          });
        }
        state.rows.forEach(function (row) {
          if (row.check.id === failed) { row.problem.textContent = error.message; }
        });
        say((error.message || 'Unable to save the decisions.') + ' Nothing was saved.', 'danger');
        return null;
      });
    }

    drawTabs(null);
    // Closing by the button, the cross, the Escape key or a click outside
    // all pass through here: decisions not saved are not dropped unasked.
    root.jQuery(parts.modal).off('hide.bs.modal.caBenchmark').on('hide.bs.modal.caBenchmark', function (event) {
      if (event.target === parts.modal && dirty() &&
          !root.confirm('The decisions on this page are not saved. Close without saving them?')) {
        event.preventDefault();
      }
    });
    show(parts.modal, function () {
      root.jQuery(parts.modal).off('hide.bs.modal.caBenchmark');
      if (typeof options.onClose === 'function') { options.onClose(state.saved); }
    });
    load();
  }

  /* ---- preview ---- */

  function countCells(row, counts) {
    counts = counts || {};
    ['compliant', 'not_compliant', 'na'].forEach(function (key) {
      row.appendChild(el('td', 'text-right', counts[key] || 0));
    });
    row.appendChild(el('td', 'text-right', (counts.unknown || 0) + (counts.manual || 0)));
  }

  /* options: {label, urls: {preview, records}, csrf(), workbook(run), onClose(data)}. */
  function openPreview(options) {
    var parts = dialog('ca-benchmark-preview-modal', options.label + ': preview of the workbook');
    var state = {run: '', saved: null};
    var message = el('div', 'small text-muted mb-2');
    var holder = el('div');
    parts.body.appendChild(message);
    parts.body.appendChild(holder);
    var download = button('btn btn-primary', 'Download workbook', function () {
      if (typeof options.workbook === 'function') { options.workbook(state.run); }
    });
    parts.footer.appendChild(button('btn btn-secondary', 'Close', function () {
      root.jQuery(parts.modal).modal('hide');
    }));
    parts.footer.appendChild(download);

    function drawSummary(data) {
      var several = data.layout === 'benchmarks';
      var table = el('table', 'table table-sm table-bordered');
      var head = el('tr');
      (several ? ['Benchmark', 'Area'] : ['Area']).concat(['Compliant', 'Not-Compliant', 'N/A', 'To decide'])
        .forEach(function (label) { head.appendChild(el('th', null, label)); });
      var thead = el('thead', 'thead-light');
      thead.appendChild(head);
      table.appendChild(thead);
      var body = el('tbody');
      data.benchmarks.forEach(function (benchmark) {
        benchmark.areas.forEach(function (area) {
          var row = el('tr');
          if (several) { row.appendChild(el('td', null, benchmark.short + ' ' + benchmark.version)); }
          row.appendChild(el('td', null, area.label));
          countCells(row, area.counts);
          body.appendChild(row);
        });
      });
      var total = el('tr', 'font-weight-bold');
      var label = el('td', null, 'Total');
      if (several) { label.colSpan = 2; }
      total.appendChild(label);
      countCells(total, data.counts);
      body.appendChild(total);
      table.appendChild(body);
      return table;
    }

    function drawTab(area) {
      var block = el('details', 'mb-2');
      var summary = el('summary', 'font-weight-bold', area.tab + ' (' + area.rows_total + ' checks)');
      block.appendChild(summary);
      var scroll = el('div', 'table-responsive mt-1');
      var table = el('table', 'table table-sm table-bordered small');
      var head = el('tr');
      ['Item', 'Status', 'Details', 'CIS Controls'].forEach(function (label) {
        head.appendChild(el('th', null, label));
      });
      var thead = el('thead', 'thead-light');
      thead.appendChild(head);
      table.appendChild(thead);
      var body = el('tbody');
      area.rows.forEach(function (entry) {
        var row = el('tr');
        row.appendChild(el('td', 'text-break', entry.item));
        var status = el('td', 'text-nowrap');
        status.appendChild(el('span', 'badge ' + statusBadge(entry.status), entry.status));
        row.appendChild(status);
        var details = el('td', 'text-break',
          entry.details + (entry.details_cut ? '\n[Longer than is shown here.]' : ''));
        details.style.whiteSpace = 'pre-wrap';
        row.appendChild(details);
        var controls = el('td', 'text-break', entry.cis_controls);
        controls.style.whiteSpace = 'pre-wrap';
        row.appendChild(controls);
        body.appendChild(row);
      });
      table.appendChild(body);
      scroll.appendChild(table);
      block.appendChild(scroll);
      if (area.rows.length < area.rows_total) {
        block.appendChild(el('div', 'small text-muted',
          'The first ' + area.rows.length + ' checks are shown. The workbook holds all ' + area.rows_total + '.'));
      }
      return block;
    }

    function draw(data) {
      state.run = data.run;
      clear(holder);
      if ((data.runs || []).length > 1) {
        var select = el('select', 'form-control form-control-sm mb-2');
        select.style.maxWidth = '28rem';
        select.setAttribute('aria-label', data.run_label);
        data.runs.forEach(function (run) {
          var option = el('option', null, run);
          option.value = run;
          select.appendChild(option);
        });
        select.value = data.run;
        select.addEventListener('change', function () { load(select.value); });
        holder.appendChild(select);
      }
      holder.appendChild(el('h6', 'font-weight-bold', data.file_name));
      holder.appendChild(el('div', 'small text-muted mb-2', data.run_label + ': ' + data.run));
      // Four answers, never one: the same lines the workbook's own summary carries.
      var status = el('div', 'alert py-2 ' + (data.complete ? 'alert-success' : 'alert-warning'));
      status.appendChild(el('div', 'font-weight-bold', data.complete ? 'Status: FINAL' : 'Status: DRAFT'));
      (data.states || []).forEach(function (entry) {
        status.appendChild(el('div', entry.ok ? null : 'text-danger', entry.label + ': ' + entry.text));
      });
      holder.appendChild(status);
      if ((data.coverage || []).length) {
        var gaps = el('div', 'alert alert-warning py-2');
        data.coverage.forEach(function (line) { gaps.appendChild(el('div', null, line)); });
        holder.appendChild(gaps);
      }
      if ((data.remarks || []).length) {
        var remarks = el('div', 'alert alert-secondary py-2 small');
        data.remarks.forEach(function (line) { remarks.appendChild(el('div', null, line)); });
        holder.appendChild(remarks);
      }
      drawCoverage(data);
      holder.appendChild(el('div', 'small text-muted mb-2',
        data.decided + ' of ' + data.total + ' checks have a final status. The three counts below and the ' +
        'workbook\u2019s charts cover those only.'));
      if ((data.reading_notes || []).length) {
        var read = el('div', 'small text-muted mb-2');
        data.reading_notes.forEach(function (line) { read.appendChild(el('div', null, line)); });
        holder.appendChild(read);
      }
      holder.appendChild(drawSummary(data));
      if ((data.external_files || []).length) {
        holder.appendChild(el('div', 'small text-muted mb-2',
          'Delivered beside the workbook: ' + data.external_files.join(', ')));
      }
      data.benchmarks.forEach(function (benchmark) {
        if (data.benchmarks.length > 1) {
          holder.appendChild(el('h6', 'mt-3', benchmark.name + ' v' + benchmark.version));
        }
        benchmark.areas.forEach(function (area) { holder.appendChild(drawTab(area)); });
      });
    }

    function record(body) {
      return postJson(options.urls.records, options.csrf ? options.csrf() : '', body, 'Unable to record that.')
        .then(function (data) {
          if (data.workbook_data) { state.saved = data; }
          return load(state.run);
        }, function (error) {
          if (error.status !== 409) { throw error; }
          // The results or the record changed after this preview was loaded: show what is held now.
          return load(state.run).then(function () {
            message.textContent = error.message || 'This changed after the page was loaded. Nothing was saved.';
          });
        });
    }

    /*
     * What has no result file: recorded as not part of the assessment, or
     * not recorded either way. The files cannot say which, so a person does.
     */
    function drawCoverage(data) {
      var gaps = data.coverage_gaps || [];
      var recorded = data.not_assessed || [];
      if (!gaps.length && !recorded.length) { return; }
      var box = el('div', 'border rounded p-2 mb-2 small');
      box.appendChild(el('div', 'font-weight-bold', 'Areas and benchmarks with no result file'));
      gaps.forEach(function (gap) {
        var row = el('div', 'border-top mt-1 pt-1');
        row.appendChild(el('div', 'text-danger', gap.label + ': not recorded whether it was assessed.'));
        if (data.can_edit && options.urls.records) {
          row.appendChild(recordControl('Record that it was not part of this assessment',
            'Why it was not assessed (required)', function (note) {
              return record(coverageBody(data.run, gap, note));
            }));
        }
        box.appendChild(row);
      });
      recorded.forEach(function (entry) {
        var row = el('div', 'border-top mt-1 pt-1');
        var words = el('div', null, entry.label + ': recorded as not part of this assessment' +
          (entry.by ? ' by ' + entry.by : '') + (entry.at ? ' on ' + String(entry.at).slice(0, 10) : '') +
          (entry.note ? ': ' + entry.note : '.'));
        words.style.whiteSpace = 'pre-wrap';
        row.appendChild(words);
        if (data.can_edit && options.urls.records) {
          row.appendChild(button('btn btn-sm btn-link p-0', 'Take that record back', function () {
            record(coverageBody(data.run, entry, null))
              .catch(function (error) { message.textContent = error.message || 'Unable to record that.'; });
          }));
        }
        box.appendChild(row);
      });
      holder.appendChild(box);
    }

    function load(run) {
      message.textContent = 'Loading\u2026';
      download.disabled = true;
      return getJson(options.urls.preview, {run: run}, 'Unable to build the preview.').then(function (data) {
        message.textContent = '';
        download.disabled = false;
        draw(data);
      }).catch(function (error) {
        message.textContent = error.message || 'Unable to build the preview.';
      });
    }

    show(parts.modal, function () {
      if (typeof options.onClose === 'function') { options.onClose(state.saved); }
    });
    load('');
  }

  root.caBenchmarkReview = {
    openReview: openReview,
    openPreview: openPreview,
    reviewEntry: reviewEntry,
    reviewPayload: reviewPayload,
    queryString: queryString,
    doubtLine: doubtLine,
    priorLine: priorLine,
    detailsFileState: detailsFileState,
    detailsOwed: detailsOwed,
    fileLine: fileLine,
    listLine: listLine,
    heldLine: heldLine,
    rowsLine: rowsLine,
    asideMark: asideMark,
    misplacedLine: misplacedLine,
    COMPARISON_CONTRACT: COMPARISON_CONTRACT,
    COMPARED_LABEL: COMPARED_LABEL,
    reconcileBody: reconcileBody,
    coverageBody: coverageBody,
    recordCount: recordCount,
    recordNote: recordNote
  };
})(typeof window !== 'undefined' ? window : globalThis);
