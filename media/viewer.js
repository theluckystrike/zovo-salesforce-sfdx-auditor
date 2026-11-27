/* global acquireVsCodeApi */
(function () {
  'use strict';
  const vscode = acquireVsCodeApi();
  const app = document.getElementById('app');

  let state = {
    name: '',
    summary: null,
    pageSize: 100,
    page: 0,
    total: 0,
    rows: [],
    selected: null,
    tab: 'items',
    req: 0,
  };

  function esc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function post(msg) {
    state.req += 1;
    vscode.postMessage({ ...msg, req: state.req });
  }

  function fmtSize(n) {
    if (n >= 1048576) return `${(n / 1048576).toFixed(1)} MB`;
    if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${n} B`;
  }

  function renderShell() {
    const s = state.summary;
    const m = s.meta || {};
    const errChip = s.findingErrors > 0 ? `<span class="chip bad"><b>Errors:</b> ${s.findingErrors}</span>` : '<span class="chip"><b>Errors:</b> 0</span>';
    const warnChip = s.findingWarnings > 0 ? `<span class="chip warn"><b>Warnings:</b> ${s.findingWarnings}</span>` : '';

    app.innerHTML = `
      <div class="top">
        <div class="title">
          <span class="name">${esc(state.name)}</span>
          <span class="kind">${esc(m.format)} · API: ${esc(m.apiVersion)} · Scope: ${esc(m.namespace)} · ${s.totalLines} lines · ${fmtSize(s.fileSize)} · 100% offline</span>
        </div>
        <div class="summary">
          <span class="chip"><b>Rules/Perms:</b> ${s.ruleCount}</span>
          <span class="chip"><b>Overrides:</b> ${s.overrideCount}</span>
          <span class="chip"><b>Pkg Dirs:</b> ${s.pathCount}</span>
          ${errChip}${warnChip}
        </div>
        <div class="toolbar">
          <input id="q" type="search" placeholder="Filter by permission, object, packageDir, metadata type..." />
          <select id="kindFilter">
            <option value="">All items</option>
            <option value="rule">Permissions &amp; Types</option>
            <option value="setting">Project Settings</option>
            <option value="override">Object Perms &amp; Aliases</option>
            <option value="path">Package Directories</option>
            <option value="findings">With Findings</option>
          </select>
          <button id="filterBtn" type="button">Filter</button>
          <span class="sep"></span>
          <div id="protools"></div>
        </div>
        <div class="tabs">
          <button class="tab on" data-tab="items" type="button">Config (${s.rowCount})</button>
          <button class="tab" data-tab="rules" type="button">Permissions &amp; Settings (${s.ruleCount})</button>
          <button class="tab" data-tab="overrides" type="button">Objects &amp; Packages (${s.overrideCount + s.pathCount})</button>
          <button class="tab" data-tab="hygiene" type="button">Hygiene (${s.hygieneCount})</button>
          <button class="tab" data-tab="findings" type="button">Findings (${(s.findings || []).length})</button>
        </div>
        <div id="hint" class="hint"></div>
      </div>
      <div class="main">
        <div id="leftPane" class="tablewrap"></div>
        <div id="detail" class="detail"><p class="muted">Select a permission, object grant, package directory or setting to inspect details and hygiene findings.</p></div>
      </div>
      <div class="pager">
        <button id="prev" type="button">Prev</button>
        <span id="pageInfo"></span>
        <button id="next" type="button">Next</button>
      </div>
    `;

    const q = document.getElementById('q');
    const kSel = document.getElementById('kindFilter');
    const runFilter = () => {
      state.page = 0;
      post({ type: 'filter', filter: { text: q.value, kind: kSel.value } });
    };
    document.getElementById('filterBtn').addEventListener('click', runFilter);
    q.addEventListener('keydown', (e) => { if (e.key === 'Enter') runFilter(); });
    kSel.addEventListener('change', runFilter);

    document.querySelectorAll('.tab').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.tab').forEach((b) => b.classList.remove('on'));
        btn.classList.add('on');
        state.tab = btn.dataset.tab;
        renderPane();
      });
    });

    document.getElementById('prev').addEventListener('click', () => {
      if (state.page > 0) { state.page -= 1; loadPage(); }
    });
    document.getElementById('next').addEventListener('click', () => {
      if ((state.page + 1) * state.pageSize < state.total) { state.page += 1; loadPage(); }
    });
  }

  function loadPage() {
    post({ type: 'page', from: state.page * state.pageSize, n: state.pageSize });
  }

  function bindRowClicks(left) {
    left.querySelectorAll('tbody tr[data-idx]').forEach((tr) => {
      tr.addEventListener('click', () => {
        const idx = Number(tr.dataset.idx);
        state.selected = idx;
        left.querySelectorAll('tbody tr').forEach((row) => row.classList.toggle('sel', Number(row.dataset.idx) === idx));
        post({ type: 'detail', index: idx });
      });
    });
  }

  function renderPane() {
    const left = document.getElementById('leftPane');
    const pager = document.querySelector('.pager');
    const s = state.summary;

    if (state.tab === 'rules') {
      pager.style.display = 'none';
      const rows = (s.rules || []).map((r) => `<tr>
        <td><strong><code>${esc(r.name)}</code></strong></td>
        <td><code>${esc(r.scope)}</code></td>
        <td><code>${esc(r.value)}</code></td>
        <td class="${r.status === 'flagged' ? 'bad' : 'ok'}"><code>${esc(r.status)}</code></td>
      </tr>`).join('');
      left.innerHTML = `<table id="grid">
        <thead><tr><th>Permission / Setting</th><th>Scope</th><th>Value</th><th>Status</th></tr></thead>
        <tbody>${rows || '<tr><td colspan="4" class="muted">No permissions or settings parsed.</td></tr>'}</tbody>
      </table>`;
      return;
    }

    if (state.tab === 'overrides') {
      pager.style.display = 'none';
      const oRows = (s.overrides || []).map((o) => `<tr>
        <td><strong><code>${esc(o.target)}</code></strong></td>
        <td><code>${esc(o.kind)}</code></td>
        <td><code>${esc(o.detail)}</code></td>
        <td class="num">${o.line}</td>
      </tr>`).join('');
      const pRows = (s.paths || []).map((p) => `<tr>
        <td><strong><code>${esc(p.pattern)}</code></strong></td>
        <td><code>${esc(p.kind)}</code></td>
        <td><code>packageDirectory</code></td>
        <td class="num">${p.line}</td>
      </tr>`).join('');
      left.innerHTML = `<table id="grid">
        <thead><tr><th>Target / Path</th><th>Kind</th><th>Detail</th><th class="num">Line</th></tr></thead>
        <tbody>${(oRows + pRows) || '<tr><td colspan="4" class="muted">No object permissions or package paths parsed.</td></tr>'}</tbody>
      </table>`;
      return;
    }

    if (state.tab === 'hygiene') {
      pager.style.display = 'none';
      const rows = (s.hygieneItems || []).map((h) => `<tr>
        <td><strong><code>${esc(h.target)}</code></strong></td>
        <td><code>${esc(h.check)}</code></td>
        <td class="${h.status === 'error' ? 'bad' : (h.status === 'warning' ? 'warn-text' : 'ok')}"><code>${esc(h.status)}</code></td>
        <td>${esc(h.detail)}</td>
      </tr>`).join('');
      left.innerHTML = `<table id="grid">
        <thead><tr><th>Target</th><th>Rule</th><th>Status</th><th>Detail</th></tr></thead>
        <tbody>${rows || '<tr><td colspan="4" class="muted">No hygiene checks triggered.</td></tr>'}</tbody>
      </table>`;
      return;
    }

    if (state.tab === 'findings') {
      pager.style.display = 'none';
      const fRows = (s.findings || []).map((f) => `<tr>
        <td class="${f.severity === 'error' ? 'bad' : 'warn-text'}"><strong>${esc(f.severity.toUpperCase())}</strong></td>
        <td>${esc(f.category)}</td>
        <td><code>${esc(f.rule)}</code></td>
        <td><code>${esc(f.target)}</code></td>
        <td>${esc(f.message)}</td>
      </tr>`).join('');
      left.innerHTML = fRows
        ? `<table id="grid"><thead><tr><th>Severity</th><th>Category</th><th>Rule</th><th>Target</th><th>Finding</th></tr></thead><tbody>${fRows}</tbody></table>`
        : '<p class="muted" style="padding:12px;">No Salesforce SFDX or metadata hygiene findings.</p>';
      return;
    }

    pager.style.display = 'flex';
    const body = state.rows.map((r) => {
      const sel = state.selected === r.index ? ' class="sel"' : '';
      const badge = r.badge ? `<span class="badge-muted">${esc(r.badge)}</span>` : '';
      const statusCls = r.errorCount > 0 ? 'bad' : (r.warningCount > 0 ? 'warn-text' : 'ok');
      return `<tr data-idx="${r.index}"${sel}>
        <td class="${statusCls}"><strong><code>${esc(r.name)}</code></strong>${badge}</td>
        <td><code>${esc(r.scope)}</code></td>
        <td><code>${esc(r.value)}</code></td>
        <td><code>${esc(r.security)}</code></td>
        <td>${esc(r.risk)}</td>
      </tr>`;
    }).join('');
    left.innerHTML = `<table id="grid">
      <thead><tr><th>Item</th><th>Scope</th><th>Value</th><th>Posture</th><th>Status</th></tr></thead>
      <tbody>${body || '<tr><td colspan="5" class="muted">No matching items.</td></tr>'}</tbody>
    </table>`;
    bindRowClicks(left);

    const pages = Math.max(1, Math.ceil(state.total / state.pageSize));
    document.getElementById('pageInfo').textContent = `Page ${state.page + 1} of ${pages} (${state.total} items)`;
    document.getElementById('prev').disabled = state.page <= 0;
    document.getElementById('next').disabled = (state.page + 1) * state.pageSize >= state.total;
  }

  function renderDetail(d) {
    const el = document.getElementById('detail');
    if (!d) {
      el.innerHTML = '<p class="muted">No item selected.</p>';
      return;
    }
    const attrRows = (d.attrs || []).map((a) => `<tr><td><strong>${esc(a.key)}</strong></td><td><code>${esc(a.value)}</code></td></tr>`).join('');
    const findHtml = (d.findings && d.findings.length)
      ? '<div class="attr-head"><strong>Hygiene Findings</strong></div>' + d.findings.map((f) => `<div class="error" style="margin:4px 0;padding:6px 10px;"><strong>${esc(f.rule)}</strong>: ${esc(f.message)}</div>`).join('')
      : '';
    const rawHtml = d.raw ? `<div class="attr-head"><strong>Definition</strong></div><pre class="trace">${esc(d.raw)}</pre>` : '';

    el.innerHTML = `
      <div class="dhead"><strong>${esc(d.name)}</strong><span>${esc(d.badge || '')}</span></div>
      <table class="splits"><thead><tr><th>Property</th><th>Value</th></tr></thead><tbody>${attrRows}</tbody></table>
      ${findHtml}${rawHtml}
    `;
  }

  window.addEventListener('message', (ev) => {
    const m = ev.data;
    if (!m || typeof m !== 'object') return;
    if (m.type === 'init') {
      if (m.error) {
        app.innerHTML = `<div class="error">${esc(m.error)}</div>`;
        return;
      }
      state.name = m.name || '';
      state.summary = m.summary || {};
      state.pageSize = m.pageSize || 100;
      state.total = m.total || 0;
      state.rows = m.rows || [];
      renderShell();
      renderPane();
      if (state.rows.length) {
        state.selected = state.rows[0].index;
        post({ type: 'detail', index: state.selected });
      }
      return;
    }
    if (m.type === 'page') {
      state.total = m.total || 0;
      state.rows = m.rows || [];
      renderPane();
      return;
    }
    if (m.type === 'detail') {
      renderDetail(m.detail);
      return;
    }
    if (m.type === 'hint') {
      const h = document.getElementById('hint');
      if (h) h.textContent = m.text || '';
    }
  });

  post({ type: 'ready' });
}());
