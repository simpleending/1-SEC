'use strict';
(() => {
  const sections = [
    ['Overview', 'status'], ['Alerts', 'alerts?limit=100'], ['Modules', 'modules'],
    ['Enforcement', 'enforce/status'], ['Policies', 'enforce/policies'], ['Action history', 'enforce/history?limit=100'],
    ['Approvals', 'enforce/approvals/pending'], ['Approval history', 'enforce/approvals/history?limit=100'],
    ['Approval settings', 'enforce/config'], ['Correlations', 'correlator'], ['Threats', 'threats'],
    ['Collectors / metrics', 'metrics'], ['Rust engine', 'rust'], ['Archive', 'archive/status'],
    ['Durable audit', 'audit/status'], ['Escalation', 'escalation/status'], ['Webhooks', 'enforce/webhooks/stats'],
    ['Dead letters', 'enforce/webhooks/dead-letters'], ['Token vault', 'token-vault/status'], ['Configuration', 'config'], ['Logs', 'logs?limit=100'],
  ];
  const $ = id => document.getElementById(id);
  let permissions = null;
  let key = '', scope = 'read', connected = false, active = sections[0], snapshot = null, generation = 0, requestSerial = 0;
  function message(value) { $('message').textContent = value; }
  async function api(endpoint, method = 'GET', body) {
    const response = await fetch('/api/v1/' + endpoint, { method, credentials: 'omit', cache: 'no-store',
      headers: { ...(key ? { Authorization: 'Bearer ' + key } : {}), ...(body ? { 'Content-Type': 'application/json' } : {}) },
      ...(body ? { body: JSON.stringify(body) } : {}), signal: AbortSignal.timeout(10000) });
    const result = await response.json();
    if (!response.ok) { const error = new Error(result.error || 'Engine returned ' + response.status); error.status = response.status; throw error; }
    return result;
  }
  function element(tag, text) { const node = document.createElement(tag); if (text !== undefined) node.textContent = String(text); return node; }
  function inputSummary(value) {
    const count = n => Number.isSafeInteger(n) && n >= 0;
    if (!value || !count(value.samples) || !count(value.reported) || value.reported > value.samples) return 'Unknown';
    const labels = ['reported', 'missing', 'truncated', 'unavailable', 'stale', 'inconsistent'];
    if (!labels.every(k => count(value[k])) || labels.reduce((sum, k) => sum + value[k], 0) !== value.samples) return 'Unknown';
    if (!value.samples && (value.last != null || value.last_receipt != null)) return 'Unknown';
    let text = 'No samples';
    if (value.samples) {
      const received = typeof value.last_receipt === 'string' ? Date.parse(value.last_receipt) : NaN;
      if (!Number.isFinite(received) || !labels.includes(value.last) || !value[value.last]) return 'Unknown';
      text = value.reported + '/' + value.samples + ' reported. Latest ' + value.last + ' at ' + new Date(received).toISOString();
    }
    const inv = value.inventory;
    if (inv != null) {
      const { expected, reported_matches: matches, different, unknown, stale } = inv;
      if (![expected, matches, different, unknown, stale].every(count) || !expected || matches + different + unknown !== expected || stale > unknown) return text + '. Inventory unknown';
      text += '. Inventory ' + matches + '/' + expected + ' match, ' + different + ' different, ' + unknown + ' unknown (' + stale + ' stale)';
    }
    return text;
  }
  function readerSummary(f) {
    const fields = ['active', 'starts', 'waiting_for_line', 'impaired', 'interruptions', 'reopens', 'lines', 'unconfirmed_lines', 'unfinished_at_boundary'];
    const last = typeof f.last_line_receipt === 'string' ? Date.parse(f.last_line_receipt) : NaN;
    if (!fields.every(k => Number.isSafeInteger(f[k]) && f[k] >= 0) ||
        f.active > f.starts || f.waiting_for_line > f.active || f.impaired > f.active ||
        f.impaired > f.interruptions || f.unconfirmed_lines > f.lines ||
        (f.lines ? !Number.isFinite(last) : f.last_line_receipt != null)) return 'File reader state unknown.';
    const received = f.lines ? new Date(last).toISOString() : 'none';
    return 'File readers since startup. ' + f.active + ' active, ' + f.impaired + ' impaired, ' + f.waiting_for_line +
      ' awaiting a first line. ' + f.interruptions + ' interruptions, ' + f.reopens + ' reopens, ' +
      f.unfinished_at_boundary + ' unfinished at a boundary. ' + f.unconfirmed_lines + '/' + f.lines +
      ' lines unconfirmed, including filtered lines and publish errors. Latest receipt across readers ' + received +
      '. Prior coverage and downstream delivery remain unknown.';
  }

  // No stored credentials, push subscriptions, persistent worker or alert text
  // in notifications. The first successful poll establishes a baseline.
  let notices = false, previous = null, noticeVersion = 0, pending = false, popup = null;
  const noticeState = text => { $('notice-state').textContent = text; };
  function stopNotices(text) {
    noticeVersion++; notices = false; previous = null; pending = false;
    popup?.close(); popup = null;
    $('notices').textContent = 'Enable local notices';
    $('notices').disabled = !connected;
    noticeState(text);
  }
  async function checkNotices() {
    if (!notices || pending || !connected) return;
    const version = noticeVersion;
    pending = true;
    try {
      const page = await api('alerts?limit=100&min_severity=HIGH');
      if (version !== noticeVersion) return;
      if (!Array.isArray(page.alerts) || page.alerts.length > 100 || page.total !== page.alerts.length ||
          page.alerts.some(a => !a || !['HIGH', 'CRITICAL'].includes(a.severity) || typeof a.id !== 'string' || !a.id)) {
        noticeState('Alert snapshot incomplete. Coverage unknown.'); return;
      }
      const ids = new Set(page.alerts.map(a => a.id));
      if (ids.size !== page.alerts.length) { noticeState('Duplicate alert identifiers. Coverage unknown.'); return; }
      const changed = previous && [...ids].some(id => !previous.has(id));
      const gap = ids.size === 100 && previous && ![...ids].some(id => previous.has(id));
      if (window.Notification.permission !== 'granted') { stopNotices('Notification permission unavailable.'); return; }
      if (changed) {
        popup?.close();
        popup = new window.Notification('1-SEC', {body: 'Review the local dashboard.', tag: '1sec-local', silent: true});
      }
      previous = ids;
      noticeState((gap ? 'Possible gap in the latest 100. ' : '') + 'Checking high and critical alerts on refresh while this page is open. Last check ' + new Date().toLocaleTimeString());
    } catch (error) {
      if (version !== noticeVersion) return;
      if (error.status === 401 || error.status === 403) { $('disconnect').click(); return; }
      stopNotices('Local notices unavailable. Check alerts manually.');
    } finally { if (version === noticeVersion) pending = false; }
  }
  $('notices').addEventListener('click', async () => {
    if (!connected) return;
    if (notices) { stopNotices('Local notices off.'); return; }
    if (!window.isSecureContext || !window.Notification) { noticeState('This browser needs notification support and a secure context.'); return; }
    if (!(Number($('refresh').value) > 0)) { noticeState('Choose a refresh interval first.'); return; }
    const version = ++noticeVersion;
    $('notices').disabled = true;
    try {
      const permission = await window.Notification.requestPermission();
      if (version !== noticeVersion || !connected) return;
      if (permission !== 'granted') { stopNotices('Notifications were not enabled.'); return; }
      notices = true;
      $('notices').textContent = 'Stop local notices';
      $('notices').disabled = false;
      await checkNotices();
    } catch { if (version === noticeVersion) stopNotices('Local notices unavailable.'); }
  });
  function may(endpoint) {
    if (!Array.isArray(permissions)) return scope === 'write';
    const permission = endpoint.startsWith('enforce/approve/') || endpoint.startsWith('enforce/reject/') ? 'approvals.decide'
      : endpoint.startsWith('enforce/policies/') || endpoint.startsWith('enforce/dry-run/') || endpoint === 'enforce/config' ? 'policies.manage'
      : endpoint === 'config/reload' ? 'engine.manage' : '';
    return permission !== '' && permissions.includes(permission);
  }
  function action(label, endpoint, body) {
    const button = element('button', label);
    button.type = 'button'; button.disabled = !may(endpoint);
    button.addEventListener('click', async () => {
      if (!connected || !may(endpoint) || !window.confirm(label + '? This changes the running engine.')) return;
      button.disabled = true;
      try { const result = await api(endpoint, 'POST', body); message(result.message || label + ' completed'); await refresh(); }
      catch (error) { message(error.message); }
      finally { button.disabled = !may(endpoint); }
    });
    return button;
  }
  function render() {
    const content = $('content'), controls = $('controls');
    content.replaceChildren(); controls.replaceChildren(); $('raw').textContent = JSON.stringify(snapshot, null, 2);
    if (!snapshot) return;
    if (active[1] === 'status' && snapshot.file_readers) content.append(element('p', readerSummary(snapshot.file_readers)));
    if (active[1] === 'enforce/status') {
      controls.append(action('Enable dry run', 'enforce/dry-run/on'), action('Disable dry run / go live', 'enforce/dry-run/off'));
    }
    if (active[1] === 'config') controls.append(action('Reload configuration from disk', 'config/reload'));
    if (active[1] === 'enforce/config') {
      const form = element('form'), label = element('label', 'Approval severity threshold');
      const select = element('select');
      for (const value of ['', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']) { const option = element('option', value || 'Disabled'); option.value = value; select.append(option); }
      select.value = snapshot.approval_gate?.auto_approve_above || ''; select.disabled = !may('enforce/config');
      label.append(select); form.append(label);
      const save = element('button', 'Apply approval threshold'); save.disabled = !may('enforce/config'); form.append(save);
      form.addEventListener('submit', async event => {
        event.preventDefault();
        if (!may('enforce/config')) return;
        try { await api('enforce/config', 'POST', { auto_approve_above: select.value }); message('Approval threshold updated'); await refresh(); }
        catch (error) { message(error.message); }
      });
      controls.append(form);
    }
    let rows = Array.isArray(snapshot) ? snapshot : Object.values(snapshot).find(Array.isArray);
    if (active[1] === 'enforce/policies' && snapshot.policies) rows = Object.entries(snapshot.policies).map(([module, policy]) => ({ module, ...policy }));
    if (!rows || active[1] === 'status') {
      const cards = element('div'); cards.className = 'cards';
      const metrics = active[1] === 'audit/status' && snapshot.exporter ? { enabled: snapshot.enabled, ...snapshot.exporter } : snapshot;
      for (const [name, value] of Object.entries(metrics)) if (value === null || typeof value !== 'object') {
        const card = element('div'); card.className = 'metric'; card.append(element('span', name.replaceAll('_', ' ')), element('strong', value ?? '—')); cards.append(card);
      }
      content.append(cards); if (!rows) return;
    }
    const filter = $('filter').value.toLowerCase();
    rows = rows.filter(row => JSON.stringify(row).toLowerCase().includes(filter));
    if (!rows.length) { content.append(element('p', 'No matching records in the current snapshot.')); return; }
    if (typeof rows[0] !== 'object' || rows[0] === null) { for (const row of rows) content.append(element('p', row)); return; }
    const preferred = ['id', 'name', 'timestamp', 'severity', 'module', 'action', 'target', 'status', 'enabled', 'description', 'message'];
    if (active[1] === 'modules' || active[1] === 'status') {
      preferred.push('input_summary');
      if (rows.some(row => row?.input_summary)) content.append(element('p', 'Selected inputs since startup. Receipt times are UTC. Reported fields do not prove authenticity or safety.'));
    }
    if (active[1] === 'enforce/history?limit=100') preferred.push('file_move_observed', 'rollback');
    const fields = preferred.filter(field => rows.some(row => Object.hasOwn(row, field)));
    if (!fields.length) fields.push(...Object.keys(rows[0]).slice(0, 6));
    const table = element('table'), head = element('tr');
    for (const field of fields) head.append(element('th', field));
    head.append(element('th', 'Details / actions')); table.append(head);
    for (const row of rows) {
      const tr = element('tr');
      for (const field of fields) {
        const value = row[field];
        if (field === 'input_summary') tr.append(element('td', inputSummary(value)));
        else if (field === 'rollback' && value != null) {
          const valid = typeof row.id === 'string' && row.id && value.record_id === row.id &&
            typeof value.id === 'string' && value.id && ['in_progress', 'returned', 'failed'].includes(value.attempt);
          const effect = valid && value.attempt === 'returned' && value.effect === 'verified' ? 'verified' : 'unknown';
          tr.append(element('td', (valid ? value.attempt : 'unknown') + ', effect ' + effect));
        } else tr.append(element('td', typeof value === 'object' && value !== null ? JSON.stringify(value) : value ?? '—'));
      }
      const cell = element('td'), details = element('details'); details.append(element('summary', 'View'), element('pre', JSON.stringify(row, null, 2))); cell.append(details);
      if (active[1] === 'enforce/approvals/pending' && typeof row.id === 'string') cell.append(action('Approve', 'enforce/approve/' + encodeURIComponent(row.id)), action('Reject', 'enforce/reject/' + encodeURIComponent(row.id)));
      if (active[1] === 'enforce/policies' && typeof row.module === 'string') cell.append(action(row.enabled ? 'Disable policy' : 'Enable policy', 'enforce/policies/' + encodeURIComponent(row.module) + '/' + (row.enabled ? 'disable' : 'enable')));
      tr.append(cell); table.append(tr);
    }
    content.append(table);
  }
  async function refresh() {
    if (!connected) return;
    const serial = ++requestSerial, requestGeneration = generation, endpoint = active[1];
    try {
      const access = await api('ui-access');
      if (requestGeneration !== generation || serial !== requestSerial || !connected) return;
      scope = access.scope; permissions = access.permissions || null;
      $('scope').textContent = access.operator ? access.operator.id + ' · ' + access.operator.role : scope + ' access';
      const result = await api(endpoint);
      if (requestGeneration !== generation || serial !== requestSerial || !connected || endpoint !== active[1]) return;
      snapshot = result; render(); void checkNotices(); message('Updated ' + new Date().toLocaleTimeString() + ' · ' + scope + ' access');
    } catch (error) { if (requestGeneration === generation && serial === requestSerial) {
      if (notices) noticeState('Refresh failed. Alert coverage unknown.');
      if (error.status === 401 || error.status === 403) { connected = false; stopNotices('Local notices off.'); key = ''; permissions = null; scope = 'read'; snapshot = null; render(); $('scope').textContent = 'Disconnected'; }
      message(error.message);
    } }
  }
  for (const section of sections) {
    const button = element('button', section[0]); button.type = 'button';
    button.addEventListener('click', () => {
      active = section; $('title').textContent = section[0];
      for (const other of $('navigation').children) other.removeAttribute('aria-current');
      button.setAttribute('aria-current', 'page'); snapshot = null; render(); refresh();
    });
    if (section === active) button.setAttribute('aria-current', 'page');
    $('navigation').append(button);
  }
  $('connect').addEventListener('submit', async event => {
    event.preventDefault(); const attempt = ++generation; key = $('key').value.trim(); $('key').value = ''; connected = false; stopNotices('Optional desktop notices use generic text and stop when this page closes.');
    snapshot = null; permissions = null; render(); scope = 'read'; $('scope').textContent = 'Connecting';
    try { const access = await api('ui-access'); if (attempt !== generation) return; scope = access.scope; permissions = access.permissions || null; connected = true; $('notices').disabled = false; $('scope').textContent = access.operator ? access.operator.id + ' · ' + access.operator.role : scope + ' access'; await refresh(); }
    catch (error) { if (attempt !== generation) return; key = ''; $('scope').textContent = 'Disconnected'; message(error.message); }
  });
  $('disconnect').addEventListener('click', () => { generation++; key = ''; $('key').value = ''; connected = false; stopNotices('Local notices off.'); scope = 'read'; permissions = null; snapshot = null; render(); $('scope').textContent = 'Disconnected'; message('Disconnected. Credential and data cleared.'); });
  $('reload').addEventListener('click', refresh);
  $('filter').addEventListener('input', render);
  let timer;
  function resetTimer() { clearInterval(timer); const seconds = Number($('refresh').value); if (seconds > 0) timer = setInterval(refresh, seconds * 1000); else if (connected) stopNotices('Manual refresh selected. Local notices off.'); }
  $('refresh').addEventListener('change', resetTimer); resetTimer();
})();
