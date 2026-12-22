'use strict';
(() => {
  const sections = [
    ['Overview', 'status'], ['Alerts', 'alerts?limit=100'], ['Modules', 'modules'],
    ['Enforcement', 'enforce/status'], ['Policies', 'enforce/policies'], ['Action history', 'enforce/history?limit=100'],
    ['Approvals', 'enforce/approvals/pending'], ['Approval history', 'enforce/approvals/history?limit=100'],
    ['Approval settings', 'enforce/config'], ['Correlations', 'correlator'], ['Workload holds', 'access/holds'], ['Threats', 'threats'],
    ['Collectors / metrics', 'metrics'], ['Rust engine', 'rust'], ['Archive', 'archive/status'],
    ['Vulnerabilities & exposure', 'exposure'], ['Durable audit', 'audit/status'], ['Escalation', 'escalation/status'], ['Webhooks', 'enforce/webhooks/stats'],
    ['Dead letters', 'enforce/webhooks/dead-letters'], ['Token vault', 'token-vault/status'], ['Configuration', 'config'], ['Logs', 'logs?limit=100'],
  ];
  const $ = id => document.getElementById(id);
  let permissions = null;
  let key = '', scope = 'read', connected = false, active = sections[0], snapshot = null, generation = 0, requestSerial = 0;
  function message(value) { $('message').textContent = value; }
  async function api(endpoint, method = 'GET', body, reviewedEpoch) {
    const response = await fetch('/api/v1/' + endpoint, { method, credentials: 'omit', cache: 'no-store',
      headers: { ...(reviewedEpoch ? {'If-Match':'"'+reviewedEpoch+'"'} : {}), ...(key ? { Authorization: 'Bearer ' + key } : {}), ...(body ? { 'Content-Type': 'application/json' } : {}) },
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
  const count = n => Number.isSafeInteger(n) && n >= 0;
  function renderHunt(content, h) {
    if (!h) return;
    content.append(element('h3','Rust file hunter'));
    if (h.state !== 'observed') {
      const state = ['disabled','starting','stale','unavailable','stopped'].includes(h.state) ? h.state : 'unknown';
      content.append(element('p','Index ' + state + '. No current results.'));
      return;
    }
    if (![h.indexed,h.total,h.skipped,h.through].every(count) || !Number.isFinite(Date.parse(h.as_of)) ||
        !Array.isArray(h.matches) || h.matches.length !== Math.min(16,h.total) ||
        h.matches.some(m => !m || !['same_content','same_writer'].includes(m.relation) ||
          !count(m.paths) || m.paths < (m.relation === 'same_writer' ? 3 : 2) || m.paths > h.indexed ||
          !Array.isArray(m.samples) || m.samples.length !== Math.min(8,m.paths) ||
          !m.samples.every(n => count(n) && n > 0 && n <= h.through) || (m.alert_ids !== undefined && !Array.isArray(m.alert_ids)))) {
      content.append(element('p','Index evidence incomplete.')); return;
    }
    content.append(element('p',h.indexed + ' indexed file observations, ' + h.skipped + ' excluded. ' +
      h.total + ' matching groups through #' + h.through + ' at ' + h.as_of + '.'));
    content.append(element('p','Review the linked alerts. Backups and deployments can match. This index cannot confirm current files or malware.'));
    for (const m of h.matches) {
      const row = element('details');
      row.append(element('summary',(m.relation === 'same_writer' ? 'Shared reported writer' : 'Same reported digest') + ' across ' + m.paths + ' paths'),
        element('p','Recent observation numbers ' + m.samples.join(', ')),
        element('p','Linked alerts ' + (m.alert_ids?.join(', ') || 'none recorded')));
      content.append(row);
    }
  }
  function renderRelationships(content, result) {
    if (result.status === 'not_started') {
      content.append(element('p','Correlator not started. Correlation evidence unavailable.'));
      return;
    }
    renderHunt(content,result.file_hunt);
    const a = result.activity;
    if (!a || ![a.retained,a.missing_scope,a.evicted,a.unlinked_alerts,a.duplicate_ids,a.total_groups,result.source_queue_drops].every(count) ||
        !Array.isArray(a.groups) || a.total_groups < a.groups.length) {
      content.append(element('p','Relationship evidence unavailable.')); return;
    }
    content.append(element('h3','Related activity · last 15 minutes'));
    content.append(element('p', a.retained + ' retained observations. ' + a.total_groups + ' overlapping groups. Membership alone does not establish an incident.'));
    const loss = element('p', a.missing_scope + ' missing scope, ' + a.evicted + ' displaced early, ' + a.unlinked_alerts +
      ' unlinked alerts, ' + a.duplicate_ids + ' repeated IDs, ' + result.source_queue_drops + ' IP queue drops since startup.');
    if (count(result.source_expired_on_arrival)) {
      loss.textContent += ' ' + result.source_expired_on_arrival + ' IP alerts arrived outside the window.';
    }
    if (a.missing_scope || a.evicted || a.unlinked_alerts || result.source_queue_drops || result.source_expired_on_arrival) loss.className = 'attention';
    content.append(loss);
    for (const g of a.groups) {
      if (!g || !count(g.samples) || g.samples < 2 || !Array.isArray(g.kinds) || !Array.isArray(g.recent_sequences) ||
          !g.recent_sequences.length || (g.alert_ids !== undefined && !Array.isArray(g.alert_ids))) {
        content.append(element('p','Incomplete group.')); continue;
      }
      const row = element('details');
      row.append(element('summary',g.relationship + ' · ' + g.samples + ' samples · ' + g.kinds.join(' / ')),
        element('p','Receipt interval ' + g.first_receipt + ' to ' + g.last_receipt),
        element('p','Recent observation numbers, newest first · ' + g.recent_sequences.join(', ')),
        element('p','Linked alert IDs · ' + (g.alert_ids?.join(', ') || 'none recorded')));
      content.append(row);
    }
    const f = a.files;
    content.append(element('h3','File history'));
    if (!f || ![f.observations,f.paths,f.with_process,f.without_path,f.reappearances,f.uncertain_paths].every(count) ||
        f.with_process > f.observations || f.paths > f.observations || f.uncertain_paths > f.paths ||
        f.reappearances > f.observations || !Array.isArray(f.recent)) {
      content.append(element('p','File evidence unavailable.')); return;
    }
    content.append(element('p', f.reappearances + ' returns across ' + f.paths + ' scoped paths. ' + f.with_process + '/' + f.observations +
      ' observations have a reported process. ' + f.without_path + ' missing a path. ' + f.uncertain_paths + ' paths with ordering or loss concerns.'));
    content.append(element('p','A path returning can be a normal update. Digest comparisons use the removal and creation observations. Review linked alerts before acting.'));
    for (const file of f.recent) {
      const row = element('details');
      row.append(element('summary','#' + file.sequence + ' · ' + file.source + ' · ' + file.latest_change + ' · returns ' + file.reappearances),
        element('p','Last comparison · ' + file.last_comparison + ' · reported writer changes ' + file.writer_changes +
          ' · received ' + file.last_receipt + (file.order_or_loss_unknown ? ' · ordering or loss uncertain' : '')),
        element('p','Latest linked alert · ' + (file.latest_alert_id || 'none recorded')));
      content.append(row);
    }
  }
  function renderHolds(content, result) {
    content.append(element('p','Pausing affects new gateway requests for every grant of that workload, even in host dry run. Host processes and other routes remain independent. Pauses expire on the engine and reset on restart.'));
    if (!Array.isArray(result.workloads)) { content.append(element('p','Gateway policy unavailable.')); return; }
    if (!result.workloads.length) content.append(element('p','No workloads enrolled. Use 1sec protect --help to review the opt-in settings.'));
    for (const item of result.workloads) {
      if (!item || typeof item.name !== 'string' || !/^[a-z][a-z0-9_-]{0,47}$/.test(item.name) || typeof item.revision !== 'string' || !item.revision ||
          !['ready','paused','released','expired'].includes(item.state) || ![item.seconds,item.denied_during_hold,item.rate_denials,item.total_holds].every(count)) {
        content.append(element('p','Workload state incomplete. Refresh before acting.')); continue;
      }
      const paused = item.state === 'paused';
      const card = element('article');
      card.className = paused ? 'hold paused' : 'hold';
      card.append(element('h3',item.name + ' · ' + item.state),
        element('p',item.seconds + ' second pause · ' + (item.rate_denials ? 'automatic after ' + item.rate_denials + ' rate denials in a rolling minute' : 'manual only')),
        element('p','Pauses since startup · ' + item.total_holds + (item.trigger ? ' · last trigger ' + item.trigger : '')));
      if (item.started) card.append(element('p','Started ' + item.started + (paused ? ' · deadline ' + item.until : ' · ended ' + item.ended)),
        element('p',item.denied_during_hold + ' gateway denials recorded during this pause. Backend effects are unverified.'));
      const op = paused ? 'release' : 'pause';
      card.append(action((paused ? 'Release ' : 'Pause ') + item.name, 'access/holds', {name:item.name, revision:item.revision, operation:op}));
      content.append(card);
    }
  }
  function may(endpoint) {
    if (!Array.isArray(permissions)) return scope === 'write';
    if (scope !== 'operator' && scope !== 'write') return false;
    const permission = endpoint.startsWith('enforce/approve/') || endpoint.startsWith('enforce/reject/') ? 'approvals.decide'
      : endpoint.startsWith('enforce/policies/') || endpoint.startsWith('enforce/dry-run/') || endpoint === 'enforce/config' || endpoint === 'access/holds' ? 'policies.manage'
      : endpoint === 'exposure/decisions' ? 'alerts.triage' : endpoint === 'config/reload' ? 'engine.manage' : '';
    return permission !== '' && permissions.includes(permission);
  }
  function action(label, endpoint, body) {
    const opened = generation;
    const button = element('button', label);
    button.type = 'button'; button.disabled = !may(endpoint);
    button.addEventListener('click', async () => {
      if (opened !== generation || button.disabled || !connected || !may(endpoint) || !window.confirm(label + '? This changes the running engine.')) return;
      button.disabled = true;
      try { const result = await api(endpoint, 'POST', body); if (opened !== generation) return; message(result.message || label + ' completed'); await refresh(); }
      catch (error) {
        if (opened !== generation) return;
        if (endpoint === 'access/holds') {
          if (error.status === 401 || error.status === 403) { $('disconnect').click(); return; }
          snapshot = null; render();
          message(error.status === 409 ? 'State changed. Refresh before deciding.' : 'Hold outcome unknown. Refresh before deciding.');
          return;
        }
        message(error.message);
      }
      finally { button.disabled = endpoint === 'access/holds' || !may(endpoint); }
    });
    return button;
  }
  let exposureOffset = 0, exposureAsset = '', exposureStatus = '', exposureText = '', exposureSort = 'priority';
  // Only the current page can carry ephemeral edits across a successful refresh.
  // Never restore fields across operator, permission, page, or evidence revisions.
  let exposureEditor = new Map(), explanationRows = new Map(), editorScope = '', accessStamp = '';
  // Closed local answer blocks, not a Markdown/HTML interpreter. The remote
  // can only select a focus. Source labels come from current authorized rows.
  function paintExplanation(node,state,f){
    node.replaceChildren();node.hidden=!state.external||(!state.pending&&!state.answer);
    if(node.hidden)return;
    if(state.pending){node.append(element('p','Requesting explanation…'));return}
    const ans=state.answer, known={
      review_sources:['Review the vendor evidence','Read the linked local advisory evidence before making any change.'],
      check_vendor_fix:['Review the published fix','Review the vendor’s fixed version and update instructions. Verify the installed version again after updating.'],
      review_vendor_mitigation:['Review the published mitigation','Check the mitigation in the vendor advisory. A mitigation is not a confirmed fix.'],
      monitor_vendor_updates:['Monitor vendor updates','No published fix is confirmed by the current evidence. Monitor the vendor for a supported update.'],
      compare_vendor_evidence:['Compare vendor evidence','Compare the authoritative records. Uncertain or conflicting data does not establish an applicable fix.']
    };
    const parts=ans?.assisted===true && Object.hasOwn(known,ans.focus)?known[ans.focus]:null;
    if(!parts){
      node.append(element('h4','Explanation unavailable'),element('p','Use the vendor evidence above. This result does not change the finding.'));
      return;
    }
    node.append(element('h4',parts[0]),element('p',parts[1]));
    const references=Array.isArray(ans.citations)?ans.citations:[],list=element('ul'),remaining=element('ul'),included=new Set();
    for(const c of references.slice(0,8)){
      if(!c || typeof c.feed!=='string' || typeof c.record!=='string' || c.feed.length>128 || c.record.length>256)continue;
      const matching=(f.sources||[]).find(s=>s.feed===c.feed&&s.record===c.record && ['vendor','distribution'].includes(s.authority));
      // Unlike the normal evidence link, this section never accepts an href.
      // Show only bounded local advisory labels, not raw URLs or HTML-like text.
      if(!matching || !/^[a-zA-Z0-9][a-zA-Z0-9_.:-]*$/.test(c.feed)||!/^[a-zA-Z0-9][a-zA-Z0-9_.:+-]*$/.test(c.record))continue;
      const id=c.feed+':'+c.record;if(included.has(id))continue;included.add(id);
      (included.size<=2?list:remaining).append(element('li',c.record+' · '+c.feed));
    }
    if(included.size){
      node.append(element('h5',included.size===1?'Vendor source':'Vendor sources'),list);
      if(included.size>2){
        const more=element('details'),count=included.size-2;
        more.className='vendor-source-overflow';more.open=Boolean(state.moreOpen);
        more.append(element('summary',count+' more vendor '+(count===1?'source':'sources')+' ('+included.size+' total)'),remaining);
        more.addEventListener('toggle',()=>{state.moreOpen=more.open});
        node.append(more);
      }
    }
    else{node.append(element('p','No verified source label to display here. Refer to the local finding above.'))}
  }
  function renderExposure(content, controls, s, previous, restoreFocus) {
    function remember(key,node,kind){
      const old=previous.get(key);
      if(old && old.kind===kind){if(kind==='open') node.open=Boolean(old.value);else node.value=old.value}
      exposureEditor.set(key,{node,kind});
      if(old?.focused)restoreFocus.node=node;
      return node;
    }

    content.append(element('p',s.notice || 'Only enrolled assets and imported advisories are covered.'));
    if (s.state !== 'ready' && s.state !== 'empty') {
      content.append(element('p',s.state === 'disabled' ? 'Inventory is off. Opt in on the enrolled engine.' : 'Inventory is unavailable. Coverage is unknown.')); return;
    }
    const c=s.coverage || {};
    content.append(element('h3','Coverage'),element('p',String(c.fresh||0)+' fresh of '+String(c.enrolled||0)+' enrolled assets; '+String(c.not_reported||0)+' not reported, '+String(c.stale||0)+' stale, '+String(c.partial||0)+' partial.'));
    content.append(element('p',String(s.affected?.assets||0)+' affected assets · '+String(s.open||0)+' open findings. Summary as of: '+s.as_of));
    content.append(element('p',String(s.affected?.components||0)+' affected components; '+String(c.components_covered||0)+' covered of '+String(c.components||0)+' reported. '+String(c.components_no_feed||0)+' lack a matching feed.'));
    const totals=remember('totals',element('details'),'open');totals.append(element('summary','Severity and status totals'));
    for(const [name,counts] of [['Open severities',s.open_severity],['Finding statuses',s.status]]){const values=Object.entries(counts||{}).filter(([,v])=>Number.isSafeInteger(v)&&v>0);totals.append(element('p',name+': '+(values.map(([k,v])=>k.replaceAll('_',' ')+': '+v).join(' · ')||'none')))}content.append(totals);
    for (const f of (s.feeds||[])) content.append(element('p',[f.name+': '+f.state, f.generated_at?'published '+f.generated_at:'',f.last_success?'last accepted '+f.last_success:'',f.next_attempt?'next check '+f.next_attempt:'',f.error?'last check: '+f.error:''].filter(Boolean).join(' · ')));
    const filters = element('form'), al=element('label','Asset '), sl=element('label','Status ');
    const a=element('input');a.value=exposureAsset; a.placeholder='Any enrolled asset';a.maxLength=128;al.append(a);
    const st=element('select');for(const x of ['','affected','affected_no_fix','review','stale','unknown','unsupported','remediated','not_affected','withdrawn']){const o=element('option',x?x.replaceAll('_',' '):'All');o.value=x;st.append(o)}st.value=exposureStatus;sl.append(st);
    const cl=element('label','Component or advisory '), q=element('input');q.type='search';q.maxLength=200;q.value=exposureText;cl.append(q);
    const ol=element('label','Sort by '), order=element('select');for(const k of ['priority','severity','component','asset','status','advisory','observed']){const o=element('option',k);o.value=k;order.append(o)}order.value=exposureSort;ol.append(order);
    for(const [k,el] of [['asset',a],['query',q],['status',st],['sort',order]])remember('filter:'+k,el,'value');
    filters.append(al,cl,sl,ol,element('button','Apply filters')); filters.addEventListener('submit',e=>{e.preventDefault();exposureAsset=a.value.trim();exposureStatus=st.value;exposureText=q.value.trim();exposureSort=order.value;exposureOffset=0;refresh()});controls.append(filters);
    const page=s.page;if(!page){content.append(element('p','No inventory yet. Missing reports are not evidence of safety.'));return}
    if (!page.items?.length) content.append(element('p','No findings on this page. Check the inventory and feed coverage above.'));
    const liveExplanationKeys=new Set();
    for(const f of page.items||[]){
      const rowKey=f.id && f.revision ? JSON.stringify([f.id,f.revision,f.status]) : null;
      const d=element('details');if(rowKey)remember(rowKey+':details',d,'open');
      const h=element('summary',f.component.name+' '+(f.component.version||'(unknown version)')+' · '+f.status.replaceAll('_',' ')+' · '+f.asset);d.append(h);
      for(const t of [f.advisory+' · '+f.severity,f.summary,...(f.reasons||[]),f.fixed_version?'Fixed version: '+f.fixed_version:'',f.mitigation?'Vendor mitigation: '+f.mitigation:'',f.fix_state==='no_known_fix'?'No published fix is recorded.':'',f.known_exploited?'Listed in the known-exploited catalog.':'',f.advisory_stale?'Advisory data is stale.':'',f.observed_at?'Observed: '+f.observed_at:'']) if(t)d.append(element('p',t));
      if(f.url){try{const url=new URL(f.url);if(url.protocol==='https:'&&!url.username&&!url.password){const link=element('a','Source advisory');link.href=url.href;link.referrerPolicy='no-referrer';link.rel='noopener noreferrer';link.target='_blank';d.append(link)}}catch{}}
      for(const t of [f.component.scope?'Ecosystem: '+f.component.scope:'', f.component.release_train?'Release train: '+f.component.release_train:'',f.component.source?'Source package: '+f.component.source:'',f.artifact?'Artifact: '+f.artifact:'',f.origin?'Evidence: '+f.origin+' / '+f.format:'',f.modified?'Advisory updated: '+f.modified:''])if(t)d.append(element('p',t));
      for(const record of (f.sources||[])) d.append(element('p',[record.feed,record.record,record.authority,record.result,record.modified].filter(Boolean).join(' · ')));
      if(f.replaced_decision)d.append(element('p','Previous review no longer applies because the evidence changed.'));
      if(f.decision)d.append(element('p','Review: '+f.decision.state+' until '+f.decision.expires_at));
      if(may('exposure/decisions') && ['affected','affected_no_fix','review','unknown','unsupported'].includes(f.status)){
        const form=element('form'), note=element('label','Review reason '), reason=element('input'), duration=element('label','Review again in '), days=element('select'), state=element('select'), label=element('label','Decision '), send=element('button','Save review');
        reason.maxLength=500;note.append(reason);
        for(const n of [1,7,30]){const o=element('option',n+' days');o.value=String(n);days.append(o)}
        for(const option of ['acknowledged','snoozed','open']){const o=element('option',option);o.value=option;state.append(o)}
        if(rowKey){for(const [k,el] of [['reason',reason],['days',days],['decision',state]])remember(rowKey+':'+k,el,'value')}
        duration.append(days);label.append(state);form.append(label,note,duration,send);const opened=generation;
        form.addEventListener('submit',async(event)=>{event.preventDefault();if(!connected||opened!==generation||!may('exposure/decisions')||send.disabled)return;
          const reasonText=reason.value.trim();if(state.value!=='open'&&reasonText.length<3){message('Enter a review reason of at least three characters.');return}
          send.disabled=true;try{await api('exposure/decisions','POST',{id:f.id,revision:f.revision,state:state.value,reason:reasonText,expires_at:new Date(Date.now()+Number(days.value)*86400000).toISOString()});if(opened===generation){if(rowKey)for(const k of ['reason','days','decision'])exposureEditor.delete(rowKey+':'+k);message('Review saved. Inventory and advisory evidence were not changed.');await refresh()}}catch(e){if(opened===generation){message(e.message);send.disabled=false}}});
        d.append(form);
      }
      const route=s.explain;
      if(rowKey && route?.available && scope==='operator' && may('exposure/decisions') && typeof route.epoch==='string'){
        const id=JSON.stringify([rowKey,route.provider,route.model,route.epoch]);liveExplanationKeys.add(id);
        const state=explanationRows.get(id)||{external:false,pending:false,answer:null,ticket:0};
        explanationRows.set(id,state);
        const form=element('form'),label=element('label','Explanation '),selector=element('select'),local=element('option','Local evidence only'),assisted=element('option',route.provider+' · '+route.model);
        local.value='local';assisted.value='external';selector.append(local,assisted);label.append(selector);
        const disclosure=element('p','This sends only the published severity and five public advisory flags to '+route.provider+'. No device, version, source URL or inventory leaves this engine. Your provider may charge for the request.');
        const button=element('button','Explain vendor guidance'),result=element('article');form.className='explanation-controls';result.className='vendor-explanation';button.type='submit';result.setAttribute('aria-live','polite');
        const valid=()=>connected && explanationRows.get(id)===state;
        state.paint=()=>{selector.value=state.external?'external':'local';disclosure.hidden=!state.external;button.disabled=!state.external||state.pending;paintExplanation(result,state,f)};
        state.paint();
        selector.addEventListener('change',()=>{if(!valid())return;state.external=selector.value==='external';state.answer=null;state.moreOpen=false;state.ticket++;state.paint()});
        form.addEventListener('submit',async event=>{event.preventDefault();if(!valid()||!state.external||state.pending)return;
          const ticket=++state.ticket;state.pending=true;state.paint();
          try{const data=await api('exposure/explain','POST',{id:f.id,revision:f.revision},route.epoch);if(valid()&&ticket===state.ticket)state.answer=data??{assisted:false};}
          catch{if(valid()&&ticket===state.ticket)state.answer={assisted:false}}
          finally{if(valid()){state.pending=false;state.paint()}}});
        form.append(label,disclosure,button,result);d.append(form);
      }
      content.append(d);
    }
    for(const id of explanationRows.keys())if(!liveExplanationKeys.has(id))explanationRows.delete(id);
    for(const [label,next,disabled] of [['Previous',Math.max(0,exposureOffset-25),exposureOffset===0],['Next',exposureOffset+25,exposureOffset+25>=page.total]]){const b=element('button',label);b.type='button';b.disabled=disabled;b.addEventListener('click',()=>{exposureOffset=next;refresh()});content.append(b)}
  }
  function render() {
    const content = $('content'), controls = $('controls');
    const showingExposure=active[1]==='exposure';
    $('row-filter').hidden=showingExposure;
    const key=showingExposure && snapshot && connected ? JSON.stringify([generation,accessStamp,exposureOffset,exposureAsset,exposureStatus,exposureText,exposureSort]) : '';
    const previous=new Map(),focus={node:null};
    if(key && key===editorScope){for(const [k,{node,kind}] of exposureEditor)previous.set(k,{kind,value:kind==='open'?node.open:node.value,focused:node===document.activeElement,start:typeof node.selectionStart==='number'?node.selectionStart:null,end:typeof node.selectionEnd==='number'?node.selectionEnd:null})}
    if(!key || key!==editorScope || !snapshot?.explain?.available || !snapshot?.page?.items?.length)explanationRows.clear();
    editorScope=key;exposureEditor=new Map();
    content.replaceChildren(); controls.replaceChildren(); $('raw').textContent = JSON.stringify(snapshot, null, 2);
    if (!snapshot) return;
    if(showingExposure){
      renderExposure(content,controls,snapshot,previous,focus);
      if(focus.node){focus.node.focus?.({preventScroll:true});const old=Array.from(previous.values()).find(v=>v.focused);if(old?.start!=null && focus.node.setSelectionRange)focus.node.setSelectionRange(old.start,old.end)}
      return;
    }
    if (active[1] === 'access/holds') { renderHolds(content,snapshot); return; }
    if (active[1] === 'correlator') renderRelationships(content,snapshot);
    if (active[1] === 'status' && Array.isArray(snapshot.gateway_holds) && snapshot.gateway_holds.length) {
      const held = snapshot.gateway_holds.every(h => ['ready','paused','released','expired'].includes(h?.state))
        ? snapshot.gateway_holds.filter(h => h.state === 'paused').length : 'Unknown number';
      content.append(element('p',held + ' paused of ' + snapshot.gateway_holds.length + ' enrolled gateway workloads. See Workload holds.'));
    }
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
    let rows = active[1] === 'status' ? snapshot.modules : Array.isArray(snapshot) ? snapshot : Object.values(snapshot).find(Array.isArray);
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
      const nextStamp=JSON.stringify([access.scope,access.operator?.id||'',access.operator?.role||'',access.permissions||null]);
      if(accessStamp && accessStamp!==nextStamp && endpoint==='exposure'){snapshot=null;render()}
      accessStamp=nextStamp;scope = access.scope; permissions = access.permissions || null;
      $('scope').textContent = access.operator ? access.operator.id + ' · ' + access.operator.role : scope + ' access';
      const result = await api(endpoint);
      if(endpoint==='exposure' && (result.state==='ready'||result.state==='empty')){ const q=new URLSearchParams({limit:'25',offset:String(exposureOffset)});if(exposureAsset)q.set('asset',exposureAsset);if(exposureStatus)q.set('status',exposureStatus);if(exposureText)q.set('q',exposureText);q.set('sort',exposureSort);result.page=await api('exposure/findings?'+q); if(scope==='operator' && may('exposure/decisions')){try{result.explain=await api('exposure/explain')}catch{result.explain=null}} }
      if (requestGeneration !== generation || serial !== requestSerial || !connected || endpoint !== active[1]) return;
      snapshot = result; render(); void checkNotices(); message('Updated ' + new Date().toLocaleTimeString() + ' · ' + scope + ' access');
    } catch (error) { if (requestGeneration === generation && serial === requestSerial) {
      if (endpoint === 'access/holds' || endpoint === 'correlator' || endpoint==='exposure') { snapshot = null; render(); }
      if (notices) noticeState('Refresh failed. Alert coverage unknown.');
      if (error.status === 401 || error.status === 403) { connected = false; stopNotices('Local notices off.'); key = ''; permissions = null; scope = 'read'; snapshot = null; render(); $('scope').textContent = 'Disconnected'; }
      message(error.message);
    } }
  }
  for (const section of sections) {
    const button = element('button', section[0]); button.type = 'button';
    button.addEventListener('click', () => {
      if(active[1]!=='exposure'){exposureAsset='';exposureStatus='';exposureText='';exposureSort='priority';exposureOffset=0;} active = section; $('title').textContent = section[0];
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
