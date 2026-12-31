/* One local workspace per review scope. Only selected fields enter the model. */
const FleetDesk = (() => {
  'use strict';
  const catalog = Object.freeze({
    "network_guardian": "Network Guardian",
    "api_fortress": "API Fortress",
    "iot_shield": "IoT & OT Shield",
    "injection_shield": "Injection Shield",
    "supply_chain": "Supply Chain Sentinel",
    "ransomware": "Ransomware Interceptor",
    "auth_fortress": "Auth Fortress",
    "deepfake_shield": "Deepfake Shield",
    "identity_monitor": "Identity Fabric Monitor",
    "llm_firewall": "LLM Firewall",
    "ai_containment": "AI Agent Containment",
    "data_poisoning": "Data Poisoning Guard",
    "quantum_crypto": "Quantum-Ready Crypto",
    "runtime_watcher": "Runtime Watcher",
    "cloud_posture": "Cloud Posture Manager",
    "ai_analysis_engine": "AI Analysis Engine"
  });
  const ids = Object.keys(catalog);
  const fileLimit = 16 * 1024 * 1024;
  const stages = ['open','reviewing','reviewed'];
  const labelPattern = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,47}$/;
  const uuid = /^(?!00000000-0000-0000-0000-000000000000$)[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
  const marker = /^(?:unknown|none|anonymous|null)$/i;
  function need(ok, message = 'This file does not match the documented format.') {
    if (!ok) throw new Error(message);
  }
  const object = v => v !== null && typeof v === 'object' && !Array.isArray(v);
  const number = n => Number.isSafeInteger(n) && n >= 0;
  const list = (v, max) => Array.isArray(v) && v.length <= max;
  const label = s => typeof s === 'string' && labelPattern.test(s) && !marker.test(s);
  const event = s => typeof s === 'string' && uuid.test(s.replace(/^(?:ext-|sensor-)/,''));
  const engineKey = s => s.toLowerCase();

  function parse(text) {
    need(typeof text === 'string' && text.length <= fileLimit, 'Use a UTF-8 file no larger than 16 MiB.');
    let data;
    try { data = JSON.parse(text); }
    catch { throw new Error('The selected file is not valid JSON.'); }
    need(object(data));
    // JSON.parse accepts duplicate object keys. Detect them before using any
    // of the values, including equivalent escaped spellings of the same key.
    const level = [];
    for (const m of text.matchAll(/"(?:[^"\\]|\\.)*"|[{}[\]]/g)) {
      const token = m[0];
      if (token === '{' || token === '[') {
        need(level.length < 48, 'The file has too many nested values.');
        level.push(token === '{' ? new Set() : null);
      } else if (token === '}' || token === ']') {
        level.pop();
      } else {
        let pos = m.index + token.length;
        while (pos < text.length && /\s/.test(text[pos])) pos++;
        if (text[pos] !== ':') continue;
        const keys = level[level.length - 1], key = JSON.parse(token);
        need(keys && !keys.has(key), 'The file repeats a field. Use an unambiguous export.');
        keys.add(key);
      }
    }
    return data;
  }

  function instant(value) {
    const match = typeof value === 'string' && /^(\d{4}-\d\d-\d\d)T([01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.(\d{1,9}))?(Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/.exec(value);
    need(match, 'Use complete dates with a time zone.');
    const day = Date.parse(match[1]+'T00:00:00Z'), t = Date.parse(value);
    need(Number.isFinite(day) && new Date(day).toISOString().slice(0,10) === match[1] &&
      Number.isFinite(t) && t > -62135596800000 && t <= 253402300799999, 'Unusable date in the file.');
    const ns = (match[3] || '').padEnd(9,'0');
    return {utc:new Date(t).toISOString().slice(0,19)+'.'+ns+'Z', ns:BigInt(t)*1000000n + BigInt(ns.slice(3))};
  }

  function workspace(scope) {
    need(label(scope), 'Choose a 1 to 48 character scope label. Start with a letter or digit.');
    return {scope, roster:new Map(), notes:new Map(), judgments:new Map()};
  }
  function addEngine(state, engine, owner = '') {
    need(label(engine), 'Use a short engine label with letters, digits, dots, underscores or hyphens.');
    need(owner === '' || label(owner), 'Use a short owner alias without spaces.');
    const key = engineKey(engine);
    need(!state.roster.has(key), 'This engine is already on the list.');
    need(state.roster.size < 32, 'One workspace supports 32 expected engines.');
    state.roster.set(key,{engine,owner});
  }
  function setReview(state, item, owner, stage) {
    need(item.scope === state.scope && stages.includes(stage) && (owner === '' || label(owner)), 'Check the scope, stage and owner alias.');
    need(owner || stage === 'open', 'Assign an owner before starting or completing a review.');
    if (!owner && stage === 'open') { state.notes.delete(item.key); return; }
    need(state.notes.size < 4096 || state.notes.has(item.key), 'Save the current workspace before starting another.');
    state.notes.set(item.key,{key:item.key,owner,stage});
  }
  function setPriorities(state,engine,priorities) {
    const entry=label(engine) && state.roster.get(engineKey(engine));
    need(entry && entry.engine===engine && list(priorities,ids.length) &&
      priorities.every(id=>ids.includes(id)) && new Set(priorities).size===priorities.length,
      'Choose each priority once for an expected engine.');
    if (priorities.length) entry.priority=ids.filter(id=>priorities.includes(id));
    else delete entry.priority;
  }
  function exportPlan(state) {
    const roster=[...state.roster.values()];
    // Do not let an older reader silently drop priorities on re-save.
    const alertReviews=state.judgments.size?[...state.judgments.values()]:undefined;
    const format=alertReviews || roster.some(r=>r.priority)?'1sec-desk-v2':'1sec-desk-v1';
    const text = JSON.stringify({format,scope:state.scope,roster,reviews:[...state.notes.values()],alertReviews},null,2);
    need(new TextEncoder().encode(text+"\n").length <= fileLimit, 'The saved workspace would exceed the import limit.');
    return text+'\n';
  }
  function importPlan(value) {
    need(['1sec-desk-v1','1sec-desk-v2'].includes(value.format) && list(value.roster,32) && list(value.reviews,4096));
    const state = workspace(value.scope);
    for (const entry of value.roster) {
      need(object(entry) && typeof entry.owner === 'string');
      addEngine(state,entry.engine,entry.owner);
      if (entry.priority!==undefined) {
        need(value.format==='1sec-desk-v2');
        setPriorities(state,entry.engine,entry.priority);
      }
    }
    for (const note of value.reviews) {
      need(object(note) && typeof note.key === 'string' && note.key.length <= 2097152 &&
        !state.notes.has(note.key) && typeof note.owner === 'string');
      // A review belongs only to the exact members and state seen by that reviewer.
      let key;
      try { key = JSON.parse(note.key); } catch { need(false); }
      need(list(key,3) && key.length === 3 && key[0] === state.scope && event(key[1]) && list(key[2],4096) && key[2].length >= 2);
      for (const member of key[2]) {
        need(list(member,12) && member.length >= 11);
        checkMember(member);
      }
      need(JSON.stringify(key) === note.key);
      setReview(state, {key:note.key,scope:state.scope}, note.owner, note.stage);
    }
    if (value.alertReviews!==undefined) {
      need(value.format==='1sec-desk-v2' && list(value.alertReviews,4096));
      for (const record of value.alertReviews) {
        need(object(record) && typeof record.key==='string' && record.key.length<=32768 &&
          !state.judgments.has(record.key) && judgments.includes(record.result));
        let parts;
        try { parts=JSON.parse(record.key); } catch { need(false); }
        need(list(parts,3) && parts.length===3 && parts[0]===state.scope && list(parts[1],11) &&
          parts[1].length>=10 && list(parts[2],66));
        const member=parts[1].slice();
        member.splice(6,0,'trigger');
        checkMember(member);
        const refs=new Set();
        for (const link of parts[2]) {
          need(list(link,3) && link.length===3 && event(link[0]) && !refs.has(link[0]) &&
            ['trigger','flagged','parent'].includes(link[1]) && number(link[2]) && link[2]>=1 && link[2]<=32);
          refs.add(link[0]);
        }
        const item=individual(state.scope,member,parts[2]);
        need(item.key===record.key);
        setJudgment(state,item,record.reviewer,record.result);
      }
    }
    return state;
  }

  const inputStates = ['reported','missing','truncated','unavailable','stale','inconsistent'];
  const reasonKeys = inputStates.slice(1);
  function reasons(counts,state,gaps) {
    // Older files lack a split. Absence must not turn into five zeroes.
    if (counts == null) return null;
    const error='The gap reasons disagree with the input counts.';
    need(gaps!==null && object(counts) && Object.keys(counts).length===reasonKeys.length,error);
    const result={};
    let remaining=gaps;
    for (const key of reasonKeys) {
      need(number(counts[key]) && counts[key]<=remaining,error);
      result[key]=counts[key]; remaining-=counts[key];
    }
    need(remaining===0 && (state==='reported' || result[state]>0),error);
    return result;
  }

  // The detailed report emits Go duration strings. Compare in nanoseconds
  // without rounding the displayed age or using the viewer's local clock.
  function duration(text) {
    const error='Use the original age and limit strings from the detailed report.';
    need(typeof text==='string' && text.length<=32,error);
    const match=/^(?:(?:(\d{1,7})h)?(\d{1,2})m)?(\d{1,3})(?:\.(\d{1,9}))?(s|ms|µs|ns)$/.exec(text);
    need(match,error);
    const [,hours,minutes,seconds,fraction='',unit]=match;
    const precision={s:9,ms:6,'µs':3,ns:0}[unit];
    need(fraction.length<=precision && (unit==='s' ? Number(seconds)<60 && !(Number(minutes)>=60) :
      minutes===undefined && Number(seconds)>0),error);
    const ns=BigInt(fraction.padEnd(precision,'0')||'0')+BigInt(seconds)*10n**BigInt(precision)
      +BigInt(minutes||0)*60000000000n+BigInt(hours||0)*3600000000000n;
    need(ns<=9223372036854775807n,error);
    return ns;
  }
  function clockFields(age,limit,timing,measured) {
    const a=age===undefined?null:duration(age), l=limit===undefined?null:duration(limit);
    const error='An input age or limit disagrees with the timing label.';
    if (l!==null) need(l>0n && timing!=='unset',error);
    if (a!==null) need(measured && timing!=='unknown' && a<9223372036854775807n,error);
    if (a!==null && l!==null) need(timing===(a<=l?'within':'overdue'),error);
    return {age:age??null,limit:limit??null};
  }
  function snapshotClock(entry,at,limit) {
    const timing=entry.snapshot_timing;
    const ns=entry.snapshot_age===undefined ? null : duration(entry.snapshot_age);
    if (timing!=='within' && timing!=='overdue') {
      need(ns===null,'A snapshot with no usable clock has an age.');
      return null;
    }
    if (at!==null) {
      const elapsed=at-instant(entry.snapshot).ns;
      need(elapsed>=0n && elapsed<9223372036854775807n && (ns===null || ns===elapsed),
        'The snapshot age disagrees with the report clock.');
      if (limit!==null) need(timing===(elapsed<=limit?'within':'overdue'),'The snapshot time disagrees with its limit.');
    } else need(ns===null,'The snapshot age needs a report clock.');
    return entry.snapshot_age??null;
  }
  function inputRow(item) {
    need(object(item) && typeof item.module==='string' && Object.hasOwn(catalog,item.module),
      'Use a single built-in module ID for each input row.');
    const {module:id,state,timing,samples,gaps} = item;
    need(['within','overdue','unknown','unset'].includes(timing));
    if (inputStates.includes(state)) {
      need(number(samples) && samples > 0 && number(gaps) && gaps <= samples &&
        (state === 'reported' ? gaps < samples : gaps > 0), 'A module has inconsistent sample counts.');
    } else {
      need(['absent','unknown','ambiguous','empty','off'].includes(state) && gaps === null &&
        (state === 'empty' ? samples === 0 : samples === null) && !['overdue','within'].includes(timing));
    }
    const previous=item.previous;
    let was;
    if (previous!==undefined) {
      need(object(previous) && (inputStates.includes(previous.state) ||
        ['absent','unknown','ambiguous','empty','off'].includes(previous.state)));
      need(['within','overdue','unknown','unset'].includes(previous.timing) &&
        (inputStates.includes(previous.state) || ['unknown','unset'].includes(previous.timing)) &&
        (state!==previous.state||timing!==previous.timing));
      was={state:previous.state,timing:previous.timing};
    }
    return {id,state,timing,samples,gaps,was,reasons:reasons(item.gap_counts,state,gaps),
      ...clockFields(item.age,item.limit,timing,samples>0),check:state !== 'reported' || gaps > 0 || timing === 'unknown' || timing === 'overdue'};
  }

  function periodChange(entry,current,modules) {
    const c=entry.comparison, before=c?.previous_snapshot_timing;
    need(object(c) && ['within','overdue','missing','clock_unknown'].includes(before));
    need(current.timing!=='unset');
    const earlier=c.previous_snapshot==='unknown'?null:instant(c.previous_snapshot);
    if (before==='missing') need(!earlier);
    if (before==='within'||before==='overdue') need(earlier);
    let status;
    if (current.timing==='missing') status=before==='missing'?'still_missing':'newly_missing';
    else if (before==='missing') status='now_received';
    else if (current.timing==='clock_unknown'||before==='clock_unknown') status='clock_unknown';
    else {
      const at=instant(current.stamp).ns;
      status=at<earlier.ns?'out_of_order':at===earlier.ns?'same_time':'compared';
    }
    need(status===c.status,'Snapshot order disagrees with the comparison.');
    const timed=status==='compared'||status==='same_time';
    const late=timed && before==='within' && current.timing==='overdue';
    const restored=timed && before==='overdue' && current.timing==='within';
    const changed=[...modules.values()].filter(m=>m.was).length;
    const compared=status==='compared';
    need(compared ? c.changed_modules===changed : c.changed_modules===null && !changed,
      'A comparison disagrees with its module changes.');
    return {status,before,stamp:earlier?.utc,changed:compared?changed:null,late,restored,
      different:late||restored||changed>0||status==='newly_missing'||status==='now_received'};
  }
  function fleetChange(data,engines) {
    if (data.comparison===undefined) return null;
    const c=data.comparison;
    need(object(c) && number(c.previous_unlisted) && c.previous_unlisted+data.expected_engines<=32);
    const prior=instant(c.previous_as_of);
    need(prior.ns<instant(data.as_of).ns,'The previous report clock must be earlier.');
    const periods=[...engines.values()].map(e=>e.period).filter(Boolean);
    const matches=key=>periods.filter(p=>p.status===key).length;
    const compared=matches('compared');
    const newlyMissing=matches('newly_missing'), recovered=matches('now_received');
    const unverified=matches('clock_unknown')+matches('out_of_order')+matches('same_time');
    const updated=periods.reduce((n,p)=>n+(p.changed??0),0);
    const late=periods.filter(p=>p.late).length, within=periods.filter(p=>p.restored).length;
    need(periods.length===data.expected_engines && c.compared_engines===compared &&
      c.newly_missing===newlyMissing && c.still_missing===matches('still_missing') &&
      c.now_received===recovered && c.unverified_order===unverified &&
      c.newly_overdue_snapshots===late && c.snapshots_back_within===within &&
      c.changed_module_rows===updated,'The fleet comparison totals disagree with the engine rows.');
    return {asOf:prior.utc,compared,newlyMissing,recovered,unverified,updated,late,within,priorOutside:c.previous_unlisted};
  }
  function coverage(data) {
    need(list(data.engines,32) && data.engines.length, 'Choose the detailed status JSON with engine rows.');
    const clock=data.as_of===undefined ? null : instant(data.as_of);
    const limit=data.max_age===undefined ? null : duration(data.max_age);
    if (limit!==null) need(clock && limit>=1000000000n,'Check the report clock and snapshot limit.');
    const engines = new Map();
    let received=0,missing=0,expected=0,unlisted=0,overdue=0,unknown=0;
    for (const entry of data.engines) {
      need(object(entry) && label(entry.label) && !engines.has(engineKey(entry.label)), 'Check engine labels and duplicates.');
      const {label:name, snapshot_timing:timing,roster} = entry;
      need(['within','overdue','clock_unknown','missing','unset'].includes(timing) &&
        ['expected','unlisted','unset'].includes(roster));
      if (timing === 'missing') { missing++; need(roster==='expected' && entry.snapshot==='unknown'); }
      else received++;
      if (roster==='expected') expected++;
      if (roster==='unlisted') unlisted++;
      if (timing==='overdue') overdue++;
      if (timing==='clock_unknown') unknown++;
      const stamp = entry.snapshot === 'unknown' ? null : instant(entry.snapshot).utc;
      if (timing==='overdue' || timing==='within') need(stamp);
      need(list(entry.modules,16) && entry.modules.length===16, 'Use all 16 module rows per engine.');
      const modules = new Map();
      for (const raw of entry.modules) {
        const module = inputRow(raw);
        need(!modules.has(module.id), 'A module name appears twice.');
        if (timing === 'missing') need(module.state === 'unknown');
        modules.set(module.id,module);
      }
      const rows = [...modules.values()];
      const tally = {sampled:r=>r.samples>0, with_gaps:r=>r.gaps>0, empty:r=>r.state==='empty',
        off:r=>r.state==='off', unmeasured:r=>r.samples===null && r.state!=='off',
        overdue:r=>r.timing==='overdue', timing_unknown:r=>r.timing==='unknown',expected:r=>r.timing!=='unset'};
      for (const [key,predicate] of Object.entries(tally)) need(entry[key]===rows.filter(predicate).length,'A module subtotal disagrees with the rows.');
      const projected={name,timing,roster,stamp,modules,age:snapshotClock(entry,clock?.ns??null,limit),checks:rows.filter(r=>r.check).length};
      if (data.comparison!==undefined && roster==='expected') projected.period=periodChange(entry,projected,modules);
      else need(entry.comparison===undefined && rows.every(r=>!r.was));
      engines.set(engineKey(name),projected);
    }
    need(data.received===received && data.missing===missing && data.expected_engines===expected &&
      data.unlisted===unlisted && data.overdue_snapshots===overdue && data.clock_unknown===unknown,
      'Engine totals disagree with the supplied rows.');
    need(expected===0 ? unlisted===0 : expected+unlisted===engines.size);
    return {engines,comparison:fleetChange(data,engines),asOf:clock?.utc??null,limit:data.max_age??null};
  }

  function roster(state, report) {
    const out = [];
    for (const [key,planned] of state.roster) {
      const entry = report?.engines.get(key);
      const status = !report ? 'Awaiting report' : !entry || entry.timing==='missing' ? 'Missing' :
        entry.timing==='overdue' ? 'Overdue' : entry.timing==='clock_unknown' ? 'Clock unclear' :
        entry.timing==='unset' ? 'Age not checked' : 'Within limit';
      out.push({...planned,entry,status,expected:true});
    }
    for (const [key,entry] of report?.engines || []) {
      if (state.roster.has(key)) continue;
      out.push({engine:entry.name,owner:'',entry,expected:false,status:entry.timing==='missing'?'Missing in file':'Outside list'});
    }
    return out;
  }

  const severity = ['INFO','LOW','MEDIUM','HIGH','CRITICAL','UNKNOWN'];
  const status = ['OPEN','ACKNOWLEDGED','RESOLVED','FALSE_POSITIVE','UNKNOWN'];
  const appModules=['api_fortress','injection_shield','llm_firewall'];
  // Extra facts are part of the review identity. Keep the old 11 fields for
  // entries with no observations, so matching plans still round-trip.
  function checkFacts(id,module,outcome,facts) {
    if (facts===undefined) {
      need(!outcome || (outcome==='unverified' && appModules.includes(module)));
      return;
    }
    need(list(facts,3) && facts.length===3);
    const [distributed,addresses,refs]=facts;
    need(typeof distributed==='boolean' && list(refs,128));
    need(!outcome || (appModules.includes(module) && !distributed));
    if (!distributed) need(addresses===null && !refs.length);
    else need(module==='threat_correlator' && (addresses===null || (number(addresses) && addresses>=3)));
    const ids=new Set();
    for (const ref of refs) {
      need(list(ref,2) && ref.length===2 && typeof ref[0]==='string' && uuid.test(ref[0]) &&
        ref[0]!==id && !ids.has(ref[0]) && typeof ref[1]==='boolean');
      ids.add(ref[0]);
    }
  }
  function sourceFacts(a) {
    for(const field of ['observation_only','distributed_advisory']) need(a[field]===undefined || typeof a[field]==='boolean');
    if (!a.observation_only) {
      need(!a.distributed_advisory && a.reported_addresses===undefined && a.related===undefined);
      return;
    }
    const related=a.related===undefined ? [] : a.related;
    need(list(related,128));
    if (a.reported_addresses!==undefined) need(number(a.reported_addresses));
    return [!!a.distributed_advisory,a.reported_addresses??null,related.map(r=>{
      need(object(r) && (r.row===undefined || (number(r.row) && r.row>0)));
      return [r.alert_id,r.row!==undefined];
    })];
  }
  function advisoryRows(raw,alerts,index) {
    const signals=[],back=new Map();
    for(const a of raw) {
      const item=alerts[a.row-1];
      if (a.distributed_advisory || a.outcome) {
        const related=[];
        for(const r of a.related||[]) {
          const row=index.get(JSON.stringify([a.engine,r.alert_id]));
          need(row===r.row,'A local alert reference does not match the engine and row.');
          if (!row) {related.push({id:r.alert_id});continue;}
          const prior=back.get(row)||[];
          prior.push(a.row);
          back.set(row,prior);
          related.push({id:r.alert_id,member:alerts[row-1].member});
        }
        need(related.filter(r=>!r.member).length<=item.member[7]);
        signals.push({member:item.member,related,distributed:!!a.distributed_advisory});
      }
    }
    for (const a of raw) {
      const declared=a.referenced_by===undefined?[]:a.referenced_by, expected=back.get(a.row)||[];
      need(list(declared,4096) && declared.length===expected.length &&
        declared.every((n,i)=>n===expected[i]), 'The referenced alert does not point back to its advisory.');
    }
    return signals;
  }
  function checkMember([engine,id,time,module,priority,current,role,unresolved,outcome,review,decision,facts]) {
    need(label(engine) && typeof id === 'string' && uuid.test(id) && instant(time).utc===time);
    need(typeof module==='string' && (Object.hasOwn(catalog,module) || module==='other' || module==='threat_correlator'),
      'An alert row has an invalid module name.');
    need(severity.includes(priority) && status.includes(current) && ['trigger','flagged','parent'].includes(role));
    need(number(unresolved) && ['','unverified','reported_allowed','reported_conflict'].includes(outcome));
    need(['','page_not_supplied','journal_disabled','journal_unavailable','availability_unknown','no_matching_record'].includes(review));
    checkFacts(id,module,outcome,facts);
    if (decision!==null) {
      need(!review && list(decision,5) && decision.length===5);
      const [state,total,result,actor,at]=decision;
      need(['matched','status_mismatch','invalid_record','conflicting_records'].includes(state) && number(total) && total>0);
      if (state==='matched' || state==='status_mismatch') {
        need(status.includes(result) && result!=='UNKNOWN' && ['operator','shared_key'].includes(actor) &&
          instant(at).utc===at && at>=time && (state==='matched')===(result===current));
      } else need(!result && !actor && !at);
    }
  }

  // A single alert can belong to multiple groups. Bind the local judgment
  // once to its own reported facts, direct event references and roles.
  const judgments=['valid','false_alarm','insufficient'];
  function individual(scope,member,groups) {
    const facts=member.slice();
    facts.splice(6,1); // Roles belong to individual memberships only.
    const ordered=groups.slice().sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
    const key=JSON.stringify([scope,facts,ordered]);
    return {scope,key,member,groups:ordered,cross:ordered.some(([, ,count])=>count>1)};
  }
  function setJudgment(state,item,reviewer,result) {
    need(state.scope===item.scope,'This alert belongs to another scope.');
    if (result==='') {state.judgments.delete(item.key);return;}
    need(judgments.includes(result) && label(reviewer),'Select a judgment and enter a short reviewer alias.');
    need(state.judgments.has(item.key) || state.judgments.size<4096,'This plan already contains 4,096 alert judgments.');
    state.judgments.set(item.key,{key:item.key,reviewer,result});
  }
  function timeline(data,scope) {
    need(list(data.sources,32) && data.sources.length && list(data.alerts,4096) && list(data.groups,16384),
      'Choose a 1-SEC timeline JSON with sources, alerts and event groups.');
    const sources = new Map(), pages = [], alerts = [], found = new Map(), cases = [], assigned = new Set(), refs = new Map();
    let omitted=0,unresolved=0,expectedLinks=0,seenLinks=0;
    for (const src of data.sources) {
      need(object(src) && src.scope === scope && label(src.engine) && !sources.has(engineKey(src.engine)),
        'Use a single matching scope and distinct engine labels.');
      need(number(src.rows) && number(src.not_shown));
      // Keep the declared counts separate from the remaining-row check below.
      pages.push({engine:src.engine,rows:src.rows,omitted:src.not_shown});
      sources.set(engineKey(src.engine),{name:src.engine,rows:src.rows});
      omitted+=src.not_shown;
      need(number(omitted));
    }
    let previous;
    for (const a of data.alerts) {
      need(object(a) && a.scope===scope && a.row===alerts.length+1 && label(a.engine));
      const source=sources.get(engineKey(a.engine)), identity=JSON.stringify([a.engine,a.id]);
      need(source && source.name===a.engine && !found.has(identity));
      source.rows--;
      found.set(identity,a.row);
      const stamp=instant(a.at);
      need(previous===undefined || stamp.ns>=previous,'Timeline rows are out of order.');
      previous=stamp.ns;
      const links=a.groups===undefined ? [] : a.groups;
      need(list(links,66) && new Set(links).size===links.length);
      const d=a.review_decision;
      if (d!==undefined) need(object(d));
      const decision = d ? [d.state,d.records,d.verdict??'',d.reviewer_kind??'',d.at ? instant(d.at).utc : ''] : null;
      const member=[a.engine,a.id,stamp.utc,a.module,a.severity,a.status,'trigger',a.unresolved ?? 0,a.outcome ?? '',a.review_gap ?? '',decision];
      const facts=sourceFacts(a);
      if (facts) member.push(facts);
      checkMember(member);
      unresolved+=member[7];
      expectedLinks+=links.length;
      need(number(unresolved) && expectedLinks<=16384);
      alerts.push({member,ns:stamp.ns,links:new Set(links),groups:[]});
    }
    need([...sources.values()].every(s=>s.rows===0) && unresolved===data.unresolved_references,'Alert totals disagree with their sources.');
    for (const g of data.groups) {
      need(object(g) && g.scope===scope && event(g.event_id) && g.number===assigned.size+1 &&
        list(g.members,4096) && g.members.length>=2);
      assigned.add(g.number);
      const engines=new Set(), members=[];
      let first, last=0, hasOriginal=false;
      for (const m of g.members) {
        need(object(m) && number(m.row) && m.row>last && m.row<=alerts.length);
        last=m.row;
        const a=alerts[m.row-1];
        need(a.links.has(g.number) && a.member[0]===m.engine);
        if (first===undefined) first=a.ns;
        need(a.ns-first<=900000000000n,'Event references exceed the 15-minute group window.');
        const member=a.member.slice();
        member[6]=m.role;
        a.groups.push([g.event_id,m.role,g.engine_count]);
        checkMember(member);
        if (m.role!=='flagged') hasOriginal=true;
        engines.add(m.engine);
        members.push(member);
        seenLinks++;
      }
      need(hasOriginal && engines.size===g.engine_count && seenLinks<=16384);
      const earlier=refs.get(g.event_id);
      need(earlier===undefined || first-earlier>900000000000n,'Duplicate or overlapping event groups.');
      refs.set(g.event_id,first);
      if (engines.size>1) {
        const sorted=members.slice().sort((a,b)=>a[0]===b[0] ? (a[1]<b[1]?-1:1) : (a[0]<b[0]?-1:1));
        const key=JSON.stringify([scope,g.event_id,sorted]);
        cases.push({key,scope,ref:g.event_id,engines:[...engines],members,at:members[0][2]});
      }
    }
    need(cases.length===data.cross_engine_groups && seenLinks===expectedLinks,'Event group totals disagree with their alerts.');
    const signals=advisoryRows(data.alerts,alerts,found);
    const individualAlerts=alerts.map(a=>individual(scope,a.member,a.groups));
    return {scope,pages,cases,signals,individualAlerts,omitted,unresolved,sources:sources.size,alerts:alerts.length};
  }

  // A missing page has no counts. Zero rows is meaningful only on a supplied page.
  function pageCoverage(plan,report) {
    need(!report || plan.scope===report.scope,'Use a timeline for the current scope.');
    const pages=new Map((report?.pages||[]).map(p=>[p.engine,p]));
    const rows=[];
    let matched=0;
    for (const {engine,owner} of plan.roster.values()) {
      const page=pages.get(engine);
      rows.push({engine,owner,expected:true,page});
      if (page) {matched++;pages.delete(engine);}
    }
    for (const page of pages.values()) {
      const alias=plan.roster.get(engineKey(page.engine));
      rows.push({engine:page.engine,expected:false,page,similar:alias?.engine});
    }
    return {rows,expected:plan.roster.size,matched:report?matched:null,
      extra:report?pages.size:null,supplied:report?report.pages.length:null};
  }
  return {catalog,ids,stages,reasonKeys,parse,instant,need,label,object,list,number,fileLimit,
    workspace,addEngine,setReview,setPriorities,judgments,setJudgment,exportPlan,importPlan,coverage,roster,timeline,pageCoverage};
})();
if (typeof module !== 'undefined') module.exports = FleetDesk;
