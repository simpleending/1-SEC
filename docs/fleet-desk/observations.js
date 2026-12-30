/* Compare two separate inputs without upgrading either source's assertions. */
const FleetObservations = ((desk) => {
  'use strict';
  const {need,label,list,object,number,instant} = desk;
  const token = s => typeof s==='string' && /^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,199}$/.test(s) &&
    !/^(?:none|unknown|anonymous|null|undefined|0+)$/i.test(s);
  const idKey = (engine,id) => JSON.stringify([engine,id]);
  const conditions = ['stopped','continued','partial','unknown'];
  const classes = ['Reported stop','Continued','Partial','Conflicting','Inconclusive','Missing observation','Not comparable'];
  // Labels from the dashboard export. Generic commands, notifications and
  // future labels have no defined effect for this comparison.
  const comparable=new Set(['block_ip','drop_connection','quarantine_file','disable_user','kill_process']);
  function decision(row) {
    if (row.dryRun === true || row.status==='dry_run') return 'Dry run';
    if (row.rolledBack === true || (typeof row.rollbackAt==='string' && row.rollbackAt.trim()!=='')) return 'Rolled back';
    if (row.approvalStatus==='rejected') return 'Rejected';
    if (row.approvalStatus==='pending') return 'Pending';
    if (row.status==='failed') return 'Failed';
    if (row.status!=='success' || row.dryRun !== false ||
        (row.rolledBack!==undefined && row.rolledBack!==false) ||
        (row.rollbackAt!==undefined && row.rollbackAt!=='') ||
        (row.approvalRequired!==undefined && typeof row.approvalRequired!=='boolean') ||
        (row.approvalStatus!==undefined && row.approvalStatus!=='approved') ||
        (row.approvalRequired===true && row.approvalStatus!=='approved')) return 'Unconfirmed';
    if (typeof row.action!=='string' || !/^[a-z][a-z0-9_]*$/.test(row.action)) return 'Unconfirmed';
    if (['log_only','webhook','notify','alert','notification','send_notification'].includes(row.action)) return 'Notice only';
    if (!comparable.has(row.action)) return 'Effect unspecified';
    return 'Reported execution';
  }
  function responses(value,scope) {
    need(object(value.meta) && value.meta.generator==='1SEC Dashboard' &&
      list(value.records,8192) && value.records.length===value.meta.recordCount &&
      object(value.stats) && value.stats.total===value.records.length,
      'Choose a Response activity JSON export with matching counts.');
    need(value.scope===undefined || value.scope===scope,'The response file belongs to a different scope.');
    const seen = new Map();
    const rows = value.records.map(r => {
      need(object(r) && typeof r.action==='string' && typeof r.status==='string');
      need(r.scope===undefined || r.scope===scope,'A response belongs to a different scope.');
      const engine=token(r.instanceId) ? r.instanceId : null;
      const id=token(r.id) ? r.id : null;
      const action=token(r.action) ? r.action : null;
      const alert=token(r.alertId) ? r.alertId : null;
      const at=instant(r.timestamp);
      const key=engine && id ? idKey(engine,id) : null;
      if (key) seen.set(key,(seen.get(key) || 0)+1);
      // Avoid retaining targets, hostnames, principals or display text.
      return {engine,id,action,alert,at,key,decision:decision(r)};
    });
    for (const row of rows) row.repeated=!!row.key && seen.get(row.key)>1;
    return {scope,rows};
  }
  function observations(data,scope) {
    need(data.format==='1sec-observations-v1' && data.scope===scope && label(data.observer) &&
      list(data.observations,8192), 'Choose an observer file with the same scope.');
    need(number(data.max_delay_seconds) && data.max_delay_seconds>=1 && data.max_delay_seconds<=86400,
      'Set an observation interval of 1 to 86400 seconds.');
    const ids=new Set(), records=new Map();
    for (const row of data.observations) {
      need(object(row) && token(row.engine) && token(row.response_id) && token(row.alert_id) &&
        token(row.action) && label(row.reference) && !ids.has(row.reference),
        'Each observation needs a unique reference and exact response identifiers.');
      need(data.observer.toLowerCase()!==row.engine.toLowerCase(),'The engine cannot be its own observer.');
      need(conditions.includes(row.observed) && ['passed','failed','unknown'].includes(row.control),
        'Use a documented observation and control result.');
      const key=idKey(row.engine,row.response_id);
      ids.add(row.reference);
      const items=records.get(key) || [];
      items.push({action:row.action,alert:row.alert_id,reference:row.reference,reported:instant(row.reported_at),
        at:instant(row.observed_at),effect:row.observed,control:row.control});
      records.set(key,items);
    }
    return {scope,observer:data.observer,interval:BigInt(data.max_delay_seconds)*1000000000n,records,total:ids.size};
  }
  function assess(row,items,interval) {
    if (row.repeated) return ['Not comparable','Duplicate response ID on this engine'];
    if (!row.key || !row.alert || !row.action) return ['Not comparable','Missing or unusable identifiers'];
    if (!items.length) return row.decision==='Reported execution' ?
      ['Missing observation','No matching receiver record'] : ['Not comparable',row.decision];
    if (items.some(r => r.action!==row.action || r.alert!==row.alert || r.reported.ns!==row.at.ns))
      return ['Conflicting','Action, alert ID or report time disagrees'];
    if (items.some(r => r.at.ns<row.at.ns || r.at.ns-row.at.ns>interval))
      return ['Inconclusive','Observation falls outside the declared window'];
    if (new Set(items.map(r=>r.effect)).size!==1)
      return ['Conflicting','Observer results disagree'];
    if (row.decision!=='Reported execution') return ['Not comparable',row.decision];
    if (items.some(r=>r.control!=='passed')) return ['Inconclusive','The control result is missing or failed'];
    switch (items[0].effect) {
      case 'stopped': return ['Reported stop','The observer reports a stop and a passing control'];
      case 'partial': return ['Partial','The observer reports a partial effect'];
      case 'continued': return ['Continued','The observer reports continued activity'];
      default: return ['Inconclusive','Observer result unknown'];
    }
  }

  function compare(reports,witness) {
    if (reports && witness) need(reports.scope===witness.scope,'The sources have different scopes.');
    const counts=Object.fromEntries(classes.map(k=>[k,0]));
    const seen=new Set();
    const rows=(reports?.rows || []).map(row=>{
      const items=witness?.records.get(row.key) || [];
      const [state,reason]=assess(row,items,witness?.interval);
      counts[state]++;
      if (!row.repeated && row.key) seen.add(row.key);
      return {...row,state,reason,items:row.repeated ? [] : items};
    });
    const unmatched=[];
    if (witness) for (const [key,items] of witness.records) {
      if (!seen.has(key)) for (const item of items) unmatched.push(item.reference);
    }
    return {rows,counts,unmatched};
  }
  // Responses are optional context, separate from the saved timeline review.
  // Match only the original engine and alert ID. A repeated ID or a response
  // dated before that alert is never linked to a review.
  function byAlert(reports,witness,scope) {
    need((!reports || reports.scope===scope) && (!witness || witness.scope===scope),
      'Use a single scope for incidents and responses.');
    const result=compare(reports,witness);
    const byId=new Map();
    for (const row of result.rows) {
      if (!row.engine || !row.id || !row.alert || row.repeated) continue;
      const key=idKey(row.engine,row.alert);
      const rows=byId.get(key) || [];
      rows.push(row);
      byId.set(key,rows);
    }
    function linked(engine,alert,at) {
      const rows=byId.get(idKey(engine,alert));
      if (!rows) return [];
      const start=instant(at).ns;
      return rows.filter(r=>r.at.ns>=start);
    }
    return {...result,linked};
  }
  return {responses,observations,compare,byAlert,classes};
})(typeof module === 'undefined' ? FleetDesk : require('./fleet.js'));
if (typeof module !== 'undefined') module.exports = FleetObservations;
