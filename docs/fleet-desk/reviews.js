// Compare individual judgments in memory. The second plan is never merged.
const ReviewPair = ((D,A,V) => {
  'use strict';
  const names={difference:'Disagreement',other:'Other plan only',self:'Same alias, different judgments',
    duplicate:'Duplicate judgment',consensus:'Consensus',local:'This plan only',empty:'Unreviewed',
    edited:'Changed here',changed:'Changed facts',missing:'Unmatched'};
  const identity=([engine,id])=>engine+'/'+id;
  const sameAlias=(a,b)=>a.toLowerCase()===b.toLowerCase();
  const validAlias=(alias,peer)=>D.label(alias) && !sameAlias(alias,peer.reviewer);
  const aliasHelp='Enter your own short reviewer alias, different from the other reviewer.';
  const describe=record=>record?A.labels[record.result]+' by '+record.reviewer:'Unreviewed';
  function kind(local,other) {
    if (!local) return other?'other':'empty';
    if (!other) return 'local';
    const same=local.result===other.result;
    if (sameAlias(local.reviewer,other.reviewer)) return same?'duplicate':'self';
    return same?'consensus':'difference';
  }
  function differences(saved,current) {
    // Individual plan keys exclude the synthetic role. Membership roles
    // and engine counts live in the ordered direct references instead.
    const labels=['engine','alert ID','time','module','severity','status','unresolved count',
      'outcome','journal gap','journal decision','observation details'];
    const differs=(a,b)=>JSON.stringify(a)!==JSON.stringify(b);
    const fields=labels.filter((_,i)=>differs(saved[1][i],current[1][i]));
    if (differs(saved[2],current[2])) fields.push('event references, roles or engine counts');
    return fields;
  }
  function start(plan,timeline,value) {
    D.need(timeline,'Open a timeline before comparing reviews.');
    D.need(timeline.scope===plan.scope,'The timeline belongs to a different scope.');
    D.need(value.scope===plan.scope,'The second plan must have exactly the same review scope.');
    const second=D.importPlan(value);
    const items=timeline.individualAlerts;
    const exact=new Map(), ids=new Map(), extra=[], edits=new Map();
    for (const item of items) {
      D.need(item.scope===plan.scope,'The timeline belongs to a different scope.');
      exact.set(item.key,item);
      ids.set(identity(item.member),item);
    }
    // Keep only reviewer and result for a match. For a nonmatch retain
    // the display fields and reason, never the serialized incoming facts.
    const other=new Map();
    for (const source of ['local','other']) {
      const judgments=source==='other'?second.judgments:plan.judgments;
      for (const {key,reviewer,result} of judgments.values()) {
        const match=exact.get(key);
        if (match) {
          if (source==='other') other.set(match,{reviewer,result});
          continue;
        }
        const saved=JSON.parse(key), current=ids.get(identity(saved[1]));
        const [engine,id,stamp,module]=saved[1];
        extra.push({kind:current?'changed':'missing',engine,id,stamp,module,
          [source]:{reviewer,result},fields:current?differences(saved,JSON.parse(current.key)):[]});
      }
    }
    function read(item) {
      const [engine,id,stamp,module]=item.member;
      const local=plan.judgments.get(item.key), peer=other.get(item);
      const edit=edits.get(item);
      if (edit && edit.after!==local) edits.delete(item);
      return {item,engine,id,stamp,module,local,other:peer,before:edits.get(item)?.before,
        kind:edits.has(item)?'edited':kind(local,peer)};
    }
    function project() {
      const groups=Object.fromEntries(Object.keys(names).map(k=>[k,[]]));
      for (const item of items) {
        const row=read(item);
        groups[row.kind].push(row);
      }
      for (const row of extra) groups[row.kind].push(row);
      return {groups,rows:Object.values(groups).flat(),total:items.length,matched:other.size};
    }
    function update(row,reviewer,result,undo=false) {
      const {item,local}=row;
      D.need(item && exact.get(item.key)===item && plan.judgments.get(item.key)===local &&
        read(item).kind===row.kind,'This review changed. Check the comparison again.');
      if (undo) {
        D.need(row.kind==='edited','There is no comparison edit to undo.');
        const previous=edits.get(item).before;
        reviewer=previous?.reviewer||'';
        result=previous?.result||'';
      } else {
        D.need(row.kind==='difference'||row.kind==='other','Choose an exact alert with another review.');
        D.need(validAlias(reviewer,other.get(item)),aliasHelp);
        D.need(D.judgments.includes(result) && result!==local?.result,'Choose a different local judgment.');
      }
      // Validate both capacity and download size before changing the plan.
      const next={...plan,judgments:new Map(plan.judgments)};
      D.setJudgment(next,item,reviewer,result);
      D.exportPlan(next);
      plan.judgments=next.judgments;
      if (undo) edits.delete(item);
      else edits.set(item,{before:local,after:plan.judgments.get(item.key)});
    }
    return {project,update};
  }
  function sample(data,seed) {
    const {plan,timeline}=data, second=D.workspace(plan.scope);
    const rows=timeline.individualAlerts;
    if (seed && !plan.judgments.size) {
      D.setJudgment(plan,rows[0],'reed','false_alarm');
      D.setJudgment(plan,rows[1],'reed','valid');
      D.setJudgment(plan,rows[2],'reed','insufficient');
    }
    D.setJudgment(second,rows[0],'mica','valid');
    D.setJudgment(second,rows[1],'mica','valid');
    D.setJudgment(second,rows[2],'reed','insufficient');
    D.setJudgment(second,rows[3],'mica','insufficient');
    return D.parse(D.exportPlan(second));
  }

  const page=20;
  function clear(data) {
    const {by,asText}=V;
    if (data) data.pair=null;
    by('compare-reviews').open=by('comparison-method').open=false;
    by('comparison').hidden=by('compare-clear').hidden=true;
    by('compare-open').hidden=!data?.timeline || !!data.example;
    by('compare-example').hidden=!data?.example;
    by('compare-query').value='';
    for (const id of ['compare-kind','compare-rows','compare-totals','compare-count','compare-extra','compare-coverage']) by(id).replaceChildren();
    asText('compare-label','Compare reviews');
    asText('compare-guide',data?.timeline?
      'Local edits stay. Removing the comparison or replacing the timeline ends undo.':
      'Open a timeline, then choose a second plan for this scope.');
  }
  function bind({current,prompt,guarded,message,changed,inspect,release}) {
    const {by}=V;
    function decide(data,pair,row,alias,result,undo) {
      const who=row.engine+' alert '+row.id;
      const next=undo?'Restore '+describe(row.before)+'.':'Record '+A.labels[result]+' by '+alias+'.';
      prompt(undo?'Undo this local change?':'Change this local judgment?',
        who+'. Current judgment is '+describe(row.local)+'. '+next+' Only this tab changes.',
        undo?'Undo change':'Save local judgment',()=>{
          D.need(data===current() && data.pair===pair,'Reopen the comparison before editing.');
          pair.update(row,alias,result,undo);
          changed();
          message((undo?'Previous local state restored.':'Local judgment updated.')+
            (data.example?' Example only.':' Save the plan to keep your changes.'));
          render(data,row.item);
        });
    }
    by('compare-example').onclick=()=>guarded(()=>{
      const data=current();
      if (!data?.example || data.pair) return;
      const load=seed=>{
        if (data!==current() || data.pair) return;
        attach(data,sample(data,seed));
        if (seed) changed();
        message('Comparing fictional judgments in this example only.');
      };
      if (data.plan.judgments.size) load(false);
      else prompt('Try a review comparison?',
        'Add three fictional judgments to this example and compare them with a second fictional plan. Closing the example discards both.',
        'Compare examples',()=>load(true));
    });
    by('compare-clear').onclick=()=>{
      const data=current();
      clear(data);
      release?.();
      by('compare-reviews').open=true;
      by(data.example?'compare-example':'compare-open').focus();
      message('Comparison removed. Your local judgments are unchanged.');
    };
    function filter() {
      const data=current();
      if (!data?.pair) return;
      data.compareLimit=page;
      render(data);
    }
    by('compare-kind').onchange=by('compare-query').oninput=filter;
    by('compare-reset').onclick=()=>{
      by('compare-query').value=by('compare-kind').value='';
      filter();by('compare-kind').focus();
    };
    by('compare-more').onclick=()=>{
      const data=current(), previous=data.compareLimit;
      data.compareLimit+=page;
      render(data,previous);
    };
    function attach(data,value) {
      const pair=start(data.plan,data.timeline,value);
      clear(data);
      data.pair=pair;
      data.compareLimit=page;
      V.by('compare-open').hidden=V.by('compare-example').hidden=true;
      V.by('comparison').hidden=V.by('compare-clear').hidden=false;
      V.by('compare-reviews').open=true;
      render(data);
      V.by('compare-label').focus();
    }
    function card(row,data) {
      const {el,when,disclosure,command}=V;
      const {item,kind,local,other,id,engine,module,stamp}=row;
      const title=el('span');
      title.append(el('b',engine),el('small',A.moduleName(module)),el('small','Alert ending '+id.slice(-8)));
      const state=el('span',names[kind],['difference','changed','self'].includes(kind)?'attention':undefined);
      state.append(when(stamp));
      function column(label,record) {
        const cell=el('span');
        cell.append(el('small',label),el('strong',record?A.labels[record.result]:item?'Unreviewed':'Outside comparison'));
        if (record) cell.append(el('small',record.reviewer));
        return cell;
      }
      const pair=data.pair;
      return disclosure([title,state,column('This plan',local),column('Other plan',other)],box=>{
        box.append(el('code','Alert '+id));
        if (!item) {
          box.append(el('p',kind==='changed'?'The timeline has this engine and ID with different '+row.fields.join(', ')+'.':
            'No alert with this exact engine and ID appears in the timeline.'));
          box.append(el('p','Reopen the original timeline to assess this saved judgment. It cannot be applied here.'));
          return;
        }
        box.append(el('p',item.member[4]+' severity · '+item.member[5].replaceAll('_',' ')+' · '+item.groups.length+
          (item.groups.length===1?' event group':' event groups')));
        if (inspect) {
          const jump=command('Inspect original alert',()=>inspect(item,jump));
          jump.setAttribute('aria-label','Inspect original alert for '+engine+' · '+id);
          box.append(jump);
        }
        if (kind==='self'||kind==='duplicate') {
          box.append(el('p','Both plans use the same reviewer alias, ignoring case. This is not a second opinion.'));
        } else if (kind==='edited') {
          box.append(el('p','Previously '+describe(row.before)+'. This local edit is excluded from consensus here.'));
          box.append(command('Undo local change',()=>decide(data,pair,row,'','',true)));
        } else if (kind==='difference'||kind==='other') {
          box.append(el('p','Keep the current judgment or record your decision below.'));
          const form=el('form',undefined,'edit');
          form.setAttribute('aria-label','Review '+engine+' alert '+id);
          const who=el('label','Your reviewer alias'), alias=el('input');
          alias.required=true;alias.maxLength=48;alias.autocomplete='off';
          alias.oninput=()=>alias.setCustomValidity('');
          who.append(alias);
          const what=el('label','New local judgment'), menu=el('select');
          menu.required=true;
          menu.append(V.option('','Choose a judgment'));
          for (const key of D.judgments) if (key!==local?.result) menu.append(V.option(key,A.labels[key]));
          what.append(menu);
          form.append(who,what,el('button','Review change','strong'));
          form.onsubmit=e=>{
            e.preventDefault();
            const reviewer=alias.value.trim();
            if (!validAlias(reviewer,other)) {
              alias.setCustomValidity(aliasHelp);
              alias.reportValidity();
              return;
            }
            decide(data,pair,row,reviewer,menu.value,false);
          };
          box.append(form);
        }
      });
    }
    function render(data,focus,reveal=false) {
      if (!data?.pair) return;
      const {by,asText,numbers,option,el}=V;
      const {groups,rows,total,matched}=data.pair.project();
      const select=by('compare-kind'), result=select.value, term=by('compare-query').value.trim().toLowerCase();
      const matches=rows.filter(row=>(!result||row.kind===result) && (!term||
        [row.engine,row.id,row.local?.reviewer,row.other?.reviewer].some(s=>s?.toLowerCase().includes(term))));
      const take=Math.min(data.compareLimit,matches.length);
      const count=k=>groups[k].length;
      asText('compare-label','Compare reviews · '+count('difference')+(count('difference')===1?' disagreement':' disagreements'));
      numbers('compare-totals',[['Disagreements',count('difference')],['Consensus',count('consensus')],
        ['Other plan only',count('other')],['Changed here',count('edited')]]);
      // Each row belongs to one bucket. Keep the remainder visible even with a filter.
      const rest=['local','empty','duplicate','self','changed','missing'].filter(count)
        .map(key=>names[key]+'\u00a0'+count(key));
      by('compare-extra').hidden=!rest.length;
      asText('compare-extra',rest.length?'Other results · '+rest.join(' · '):'');
      asText('compare-coverage','The other plan has '+matched+(matched===1?' exact judgment':' exact judgments')+' across '+total+(total===1?' timeline alert. ':' timeline alerts. ')+
        'Separate saved judgments from either plan include '+count('changed')+' with changed facts and '+count('missing')+' unmatched.');
      // Keep the native select and its focus stable while searching.
      if (!select.options.length) {
        select.append(option('','All results'));
        for (const key of Object.keys(names)) select.append(option(key,names[key]));
      }
      for (const opt of select.options) {
        const key=opt.value;
        opt.textContent=(key?names[key]:'All results')+' ('+(key?count(key):rows.length)+')';
      }
      const visible=take<matches.length?'Showing '+take+' of '+matches.length:
        matches.length+(matches.length===1?' match':' matches');
      asText('compare-count',visible+' · '+rows.length+(rows.length===1?' total result':' total results'));
      const list=by('compare-rows');
      list.replaceChildren();
      let target;
      for (const row of matches.slice(0,take)) {
        const detail=card(row,data);
        list.append(detail);
        if (focus!==undefined && (focus===row.item || focus===list.childElementCount-1)) {
          if (reveal) detail.open=true;
          target=detail.querySelector('summary');
        }
      }
      if (!take) list.append(el('p',rows.length?'No results match these filters.':'Neither plan has saved judgments and the timeline is empty.'));
      by('compare-more').hidden=take===matches.length;
      if (focus!==undefined) (target||by('compare-count')).focus();
    }
    return {attach,render,clear};
  }
  return {start,bind};
})(typeof module==='undefined'?FleetDesk:require('./fleet.js'),
  typeof module==='undefined'?AlertReview:require('./alerts.js'),typeof module==='undefined'?DeskViews:null);
if (typeof module!=='undefined') module.exports=ReviewPair;
