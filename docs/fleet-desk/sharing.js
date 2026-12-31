// Accept only the fixed labels from an existing CLI sharing preview.
// The desk keeps no source text in the workspace or its saved plan.
const SharingPreview = ((D,V) => {
  'use strict';
  const loopback=['llama.cpp','Ollama','LM Studio','MLX LM'].map(v=>'Loopback / '+v);
  const router='External / OpenRouter',legacy='External / Google Gemini (legacy)';
  const external=['Google Gemini','OpenAI','Anthropic','DeepSeek'].map(v=>'External / '+v);
  const header='Config validation passed. AI advisory settings';
  const footer=['This preview cannot confirm operator approval or provider access.',
    'Runtime activity, delivery and retention are unverified.',
    'Fleet and on-demand exposure explanations are outside this preview.'];
  const exceptions={
    disabled:'AI analysis module disabled in this config.',
    unclear:'Unclear or conflicting declarations. Review AI advisory settings.',
    none:'No recognized advisory route in these settings.'
  };
  const labels={disabled:'Module disabled',unclear:'Unclear declarations',none:'No recognized route',
    mixed:'Loopback and external',local:'Loopback first hop',external:'External route',missing:'No review file'};
  const noRoute='No route declared';
  const byText=new Map();
  function register(lines,routes=[],state='') {
    const outside=routes.some(([,route])=>route.startsWith('External / '));
    const local=routes.some(([,route])=>loopback.includes(route));
    const forwarded=routes.some(([,route])=>route===router);
    const gemini=routes.some(([,route])=>route===legacy);
    if (!state) {
      if (gemini) lines.push('Legacy Gemini may share selected metadata. Review its separate terms.');
      else {
        lines.push('Event fields if sent are type, category and severity.');
        if (routes.length===2 && outside) lines.push('External requests also identify the purpose.');
      }
      if (local) lines.push('Loopback only describes the first hop. A runtime may forward data.');
      if (outside) lines.push('External services may see the connection address.');
      if (forwarded) lines.push('OpenRouter may forward requests to another provider.');
    }
    const text=[header,...lines,...footer].join('\n');
    byText.set(text,{kind:state || (outside?(local?'mixed':'external'):'local'),routes,outside,local,forwarded,gemini});
  }
  for (const [id,description] of Object.entries(exceptions)) register([description],[],id);
  for (const route of [...loopback,router,legacy])
    register(['Single advisory route  '+route],[['Single advisory route',route]]);
  const choices=[noRoute,...loopback,...external,router];
  for (const triage of choices) for (const deep of choices) {
    if (triage===noRoute && deep===noRoute) continue;
    const routes=[['Triage',triage],['Deep analysis',deep]];
    const lines=[];
    for (const [name,route] of routes) {
      lines.push(name.padEnd(17,' ')+route);
      if (route!==noRoute) lines.push(' '.repeat(17)+(name==='Triage'?'One registered signal per request.':
        'Distinct high-severity signals from the last 15 minutes.'));
    }
    register(lines,routes);
  }
  function read(text) {
    const record=typeof text==='string' && text.length<=4096 &&
      byText.get(text.replaceAll('\r\n','\n').replace(/\n$/,''));
    D.need(record,'Choose only the complete 0.7.2 AI sharing preview. Extra text, configuration and unrecognized labels are rejected.');
    return {...record,routes:record.routes.map(r=>r.slice())};
  }
  function compare(review,reference) {
    if (!review) return {kind:'missing',details:[]};
    if (!reference) return {kind:'single',details:[]};
    if ([review,reference].some(p=>p.kind==='unclear')) return {kind:'uncertain',details:[]};
    const details=[];
    if (!review.routes.length || !reference.routes.length || review.routes.length!==reference.routes.length) {
      if (review.kind!==reference.kind || review.routes.length!==reference.routes.length) {
        const caption=p=>p.routes.length===2?'Purpose-specific routes':p.routes.length?'Single advisory route':labels[p.kind];
        details.push(caption(reference)+' → '+caption(review));
      }
    } else {
      for (const [i,[name,route]] of review.routes.entries()) {
        const previous=reference.routes[i][1];
        if (previous!==route) details.push(name+' · '+previous+' → '+route);
      }
    }
    return {kind:details.length?'different':'same',details};
  }
  function project(data,selected='',filter='') {
    const rows=[];
    let covered=0,outside=0,mixed=0,different=0,total=0;
    for (const entry of data.plan.roster.values()) {
      const {engine}=entry;
      if (selected && engine!==selected) continue;
      const {review,reference}=data.sharing.get(engine)||{};
      const delta=compare(review,reference);
      const kind=review?.kind||'missing';
      total++;
      if (review) covered++;
      if (review?.outside) outside++;
      if (kind==='mixed') mixed++;
      if (delta.kind==='different') different++;
      const match=!filter || (filter==='external'?review?.outside:
        filter==='different'?delta.kind===filter:filter===kind);
      if (match) rows.push({entry,review,reference,kind,delta});
    }
    return {rows,total,covered,outside,mixed,different};
  }
  function example() {
    const values=[...byText.values()];
    const pick=(triage,deep)=>values.find(v=>v.routes.length===2 && v.routes[0][1]===triage && v.routes[1][1]===deep);
    return new Map([
      ['studio',{review:pick(loopback[1],router),reference:pick(loopback[1],loopback[1])}],
      ['gallery',{review:pick(loopback[0],noRoute)}],
      ['annex',{review:values.find(v=>v.kind==='unclear')}],
    ]);
  }
  function bind({current,active,prompt,message,fail}) {
    const {by,el,asText,command,numbers,disclosure}=V;
    const picker=by('sharing-file');
    let choice,selection,ticket=0;
    function cancel() {
      ticket++;
      choice=null;
      picker.value='';
    }
    function leave() {
      cancel();
      selection=undefined;
    }
    function clear() {
      leave();
      by('sharing').open=false;
      by('sharing-help').open=false;
      by('sharing-kind').value='';
      for (const key of ['sharing-summary','sharing-rows','sharing-count','sharing-heading']) by(key).replaceChildren();
    }
    function valid(data,entry,previous,serial) {
      const selected=by('module-engine').value;
      return current()===data && active() && !data.example && serial===ticket &&
        data.plan.roster.get(entry.engine.toLowerCase())===entry &&
        (!selected || selected===entry.engine) && data.sharing.get(entry.engine)===previous;
    }
    function choose(data,entry,slot) {
      const previous=data.sharing.get(entry.engine);
      const serial=++ticket;
      if (!valid(data,entry,previous,serial)) return;
      choice={data,entry,slot,previous,serial};
      picker.value='';
      picker.click();
    }
    const expired='The selection changed. Choose the preview again for the intended engine.';
    picker.onchange=async()=>{
      const file=picker.files[0],selection=choice;
      picker.value='';choice=null;
      if (!file || !selection) return;
      const {data,entry,slot,previous,serial}=selection;
      try {
        D.need(valid(data,entry,previous,serial),expired);
        D.need(/\.txt$/i.test(file.name) && file.size>0 && file.size<=4096,
          'Choose a nonempty plain text preview (.txt) up to 4 KiB.');
        const bytes=await file.arrayBuffer();
        if (serial!==ticket || current()!==data) return;
        D.need(valid(data,entry,previous,serial),expired);
        let value;
        try { value=new TextDecoder('utf-8',{fatal:true}).decode(bytes); }
        catch { throw new Error('Use a UTF-8 text preview.'); }
        const review=read(value);
        const verb=previous?.[slot]?'Replace':'Attach';
        prompt(verb+' the '+slot+' file for '+entry.engine+'?',
          labels[review.kind]+'. Confirm the engine and scope '+data.plan.scope+'. This text supplies no identity or date. Only the route labels stay in this tab.',
          verb+' '+slot,()=>{
            D.need(valid(data,entry,previous,serial),expired);
            data.sharing.set(entry.engine,{...previous,[slot]:review});
            message('AI sharing · '+slot+' file attached to '+entry.engine+'. Plans exclude these labels.');
            render(data,entry.engine);
          });
      } catch(err) { if (serial===ticket && current()===data) fail(err); }
    };
    function remove(data,entry) {
      const previous=data.sharing.get(entry.engine);
      const serial=++ticket;
      if (!previous || !valid(data,entry,previous,serial)) return;
      prompt('Clear AI sharing for '+entry.engine+'?', 'Remove all sharing labels for this engine from the tab. The original files stay on your device.',
        'Clear labels',()=>{
          D.need(valid(data,entry,previous,serial),expired);
          data.sharing.delete(entry.engine);
          message('Sharing labels removed for '+entry.engine+'.');
          render(data,entry.engine);
        });
    }
    function routes(report,title) {
      const box=el('div');
      box.append(el('h3',title));
      if (!report) {box.append(el('p','No file attached.'));return box;}
      box.append(el('p',labels[report.kind],report.outside?'attention':''));
      for (const [purpose,value] of report.routes) {
        const p=el('p');
        p.append(el('strong',purpose),el('span',value));
        box.append(p);
      }
      if (report.kind==='unclear') box.append(el('p','Check the conflicting declarations before drawing conclusions.'));
      if (report.kind==='none') box.append(el('p','Unrecognized settings cannot establish that sharing is off.'));
      return box;
    }
    function card(data,row) {
      const {entry,review,reference,kind,delta}=row;
      const name=el('span');
      name.append(el('b',entry.engine),el('small',entry.owner||'No owner'));
      const status={missing:'Review file missing',single:'No reference',same:'Same labels',different:'Different labels',uncertain:'Unclear comparison'};
      const comparison=reference?status[delta.kind]:review?'No reference':'No files';
      const purposes=review?.routes.length===2?'Triage + deep analysis':review?.routes.length?'Single route':'';
      return disclosure([name,el('span',labels[kind],!review||review.outside||kind==='unclear'?'attention':''),
        el('span',purposes),el('span',comparison)],box=>{
        const pair=el('div',undefined,'sharing-pair');
        const slots=reference?['reference','review']:['review','reference'];
        for (const slot of slots) {
          pair.append(slot==='review'?routes(review,'Review file'):routes(reference,'Reference file'));
        }
        if (delta.details.length) {
          box.append(el('strong','Reference → review'));
          for (const line of delta.details) box.append(el('p',line,'attention'));
          box.append(el('small','File dates are unknown.'));
        }
        box.append(pair);
        const declarations=[review,reference].filter(Boolean);
        if (declarations.some(p=>p.gemini)) box.append(el('p','Legacy Gemini has a separate metadata policy.'));
        if (declarations.some(p=>p.routes.length && !p.gemini))
          box.append(el('p','If sent, advisory event fields include type, category and severity.'));
        if (declarations.some(p=>p.routes.length===2 && p.outside))
          box.append(el('p','Purpose-specific external requests identify triage or deep analysis.'));
        if (declarations.some(p=>p.local)) box.append(el('p','A loopback runtime may forward data beyond this device.'));
        if (declarations.some(p=>p.outside)) box.append(el('p','External services may see the connection address.'));
        if (declarations.some(p=>p.forwarded)) box.append(el('p','OpenRouter may forward a request to a downstream provider.'));
        if (data.example) return;
        const tools=el('div',undefined,'tools');
        for (const slot of slots) {
          const label=((slot==='review'?review:reference)?'Replace ':'Attach ')+slot+' file';
          const button=command(label,()=>choose(data,entry,slot));
          button.setAttribute('aria-label',label+' for '+entry.engine);
          tools.append(button);
        }
        if (review||reference) tools.append(command('Clear sharing labels',()=>remove(data,entry)));
        box.append(tools);
      });
    }
    function sync(data) {
      if (selection!==by('module-engine').value) {
        cancel();
        render(data);
      }
    }
    function render(data,focus) {
      const selected=by('module-engine').value;
      selection=selected;
      const {rows,total,covered,outside,mixed,different}=project(data,selected,by('sharing-kind').value);
      asText('sharing-heading','AI sharing · '+(total?covered+' of '+total+' review '+(total===1?'file':'files')+' · '+outside+' external':'No engines selected'));
      numbers('sharing-summary',[['Review files',covered],['Missing',total-covered],['External route',outside],['Mixed routes',mixed]]);
      asText('sharing-count','Showing '+rows.length+' of '+total+' selected · '+different+' with different labels before filtering');
      const list=by('sharing-rows');
      list.replaceChildren();
      if (!rows.length) list.append(el('p',total?'No engines match this sharing filter.':'Add an expected engine to the roster first.'));
      let target;
      for (const row of rows) {
        const detail=card(data,row);
        list.append(detail);
        if (focus===row.entry.engine) {
          detail.open=true;
          target=detail.querySelector('summary');
        }
      }
      if (focus) {
        by('sharing').open=true;
        (target||by('sharing-count')).focus();
      }
    }
    by('sharing-kind').onchange=()=>{if (current()&&active()) {cancel();render(current());}};
    function inspect(engine) {
      if (!current() || !active()) return;
      by('sharing-kind').value='';
      render(current(),engine);
    }
    return {clear,leave,sync,inspect};
  }
  return {read,compare,project,example,bind};
})(typeof module==='undefined'?FleetDesk:require('./fleet.js'),typeof module==='undefined'?DeskViews:null);
if (typeof module!=='undefined') module.exports=SharingPreview;
