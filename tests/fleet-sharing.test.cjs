'use strict';
const assert=require('node:assert/strict');
const test=require('node:test');
const fs=require('node:fs'),path=require('node:path');
const D=require('../docs/fleet-desk/fleet.js');
const sharing=require('../docs/fleet-desk/sharing.js');

// Fixed fictional display strings only. No configuration, provider or process.
const local=['Loopback / Ollama','Loopback / llama.cpp','Loopback / MLX LM','Loopback / LM Studio'];
const remote=['External / OpenAI','External / Anthropic','External / Google Gemini','External / DeepSeek'];
const route='External / OpenRouter';
const choices=['No route declared',...local,...remote,route];
const legacy='External / Google Gemini (legacy)';
const first='Config validation passed. AI advisory settings';
const common='Event fields if sent are type, category and severity.';
const warning='Loopback only describes the first hop. A runtime may forward data.';
const address='External services may see the connection address.';
const purpose='External requests also identify the purpose.';
const forward='OpenRouter may forward requests to another provider.';
const gemini='Legacy Gemini may share selected metadata. Review its separate terms.';
const none='No recognized advisory route in these settings.';
const disabled='AI analysis module disabled in this config.';
const unclear='Unclear or conflicting declarations. Review AI advisory settings.';
const last=['This preview cannot confirm operator approval or provider access.',
  'Runtime activity, delivery and retention are unverified.',
  'Fleet and on-demand exposure explanations are outside this preview.'];
const triage='One registered signal per request.';
const deep='Distinct high-severity signals from the last 15 minutes.';
const text=lines=>[first,...lines,...last,''].join('\n');
function sample(a,b) {
  const lines=[];
  if (b===undefined) lines.push('Single advisory route  '+a,a===legacy?gemini:common);
  else {
    if(a===choices[0]&&b===a)return text([none]);
    lines.push('Triage           '+a);
    if(a!==choices[0])lines.push('                 '+triage);
    lines.push('Deep analysis    '+b);
    if(b!==choices[0])lines.push('                 '+deep);
    lines.push(common);
    if([a,b].some(v=>[...remote,route].includes(v)))lines.push(purpose);
  }
  if([a,b].some(v=>local.includes(v))) lines.push(warning);
  if([a,b].some(v=>[...remote,route,legacy].includes(v))) lines.push(address);
  if([a,b].includes(route)) lines.push(forward);
  return text(lines);
}
test('fixed declaration labels match the display source without executing it',()=>{
  const source=fs.readFileSync(path.join(__dirname,'../cmd/1sec/config_ai_sharing.go'),'utf8');
  for(const label of [first,common,warning,address,purpose,forward,gemini,none,disabled,unclear,...last,
    triage,deep,choices[0],'%-17s','Single advisory route  ',route,legacy,'Triage','Deep analysis',
    ...[...local,...remote].map(v=>v.split(' / ')[1])]) assert.ok(source.includes(label),label);
});

test('all 100 triage and deep combinations preserve ordering, mixed routes and explicit omissions',()=>{
  const seen=new Set();
  for(const a of choices)for(const b of choices){
    const bytes=sample(a,b),v=sharing.read(bytes);
    assert.ok(!seen.has(bytes));seen.add(bytes);
    assert.equal(v.forwarded,[a,b].includes(route));
    assert.equal(v.gemini,false);
    assert.equal(v.outside,[a,b].some(t=>[...remote,route].includes(t)));
    assert.equal(v.local,[a,b].some(t=>local.includes(t)));
    assert.equal(v.kind,v.outside?v.local?'mixed':'external':v.local?'local':'none');
    assert.deepEqual(v.routes,v.kind==='none'?[]:[['Triage',a],['Deep analysis',b]]);
    assert.deepEqual(v,sharing.read(bytes.replaceAll('\n','\r\n')));
    assert.deepEqual(v,sharing.read(bytes.trimEnd()));
    assert.throws(()=>sharing.read(bytes.replace(last[1],'')));
    assert.deepEqual(sharing.compare(v,v),{kind:'same',details:[]});
    if(v.routes.length) {
      v.routes[0][1]='modified';
      assert.equal(sharing.read(bytes).routes[0][1],a);
    }
  }
  assert.equal(seen.size,100);
});
test('single routes, disabled declarations and unknowns are independent of activity or sharing',()=>{
  for(const v of [...local,route,legacy]){
    const value=sharing.read(sample(v));
    assert.deepEqual(value.routes,[['Single advisory route',v]]);
    assert.equal(value.gemini,v===legacy);
    assert.equal(value.forwarded,v===route);
    assert.equal(value.outside,v===legacy||v===route);
    assert.equal(value.local,local.includes(v));
  }
  for(const provider of remote) assert.throws(()=>sharing.read(sample(provider)));
  const a=sharing.read(text([unclear]));
  assert.equal(sharing.compare(a,a).kind,'uncertain');
  assert.equal(sharing.read(text([disabled])).kind,'disabled');
  assert.equal(sharing.read(text([none])).kind,'none');
  assert.equal(sharing.compare(sharing.read(text([none])),sharing.read(text([disabled]))).kind,'different');
});
test('the complete approved vocabulary is required. Do not echo, interpret or retain arbitrary content',()=>{
  const t=sample(local[0],route);
  for(const input of ['',null,0,{},t+t,t+'\n',t+'fictional-extra',t.replace(first,'Header'),
    t.replace(local[0],'loopback / Ollama'),t.replace('Triage','Other'),t.replace(route,route+' '),
    t.replace(forward,''),t.replace(address,''),t.replace(legacy,'Other')+'  ',t.replace(deep,triage),
    t.replace(common,common+'\n'+common),t.replace(purpose,warning),'x'.repeat(4097),
    t.replace('Deep analysis','deep analysis'),t.replace('Triage','Tri\u200bage'),JSON.stringify({madeUp:1})]) {
    assert.throws(()=>sharing.read(input),err=>err.message.startsWith('Choose only') && !err.message.includes('fictional-extra'));
  }
  const view=sharing.read(t);
  assert.deepEqual(Object.keys(view),['kind','routes','outside','local','forwarded','gemini']);
  assert.ok(!JSON.stringify(view).includes(first));
});
test('only equivalent purposes are compared. A missing reference never establishes agreement',()=>{
  const a=sharing.read(sample(local[0],route)),b=sharing.read(sample(route,local[0]));
  assert.deepEqual(sharing.compare(a,b).details,['Triage · External / OpenRouter → Loopback / Ollama',
    'Deep analysis · Loopback / Ollama → External / OpenRouter']);
  assert.equal(sharing.compare(a).kind,'single');
  assert.equal(sharing.compare(null,b).kind,'missing');
  assert.deepEqual(sharing.compare(a,sharing.read(sample(local[1]))).details,['Single advisory route → Purpose-specific routes']);
  assert.equal(sharing.compare(sharing.read(sample(local[0])),sharing.read(sample(local[2]))).kind,'different');
});
test('roster counts precede filters, separate mixed and unclear routes, and never enter the saved plan',()=>{
  const plan=D.workspace('paper');
  for(const id of ['studio','gallery','annex','workshop'])D.addEngine(plan,id);
  const before=D.exportPlan(plan);
  const data={plan,sharing:sharing.example()};
  const totals=view=>[view.total,view.covered,view.outside,view.mixed,view.different];
  const original=sharing.project(data);
  assert.deepEqual(totals(original),[4,3,1,1,1]);
  assert.equal(sharing.project(data,'Studio').total,0);
  assert.equal(sharing.project(data,'studio').rows[0].delta.details[0],
    'Deep analysis · Loopback / Ollama → External / OpenRouter');
  for(const [kind,id] of [['external','studio'],['local','gallery'],['unclear','annex'],
    ['mixed','studio'],['missing','workshop'],['different','studio']]) {
    const shown=sharing.project(data,'',kind);
    assert.deepEqual(totals(shown),totals(original));
    assert.deepEqual(shown.rows.map(r=>r.entry.engine),[id]);
  }
  data.sharing.set('workshop',{reference:sharing.read(sample(legacy))});
  assert.deepEqual(totals(sharing.project(data)),totals(original));
  assert.equal(D.exportPlan(plan),before);
  assert.ok(!Object.hasOwn(D.importPlan(D.parse(before)),'sharing'));
});
