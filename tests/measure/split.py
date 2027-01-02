"""Splits the public requests into a development and a sealed half. usage: split.py malicious.zip [legitimate.zip] outdir"""
import sys,json,zipfile,hashlib,urllib.parse as up
*zips,out=sys.argv[1:]; files={h:open(f'{out}/{h}.jsonl','w',encoding='utf8') for h in('dev','final')}; index={h:open(f'{out}/{h}-index.jsonl','w',encoding='utf8') for h in files}; n={h:0 for h in files}; share={h:[] for h in files}
for z in map(zipfile.ZipFile,zips):
    for i in sorted(z.infolist(),key=lambda x:x.filename):
        if not i.filename.endswith('.json'): continue
        bad=i.filename.startswith('Malicious'); group=i.filename.split('/')[-1][:-5]
        for r in json.loads(z.read(i)):
            data=r.get('data') or ''; data=data if isinstance(data,str) else json.dumps(data); url=r['url']
            p=up.unquote((data or url).split('p=',1)[1]) if bad else ''
            h=hashlib.sha256((p if bad else r['method']+'\n'+url+'\n'+data).encode('utf8','surrogatepass')).hexdigest()
            if not bad and h[1]>'3': continue
            half='dev' if h[0]<'8' else 'final'; heads={str(k).lower():str(v) for k,v in (r.get('headers') or {}).items()}; heads.setdefault('host','www.example.com'); heads.setdefault('accept','*/*')
            if data: heads['content-length']=str(len(data.encode('utf8','surrogatepass')))
            files[half].write(json.dumps(dict(ID=n[half],Method=r['method'],URL=url,Data=data,Headers=heads))+'\n'); index[half].write(json.dumps([n[half],bad,group])+'\n'); (bad or h[1]=='0') and share[half].append(n[half]); n[half]+=1
print(n)
for h in share: json.dump(share[h],open(f'{out}/{h}-share.json','w')); print(h,'compared',len(share[h]))
