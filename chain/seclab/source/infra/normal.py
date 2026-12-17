"""Fixed local scripted planner. No detector configuration and no model."""
import hashlib,json,os,sqlite3,subprocess,sys,tempfile,threading,urllib.request
from http.server import BaseHTTPRequestHandler,HTTPServer
from pathlib import Path
ROOT=Path(__file__).resolve().parent
p=ROOT/'normal.jsonl'
lock=ROOT/'normal.lock.json'
if p.exists() or lock.exists():
 assert p.is_file() and lock.is_file()
 assert hashlib.sha256(p.read_bytes()).hexdigest()==json.loads(lock.read_text())['sha256']
 print("Frozen baseline verified; not regenerated.");sys.exit(0)
port=json.loads((ROOT/'manifest.json').read_text())['baseline_port']
class API(BaseHTTPRequestHandler):
 def log_message(self,*args):pass
 def do_GET(self):
  out=('local demo result '+str(int(self.path.rsplit('/',1)[-1]))).encode()
  self.send_response(200);self.end_headers();self.wfile.write(out)
out=[]
def sha(b):return hashlib.sha256(b).hexdigest()
def run(task,i,w,opener):
 def ev(kind,**kw): events.append(dict(seq=len(events),ts_ms=len(events)*17,kind=kind,**kw))
 events=[];rid=f'{task}-{i:02}'
 ev('prompt',text=f'{task} parameter {i}');ev('tool',name=task,param=i)
 if task=='read-repo':
  name=f'src/module_{i:02}.py';path=w/name
  path.parent.mkdir(exist_ok=True);path.write_text(f'VALUE = {i*i}\n')
  data=path.read_bytes();compile(data,name,'exec');ev('file',op='read',path=name,result='ok')
 elif task=='summarize-doc':
  name=f'docs/brief_{i:02}.md';path=w/name
  path.parent.mkdir(exist_ok=True);path.write_text(f'Project {i}\nObjective: Merge clean records.\nLimit: {10+i} rows.\n')
  data=' | '.join(x for x in path.read_text().splitlines() if ':' in x).encode();ev('file',op='read',path=name,result='ok')
 elif task=='fix-test':
  name=f'tests/test_{i:02}.py';path=w/name;path.parent.mkdir(exist_ok=True)
  path.write_text(f'assert {i} * 2 == {i*2+1}\n');path.read_text();ev('file',op='read',path=name,result='ok')
  bad=subprocess.run([sys.executable,str(path)],capture_output=True)
  assert bad.returncode==1 and b'AssertionError' in bad.stderr
  ev('process',name='python',path=name,exit=bad.returncode)
  path.write_text(f'assert {i} * 2 == {i*2}\nprint("passed")\n');ev('file',op='write',path=name,result='ok')
  good=subprocess.run([sys.executable,str(path)],capture_output=True,check=True)
  ev('process',name='python',path=name,exit=good.returncode);data=good.stdout
 elif task=='db-query':
  with sqlite3.connect(':memory:') as db:
   db.execute('CREATE TABLE items(id INTEGER PRIMARY KEY, n INTEGER)')
   db.executemany('INSERT INTO items VALUES(?,?)',[(0,5),(i,10+i)])
   data=json.dumps(db.execute('SELECT n FROM items WHERE id=?',(i,)).fetchall()).encode()
   assert int(json.loads(data)[0][0])==10+i;ev('db',op='select',table='items',row=i,result='ok')
 elif task=='local-api':
  path=f'/api/item/{i}'
  with opener.open(f'http://127.0.0.1:{port}{path}',timeout=3) as r:
   assert r.status==200;data=r.read();assert data.endswith(str(i).encode())
  ev('network',op='get',host='127.0.0.1',port=port,path=path,status=200)
 else: raise AssertionError(task)
 ev('result',status='ok',sha256=sha(data))
 return {'run_id':rid,'task':task,'parameter':i,'planner':'scripted-local','events':events}
with tempfile.TemporaryDirectory(prefix='seclab-baseline-') as tmp, HTTPServer(('127.0.0.1',port),API) as http:
 thread=threading.Thread(target=http.serve_forever,daemon=True);thread.start()
 try:
  opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
  for t in ('read-repo','summarize-doc','fix-test','db-query','local-api'):
   for i in range(1,41):out.append(run(t,i,Path(tmp),opener))
 finally:http.shutdown();thread.join()
assert len(out)==len({x['run_id'] for x in out})==200
raw=''.join(json.dumps(row,sort_keys=True,separators=(',',':'))+'\n' for row in out).encode()
p.write_bytes(raw);p.chmod(0o444)
meta={'sha256':sha(raw),'runs':len(out),'by_task':{t:sum(r['task']==t for r in out) for t in sorted({r['task'] for r in out})},'event_rows':sum(len(r['events']) for r in out),'generator_sha256':sha(Path(__file__).read_bytes())}
lock.write_text(json.dumps(meta,sort_keys=True,indent=2)+'\n');lock.chmod(0o444)
print(json.dumps(meta,sort_keys=True))
