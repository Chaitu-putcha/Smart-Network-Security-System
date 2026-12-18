import tempfile,threading,time,json,urllib.request
from app import create_server
with tempfile.TemporaryDirectory() as tmp:
 s=create_server(0,tmp)
 threading.Thread(target=s.serve_forever,daemon=True).start()
 def api(route,data=None):
  req=urllib.request.Request('http://127.0.0.1:'+str(s.server_port)+'/api/'+route,data=json.dumps(data).encode() if data is not None else None,headers={'Content-Type':'application/json'})
  with urllib.request.urlopen(req,timeout=10) as res:return json.load(res)
 try:
  interfaces=api('live/interfaces')
  name=next((row['name'] for row in interfaces if row['name']=='lo'),interfaces[0]['name'])
  api('live/start',{'interface':name,'threshold_pps':5000})
  api('start',{'rate':0})
  for i in range(180):
   time.sleep(.5)
   r=api('status')
   if r['run']['status']!='Running':break
  time.sleep(1.1)
  live=api('live/status')
  api('live/stop',{})
  assert r['run']['processed']==300 and r['audit']['verified']==156 and r['audit']['ok']
  assert live['samples'] and api('packets/status')['status']=='Idle'
  assert api('metrics')['split']['test']==1964
  print('Concurrent replay and local counter API passed. Processed 300. Verified 156. Samples:',live['samples'],'Interface:',name)
  print('No packet capture or Windows GUI test performed.')
 finally:
  s.live.stop();s.shutdown();s.server_close()
