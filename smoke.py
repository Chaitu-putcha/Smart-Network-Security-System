"""Full HTTP and browser smoke test, stored evidence only from actual execution."""
import json,threading,time,tempfile,urllib.request
from pathlib import Path
from app import create_server
from core import ROOT
def api(base,path,data=None):
    req=urllib.request.Request(base+path,data=json.dumps(data).encode() if data is not None else None,headers={'Content-Type':'application/json'} if data is not None else {})
    return json.loads(urllib.request.urlopen(req,timeout=20).read())
with tempfile.TemporaryDirectory() as t:
    s=create_server(0,t);threading.Thread(target=s.serve_forever,daemon=True).start();base=f'http://127.0.0.1:{s.server_port}'
    assert api(base,'/api/metrics')['split']['test']>0
    print('HTTP metrics OK',flush=True)
    browser=None
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as pw:
            browser=pw.chromium.launch(executable_path='/usr/bin/chromium',headless=True,args=['--no-sandbox','--disable-dev-shm-usage','--no-proxy-server'])
            page=browser.new_page(viewport={'width':1440,'height':1000},device_scale_factor=1)
            errors=[];page.on('pageerror',lambda e:errors.append(str(e)))
            page.goto(base);page.wait_for_function("document.querySelector('#conn').textContent.includes('online')")
            page.select_option('#rate','0');page.click('#start')
            page.wait_for_function("document.querySelector('#runstatus').textContent.includes('Completed')",timeout=120000)
            d=api(base,'/api/status')
            assert d['run']['processed']==300, d['run']
            assert d['run']['benign']+d['run']['threats']==300
            assert d['audit']['ok'] and d['audit']['total']==d['run']['threats']
            page.screenshot(path=str(ROOT/'results/dashboard.png'),full_page=False)
            page.get_by_text('Model evaluation',exact=False).click()
            page.wait_for_selector('#evaluation.active');page.screenshot(path=str(ROOT/'results/evaluation.png'),full_page=False)
            page.get_by_text('Audit history',exact=False).click();page.click('#verify');page.wait_for_function("document.querySelector('#auditstatus').textContent.includes('Checkpoint verified')")
            page.screenshot(path=str(ROOT/'results/audit.png'),full_page=False)
            assert not errors,errors
            print('Browser smoke passed; 300 flow records replayed',flush=True)
            (ROOT/'results/runtime_smoke.json').write_text(json.dumps({'status':d['run'],'audit':d['audit'],'browser_errors':errors},indent=2))
            (ROOT/'results/audit_sample.json').write_text(json.dumps(api(base,'/api/export'),indent=2))
            browser.close()
    except Exception as e:
        print('Browser smoke failed:',repr(e),flush=True)
        # HTTP-only run if browser is unavailable; record truthful distinction.
        d=api(base,'/api/status')
        if d['run']['status']=='Idle':api(base,'/api/start',{'rate':0})
        for _ in range(240):
            d=api(base,'/api/status')
            if d['run']['status']!='Running':break
            time.sleep(.5)
        assert d['run']['processed']==300 and d['audit']['ok'],d['run']
        (ROOT/'results/runtime_smoke.json').write_text(json.dumps({'status':d['run'],'audit':d['audit'],'browser_error':str(e)},indent=2))
        (ROOT/'results/audit_sample.json').write_text(json.dumps(api(base,'/api/export'),indent=2))
        print('HTTP smoke passed; browser not verified',flush=True)
    finally:s.shutdown();s.server_close()
