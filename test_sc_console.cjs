// Run from the source directory with Node.js, the ws module, and Chromium installed.
const {spawn,execFileSync} = require('node:child_process')
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const assert = require('node:assert/strict')
const WebSocket = require('ws')
const wait = ms => new Promise(resolve=>setTimeout(resolve,ms))
const run = (command,args,opts={})=>execFileSync(command,args,{stdio:'pipe',...opts})
async function until(action) {
  for(let i=0;i<100;i++){try{const value=await action();if(value)return value}catch{} await wait(70)}
  throw Error('Timed out waiting for '+action)
}
async function test(){
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'axis-console-'))
  if(process.env.AXIS_SCREENSHOTS)fs.mkdirSync(process.env.AXIS_SCREENSHOTS,{recursive:true})
  const proc=[]
  const password='browser-local-test-password'
  try{
    run('python3',['-B','sc-release.py',root+'/release'])
    run('sha256sum',['-c','SHA256SUMS'],{cwd:root+'/release'})
    run('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-keyout',root+'/key','-out',root+'/cert'])
    const port=run('python3',['-c',"import socket;s=socket.socket();s.bind(('127.0.0.1',0));print(s.getsockname()[1])"]).toString().trim()
    const origin='https://127.0.0.1:'+port
    fs.mkdirSync(root+'/data',{mode:0o700})
    proc.push(spawn(root+'/release/axis-server',['--sc','--root',root+'/data','--cert',root+'/cert','--key',root+'/key','--port',port],{env:{...process.env,AXIS_ADMIN_PASSWORD:password},stdio:'ignore'}))
    const profile=root+'/browser'
    proc.push(spawn('chromium',['--headless','--no-sandbox','--disable-dev-shm-usage','--disable-gpu','--ignore-certificate-errors','--remote-debugging-port=0','--user-data-dir='+profile,'about:blank'],{stdio:'ignore',detached:true}))
    const debug=await until(()=>fs.readFileSync(profile+'/DevToolsActivePort','utf8').split('\n')[0])
    const pages=await (await fetch('http://127.0.0.1:'+debug+'/json/list')).json()
    const ws=new WebSocket(pages.find(p=>p.type==='page').webSocketDebuggerUrl)
    await new Promise((res,rej)=>{ws.once('open',res);ws.once('error',rej)})
    let id=0
    const pending=new Map()
    ws.on('message',raw=>{const m=JSON.parse(raw);if(pending.has(m.id)){pending.get(m.id)(m);pending.delete(m.id)}})
    async function call(method,params={}){const n=++id;const result=new Promise(res=>pending.set(n,res));ws.send(JSON.stringify({id:n,method,params}));const m=await result;if(m.error)throw Error(m.error.message);return m.result}
    async function evaluate(expression){const r=await call('Runtime.evaluate',{expression,returnByValue:true,awaitPromise:true});if(r.exceptionDetails)throw Error('Browser evaluation failed');return r.result.value}
    const has=selector=>until(()=>evaluate('!!document.querySelector('+JSON.stringify(selector)+')'))
    async function go(route){await call('Page.navigate',{url:origin+route});await until(()=>evaluate('location.pathname=== '+JSON.stringify(route)+' && document.readyState==="complete"'))}
    const click=async selector=>{await has(selector);const p=await evaluate('(()=>{const e=document.querySelector('+JSON.stringify(selector)+');e.scrollIntoView({block:"center"});const r=e.getBoundingClientRect();return {x:r.x+r.width/2,y:r.y+r.height/2}})()');await call('Page.bringToFront');await call('Input.dispatchMouseEvent',{type:'mousePressed',button:'left',clickCount:1,...p});await call('Input.dispatchMouseEvent',{type:'mouseReleased',button:'left',clickCount:1,...p})}
    async function credentials(user){await has('[name=user]');await evaluate(`document.querySelector('[name=user]').value=${JSON.stringify(user)};document.querySelector('[name=password]').value=${JSON.stringify(password)}`);await click('form button')}
    for(const width of [1440,390]){
      await call('Emulation.setDeviceMetricsOverride',{width,height:840,deviceScaleFactor:1,mobile:width===390})
      await call('Network.clearBrowserCookies')
      const user='user'+width
      await go('/');await credentials('missing'+width);await until(()=>evaluate('document.body.innerText.includes("权限不足或凭据失效")'))
      await go('/signup');assert(await evaluate('document.documentElement.scrollWidth <= innerWidth'));await call('Page.bringToFront');await call('Input.dispatchKeyEvent',{type:'keyDown',key:'Tab',code:'Tab',windowsVirtualKeyCode:9});await call('Input.dispatchKeyEvent',{type:'keyUp',key:'Tab',code:'Tab',windowsVirtualKeyCode:9});assert(await evaluate('document.activeElement!==document.body'));if(process.env.AXIS_SCREENSHOTS){const shot=await call('Page.captureScreenshot',{format:'png'});fs.writeFileSync(path.join(process.env.AXIS_SCREENSHOTS,'signup-'+width+'.png'),Buffer.from(shot.data,'base64'))}await credentials(user);await wait(500); console.log(await evaluate("location.pathname + document.querySelector('h1')?.textContent"));await has('form[action="/tokens"]')
      assert(await evaluate('document.body.innerText.includes("暂无设备")'))
      await go('/');await credentials(user);await click('form[action="/tokens"] button');await has('#token code')
      assert(await evaluate('document.querySelector("#token code").textContent.length===43'))
      assert(await evaluate('document.querySelector("input[readonly]").value.endsWith("--token")'))
      await call('Browser.grantPermissions',{origin,permissions:['clipboardReadWrite','clipboardSanitizedWrite']})
      await call('Emulation.setFocusEmulationEnabled',{enabled:true})
      await click('[data-copy=token]')
      await until(()=>evaluate('document.querySelector("output").textContent==="已复制"'))
      assert(await evaluate('navigator.clipboard.readText().then(t=>t===document.querySelector("code").textContent)'))
      await go('/devices');await click('summary');await click('form[action="/withdraw"] button')
      await until(()=>evaluate('document.querySelector("output")?.textContent==="token 已撤回"'))
      await go('/admin');assert(await evaluate('document.body.innerText.includes("权限不足")'))
      run('python3',['-B','-c',`from sc_web import Accounts
import sys, secrets
s=Accounts(sys.argv[1])
with s.transaction() as db:
 for name in ('工作站','网关'): s.register(db,sys.argv[2],name,secrets.token_hex(32))`,root+'/data',user])
      await go('/devices');await click('td a');await until(()=>evaluate('document.body.innerText.includes("公钥指纹")'));if(process.env.AXIS_SCREENSHOTS){const shot=await call('Page.captureScreenshot',{format:'png',captureBeyondViewport:true});fs.writeFileSync(path.join(process.env.AXIS_SCREENSHOTS,'device-'+width+'.png'),Buffer.from(shot.data,'base64'))}
      await go('/admin/login');await credentials('admin');await has('[name=src]')
      assert(await evaluate('document.documentElement.scrollWidth <= innerWidth'))
      await evaluate(`for(const [key,i] of [['src',0],['dst',1],['device',0]]){const s=document.querySelector('select[name='+key+']');s.value=[...s.options].filter(o=>o.text.includes('${user} /'))[i].value}document.querySelector('[name=port]').value='443'`)
      await click('form[action="/admin/grant"] button');await has('form[action="/admin/revoke"]')
      await click('td summary');await click('form[action="/admin/revoke"] button')
      await until(()=>evaluate('document.querySelector("output")?.textContent==="已撤销授权"'))
      await click('details summary')
      await evaluate(`const s=document.querySelector('[name=device]');s.value=[...s.options].find(o=>o.text.includes('${user} /')).value`)
      await click('form[action="/admin/retire"] button')
      await until(()=>evaluate('document.querySelector("output")?.textContent==="已提交设备撤销"'))
      if(process.env.AXIS_SCREENSHOTS){fs.mkdirSync(process.env.AXIS_SCREENSHOTS,{recursive:true});await evaluate('scrollTo(0,0)');const shot=await call('Page.captureScreenshot',{format:'png',captureBeyondViewport:true});fs.writeFileSync(path.join(process.env.AXIS_SCREENSHOTS,'admin-'+width+'.png'),Buffer.from(shot.data,'base64'))}
      console.log(width+'px Chromium console flow passed')
    }
    ws.close()
  }finally{
    await Promise.all(proc.map(p=>new Promise(resolve=>{if(p.exitCode!==null||p.signalCode)return resolve();p.once('exit',resolve);if(p===proc[1]){try{process.kill(-p.pid,'SIGTERM')}catch{p.kill()}}else p.kill()})))
    fs.rmSync(root,{recursive:true,force:true,maxRetries:5,retryDelay:150})
  }
}
test().catch(e=>{console.error(e);process.exitCode=1})
