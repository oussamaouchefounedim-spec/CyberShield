const {chromium}=require('playwright');
const assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path');
const http=require('node:http');
(async()=>{
 const dir=fs.mkdtempSync(path.resolve('build/gate-'));
 fs.cpSync('extension',dir,{recursive:true});
 const manifest=require(path.join(dir,'manifest.json'));
 // Never update a real desktop installation's counters during synthetic tests.
 delete manifest.key;
 manifest.host_permissions=manifest.optional_host_permissions;
 delete manifest.optional_host_permissions;
 fs.writeFileSync(path.join(dir,'manifest.json'),JSON.stringify(manifest));
 const hits=[];
 const server=http.createServer((req,res)=>{
   hits.push(req.url);res.writeHead(200,{'Content-Type':'text/html','Cache-Control':'no-store'});res.end('<h1>Local test</h1>');
 });
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
 const url='http://127.0.0.1:'+server.address().port+'/one?q=ok';
 const ctx=await chromium.launchPersistentContext("",{channel:"chromium",headless:true,args:["--disable-extensions-except="+dir,"--load-extension="+dir]});
 try{
   const sw=ctx.serviceWorkers()[0]||await ctx.waitForEvent('serviceworker',{timeout:8000});
   console.log(sw.url(),await sw.evaluate(()=>toggle(true)));
   const page=await ctx.newPage();
   page.setDefaultTimeout(5000);
   page.on('pageerror',err=>console.log(err.message));
   page.on('console',m=>{if(m.type()==='error')console.log(m.text().slice(0,200));});
   await page.goto(url).catch(e=>console.log(e.message.slice(0,110)));
   await page.waitForTimeout(500);
   console.log(page.url(),hits, (await page.locator('body').innerText()).slice(0,220));
   assert.equal(hits.length,0);
   await page.locator('#allow').click();
   await page.waitForTimeout(550);
   assert.equal((await sw.evaluate(()=>chrome.declarativeNetRequest.getSessionRules())).length,0);
   console.log('after',page.url(),hits,(await page.locator('body').innerText()).slice(0,120));
   assert.equal(hits.filter(x=>x.startsWith('/one')).length,1);
   await page.goto(url).catch(()=>{});
   await page.waitForSelector('#allow');
   await page.click('#leave');
   await new Promise(r=>setTimeout(r,200));
   assert.equal(hits.filter(x=>x.startsWith('/one')).length,1);
   assert(page.isClosed());
   console.log('OK');
 }finally{await ctx.close();server.close();}
})().catch(err=>{console.error(err);process.exit(1)});
