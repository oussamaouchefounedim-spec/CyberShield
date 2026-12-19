const {chromium}=require('playwright')
const assert=require('node:assert/strict')
const path=require('node:path'),fs=require('node:fs')
;(async()=>{
 const ext=fs.mkdtempSync(path.resolve('build/navigation-'))
 fs.cpSync(process.argv[2]||'extension',ext,{recursive:true})
 const manifest=require(path.join(ext,'manifest.json'))
 delete manifest.key
 manifest.host_permissions=manifest.optional_host_permissions
 delete manifest.optional_host_permissions
 fs.writeFileSync(path.join(ext,'manifest.json'),JSON.stringify(manifest))
 const ctx=await chromium.launchPersistentContext('',{channel:'chromium',headless:true,args:['--disable-extensions-except='+ext,'--load-extension='+ext]})
 try{
  const sw=ctx.serviceWorkers()[0]||await ctx.waitForEvent('serviceworker',{timeout:10000})
  const popup=await ctx.newPage()
  popup.setDefaultTimeout(5000)
  await popup.goto(sw.url().replace('worker.js','popup.html'))
  const page=await ctx.newPage()
  await page.route('**/*',r=>r.fulfill({contentType:'text/html',body:'<p>Local fixture</p>'}))
  await page.goto('https://example.org/first')
  await page.bringToFront()
  const id=await sw.evaluate(async()=>(await chrome.tabs.query({active:true,currentWindow:true}))[0].id)
  const badge=async expected=>{
    for(let i=0;i<35;i++){
      const text=await sw.evaluate(tabId=>chrome.action.getBadgeText({tabId}),id)
      if(text===expected)return
      await page.waitForTimeout(100)
    }
    throw Error('Expected badge '+expected)
  }
  await sw.evaluate(()=>toggle(true))
  await badge('ON')
  await page.evaluate(()=>history.pushState({},'','/next?redirect=https://example.net'))
  await badge('!')
  await page.evaluate(()=>history.replaceState({},'','/clean'))
  await badge('ON')
  await page.evaluate(()=>location.hash='https://example.net')
  await badge('!')
  await page.evaluate(()=>location.hash='normal')
  await badge('ON')
  await sw.evaluate(()=>toggle(false))
  await badge('')
  await page.evaluate(()=>history.pushState({},'','/new?redirect=https://example.net'))
  await page.waitForTimeout(300)
  await badge('')
  await popup.evaluate(()=>document.querySelector('#current').click())
  await popup.locator('#host').filter({hasText:'example.org'}).waitFor()
  await popup.locator('#flags').filter({hasText:'paramètres'}).waitFor()
  await popup.fill('input[type=text]','https://example.net')
  await popup.click('form button')
  await popup.locator('#host').filter({hasText:'example.net'}).waitFor()
  assert.equal(page.url(),'https://example.org/new?redirect=https://example.net')
  console.log('History, badges, disabling and both manual modes OK')
 }finally{await ctx.close()}
})().catch(err=>{console.error(err);process.exitCode=1})
