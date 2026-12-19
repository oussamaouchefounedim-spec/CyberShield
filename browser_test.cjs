// Temporary test profile only. No real sites visited.
const {chromium}=require("playwright");
const path=require("path");
const assert=require("node:assert/strict");
(async()=>{
  const ext=path.resolve("extension");
  const ctx=await chromium.launchPersistentContext("",{
    channel:"chromium",headless:true,
    args:["--disable-extensions-except="+ext,"--load-extension="+ext]
  });
  try {
    const sw=ctx.serviceWorkers()[0]||await ctx.waitForEvent("serviceworker",{timeout:12000});
    const p=await ctx.newPage();
    const errors=[];
    p.on("pageerror",err=>errors.push(err.message));
    await p.goto(new URL(sw.url()).origin.replace("null", "chrome-extension://"+new URL(sw.url()).host)+"/popup.html");
    assert.equal(await p.locator("#auto").isChecked(),false);
    const field=p.locator('input[type="text"]');
    await field.fill("http://127.0.0.1/test");
    await p.locator("form button").click();
    await p.getByText("Adresse IP directe").waitFor({timeout:4000});
    assert.equal(await p.locator("#host").innerText(),"127.0.0.1");
    await field.fill("https://example.org/");
    await field.press("Enter");
    await p.getByText("example.org",{exact:true}).waitFor({timeout:4000});
    await field.fill("file:///example");
    await field.press("Enter");
    await p.getByText("Adresse non analysée").waitFor({timeout:4000});
    const mail=await ctx.newPage();
    await mail.route("**/*",route=>route.fulfill({contentType:"text/html",body:
      '<div class="a3s aiL" role="document" aria-label="Message body">urgent password <a href="http://127.0.0.1/">https://example.org</a></div>'}));
    for (const host of ["mail.google.com","outlook.live.com","example.org"]){
      await mail.goto("https://"+host+"/fixture");
      await mail.addScriptTag({path:path.join(ext,"mail.js")});
      const sample=await mail.evaluate(()=>readMessage());
      if(host==="example.org"){assert.equal(sample,null);continue;}
      const report=await p.evaluate(async data=>mailReport(data,await getModel()),sample);
      assert.match(report,/urgence/);
      assert.match(report,/destination/);
      assert.match(report,/IP directe/);
      await mail.evaluate(()=>document.body.appendChild(document.querySelector("div").cloneNode(true)));
      assert.equal(await mail.evaluate(()=>readMessage()),null);
    }
    assert.deepEqual(errors,[]);
    console.log("Popup and service worker OK");
  } finally {await ctx.close();}
})().catch(err=>{console.error(err);process.exitCode=1;});
