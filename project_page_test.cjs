const assert=require("node:assert/strict")
const {analyse}=require("./extension/guard.js")
const model=require("./extension/domain.json")
const base="https://oussamaouchefounedim-spec.github.io"
for(const slug of ["CyberShield","cybershield-downloads"]){
  for(const lang of ["","ar/","en/","es/"]){
    const r=analyse(base+"/"+slug+"/"+lang+"#tour",model)
    assert.deepEqual(r.flags,[])
    assert.equal(r.advisory,true)
  }
}
for(const suffix of ["/another/","/CyberShield/other","/CyberShield/?next=https://example.org","/CyberShield/#https://example.org",":8443/CyberShield/","/CyberShield-extra/"]){
  assert(analyse(base+suffix,model).flags.length)
}
assert(analyse(base.replace("https:","http:")+"/CyberShield/",model).flags.length)
assert(analyse(base.replace("//","//user@")+"/CyberShield/",model).flags.length)
console.log("URL policy OK")
const {chromium}=require("playwright")
const fs=require("node:fs"),path=require("node:path")
;(async()=>{
 const dir=fs.mkdtempSync(path.resolve("build/pages-"))
 fs.cpSync("extension",dir,{recursive:true})
 const manifest=require(path.join(dir,"manifest.json"))
 delete manifest.key
 manifest.host_permissions=manifest.optional_host_permissions
 delete manifest.optional_host_permissions
 fs.writeFileSync(path.join(dir,"manifest.json"),JSON.stringify(manifest))
 const ctx=await chromium.launchPersistentContext("",{channel:"chromium",headless:true,args:["--disable-extensions-except="+dir,"--load-extension="+dir]})
 try{
  const sw=ctx.serviceWorkers()[0]||await ctx.waitForEvent("serviceworker")
  await sw.evaluate(()=>toggle(true))
  const p=await ctx.newPage()
  p.setDefaultTimeout(10000)
  for(const slug of ["CyberShield","cybershield-downloads"]){
    await p.goto(base+"/"+slug+"/#tour").catch(()=>{})
    await p.waitForURL(base+"/CyberShield/**")
    await p.locator("#tour").waitFor()
    console.log("Loaded",slug,p.url())
  }
 }finally{await ctx.close()}
})().catch(err=>{console.error(err);process.exitCode=1})
