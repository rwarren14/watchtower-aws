// SPDX-License-Identifier: Apache-2.0
import {globSync,readdirSync,readFileSync,writeFileSync,mkdirSync,existsSync} from 'node:fs'
import {createHash} from 'node:crypto'
import {zipSync,unzipSync} from 'fflate'
import {join} from 'node:path'
import assert from 'node:assert/strict'
const hash=b=>createHash('sha256').update(b).digest('hex')
const sha=f=>hash(readFileSync(f))
const read=f=>JSON.parse(readFileSync(f,'utf8'))
const pkg=read('package.json'), lock=read('package-lock.json')
assert.equal(sha('LICENSE'),'cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30')
assert.equal(pkg.license,'Apache-2.0')
assert.equal(pkg.private,true)
assert.equal(lock.packages[''].version,pkg.version)
assert.equal(lock.packages[''].license,pkg.license)
const out='dist/release'
mkdirSync(out,{recursive:true})
const components=[], notices=[readFileSync('THIRD_PARTY_NOTICES','utf8')]
const permitted=new Set(['MIT','Apache-2.0','ISC','BSD-3-Clause','BSD-2-Clause','0BSD','MPL-2.0','(MIT OR CC0-1.0)','(MIT OR Apache-2.0)','BlueOak-1.0.0','CC0-1.0','(Apache-2.0 OR MIT)'])
for(const path of Object.keys(lock.packages).sort()){
  if(!path) continue
  const dep=lock.packages[path], name=dep.name||path.split('node_modules/').at(-1)
  assert(permitted.has(dep.license),'Review license for '+name+' '+dep.license)
  assert(dep.integrity?.startsWith('sha512-') && dep.resolved?.startsWith('https://registry.npmjs.org/'),'Unpinned source '+name)
  components.push({type:'library','bom-ref':path,name,version:dep.version,
    licenses:dep.license.includes(' ')?[{expression:dep.license}]:[{license:{id:dep.license}}],
    hashes:[{alg:'SHA-512',content:Buffer.from(dep.integrity.slice(7),'base64').toString('hex')}],
    scope:dep.dev||dep.optional?'optional':'required',
    externalReferences:[{type:'distribution',url:dep.resolved}]})
  if(dep.dev || !existsSync(path))continue
  const legal=readdirSync(path,{withFileTypes:true}).filter(d=>d.isFile()&&/^(LICEN[CS]E|COPYING|NOTICE)(\.|$|-)/i.test(d.name)).map(d=>d.name).sort()
  notices.push(name+' '+dep.version+' ('+dep.license+')\n'+dep.resolved)
  if(!legal.length && name==='@nodable/entities') notices.push(readFileSync('docs/licenses/nodable.txt','utf8'))
  else if(!legal.length) {
    const meta=read(join(path,'package.json'))
    assert(meta.license==='Apache-2.0','Review missing notice for '+name)
  }
  for(const file of legal) notices.push(readFileSync(join(path,file),'utf8'))
}
// Include the exact inputs used to produce the five archives. Exclude local state.
const sources=globSync(['src/**/*.ts','web/**/*','scripts/{build,release}.mjs','template.yaml',
  'tsconfig.json','package*.json','LICENSE','THIRD_PARTY_NOTICES','NOTICE','docs/licenses/*'],
  {withFileTypes:true}).filter(entry=>entry.isFile()).map(entry=>join(entry.parentPath,entry.name)).sort()
const inputs=hash(JSON.stringify({node:process.versions.node,files:sources.map(f=>[f,sha(f)])}))
const sbom={bomFormat:'CycloneDX',specVersion:'1.5',version:1,
 metadata:{properties:[{name:'watchtower:build-inputs',value:inputs},
   {name:'watchtower:lock',value:sha('package-lock.json')},{name:'watchtower:node',value:process.versions.node}],component:{type:'application',name:pkg.name,version:pkg.version}},components}
const files={'LICENSE':readFileSync('LICENSE'),'THIRD_PARTY_NOTICES':Buffer.from(notices.join('\n\n'))}
if(existsSync('NOTICE'))files.NOTICE=readFileSync('NOTICE')
const digests={}
function save(name,bytes){ writeFileSync(join(out,name),bytes);digests[name]=hash(bytes) }
function gather(dir,relative='',data={}){
  for(const f of readdirSync(join(dir,relative),{withFileTypes:true}).sort((a,b)=>a.name<b.name?-1:1)){
    const file=join(relative,f.name)
    if(f.isDirectory())gather(dir,file,data)
    else{
      assert(f.isFile() && /^(index\.(js|html)|package\.json|(public\/)?(index\.html|(?:favicon|orbit)\.svg|assets\/[A-Za-z0-9_.-]+\.(css|js)))$/.test(file),'Unexpected release file '+file)
      const bytes=readFileSync(join(dir,file))
      assert(!/\/Users\/|-----BEGIN (?:RSA )?PRIVATE KEY-----|AKIA[A-Z0-9]{16}/.test(bytes.toString()),'Local data in '+file)
      data[file]=bytes
    }
  }
  return data
}
const epoch=new Date(2000,0,1)
for(const [name,dir] of Object.entries({frontend:'api/public',api:'api',monitor:'monitor',delivery:'delivery',bootstrap:'bootstrap'})){
 const content={...gather('dist/'+dir),...files}
 const zip=zipSync(content,{level:6,mtime:epoch})
 const checked=unzipSync(zip)
 for(const path of Object.keys(content))assert.equal(hash(checked[path]),hash(content[path]))
 save(name+'.zip',zip)
}
save('sbom.cdx.json',Buffer.from(JSON.stringify(sbom,null,2)+'\n'))
save('template.yaml',readFileSync('template.yaml'))
writeFileSync(join(out,'checksums.json'),JSON.stringify({version:pkg.version,inputs,lock:sha('package-lock.json'),digests},null,2)+'\n')
console.log('Verified five bundles + template, '+components.length+' locked dependencies. Unsigned until trusted release verification.')
