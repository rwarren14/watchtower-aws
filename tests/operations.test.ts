// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict'
import test from 'node:test'
import {randomBytes,randomUUID} from 'node:crypto'
import {handler} from '../src/api.ts'
import {bootstrap} from '../src/identity.ts'
import {compatible,get,list,put,write} from '../src/store.ts'
import type {APIGatewayProxyEventV2} from 'aws-lambda'

const origin='https://ops.example.test'
Object.assign(process.env,{APP_ORIGIN:origin,LOCAL_TEST:'1',ALLOW_PUBLIC_SIGNUP:'true',
  OWNER_EMAIL:'director@example.test',SENDER_EMAIL:'sender@example.test',REQUIRE_ADMIN_MFA:'false'})
async function call(path:string, cookie:string, body?:object, client?:string){
  const [rawPath,rawQueryString='']=('/api/'+path).split('?')
  const result=await handler({version:'2.0',routeKey:'$default',isBase64Encoded:false,rawPath,rawQueryString,headers:{origin,'x-watch-api':client,'content-type':'application/json','x-watch':'browser'},
    cookies:[cookie],requestContext:{accountId:'fixture',apiId:'fixture',domainName:'example.test',domainPrefix:'ops',
      requestId:'fixture',routeKey:'$default',stage:'$default',time:'test',timeEpoch:Date.now(),
      http:{protocol:'HTTP/1.1',userAgent:'fixture',path:rawPath,sourceIp:'192.0.2.42',method:body?'POST':'GET'}},
    body:body?JSON.stringify(body):undefined} satisfies APIGatewayProxyEventV2)
  return {status:result.statusCode, data:JSON.parse(result.body!),cookie:result.cookies?.[0].split(';')[0]||''}
}
const password=()=>randomBytes(24).toString('hex')
const filters={query:'',confidence:'All confidence',status:'All statuses',source:'All sources',savedOnly:false,hostsOnly:false}
const finding=(id:string)=>put({pk:'A',sk:id,rev:randomUUID(),entry:{id,revision:'a',updated:Date.now(),saved:false,
  title:'Sample report',published:new Date().toISOString().slice(0,10),category:'Malicious host',
  status:'New',confidence:'Moderate',indicators:[{name:id+'.example.test',confidence:'Moderate',role:'Test'}],
  sources:[{name:'Example',url:'https://example.test/'}]}},null)

test('sync and export honor identity, personal revisions, paused controls and source decisions on every page',async()=>{
  const setup=await bootstrap()
  const owner=(await call('account','',{action:'accept',token:new URL(setup.url).hash.slice(8),password:password()})).cookie
  const user=(await call('account','',{action:'register',username:'fixture_user',password:password()})).cookie
  assert.ok(owner&&user)
  assert.ok(await write(Array.from({length:100},(_,i)=>finding('report'+i))))
  assert.ok(await write([finding('zz'),put({pk:'M',sk:'state',rev:'v1',dataVersion:'d1'},null)]))
  const initial=(await call('feed',user)).data
  assert.equal((await call('feed?since='+initial.version,user)).data.unchanged,true)
  assert.ok(await write([put({pk:'M',sk:'state',rev:'v2',dataVersion:'d1'},'v1')]))
  const quiet=(await call('feed?since='+initial.version+'&content='+initial.contentVersion,user)).data
  assert.equal(quiet.historyOnly,true);assert.deepEqual(quiet.alerts,[])
  const edit={id:'zz',revision:'a',saved:true}
  assert.equal((await call('feed',user,edit)).status,200)
  const refreshed=(await call('feed?since='+quiet.version+'&content='+quiet.contentVersion,user)).data
  assert.ok(!refreshed.unchanged&&!refreshed.historyOnly)
  const request={version:refreshed.version,scope:'hosts',filters}
  const preview=await call('export',user,request)
  assert.equal(preview.status,200)
  assert.equal(preview.data.alerts.length,100)
  const next={...request,seal:preview.data.seal,cursor:preview.data.next}
  assert.equal((await call('export',user,next)).data.alerts[0].id,'zz')
  assert.equal((await call('export',owner,next)).status,409)
  assert.equal((await call('export',user,{...next,filters:{...filters,query:'changed'}})).status,409)
  const release={...request,seal:preview.data.seal,release:true,purpose:'download'}
  assert.equal((await call('export',user,release)).status,200)
  assert.ok((await list('J')).some(r=>r.action==='export.download'))
  const change={control:'exports',suspend:true,reason:'CASE-1000',rev:null}
  assert.equal((await call('controls',user,change)).status,403)
  const pause=await call('controls',owner,change)
  assert.equal(pause.status,200)
  assert.equal((await call('export',user,next)).status,403)
  assert.equal((await call('export',user,release)).status,403)
  assert.equal((await call('controls',owner,change)).status,409)
  const resume=await call('controls',owner,{...change,suspend:false,rev:pause.data.rev})
  assert.equal((await call('export',user,release)).status,409)
  const active={...request,version:(await call('feed',user)).data.version}
  const opened=(await call('export',user,active)).data
  const withdraw=await call('feed-admin',owner,{action:'retracted',finding:'zz',reason:'CASE-1001',rev:null})
  assert.equal(withdraw.status,200)
  assert.equal((await call('export',user,{...active,cursor:opened.next,seal:opened.seal})).status,409)
  const readOnly=await call('controls',owner,{...change,control:'readOnly',rev:resume.data.rev})
  assert.equal((await call('feed',user,edit)).status,423)
  assert.equal((await call('feed',user)).status,200)
  const preview2={...request,version:(await call('feed',user)).data.version}
  const last=await call('export',user,preview2)
  assert.equal(last.status,200)
  assert.equal((await call('controls',owner,{...change,control:'sessions',rev:readOnly.data.rev})).status,200)
  assert.equal((await call('export',user,{...preview2,seal:last.data.seal,release:true})).status,401)
  assert.equal((await call('feed',owner)).status,401)
  assert.ok((await get('L','controls'))?.settings.revokedBefore)
})

test('edge config rejects direct requests without reaching a secret service',async t=>{
  process.env.ORIGIN_SECRET_ARN='fixture'
  t.after(()=>{delete process.env.ORIGIN_SECRET_ARN})
  assert.equal((await call('account','')).status,403)
})

test('cached clients must refresh before receiving protected production data',async()=>{
  process.env.REQUIRE_ADMIN_MFA='true'
  try {
    assert.equal((await call('feed','')).status,409)
    assert.equal((await call('feed','',undefined,'2')).status,409)
    assert.equal((await call('feed','',undefined,'1')).status,401)
  } finally { process.env.REQUIRE_ADMIN_MFA='false' }
})

test('versionless data remains readable while unknown data and evidence formats stop the worker',()=>{
  const old={pk:'A',sk:'legacy',rev:'v0'}
  assert.equal(compatible(old),old)
  assert.equal(put(old,'v0').row.pk,'A')
  assert.throws(()=>put({...old,recordVersion:2},'v0'),/Unsupported/)
  assert.throws(()=>compatible({...old,evidenceVersion:2}),/Unsupported/)
})
