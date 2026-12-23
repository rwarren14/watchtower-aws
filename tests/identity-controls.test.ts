// SPDX-License-Identifier: Apache-2.0
import test from 'node:test'
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import type { APIGatewayProxyEventV2 } from 'aws-lambda'
import { handler } from '../src/api.ts'
import { bootstrap, deliver } from '../src/identity.ts'
import { get, list, put, write } from '../src/store.ts'

const origin='https://app.example.test'
Object.assign(process.env,{LOCAL_TEST:'1',OWNER_EMAIL:'owner@example.test',APP_ORIGIN:origin,REQUIRE_ADMIN_MFA:'false'})
const member='analyst@example.test', password=randomBytes(20).toString('hex')
function call(path:string,cookie='',body?:object) {
  return handler({
    version:'2.0',routeKey:'$default',rawPath:'/api/'+path, rawQueryString:'',cookies:cookie?[cookie]:[],isBase64Encoded:false,
    headers:{origin,'x-watch':'browser','content-type':'application/json'},
    requestContext:{accountId:'fixture',apiId:'fixture',domainName:'app.example.test',domainPrefix:'app',
      stage:'$default',requestId:'case',routeKey:'$default',time:'test',timeEpoch:Date.now(),
      http:{path:'/api/'+path,protocol:'HTTP/1.1',userAgent:'fixture',method:body?'POST':'GET',sourceIp:'192.0.2.72'}},
    body:body?JSON.stringify(body):undefined
  } satisfies APIGatewayProxyEventV2)
}
async function signIn(body:object) {
  const response=await call('account','',body)
  assert.equal(response.statusCode,200)
  return response.cookies![0].split(';')[0]
}
const accept=(url:string)=>signIn({action:'accept',token:url.split('=')[1],password})

test('export release rejects changed roles and restored access, invitation withdrawal persists and revocation survives replay',async()=>{
  const owner=await accept((await bootstrap()).url)
  const change=async(action:string,role?:string)=>{
    const row=await get('U',member)
    const response=await call('users',owner,{action,email:member,version:row?.rev,role})
    assert.equal(response.statusCode,200)
  }
  await change('create','analyst')
  await change('send')
  let link=''
  const send=async(_:string,url:string)=>{link=url}
  await deliver(send)
  const old=(await get('U',member))!
  const withdrawn=link
  await change('revoke')
  await write([put(old,null)])
  assert.equal((await call('account','',{action:'accept',password,token:withdrawn.split('=')[1]})).statusCode,410)
  // Restore the correct application state after the stale backup rehearsal.
  const {remove}=await import('../src/store.ts')
  await write([remove('U',member,old.rev)])
  await change('create','analyst')
  await change('send')
  await deliver(send)
  const analyst=await accept(link)
  const version=JSON.parse((await call('feed',analyst)).body!).version
  const exportReq={scope:'hosts',version,filters:{query:'',source:'All sources',confidence:'All confidence',status:'All statuses',savedOnly:false,hostsOnly:false}}
  const page=await call('export',analyst,exportReq)
  assert.equal(page.statusCode,200)
  const release={...exportReq,release:true,seal:JSON.parse(page.body!).seal}
  assert.equal((await call('export',analyst,release)).statusCode,200)
  await change('role','viewer')
  assert.equal((await call('export',analyst,release)).statusCode,401)
  const viewer=await signIn({action:'login',username:member,password})
  assert.equal((await call('export',viewer,release)).statusCode,403)
  const before=(await get('U',member))!
  await change('disable')
  const disabled=(await get('U',member))!
  await write([put(before,disabled.rev)])
  assert.equal((await call('feed',viewer)).statusCode,401)
  assert.equal((await call('account','',{action:'login',username:member,password})).statusCode,403)
  await write([put(disabled,before.rev)])
  assert.ok((await list('J')).some(r=>r.action==='login'&&r.result==='denied'))
  const changeFlag=async(control:string,suspend:boolean)=>{
    const rev=(await get('L','controls'))?.rev??null
    return call('controls',owner,{control,suspend,rev,reason:'CASE-12345'})
  }
  assert.equal((await changeFlag('readOnly',true)).statusCode,200)
  assert.equal((await call('users',owner,{action:'restore',email:member,version:disabled.rev})).statusCode,403)
  assert.equal((await changeFlag('exports',true)).statusCode,200)
  assert.equal((await call('account',owner,{action:'personal'})).statusCode,403)
  assert.equal((await changeFlag('readOnly',false)).statusCode,200)
  assert.equal((await changeFlag('sessions',true)).statusCode,200)
  assert.equal((await call('feed',owner)).statusCode,401)
  assert.equal((await call('feed',viewer)).statusCode,401)
})
