import { strict as assert } from 'node:assert'
import { randomBytes } from 'node:crypto'
import test from 'node:test'
import type { APIGatewayProxyEventV2 } from 'aws-lambda'
import { handler } from '../src/api.ts'
import { bootstrap, deliver } from '../src/identity.ts'
import { put, write, get } from '../src/store.ts'

const origin = 'https://app.example.test'
Object.assign(process.env, {
  LOCAL_TEST:'1',APP_ORIGIN:origin,OWNER_EMAIL:'owner@example.test',SENDER_EMAIL:'sender@example.test'
})

async function invoke(path:string,cookie?:string,data?:object,sender=origin) {
  const [rawPath,rawQueryString=''] = path.split('?')
  return handler({
    version:'2.0', routeKey:'$default', isBase64Encoded:false, rawPath, rawQueryString, headers:{origin:sender,'content-type':'application/json','x-watch':'browser'},
    requestContext:{
      accountId:'fixture',apiId:'fixture',domainName:'app.example.test',domainPrefix:'app',
      stage:'$default',requestId:'test',routeKey:'$default',time:'test',timeEpoch:Date.now(),
      http:{path:rawPath,protocol:'HTTP/1.1',userAgent:'test',sourceIp:'192.0.2.21',method:data?'POST':'GET'}},cookies:cookie?[cookie]:[],
    body:data?JSON.stringify(data):undefined
  } satisfies APIGatewayProxyEventV2)
}

test('HTTP API cookies, role restrictions, pagination, conditional review and logout work together', async () => {
  const enroll = async (url:string) => {
    const token = new URL(url).hash.slice(8)
    const res=await invoke('/api/account',undefined,{action:'accept',token,password:randomBytes(18).toString('hex')})
    assert.equal(res.statusCode,200)
    return res.cookies![0].split(';')[0]
  }
  const owner=await enroll((await bootstrap()).url)
  const email='viewer@example.test'
  const created=await invoke('/api/users',owner,{action:'create',email,role:'viewer'})
  const version=JSON.parse(created.body!).users.find((r:any)=>r.email===email).version
  assert.equal((await invoke('/api/users',owner,{action:'send',email,version})).statusCode,200)
  let url=''
  await deliver(async (_,link)=>{url=link})
  const viewer=await enroll(url)
  assert.equal((await invoke('/api/users',viewer)).statusCode,403)
  const seed=(id:string)=>put({pk:'A',sk:id,rev:'v1',entry:{id,revision:'one',saved:false,status:'New'}},null)
  assert.ok(await write(Array.from({length:100},(_,i)=>seed('a'+String(i).padStart(3,'0')))))
  assert.ok(await write([seed('z')]))
  const first=JSON.parse((await invoke('/api/feed',viewer)).body!)
  assert.equal(first.alerts.length,100)
  assert.equal(first.iocSender,'')
  assert.equal(JSON.parse((await invoke('/api/feed?cursor='+first.next,viewer)).body!).alerts[0].id,'z')
  const edit={id:'z',revision:'one',saved:true}
  assert.equal((await invoke('/api/feed',viewer,edit)).statusCode,403)
  assert.equal((await invoke('/api/feed',owner,edit,'https://evil.example.test')).statusCode,403)
  assert.equal((await invoke('/api/feed',owner,{...edit,revision:'old'})).statusCode,409)
  assert.equal((await invoke('/api/feed',owner,edit)).statusCode,200)
  assert.equal((await get('A','z'))?.entry.saved,true)
  assert.equal((await invoke('/api/account',owner,{action:'logout'})).statusCode,200)
  assert.equal((await invoke('/api/feed',owner)).statusCode,401)
})
