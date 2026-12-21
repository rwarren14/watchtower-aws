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

test('self-registered Analysts have independent review state on each feed page and each revision', async t => {
  process.env.ALLOW_PUBLIC_SIGNUP='true'
  t.after(()=>{delete process.env.ALLOW_PUBLIC_SIGNUP})
  const signup=async (username:string)=>{
    const input={action:'register',username,password:randomBytes(18).toString('hex')}
    const res=await invoke('/api/account',undefined,input)
    assert.equal(res.statusCode,200)
    return res.cookies![0].split(';')[0]
  }
  const one=await signup('first_reader')
  const two=await signup('reader-two')
  const id='zz-private'
  const entry={id,revision:'r1',saved:true,status:'Reviewed'}
  const seed=(sk:string)=>put({pk:'A',sk,rev:'t1',entry:{...entry,id:sk}},null)
  // Force a second page even when this test runs by itself.
  assert.ok(await write(Array.from({length:100},(_,i)=>seed('t'+String(i).padStart(3,'0')))))
  assert.ok(await write([seed(id)]))
  const read=async(cookie:string)=>{
    let cursor=''
    do {
      const result=await invoke('/api/feed'+(cursor?'?cursor='+cursor:''),cookie)
      assert.equal(result.statusCode,200)
      const page=JSON.parse(result.body!)
      assert.equal(page.role,'analyst')
      assert.equal(page.iocSender,'')
      assert.equal(page.personalReviews,true)
      const match=page.alerts.find((r:typeof entry)=>r.id===id)
      if(match){assert.ok(cursor);return match}
      cursor=page.next
    }while(cursor)
    assert.fail('Finding missing')
  }
  const edit={id,revision:'r1'}
  const save={...edit,saved:true}
  assert.deepEqual(await read(one),{...edit,status:'New',saved:false})
  assert.equal((await invoke('/api/feed',one,{...save,owner:'reader-two'})).statusCode,400)
  assert.equal((await invoke('/api/feed',one,save)).statusCode,200)
  assert.equal((await invoke('/api/feed',one,{...edit,status:'In review'})).statusCode,200)
  assert.deepEqual(await read(one),{...save,status:'In review'})
  assert.deepEqual(await read(two),{...edit,saved:false,status:'New'})
  assert.equal((await invoke('/api/feed',two,{...edit,status:'Reviewed'})).statusCode,200)
  assert.deepEqual(await read(two),{...edit,saved:false,status:'Reviewed'})
  assert.deepEqual((await get('A',id))?.entry,entry)
  assert.ok(await write([put({pk:'A',sk:id,rev:'t2',entry:{...entry,revision:'r2',saved:false}},'t1')]))
  assert.equal((await invoke('/api/feed',one,save)).statusCode,409)
  assert.deepEqual(await read(one),{id,revision:'r2',status:'New',saved:true})
  assert.deepEqual(await read(two),{id,revision:'r2',status:'New',saved:false})
  assert.equal((await invoke('/api/feed',one,{id,revision:'r2',saved:false})).statusCode,200)
  assert.deepEqual(await read(one),{id,revision:'r2',status:'New',saved:false})
  assert.equal((await get('A',id))?.rev,'t2')
})
