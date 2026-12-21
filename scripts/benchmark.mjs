// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict'
import { randomBytes,randomUUID } from 'node:crypto'
import { handler } from '../src/api.ts'
import { put,write,localReadCount } from '../src/store.ts'
import { hash,decision } from '../src/account-ledger.ts'
if(process.env.AWS_LAMBDA_FUNCTION_NAME||process.env.ORIGIN_SECRET_ARN)throw Error('Local use only')
Object.assign(process.env,{LOCAL_TEST:'1',APP_ORIGIN:'https://bench.example.test'})
const now=Date.now(), cookies=[]
for(let i=0;i<100;i++){
 const token=randomBytes(32).toString('hex')
 const user={pk:'U',sk:'sample'+i,delivery:'self',active:true,role:'analyst',owner:false,id:randomUUID(),rev:randomUUID()}
 const row={pk:'S',sk:hash(token),email:user.sk,issued:now,expires:now+3600000,version:user.rev,rev:randomUUID()}
 assert(await write([put(user,null),decision(user,null),put(row,null)]))
 cookies.push('__Host-watch='+token)
}
async function request(cookie,query=''){
 const t=performance.now()
 const r=await handler({rawPath:'/api/feed',rawQueryString:query,cookies:[cookie],headers:{},
   requestContext:{http:{method:'GET',sourceIp:'192.0.2.81'}}})
 assert.equal(r.statusCode,200)
 return {ms:performance.now()-t,bytes:Buffer.byteLength(r.body),data:JSON.parse(r.body)}
}
function totals(measures){
 const sorted=measures.map(m=>m.ms).sort((a,b)=>a-b)
 return {p95ms:+sorted[Math.ceil(.95*sorted.length)-1].toFixed(2),bytes:measures.reduce((sum,m)=>sum+m.bytes,0)}
}
let filled=0
for(const n of [1000,10000,50000]){
 while(filled<n){
  const ops=Array.from({length:100},()=>{
   const id='demo-'+String(filled++).padStart(6,'0')
   return put({pk:'A',sk:id,rev:'r1',entry:{id,revision:'rev1',published:new Date().toISOString().slice(0,10),
     title:'Fictional report',confidence:'Moderate',status:'New',updated:now,summary:'Synthetic '.repeat(60),
     sources:[{name:'Example',url:'https://example.test/'}],indicators:[{name:id+'.example.test',role:'Example',confidence:'Moderate'}]}},null)
  })
  assert(await write(ops))
 }
 const start=localReadCount()
 let cursor='',pages=0,bytes=0,count=0
 do {
  const m=await request(cookies[0],'cursor='+cursor)
  bytes+=m.bytes; count+=m.data.alerts.length; pages++;cursor=m.data.next
 }while(cursor)
 assert.equal(count,n)
 const referenceReads=localReadCount()-start
 for(const users of [10,25,50,100]){
  const active=cookies.slice(0,users)
  const first=await Promise.all(active.map(c=>request(c)))
  const baseline=localReadCount()
  const probes=await Promise.all(first.map((m,i)=>request(active[i],'since='+m.data.version)))
  assert(probes.every(m=>m.data.unchanged))
  const reduction=100*(1-probes.length/(users*pages))
  console.log(JSON.stringify({findings:n,users,fullPages:pages,oneRefreshBytes:bytes,oneRefreshReads:referenceReads,
    pageP95:totals(first).p95ms,probeP95:totals(probes).p95ms,probeRequests:probes.length,probeBytes:totals(probes).bytes,
    probeReads:localReadCount()-baseline,reduction:+reduction.toFixed(2),rssMiB:Math.round(process.memoryUsage().rss/1048576)}))
  if(n===10000)assert(reduction>=90)
 }
}
