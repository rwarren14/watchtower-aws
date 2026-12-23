// SPDX-License-Identifier: Apache-2.0
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { collectInfoblox } from '../src/infoblox.ts'
import { getMatches, pruneSnapshots, retainedSnapshot } from '../src/infoblox-store.ts'
import { collect, type Report } from '../src/collector.ts'
import { keyFor } from '../src/account-ledger.ts'
import { feedAdmin } from '../src/feed-admin.ts'
import { day, domainKey, emptyPolicy, evidenceView, feedPolicy, filterRows, inspect, reviewEpoch, visibleRuns } from '../src/feed-policy.ts'
import { get, list, put, remove, write } from '../src/store.ts'
import { monitor } from '../src/monitor.ts'
import type { Entry,SourceHealth } from '../web/model.ts'

process.env.LOCAL_TEST='1'
const now=Date.now()
const start=now-3*day
const stamp=(ms:number)=>new Date(ms).toISOString().slice(0,10)
const ticket={actor:'test-id',account:'operator@example.test',accountRev:'one',sk:'session',sessionRev:'one'}
const invoke=(body:object)=>feedAdmin(new Request('https://local.example.test/api/feed-admin',{
  method:'POST',body:JSON.stringify({reason:'WT-10001',...body})
}),ticket)
const reset=async()=>{
  for (const pk of ['A','M','B','H','J','F','L','S','U']) {
    const rows=await list(pk)
    while(rows.length) assert.ok(await write(rows.splice(0,90).map(r=>remove(pk,r.sk,r.rev))))
  }
  await write([put({pk:'L',sk:keyFor(ticket.account),rev:'one'},null),put({pk:'U',sk:ticket.account,rev:'one'},null),put({pk:'S',sk:'session',rev:'one'},null)])
}
const csv=(n:number,kind='malicious',prefix='d')=>[
  'type,indicator,classification,detected_date',
  ...Array.from({length:n},(_,i)=>['domain',prefix+i+'.example.test',kind,stamp(start)].join(','))
].join('\n')
const response=(body:string)=>async()=>new Response(body)
const source:SourceHealth={id:'infoblox',name:'Infoblox',state:'ok',count:60_000,
  newest:stamp(start),attempted:start,digest:'one',success:start}
const fixtures:Report={catalog:'Unavailable',total:0,partial:false,detail:'',findings:[],leads:[]}
const report:Entry={id:'microsoft-abc',published:stamp(start),title:'Example',category:'Malicious host',confidence:'Moderate',
  summary:'Example',evidence:'Observation',checks:[],gap:'',sources:[{name:'Example',url:'https://publisher.example.test/1'}],
  indicators:[{name:'d1.example.test',role:'test',confidence:'Moderate',evidence:'Observation',
    infoblox:[{detected:stamp(start),classification:'malicious'}]}],
  updated:start,saved:true,revision:'r1',status:'Reviewed',baseline:false}

test('feed and exports keep monitor notes private without altering the stored finding', () => {
  const stored = {...report, gap:'internal note', indicators:[
    {...report.indicators[0], evidence:'Check current protective DNS policy.'}
  ]}
  const before = structuredClone(stored)
  for (const personal of [false, true]) {
    for (const exporting of [false, true]) {
      const [view] = evidenceView([stored], emptyPolicy(), personal, exporting, now)
      assert.equal(Object.hasOwn(view, 'gap'), false)
      assert.equal(view.indicators[0].evidence, 'Check current resolver policy.')
      assert.equal(view.revision, stored.revision)
      assert.equal(view.saved, stored.saved)
      assert.equal(view.status, stored.status)
    }
  }
  const [legacy] = evidenceView([{...stored, published:''}], emptyPolicy(), false, false, now)
  assert.equal(Object.hasOwn(legacy, 'gap'), false)
  assert.equal(legacy.indicators[0].evidence, 'Check current resolver policy.')
  assert.deepEqual(stored, before)
})

test('valid 60,000 → 500 dataset stays quarantined until exact operator approval',async()=>{
  await reset()
  const first=await collectInfoblox(undefined,start,response(csv(60000)))
  assert.equal(first.snapshot?.count,60000)
  const small=csv(500)
  const risk=await collectInfoblox(first.snapshot,start+day,response(small),emptyPolicy(),first.health)
  assert.equal(risk.health.state,'quarantined')
  assert.equal(risk.snapshot?.id,first.snapshot?.id)
  assert.equal(risk.health.count,60000)
  assert.equal(risk.health.success,start)
  const digest=risk.health.candidate!.digest
  assert.equal(await get('B','m#'+digest),undefined)
  assert.ok(await write([put({pk:'M',sk:'state',rev:'one',sources:[risk.health],infoblox:first.snapshot},null)]))
  const approve={action:'approve',rev:null,source:'infoblox',digest}
  assert.equal((await invoke({...approve,digest:'a'.repeat(64)})).status,409)
  assert.equal((await invoke(approve)).status,200)
  assert.equal((await invoke(approve)).status,409)
  const policy=await feedPolicy()
  const read=(body:string)=>collectInfoblox(first.snapshot,now,response(body),policy,risk.health)
  assert.equal((await read(csv(499))).health.state,'quarantined')
  assert.equal((await read('broken')).health.state,'invalid')
  assert.equal((await read(small)).snapshot?.count,500)
  const audit=await list('J')
  assert.equal(audit[0].action,'feed.approve')
  assert.doesNotMatch(JSON.stringify(audit),/operator@|\.example\.test/)
})

test('stable volume cannot mask classification change, content replacement or excessive rejections',async()=>{
  await reset()
  const first=await collectInfoblox(undefined,start,response(csv(30)))
  for (const data of [csv(30,'suspicious'),csv(30,'malicious','new'),csv(30)+'\n'+Array(40).fill('domain,.,malicious,invalid').join('\n')]) {
    const candidate=await collectInfoblox(first.snapshot,now,response(data),emptyPolicy(),first.health)
    assert.equal(candidate.health.state,'quarantined')
    assert.deepEqual(candidate.snapshot,first.snapshot)
  }
  assert.equal(inspect({...source,digest:'two',newest:stamp(start-day)},source,emptyPolicy()).state,'quarantined')
  assert.equal(inspect({...source,id:'talos',count:29,digest:'two'},{...source,id:'talos',count:30},emptyPolicy()).state,'ok')
  process.env.FEED_REVIEW_BASELINE='true'
  try {assert.equal(inspect(source,undefined,emptyPolicy()).state,'quarantined')}
  finally {delete process.env.FEED_REVIEW_BASELINE}
})

test('restoring an older snapshot preserves permanent observation withdrawals after 24 hours',async()=>{
  await reset()
  const a=(await collectInfoblox(undefined,start,response(csv(20)))).snapshot!
  const b=(await collectInfoblox(a,now,response(csv(21)))).snapshot!
  assert.ok(await write([put({pk:'M',sk:'state',rev:'one',infoblox:b},null)]))
  assert.equal((await invoke({action:'withdraw-observation',domain:'d1[.]example[.]test',rev:null})).status,200)
  assert.equal((await invoke({action:'restore',digest:a.id,rev:(await feedPolicy()).rev})).status,200)
  await pruneSnapshots(start+120*day)
  assert.equal((await retainedSnapshot(a.id)).id,a.id)
  const policy=await feedPolicy()
  const restored=await collectInfoblox(b,now,async()=>assert.fail('must not fetch when pinned'),policy)
  assert.equal(restored.snapshot?.id,a.id)
  const matches=await getMatches(a,['d1.example.test'])
  assert.equal(matches.get('d1.example.test')![0].provenance!.snapshot,a.id)
  assert.equal(filterRows([{name:'d1.example.test',evidence:[]}],policy).length,0)
  assert.equal(evidenceView([report],policy,false,false)[0].indicators[0].infoblox,undefined)
  assert.ok(policy.states[domainKey('d1.example.test')])
  assert.equal((await invoke({action:'resume',source:'infoblox',rev:policy.rev})).status,200)
  await pruneSnapshots(start+120*day)
  await assert.rejects(retainedSnapshot(a.id))
  assert.equal((await retainedSnapshot(b.id)).id,b.id)
})

test('withdrawals, stale reviews and public source grants apply independently before grouping and exporting', async()=>{
  await reset()
  const other={...report,id:'microsoft-b'}
  await write([put({pk:'A',sk:report.id,rev:'one',entry:report},null)])
  assert.equal((await invoke({action:'retracted',finding:report.id,rev:null})).status,200)
  const policy=await feedPolicy()
  assert.equal((await invoke({action:'clear',finding:report.id,rev:policy.rev})).status,409)
  const history=evidenceView([report,other],policy,false,false)
  assert.equal(history[0].lifecycle,'retracted')
  assert.ok(history[0].saved)
  assert.deepEqual(evidenceView([report,other],policy,false,true).map(r=>r.id),[other.id])
  for(const state of ['archived','disputed'] as const){
    policy.states[other.id]={state,revision:'r1',changed:now}
    assert.equal(evidenceView([other],policy,false,true).length,0)
  }
  const stale={...other,published:stamp(now-200*day)}
  policy.states[other.id]={state:'reviewed',revision:'r1',changed:now}
  assert.notEqual(reviewEpoch(policy,now),reviewEpoch(policy,now+day))
  assert.equal(evidenceView([stale],policy,false,true,now).length,1)
  assert.equal(evidenceView([stale],policy,false,true,now+day).length,0)
  assert.equal(evidenceView([{...stale,revision:'r2'}],policy,false,true,now).length,0)
  assert.equal(evidenceView([{...stale,published:stamp(now-400*day)}],policy,false,true,now).length,0)
  process.env.RESTRICTED_FEEDS='microsoft,infoblox'
  try {
    assert.equal(evidenceView([other],policy,true,false).length,0)
    assert.equal(evidenceView([other],policy,true,true).length,0)
    assert.equal(evidenceView([other],policy,false,true).length,1)
    assert.equal(visibleRuns([{id:'test',catalog:'',detail:'',checked:start,outcome:'Complete',total:1,count:0,sources:[source]}],true)[0].sources!.length,0)
  } finally {delete process.env.RESTRICTED_FEEDS}
})

test('per-source pause avoids fetch and degradation deduplicates independently',async()=>{
  await reset()
  assert.equal((await invoke({action:'pause',source:'infoblox',rev:null})).status,200)
  const calls:string[]=[]
  const result=await collect(start,async input=>{calls.push(String(input));return new Response('',{status:503})},{checked:now,policy:await feedPolicy()})
  assert.equal(result.sources.at(-1)?.state,'paused')
  assert.ok(calls.length)
  assert.ok(!calls.some(url=>url.includes('infoblox')))
  const notices:string[]=[]
  const run=(n:number,state:SourceHealth['state'])=>monitor({checked:start+n*3600000,
    read:async()=>({...fixtures,partial:state==='quarantined',sources:[{...source,state}]}),
    publish:async n=>{notices.push(n.id)}})
  await run(0,'ok')
  await run(1,'quarantined')
  await run(2,'quarantined')
  assert.equal(notices.length,1)
  await run(3,'ok')
  assert.equal(notices.length,2)
  assert.equal((await list('H'))[0].ttl,Math.floor((start+90*day)/1000))
  await write([put({pk:'L',sk:'controls',rev:'one',settings:{collection:true}},null)])
  await monitor({checked:now,read:async()=>assert.fail(),publish:async()=>assert.fail()})
})

test('sanitized quarantine TTL and revision isolate history-only refreshes',async()=>{
  await reset()
  const read=async()=>({...fixtures,partial:true,sources:[inspect({...source,digest:'new',count:150},source,emptyPolicy())]})
  const publish=async()=>{}
  await monitor({checked:start,read,publish})
  const version=(await get('M','state'))?.dataVersion
  assert.ok(version)
  await monitor({checked:start+3600000,read,publish})
  assert.equal((await get('M','state'))?.dataVersion,version)
  const candidates=await list('M',10,false,['quarantine#','quarantine#~'])
  assert.equal(candidates.length,1)
  assert.equal(candidates[0].ttl,Math.floor((start+30*day)/1000))
  assert.equal(candidates[0].candidates[0].previous,60000)
  await monitor({checked:now,read:async()=>({...fixtures,findings:[report]}),publish})
  assert.notEqual((await get('M','state'))?.dataVersion,version)
})

test('short schedules keep unique slots and suppress duplicates within a slot',async()=>{
  await reset()
  process.env.SCHEDULE_MINUTES='15'
  try {
    const run=(n:number)=>monitor({checked:start+n*60000,read:async()=>fixtures,publish:async()=>assert.fail()})
    const a=await run(0)
    const b=await run(15)
    assert.ok(a&&b)
    assert.notEqual(a.id,b.id)
    assert.equal(await run(15),undefined)
  }finally{delete process.env.SCHEDULE_MINUTES}
})

test('restricted history discloses no legacy lead, hidden source summary, candidate or unknown field',()=>{
  const run={
    id:'legacy',checked:start,outcome:'Partial' as const,catalog:'secret-version',total:9911,
    count:512,detail:'read secret-source',privateField:'secret-data',
    leads:[
      {title:'secret-legacy',url:'https://secret.example.test/',published:'2025-01-01'},
      {sourceId:'microsoft',title:'secret-lead',url:'https://secret.example.test/',published:'2025-01-01'},
      {sourceId:'huntress',title:'fixture',url:'https://allowed.example.test/',published:'2025-01-01'}
    ],
    sources:[{...source,id:'kev',name:'secret-catalog'},{...source,id:'huntress',name:'Huntress',digest:'secret-digest',
      candidate:{digest:'secret-item',detected:start,count:10}}]
  }
  process.env.RESTRICTED_FEEDS='kev,microsoft'
  try {
    const [filtered]=visibleRuns([run],true)
    assert.doesNotMatch(JSON.stringify(filtered),/secret/)
    assert.equal(filtered.total,0)
    assert.equal(filtered.count,0)
    assert.equal(filtered.leads?.length,1)
    assert.equal(visibleRuns([run],false)[0].leads?.length,3)
    process.env.RESTRICTED_FEEDS='ms-typo'
    assert.equal(visibleRuns([run],true)[0].leads?.length,0)
  } finally {delete process.env.RESTRICTED_FEEDS}
})

test('a correction removes one exact report/domain pair without altering sibling evidence',async()=>{
  await reset()
  const child={...report.indicators[0],name:'child.d1.example.test'}
  const row={...report,indicators:[...report.indicators,child]}
  const other={...report,id:'microsoft-def'}
  await write([put({pk:'A',sk:row.id,rev:'one',entry:row},null)])
  const cmd={action:'withdraw-indicator',finding:row.id,rev:null}
  assert.equal((await invoke({...cmd,domain:'missing.example.test'})).status,404)
  assert.equal((await invoke({...cmd,domain:'D1[.]example[.]test.'})).status,200)
  const policy=await feedPolicy()
  const [first,second]=evidenceView([row,other],policy,false,true)
  assert.deepEqual(first.indicators.map(i=>i.name),[child.name])
  assert.deepEqual(second.indicators.map(i=>i.name),['d1.example.test'])
  assert.equal(evidenceView([report],policy,false,true).length,0)
  assert.equal(evidenceView([report],policy,false,false)[0].lifecycle,'retracted')
  assert.deepEqual((await get('A',row.id))?.entry,row)
})
