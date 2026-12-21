// SPDX-License-Identifier: Apache-2.0
import { isIP } from 'node:net'
import { SecretsManagerClient, GetSecretValueCommand } from '@aws-sdk/client-secrets-manager'
import { feedAdmin } from './feed-admin.ts'
import { feedPolicy, reviewEpoch, evidenceView, allowed, visibleRuns, filterRows } from './feed-policy.ts'
import { snapshot as selectFindings } from '../web/results.ts'
import { controls, operate } from './controls.ts'
import { createHash, timingSafeEqual, randomUUID } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { join } from 'node:path'
import type { APIGatewayProxyEventV2, APIGatewayProxyStructuredResultV2 } from 'aws-lambda'
import { z } from 'zod'
import { account, session, users, audit, fresh } from './identity.ts'
import { check, get, list, page, put, write, type Row } from './store.ts'
import { getMatches, reviewPage, type Snapshot } from './infoblox-store.ts'
import { defang, type Entry, type Run } from '../web/model.ts'

const review = z.object({id:z.string().min(1).max(128), revision:z.string().min(1).max(128)})
const update = z.union([
  review.extend({status:z.enum(['New','In review','Reviewed'])}).strict(),
  review.extend({saved:z.boolean()}).strict()
])
const fail = (error:string,status:number) => Response.json({ error }, { status })

// A new report revision reopens the case but keeps the bookmark. Never fill
// gaps using the invited team's review state, even on the first page load.
function personalState(row: Row | undefined, revision: string) {
  return {
    status: row?.revision === revision ? row.status : 'New',
    saved: row?.saved === true
  }
}

// Enrichment belongs to a published snapshot, never to a persisted review revision.
async function enrich(alerts: Entry[], snapshot?: Snapshot) {
  if (!snapshot) return
  const names = new Set(alerts.flatMap(a => a.indicators?.map(i => i.name) ?? []))
  if (!names.size) return
  const matches = await getMatches(snapshot, [...names])
  for (const alert of alerts) {
    for (const indicator of alert.indicators ?? []) {
      const evidence = matches.get(indicator.name.toLowerCase().replaceAll('[.]', '.').replace(/\.$/, ''))
      if (evidence?.length) indicator.infoblox = evidence
    }
  }
}

async function browse(params: URLSearchParams, snapshot: Snapshot|undefined, policy: Awaited<ReturnType<typeof feedPolicy>>) {
  if (!snapshot || params.get('snapshot') !== snapshot.id)
    return fail('The source changed. Refresh Monitor history and try again.', 409)
  const raw = params.get('offset') ?? '0'
  if (!/^(0|[1-9]\d{0,5})$/.test(raw) || Number(raw) >= snapshot.count || Number(raw) % 25)
    return fail('Invalid review page.',400)
  const rows = await reviewPage(snapshot, Number(raw))
  return Response.json({ rows: filterRows(rows,policy).map(r => ({...r, name:defang(r.name)})) })
}

type Live = NonNullable<Awaited<ReturnType<typeof session>>>
const digest=(...parts:unknown[])=>createHash('sha256').update(JSON.stringify(parts)).digest('hex')
const invalidated=()=>fail('Access, filters or intelligence changed. Discard partial results and sync again.',409)

async function revision(live:Live){
  const [state,policy,flags,edits]=await Promise.all([
    get('M','state'),feedPolicy(),controls(),get('V',live.user.personal||'team')
  ])
  const version=digest(state?.rev,policy.rev,reviewEpoch(policy),flags.rev,edits?.rev,live.user.rev,live.ticket.sk,
    process.env.RESTRICTED_FEEDS,Math.floor(Date.now()/86400000))
  const contentVersion=digest(state?.pending?state.rev:state?.dataVersion||state?.rev,
    state?.infoblox?.id,policy.rev,reviewEpoch(policy),flags.rev,edits?.rev,live.user.rev,live.ticket.sk,
    process.env.RESTRICTED_FEEDS,Math.floor(Date.now()/86400000))
  return {state,policy,flags,version,contentVersion}
}
const filters=z.object({query:z.string().max(500),source:z.string().max(160),
  confidence:z.string().max(64),status:z.string().max(64),savedOnly:z.boolean(),hostsOnly:z.boolean()}).strict()
const exportSchema=z.object({filters,version:z.string().length(64),scope:z.enum(['hosts','findings','draft']),
  cursor:z.string().max(128).optional(),seal:z.string().optional(),release:z.boolean().optional(),purpose:z.enum(['download','draft']).optional()}).strict()

// Each export page and the final release are bound to the live session,
// current controls, source policy, review revision, filters and scope.
async function feed(req:Request,exporting=false) {
  const live=await session(req)
  if(!live)return fail('Sign in to read findings.',401)
  const {user,ticket}=live, personal=user.personal
  const {state,policy,flags,version,contentVersion}=await revision(live)
  if(req.method==='GET'||exporting){
    const params=new URL(req.url).searchParams
    const job=exporting?exportSchema.safeParse(await req.json().catch(()=>null)).data:undefined
    if(exporting && !job)return fail('Invalid export request.',400)
    if(job && (user.role==='viewer'||flags.exports||flags.email&&(job.scope==='draft'||job.purpose==='draft')))return fail('Export unavailable.',403)
    if(job && (job.version!==version||state?.pending))return invalidated()
    const seal=job && digest(ticket.sk,version,job.filters,job.scope)
    if(job && (job.release||job.cursor) && job.seal!==seal)return invalidated()
    if(job?.release){
      await audit(user.id,job.purpose==='draft'?'export.draft':'export.download',job.scope)
      const current=await session(req)
      if(!current || (await revision(current)).version!==version)return invalidated()
      return Response.json({ok:true,seal})
    }
    if(!job && params.get('since')===version)return Response.json({unchanged:true,version})
    const cursor=job?.cursor||params.get('cursor')||undefined
    if(cursor && !/^[a-zA-Z0-9_-]{1,128}$/.test(cursor))return fail('Invalid cursor.',400)
    const snapshot:Snapshot|undefined=allowed('infoblox',!!personal)?state?.infoblox:undefined
    if(!job && (params.has('snapshot')||params.has('offset'))){
      if(user.role==='viewer'||!allowed('infoblox',!!personal))return fail('Dataset unavailable.',403)
      const response=await browse(params,snapshot,policy)
      const current=await session(req)
      if(!current || (await revision(current)).version!==version)return invalidated()
      return response
    }
    const historyOnly=!job&&!cursor&&params.get('content')===contentVersion
    const [findings,history]=await Promise.all([historyOnly?{rows:[],next:undefined}:page('A',cursor),cursor||job?[]:list('H',50,true)])
    const rows=findings.rows
    const states=personal&&rows.length?await list(personal,Infinity,false,[rows[0].sk,rows[rows.length-1].sk]):[]
    const byFinding=new Map(states.map(r=>[r.sk,r]))
    const raw=rows.map(row=>personal?{...row.entry,...personalState(byFinding.get(row.sk),row.entry.revision)}:row.entry)
    await enrich(raw,snapshot)
    const alerts=evidenceView(raw,policy,!!personal,exporting)
    const current=await session(req)
    if(!current||(await revision(current)).version!==version)return invalidated()
    if(job) {
      const selection=selectFindings(alerts,job.filters)
      if(job.scope!=='findings'){
        const matched=new Set(selection.groups.flatMap(g=>g.evidence.map(e=>e.i)))
        selection.findings=selection.findings.map(a=>({...a,indicators:a.indicators.filter(i=>matched.has(i))})).filter(a=>a.indicators.length)
      }
      return Response.json({alerts:selection.findings,next:findings.next,seal})
    }
    const runs=visibleRuns(history.map(row=>{
      const run:Run=row.run
      return {...run,sources:run.sources?.map(({digest,...publicData})=>publicData)}
    }),!!personal)
    return Response.json({
      role:user.role,owner:user.owner,personalReviews:!!personal,iocSender:user.role==='viewer'||personal?'':user.email,
      alerts,next:findings.next,runs,version,contentVersion,historyOnly,scheduleMinutes:Number(process.env.SCHEDULE_MINUTES||60),refreshSeconds:Number(process.env.REFRESH_SECONDS||60),
      lastComplete:state?.lastComplete??null,generation:state?.rev,importing:!!state?.pending,
      snapshot:snapshot&&{id:snapshot.id,count:snapshot.count}
    })
  }
  if(flags.readOnly)return fail('Read-only mode. Changes are paused.',423)
  if (user.role==='viewer') return fail('Only analysts and admins can review findings.',403)
  const input = update.safeParse(await req.json().catch(()=>null))
  if (!input.success) return fail('Invalid review request.',400)
  const edit = input.data
  const [record, previous] = await Promise.all([
    get('A',edit.id), personal ? get(personal,edit.id) : undefined
  ])
  if (!record || record.entry.revision!==edit.revision) return fail('Finding changed. Refresh and retry.',409)
  if(!evidenceView([record.entry],policy,!!personal,false).length)return fail('Finding unavailable.',403)
  const revKey=personal||'team'
  const last=await get('V',revKey)
  const change = 'saved' in edit ? {saved:edit.saved} : {status:edit.status}
  const mutations = personal ? [
    check('A',edit.id,record.rev),
    put({pk:personal,sk:edit.id,rev:randomUUID(),revision:edit.revision,
      ...personalState(previous,edit.revision),...change},previous?.rev ?? null)
  ] : [put({...record,rev:randomUUID(),entry:{...record.entry,...change}},record.rev)]
  if (ticket.expires <= Date.now() || !await write([
    check('U',user.email,user.rev),check('S',ticket.sk,ticket.rev),check('L','controls',flags.rev),
    put({pk:'V',sk:revKey,rev:randomUUID()},last?.rev??null),...mutations
  ])) return fail('Access or finding changed. Refresh and retry.',409)
  return Response.json({ok:true})
}

const mime: Record<string,string> = { html:'text/html', css:'text/css', js:'text/javascript', svg:'image/svg+xml' }
async function asset(path:string) {
  const file = path==='/' ? 'index.html' : path.slice(1)
  if (!/^(?:index\.html|(?:orbit|favicon)\.svg|assets\/[a-zA-Z0-9_-]+\.(?:js|css))$/.test(file))
    return fail('Not found.',404)
  try {
    const body = await readFile(join(__dirname,'public',file),'utf8')
    return new Response(body,{headers:{
      'Content-Type': mime[file.split('.').pop()!]+'; charset=utf-8',
      'Cache-Control': file.startsWith('assets/') ? 'public,max-age=31536000,immutable' : 'no-cache'
    }})
  } catch { return fail('Not found.',404) }
}

let secret:{arn:string,value:string,expires:number}|undefined
async function trustedIp(event:APIGatewayProxyEventV2,headers:Headers){
  const arn=process.env.ORIGIN_SECRET_ARN
  if(!arn)return event.requestContext.http.sourceIp
  const remote=headers.get('x-watch-client-ip')||''
  const provided=headers.get('x-watch-origin')||''
  if(!isIP(remote)||!provided)return
  if(!secret||secret.arn!==arn||secret.expires<Date.now()){
    const {SecretString}=await new SecretsManagerClient({}).send(new GetSecretValueCommand({SecretId:arn}))
    if(!SecretString||SecretString.length<32)return
    secret={arn,value:SecretString,expires:Date.now()+60000}
  }
  if(timingSafeEqual(Buffer.from(digest(provided)),Buffer.from(digest(secret.value))))return remote
}
async function admin(req:Request,operations:boolean){
  const live=await session(req)
  if(!live||live.user.role!=='admin')return fail('Administrator required.',403)
  if(req.method==='POST'){
    if(!fresh(live))return fail('Confirm your identity from Account security before continuing.',403)
    if(!operations&&(await controls()).readOnly)return fail('Read-only mode.',423)
    await audit(live.user.id,operations?'emergency':'source-decision','policy','attempt')
  }
  const res=operations?await operate(req,live.user.id,live.user.email,live.user.rev,live.ticket.sk,live.ticket.rev):await feedAdmin(req,{actor:live.user.id, account:live.user.email, accountRev:live.user.rev, sk:live.ticket.sk, sessionRev:live.ticket.rev})
  if(req.method==='POST')await audit(live.user.id,operations?'emergency':'source-decision','policy',res.ok?'ok':'denied')
  return res
}

async function route(event:APIGatewayProxyEventV2) {
  const path = event.rawPath
  const { method } = event.requestContext.http
  if (method!=='GET' && method!=='POST') return fail('Method unavailable.',405)
  const headers = new Headers()
  for (const [name,value] of Object.entries(event.headers||{})) if (value) headers.set(name,value)
  const sourceIp=await trustedIp(event,headers)
  if(!sourceIp)return fail('Use the configured application origin.',403)
  headers.delete('x-watch-origin')
  headers.delete('x-watch-client-ip')
  if (!['/api/account','/api/users','/api/feed','/api/export','/api/controls','/api/feed-admin'].includes(path))
    return method==='GET' ? asset(path) : fail('Not found.',404)
  const client=headers.get('x-watch-api')
  if(client!=='1'&&(client!==null||process.env.REQUIRE_ADMIN_MFA==='true'))
    return fail('This browser version is no longer supported. Reload Watchtower to continue.',409)
  if (event.cookies) headers.set('Cookie',event.cookies.join('; '))
  const origin = process.env.APP_ORIGIN
  if (!origin) throw Error('Missing application origin')
  let body: string | undefined
  if (method==='POST') {
    const site = headers.get('Sec-Fetch-Site')
    if (headers.get('origin')!==origin || (site && site!=='same-origin') ||
        headers.get('X-Watch')!=='browser' || headers.get('Content-Type')?.split(';')[0]!=='application/json')
      return fail('Open Watchtower in its original tab.',403)
    const limit=path==='/api/account'?32768:8192
    if ((event.body?.length??0)>limit*2) return fail('Request too large.',413)
    body = event.isBase64Encoded ? Buffer.from(event.body??'','base64').toString('utf8') : event.body??''
    if (Buffer.byteLength(body)>limit) return fail('Request too large.',413)
  }
  const req = new Request(origin+path+'?'+(event.rawQueryString||''),{headers,method,body})
  if (path==='/api/account') return account(req,sourceIp)
  if (path==='/api/users') return users(req)
  if(path==='/api/controls'||path==='/api/feed-admin')return admin(req,path==='/api/controls')
  if(path==='/api/export')return method==='POST'?feed(req,true):fail('POST required.',405)
  return feed(req)
}

export async function handler(event:APIGatewayProxyEventV2):Promise<APIGatewayProxyStructuredResultV2> {
  try {
    const res = await route(event)
    const h = new Headers(res.headers)
    const cookies = h.getSetCookie()
    h.delete('Set-Cookie')
    h.set('X-Watch-Api','1')
    if (!h.has('Cache-Control')) h.set('Cache-Control','private, no-store')
    h.set('Content-Security-Policy',"default-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:")
    h.set('Referrer-Policy','no-referrer')
    h.set('X-Content-Type-Options','nosniff')
    h.set('Strict-Transport-Security','max-age=31536000')
    return {statusCode:res.status,headers:Object.fromEntries(h),...(cookies.length?{cookies}:{}),body:await res.text()}
  } catch {
    // Avoid logging the event, credentials or upstream error payloads.
    throw Error('Watchtower request failed.')
  }
}
