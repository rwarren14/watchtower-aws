import { randomUUID } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { join } from 'node:path'
import type { APIGatewayProxyEventV2, APIGatewayProxyStructuredResultV2 } from 'aws-lambda'
import { z } from 'zod'
import { account, session, users } from './identity.ts'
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

async function browse(params: URLSearchParams, snapshot?: Snapshot) {
  if (!snapshot || params.get('snapshot') !== snapshot.id)
    return fail('The source changed. Refresh Monitor history and try again.', 409)
  const raw = params.get('offset') ?? '0'
  if (!/^(0|[1-9]\d{0,5})$/.test(raw) || Number(raw) >= snapshot.count || Number(raw) % 25)
    return fail('Invalid review page.',400)
  const rows = await reviewPage(snapshot, Number(raw))
  return Response.json({ rows: rows.map(r => ({...r, name:defang(r.name)})) })
}

async function feed(req: Request) {
  const live = await session(req)
  if (!live) return fail('Sign in to read findings.',401)
  const { user,ticket } = live
  // Username is immutable. Scope reads and writes to the session, never a
  // user or partition identifier supplied by the browser.
  const personal = user.selfRegistered ? 'P#' + user.email : undefined
  if (req.method === 'GET') {
    const params = new URL(req.url).searchParams
    const cursor = params.get('cursor') || undefined
    if (cursor && !/^[a-zA-Z0-9_-]{1,128}$/.test(cursor)) return fail('Invalid cursor.',400)
    const state = await get('M','state')
    const snapshot: Snapshot | undefined = state?.infoblox
    if (params.has('snapshot') || params.has('offset')) {
      if (user.role === 'viewer') return fail('Only analysts and admins can review the dataset.',403)
      return browse(params, snapshot)
    }
    const [findings, history] = await Promise.all([
      page('A',cursor), cursor ? [] : list('H',50,true)
    ])
    const rows = findings.rows
    const states = personal && rows.length
      ? await list(personal, Infinity, false, [rows[0].sk, rows[rows.length-1].sk])
      : []
    const byFinding = new Map(states.map(r => [r.sk, r]))
    const alerts = rows.map(row => personal
      ? { ...row.entry, ...personalState(byFinding.get(row.sk), row.entry.revision) }
      : row.entry)
    await enrich(alerts, snapshot)
    // A collector transaction can land between reading the checkpoint and
    // loading a page. Let the dashboard keep its last consistent result.
    if ((await get('M','state'))?.rev !== state?.rev)
      return fail('Monitoring data changed during refresh. Sync again.',409)
    const runs = history.map(row => {
      const run: Run = row.run
      return {...run, sources:run.sources?.map(({digest, ...publicData}) => publicData)}
    })
    return Response.json({
      role:user.role,owner:user.owner,personalReviews:!!personal,iocSender:user.role==='viewer'||personal?'':user.email,
      alerts,next:findings.next,
      runs, lastComplete:state?.lastComplete ?? null, generation:state?.rev,
      importing:!!state?.pending,
      snapshot:snapshot && {id:snapshot.id, count:snapshot.count}
    })
  }
  if (user.role==='viewer') return fail('Only analysts and admins can review findings.',403)
  const input = update.safeParse(await req.json().catch(()=>null))
  if (!input.success) return fail('Invalid review request.',400)
  const edit = input.data
  const [record, previous] = await Promise.all([
    get('A',edit.id), personal ? get(personal,edit.id) : undefined
  ])
  if (!record || record.entry.revision!==edit.revision) return fail('Finding changed. Refresh and retry.',409)
  const change = 'saved' in edit ? {saved:edit.saved} : {status:edit.status}
  const mutations = personal ? [
    check('A',edit.id,record.rev),
    put({pk:personal,sk:edit.id,rev:randomUUID(),revision:edit.revision,
      ...personalState(previous,edit.revision),...change},previous?.rev ?? null)
  ] : [put({...record,rev:randomUUID(),entry:{...record.entry,...change}},record.rev)]
  if (ticket.expires <= Date.now() || !await write([
    check('U',user.email,user.rev),check('S',ticket.sk,ticket.rev),...mutations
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

async function route(event:APIGatewayProxyEventV2) {
  const path = event.rawPath
  const { method,sourceIp } = event.requestContext.http
  if (method!=='GET' && method!=='POST') return fail('Method unavailable.',405)
  if (!['/api/account','/api/users','/api/feed'].includes(path))
    return method==='GET' ? asset(path) : fail('Not found.',404)
  const headers = new Headers()
  for (const [name,value] of Object.entries(event.headers||{})) if (value) headers.set(name,value)
  if (event.cookies) headers.set('Cookie',event.cookies.join('; '))
  const origin = process.env.APP_ORIGIN
  if (!origin) throw Error('Missing application origin')
  let body: string | undefined
  if (method==='POST') {
    const site = headers.get('Sec-Fetch-Site')
    if (headers.get('origin')!==origin || (site && site!=='same-origin') ||
        headers.get('X-Watch')!=='browser' || headers.get('Content-Type')?.split(';')[0]!=='application/json')
      return fail('Open Watchtower in its original tab.',403)
    if ((event.body?.length??0)>16384) return fail('Request too large.',413)
    body = event.isBase64Encoded ? Buffer.from(event.body??'','base64').toString('utf8') : event.body??''
    if (Buffer.byteLength(body)>8192) return fail('Request too large.',413)
  }
  const req = new Request(origin+path+'?'+(event.rawQueryString||''),{headers,method,body})
  if (path==='/api/account') return account(req,sourceIp)
  if (path==='/api/users') return users(req)
  return feed(req)
}

export async function handler(event:APIGatewayProxyEventV2):Promise<APIGatewayProxyStructuredResultV2> {
  try {
    const res = await route(event)
    const h = new Headers(res.headers)
    const cookies = h.getSetCookie()
    h.delete('Set-Cookie')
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
