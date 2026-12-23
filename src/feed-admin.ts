// SPDX-License-Identifier: Apache-2.0
import { randomUUID } from 'node:crypto'
import { z } from 'zod'
import { commit, keyFor } from './account-ledger.ts'
import { get, list, check, put } from './store.ts'
import { controls } from './controls.ts'
import { day, domainKey, feedPolicy, positiveInt, sources } from './feed-policy.ts'
import type { SourceHealth } from '../web/model.ts'

const source = z.enum(sources)
const digest = z.string().regex(/^[a-f0-9]{64}$/)
const base = z.object({
  rev:z.string().uuid().nullable(),
  reason:z.string().regex(/^[A-Za-z0-9_-]{8,64}$/)
})
const finding=z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$/)
const domain=z.string().trim().max(510).transform(s=>s.toLowerCase().replaceAll('[.]','.').replace(/\.$/,''))
  .pipe(z.string().max(253).regex(/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/))
const command = z.union([
  base.extend({action:z.enum(['approve','reject']),source,digest}).strict(),
  base.extend({action:z.enum(['pause','resume']),source}).strict(),
  base.extend({action:z.literal('restore'),digest}).strict(),
  base.extend({action:z.enum(['disputed','archived','retracted','reviewed','clear']),finding}).strict(),
  base.extend({action:z.literal('withdraw-indicator'),finding,domain}).strict(),
  base.extend({action:z.literal('withdraw-observation'),domain}).strict()
])
const error=(status:number,message:string)=>Response.json({error:message},{status})
const retry=()=>error(409,'The source or account changed. Refresh before trying again.')
const retention=()=>positiveInt('QUARANTINE_DAYS',30)*day

// API routing owns administrator and step-up checks. Use conditional writes for
// competing source, operator and credential changes. No raw feed is disclosed.
type Agent = {actor:string;account:string;accountRev:string;sk:string;sessionRev:string}
export async function feedAdmin(req:Request,agent:Agent):Promise<Response> {
  const [policy,state,flags] = await Promise.all([feedPolicy(),get('M','state'),controls()])
  const now = Date.now()
  const statuses:SourceHealth[] = state?.sources??[]
  if (req.method==='GET') {
    const markers = await list('B',Infinity,false,['m#','m#~'])
    return Response.json({
      rev:policy.rev,restore:policy.restore,
      sources:sources.map(id=>{
        const status=statuses.find(s=>s.id===id)
        const candidate=status?.candidate
        return {id,name:status?.name??id, paused:!!policy.paused[id],count:status?.count,
          reason:status?.reason, candidate:candidate && now-candidate.detected<retention()?candidate:undefined}
      }),
      retained:markers.filter(m=>m.complete && m.snapshot?.id && !m.retiring)
        .sort((a,b)=>b.touched-a.touched)
        .map(m=>({id:m.snapshot.id,count:m.snapshot.count,at:m.touched}))
    })
  }
  if (req.method!=='POST') return error(405,'Method unavailable.')
  if (flags.readOnly || state?.pending) return error(409,'Changes are paused until the current operation finishes.')
  const input = command.safeParse(await req.json().catch(()=>null))
  if (!input.success) return error(400,'Use a valid action and an 8–64 character ticket reference.')
  const cmd=input.data
  const {rev,...next}=policy
  if (rev!==cmd.rev) return retry()
  const guard=[check('S',agent.sk,agent.sessionRev),check('U',agent.account,agent.accountRev),
    check('L',keyFor(agent.account),agent.accountRev),check('M','state',state?.rev??null),check('L','controls',flags.rev)]
  let target:string
  switch(cmd.action) {
    case 'approve':
    case 'reject': {
      const status=statuses.find(s=>s.id===cmd.source)
      const item=status?.candidate
      if (!item || item.digest!==cmd.digest || status?.state!=='quarantined' || now-item.detected>=retention()) return retry()
      next.decisions[cmd.source]={digest:cmd.digest,base:status.digest,approved:cmd.action==='approve',
        expires:item.detected+retention()}
      target=cmd.source+'#'+cmd.digest
      break
    }
    case 'pause':
    case 'resume':
      next.paused[cmd.source]=cmd.action==='pause'
      if (cmd.source==='infoblox' && cmd.action==='resume') delete next.restore
      target=cmd.source
      break
    case 'restore': {
      const key='m#'+cmd.digest
      const marker=await get('B',key)
      if (!marker?.complete || marker.snapshot?.id!==cmd.digest || marker.retiring) return retry()
      guard.push(check('B',key,marker.rev))
      next.restore=cmd.digest
      next.paused.infoblox=false
      target=cmd.digest
      break
    }
    case 'withdraw-indicator': {
      const record=await get('A',cmd.finding)
      const digest=domainKey(cmd.domain)
      if (!record?.entry?.indicators?.some((i:{name:string})=>domainKey(i.name)===digest))
        return error(404,'Domain unavailable in this report.')
      guard.push(check('A',cmd.finding,record.rev))
      target=cmd.finding+'#'+digest
      next.states[target]={state:'retracted',revision:'all',changed:now}
      break
    }
    case 'withdraw-observation':
      target=domainKey(cmd.domain)
      next.states[target]={state:'retracted',revision:'all',changed:now}
      break
    default: {
      target=cmd.finding
      const record=await get('A',target)
      if (!record?.entry?.revision) return error(404,'Finding unavailable.')
      guard.push(check('A',target,record.rev))
      const prior=next.states[target]
      if (prior?.state==='retracted') return error(409,'A withdrawn report cannot be reinstated.')
      if (cmd.action==='clear') delete next.states[target]
      else {
        if (cmd.action==='reviewed' && prior && prior.state!=='reviewed')
          return error(409,'Resolve the dispute or archive status first.')
        next.states[target]={state:cmd.action,revision:record.entry.revision,changed:now}
      }
    }
  }
  if (Buffer.byteLength(JSON.stringify(next))>300_000) return error(409,'Policy capacity reached. Escalate without dropping withdrawals.')
  const id=randomUUID()
  if (!await commit([...guard,put({pk:'F',sk:'policy',rev:id,policy:next},rev)],
    agent.actor,'feed.'+cmd.action,target+'_'+cmd.reason)) return retry()
  return Response.json({ok:true})
}
