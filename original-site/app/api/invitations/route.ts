import {service} from '../../service'
import { z } from 'zod'
import { db, digest, fail, json, random } from '../../server'

export const dynamic='force-dynamic'

const unavailable=()=>fail('Invitation no longer available for this action.',409)
const messages={
 access:'The invitation link could not be verified. Review the user before retrying.',
 account:'The sender account could not be verified. Check the Gmail connection.',
 mail:'Gmail could not send the invitation. Check the sender account before retrying.',
 uncertain:'Delivery could not be confirmed. Check Gmail Sent before retrying.'
}
const id=z.string().regex(/^[a-f0-9]{32}$/)
const command=z.union([
 z.object({action:z.literal('check')}).strict(),
 z.object({action:z.enum(['claim','sent']),id}).strict(),
 z.object({action:z.literal('failed'),id,reason:z.enum(['access','account','mail','uncertain'])}).strict()
])

export async function GET(req:Request) {
 if(!await service(req,'invitations'))return fail('Access restricted.',403)
 const key=new URL(req.url).searchParams.get('id')
 if(key!==null){
  if(!id.safeParse(key).success)return fail('Invalid reference.')
  const result=await db().prepare('SELECT dispatch_id AS id,delivery,sent_at AS sentAt FROM members WHERE dispatch_id=?').bind(key).first()
  return result?json(result):fail('Invitation unavailable.',404)
 }
 const result=await db().prepare(`SELECT dispatch_id AS id FROM members WHERE delivery='queued'
  AND user_id IS NULL AND disabled=0 AND expires>? ORDER BY changed LIMIT 10`).bind(Date.now()).all()
 const last=await db().prepare('SELECT checked FROM invite_checks WHERE id=1').first<{checked:number}>()
 return json({invites:result.results,lastCheck:last?.checked??null})
}

export async function POST(req:Request) {
 if(!await service(req,'invitations'))return fail('Access restricted.',403)
 if(req.headers.get('content-type')?.split(';')[0]!=='application/json')return fail('JSON required.')
 const input=command.safeParse(await req.json().catch(()=>null))
 if(!input.success)return fail('Invalid delivery request.')
 const cmd=input.data
 const now=Date.now()
 if(cmd.action==='check'){
  // Never auto-resend a message after an interrupted handoff.
  const [,recovered]=await db().batch([
   db().prepare('INSERT INTO invite_checks(id,checked) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET checked=excluded.checked').bind(now),
   db().prepare(`UPDATE members SET delivery='failed',invite_hash=NULL,issue=?
    WHERE delivery='sending' AND user_id IS NULL AND changed<?`).bind(messages.uncertain,now-30*60*1000)
  ])
  return json({ok:true,checked:now,interrupted:recovered.meta.changes})
 }
 if(cmd.action==='claim'){
  // The email link uses an independent secret, never the visible dispatch ID.
  const token=random()
  const record=await db().prepare(`UPDATE members SET delivery='sending',invite_hash=?,changed=?
   WHERE dispatch_id=? AND delivery='queued' AND user_id IS NULL AND disabled=0 AND expires>?
   RETURNING dispatch_id AS id,email,role,expires`).bind(await digest(token),now,cmd.id,now).first<Record<string,unknown>>()
  return record?json({...record,token}):unavailable()
 }
 const sent=cmd.action==='sent'
 const result=await db().prepare(`UPDATE members SET invite_hash=CASE WHEN ?=1 THEN invite_hash ELSE NULL END,delivery=?,sent_at=?,issue=?,changed=?
   WHERE dispatch_id=? AND delivery='sending'`)
  .bind(+sent,sent?'sent':'failed',sent?now:null,cmd.action==='failed'?messages[cmd.reason]:null,now,cmd.id).run()
 return result.meta.changes?json({ok:true}):unavailable()
}
