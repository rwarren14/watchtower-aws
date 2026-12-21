import { z } from 'zod'
import { validRecipient } from '../../ioc-mail'
import {
 context, db, fail, inviteSender, json, ownerLogin, random, reservedEmail, safePost,
 selfRegistered, validHandle, writeGuard, type Access, type Member
} from '../../server'

export const dynamic = 'force-dynamic'
const week = 7 * 24 * 60 * 60 * 1000
const email = z.string().trim().toLowerCase().min(3).refine(validRecipient)
const role = z.enum(['viewer','analyst','admin'])
const version = z.string().regex(/^[a-f0-9]{32}$/)
const command = z.union([
 z.object({action:z.literal('create'),email,role}).strict(),
 z.object({action:z.literal('role'),email,version,role}).strict(),
 z.object({action:z.enum(['send','renew','revoke']),email,version}).strict(),
 z.object({action:z.enum(['disable','restore']),email:z.union([email,z.string().trim().toLowerCase().refine(validHandle)]),version}).strict()
])
const denied = () => fail('Only signed-in admins can manage users.',403)
const conflict = () => fail('This user or invitation changed. Refresh the list and try again.',409)

async function roster(c:Access) {
 const now = Date.now()
 const [rows,health] = await db().batch<Member|{checked:number}>([
  db().prepare('SELECT * FROM members ORDER BY created DESC, email'),
  db().prepare('SELECT checked FROM invite_checks WHERE id=1')
 ])
 const users = (rows.results as Member[]).map(m => ({
  email:m.email, role:m.role, owner:false, self:m.user_id===c.id,selfRegistered:selfRegistered(m),
  status:m.user_id ? (m.disabled?'disabled':'active') : (m.expires!>now?'pending':'expired'),
  expires:m.expires, version:m.version, delivery:m.delivery, sentAt:m.sent_at, issue:m.issue
 }))
 const owner = {email:ownerLogin(), role:'admin', owner:true, self:c.owner, status:'active', expires:null,version:''}
 return json({users:[owner,...users],sender:inviteSender,lastCheck:(health.results[0] as {checked:number}|undefined)?.checked??null})
}

export async function GET(req:Request) {
 const c = await context(req)
 if(c?.stage!=='ready'||c.role!=='admin')return denied()
 return roster(c)
}

export async function POST(req:Request) {
 if(!safePost(req))return denied()
 const c = await context(req)
 if(c?.stage!=='ready'||c.role!=='admin')return denied()
 const input = command.safeParse(await req.json().catch(()=>null))
 if(!input.success)return fail('Choose a valid email, role and action.')
 const cmd = input.data
 const {email,action} = cmd
 if(reservedEmail(email)||email===c.username.toLowerCase())return fail('The owner and your own account are protected.',403)
 const {guard,args} = writeGuard(c)
 const now = Date.now(), next = random(16)
 const statements:D1PreparedStatement[] = []

 if(action==='create'){
  // Creating a draft never grants access or sends a message.
  statements.push(db().prepare(`INSERT INTO members(email,role,expires,version,created,changed,changed_by)
   SELECT ?,?,?,?,?,?,? WHERE ${guard} ON CONFLICT(email) DO NOTHING`)
   .bind(email,cmd.role,now+week,next,now,now,c.id,...args))
 } else {
  const where = `email=? AND version=? AND (user_id IS NULL OR user_id<>?) AND ${guard}`
  const values = [email,cmd.version,c.id,...args]
  const set = (fields:string, condition:string, value:string|number, test:string|number) => db().prepare(
    `UPDATE members SET ${fields},version=?,changed=?,changed_by=? WHERE ${where} AND ${condition}`
   ).bind(value,next,now,c.id,...values,test)
  switch(action){
   case 'send':
    statements.push(set("delivery='queued',invite_hash=NULL,dispatch_id=?,issue=NULL,sent_at=NULL",
     "user_id IS NULL AND disabled=0 AND expires>? AND delivery IN ('draft','failed','sent')",random(16),now))
    break
   case 'revoke':
    statements.push(db().prepare(`DELETE FROM members WHERE ${where} AND user_id IS NULL AND (delivery<>'sending' OR expires<=?)`).bind(...values,now))
    break
   case 'renew':
    statements.push(set("delivery='draft',invite_hash=NULL,dispatch_id=NULL,issue=NULL,sent_at=NULL,expires=?",
     "user_id IS NULL AND expires<=?",now+week,now))
    break
   case 'role':
   case 'disable':
   case 'restore':
    statements.push(action==='role'
     ? set('role=?',"user_id IS NOT NULL AND delivery<>'self' AND disabled=0 AND role<>?",cmd.role,cmd.role)
     : set('disabled=?','user_id IS NOT NULL AND disabled=?',+(action==='disable'),+(action==='restore')))
    // Only a successful transition can match this fresh revision.
    statements.push(db().prepare('DELETE FROM sessions WHERE owner IN (SELECT user_id FROM members WHERE email=? AND version=?)').bind(email,next))
    break
  }
 }
 const [write] = await db().batch(statements)
 if(!write.meta.changes)return action==='create'?fail('This email is already in Users. Refresh to review the account.',409):conflict()
 return roster(c)
}
