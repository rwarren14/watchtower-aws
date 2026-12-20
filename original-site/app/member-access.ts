import { env } from 'cloudflare:workers'
import {
 activeMember, cookie, db, derive, digest, fail, json, random, reservedEmail, same, session,
 type Member, type Vault
} from './server'

const lifetime = 12 * 60 * 60
const invalid = () => fail('This invitation is invalid or expired. Ask an admin for a new link.',410)
const rejected = () => fail('Unable to sign in. Check your email and password or try again later.',403)

// Use the platform client address when available. Never retain a raw address.
// The per-account lock in the vault also applies across source addresses.
export async function throttled(req:Request) {
 const address = req.headers.get('cf-connecting-ip')
 if(!address || !env.WATCH_PEPPER)return false
 const bucket=await digest(env.WATCH_PEPPER+'|signin|'+address)
 const now=Date.now()
 const [,row]=await db().batch<{attempts:number}>([
  db().prepare('DELETE FROM auth_limits WHERE id IN (SELECT id FROM auth_limits WHERE until<=? LIMIT 32)').bind(now),
  db().prepare(`INSERT INTO auth_limits(id,until,attempts) VALUES(?,?,1)
   ON CONFLICT(id) DO UPDATE SET attempts=CASE WHEN until<=? THEN 1 ELSE attempts+1 END,
   until=CASE WHEN until<=? THEN excluded.until ELSE until END RETURNING attempts`)
   .bind(bucket,now+300000,now,now)
 ])
 return (row.results[0]?.attempts??31)>30
}

export async function memberLogin(data:Record<string,unknown>) {
 const username=typeof data.username==='string'?data.username.trim().toLowerCase():''
 const password=data.password
 if(!username||username.length>254||typeof password!=='string'||password.length>256)return rejected()
 const m=await db().prepare('SELECT * FROM members WHERE email=?').bind(username).first<Member>()
 const v=await db().prepare('SELECT * FROM vault WHERE id=?').bind(m?.user_id??'').first<Vault>()
 const attempt=await derive(password,v?.salt??random(16))
 const now=Date.now()
 if(!activeMember(m)||!v||v.temporary||v.locked>now)return rejected()
 if(!same(attempt,v.verifier)){
  await db().prepare(`UPDATE vault SET locked=CASE WHEN failures>=4 THEN ? ELSE 0 END,
    failures=(failures+1)%5 WHERE id=? AND salt=? AND locked<=?`)
   .bind(now+900000,m.user_id,v.salt,now).run()
  return rejected()
 }
 const token=random()
 const result=await db().batch([
  db().prepare('UPDATE vault SET locked=0, failures=0 WHERE id=? AND salt=? AND locked<=?').bind(m.user_id,v.salt,now),
  db().prepare('DELETE FROM sessions WHERE expires<=?').bind(now),
  session(m.user_id,await digest(token),v.salt,lifetime,'ready',m.version)
 ])
 if(!result[2].meta.changes)return rejected()
 return json({stage:'ready',username:m.email},200,cookie(token,lifetime))
}

const pending="user_id IS NULL AND disabled=0 AND delivery IN ('sent','sending') AND expires>? AND invite_hash=?"
export async function invitation(data:Record<string,unknown>) {
 if(typeof data.token!=='string'||!/^[a-f0-9]{64}$/.test(data.token))return invalid()
 const fingerprint=await digest(data.token)
 const m=await db().prepare('SELECT email,role,expires,version FROM members WHERE '+pending)
   .bind(Date.now(),fingerprint).first<Member>()
 if(!m||reservedEmail(m.email)||!['viewer','analyst','admin'].includes(m.role))return invalid()
 if(data.action==='inspect')return json({stage:'invite',username:m.email,role:m.role,expires:m.expires})
 const password=data.password
 if(typeof password!=='string'||password.length>256||password.trim().length<15||password.trim().toLowerCase()===m.email)
  return fail('Choose a password with at least 15 characters, different from your email.')
 const id='member_'+random(), salt=random(16), version=random(16), sessionKey=random()
 const verifier=await derive(password,salt)
 const now=Date.now()
 // Consume the invitation and establish credentials atomically. Neither the
 // email nor the role is accepted from the browser. Concurrent accepts lose.
 const result=await db().batch([
  db().prepare(`UPDATE members SET user_id=?,expires=NULL,invite_hash=NULL,version=?,changed=?
    WHERE email=? AND version=? AND ${pending}`)
   .bind(id,version,now,m.email,m.version,now,fingerprint),
  db().prepare(`INSERT INTO vault (id,salt,verifier,temporary,expires,failures,locked)
    SELECT ?,?,?,0,0,0,0 WHERE EXISTS(SELECT 1 FROM members WHERE user_id=? AND version=?)`)
   .bind(id,salt,verifier,id,version),
  session(id,await digest(sessionKey),salt,lifetime,'ready',version)
 ])
 if(!result[2].meta.changes)return invalid()
 return json({stage:'ready',username:m.email},200,cookie(sessionKey,lifetime))
}
