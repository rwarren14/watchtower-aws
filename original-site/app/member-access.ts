import { env } from 'cloudflare:workers'
import {
 activeMember, cookie, db, derive, digest, fail, json, random, reservedEmail, same, session,
 ownerLogin, ownerProof, passwordOwnerId,
 validHandle, type Member, type Vault
} from './server'

const lifetime = 12 * 60 * 60
const invalid = () => fail('This invitation is invalid or expired. Ask an admin for a new link.',410)
const rejected = () => fail('Unable to sign in. Check your username or email and password, or try again later.',403)

// Use the platform client address when available. Never retain a raw address.
// The per-account lock in the vault also applies across source addresses.
export async function throttled(req:Request, registration=false) {
 const address = req.headers.get('cf-connecting-ip')
 if(!address || !env.WATCH_PEPPER)return false
 const bucket=await digest(env.WATCH_PEPPER+(registration?'|register|':'|signin|')+address)
 const [max,windowMs]=registration?[5,3600000]:[30,300000]
 const now=Date.now()
 const [,row]=await db().batch<{attempts:number}>([
  db().prepare('DELETE FROM auth_limits WHERE id IN (SELECT id FROM auth_limits WHERE until<=? LIMIT 32)').bind(now),
  db().prepare(`INSERT INTO auth_limits(id,until,attempts) VALUES(?,?,1)
   ON CONFLICT(id) DO UPDATE SET attempts=CASE WHEN until<=? THEN 1 ELSE attempts+1 END,
   until=CASE WHEN until<=? THEN excluded.until ELSE until END RETURNING attempts`)
   .bind(bucket,now+windowMs,now,now)
 ])
 return (row.results[0]?.attempts??(max+1))>max
}

const reservedNames=new Set(['admin','administrator','owner','root','system','watchtower','support','moderator','security','helpdesk'])
export async function register(data:Record<string,unknown>) {
 if(Object.keys(data).some(k=>!['action','username','password'].includes(k)))return fail('Invalid registration request.')
 const username=typeof data.username==='string'?data.username.trim().toLowerCase():''
 if(!validHandle(username))return fail('Start with a letter and use 4–32 letters, numbers, underscores or hyphens.')
 if(reservedNames.has(username)||reservedEmail(username))return fail('Please choose a different username.')
 const {password}=data
 if(typeof password!=='string'||password.length>256||password.trim().length<15||password.trim().toLowerCase()===username)
  return fail('Choose a password with 15–256 characters that differs from your username.')

 const id='self_'+random(), salt=random(16), version=random(16), key=random()
 const verifier=await derive(password,salt),now=Date.now()
 // Only this insert can create the fresh id and revision. A concurrent
 // signup for the same handle cannot overwrite credentials or gain a session.
 const result=await db().batch([
  db().prepare(`INSERT INTO members(email,user_id,role,disabled,version,created,changed,changed_by,delivery)
    VALUES (?,?,'analyst',0,?,?,?,?,'self') ON CONFLICT(email) DO NOTHING`)
   .bind(username,id,version,now,now,id),
  db().prepare(`INSERT INTO vault(id,salt,verifier,temporary,expires,failures,locked)
    SELECT ?,?,?,0,0,0,0 WHERE EXISTS(SELECT 1 FROM members WHERE user_id=? AND version=? AND role='analyst' AND delivery='self')`)
   .bind(id,salt,verifier,id,version),
  session(id,await digest(key),salt,lifetime,'ready',version)
 ])
 if(!result[2].meta.changes)return fail('That username is taken. Try a different one or sign in.',409)
 return json({stage:'ready',username,owner:false},200,cookie(key,lifetime))
}

export async function passwordLogin(data:Record<string,unknown>) {
 const username=typeof data.username==='string'?data.username.trim().toLowerCase():''
 const password=data.password
 if(!username||username.length>254||typeof password!=='string'||password.length>256)return rejected()
 // Email only selects the credential to check. Neither the supplied address
 // nor the browser's platform identity can assign an app role.
 const owner=username===ownerLogin().toLowerCase()
 const m=owner?null:await db().prepare('SELECT * FROM members WHERE email=?').bind(username).first<Member>()
 const id=owner?await passwordOwnerId():activeMember(m)?m.user_id:null
 const v=await db().prepare('SELECT * FROM vault WHERE id=?').bind(id??'').first<Vault>()
 const attempt=await derive(password,v?.salt??random(16))
 const now=Date.now()
 if(!id||!v||v.temporary||v.locked>now)return rejected()
 if(!same(attempt,v.verifier)){
  await db().prepare(`UPDATE vault SET locked=CASE WHEN failures>=4 THEN ? ELSE 0 END,
    failures=(failures+1)%5 WHERE id=? AND salt=? AND locked<=?`)
   .bind(now+900000,id,v.salt,now).run()
  return rejected()
 }
 const token=random()
 const proof=await (owner?ownerProof(token):digest(token))
 const result=await db().batch([
  db().prepare('UPDATE vault SET locked=0, failures=0 WHERE id=? AND salt=? AND locked<=?').bind(id,v.salt,now),
  db().prepare('DELETE FROM sessions WHERE expires<=?').bind(now),
  session(id,proof,v.salt,lifetime,'ready',m?.version)
 ])
 if(!result[2].meta.changes)return rejected()
 return json({stage:'ready',username:owner?ownerLogin():m!.email,owner},200,cookie(token,lifetime))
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
