import {invitation,memberLogin,register,throttled} from '../../member-access'
import {context,db,derive,digest,random,cookie,safePost,same,session,fail,json,needsIdentity} from '../../server'
export const dynamic='force-dynamic'
export async function GET(req:Request){
 const c=await context(req)
 if(!c)return json({stage:'login',username:'',owner:false})
 return json({stage:c.stage,username:c.username,owner:c.owner})
}
export async function POST(req:Request){
 if(!safePost(req))return fail('Reload this page and try again.',403)
 if(Number(req.headers.get('content-length'))>8192)return fail('Invalid request.',413)
 const data=await req.json().catch(()=>null) as Record<string,unknown>|null
 if(!data||typeof data!=='object'||Array.isArray(data))return fail('Invalid request.')
 const {action,password}=data
 if(typeof action!=='string')return fail('Invalid request.')
 if(['inspect','accept','login','register'].includes(action)&&await throttled(req,action==='register'))
  return fail('Too many attempts. Please try again later.',429)
 if(['role','admin','isAdmin','owner'].some(key=>Object.hasOwn(data,key)))return fail('Invalid account request.')
 if(action==='inspect'||action==='accept')return invitation(data)
 const c=await context(req)
 if(action==='register'){
  if(c&&c.stage!=='login')return fail('Sign out before creating another account.',403)
  return register(data)
 }
 // The platform owner may also choose a separate username at the sign-in
 // screen. Keep the normal password check on the pinned owner identity.
 if(action==='login'&&(!c||(c.stage==='login'&&typeof data.username==='string'&&
    data.username.trim().toLowerCase()!==c.username.toLowerCase())))return memberLogin(data)
 if(!c)return needsIdentity()
 const {stage,id,v,proof,username}=c
 const now=Date.now()
 if(action==='logout'){
  if(proof)await db().prepare('DELETE FROM sessions WHERE proof=? AND owner=?').bind(proof,id).run()
  return json({stage:v&&!v.temporary?'login':'start'},200,cookie('',0))
 }
 if(v&&v.locked>now) return fail('Too many attempts. Try again in '+Math.ceil((v.locked-now)/60000)+' min.',429)
 if(c.owner&&action==='issue'&&stage==='start'){
  const salt=random(16)
  const temporary=random(12)
  const verifier=await derive(temporary,salt)
  const r=await db().prepare('INSERT INTO vault (id,salt,verifier,temporary,expires,failures,locked) VALUES (?,?,?,1,?,0,0) ON CONFLICT(id) DO UPDATE SET salt=excluded.salt,verifier=excluded.verifier,expires=excluded.expires WHERE vault.temporary=1').bind(id,salt,verifier,now+900000).run()
  if(!r.meta.changes)return fail('Your account changed. Reload to sign in.',409)
  return json({temporary})
 }
 if(!v||typeof password!=='string'||password.length>256)return fail('Check your credentials and try again.')
 async function incorrect(){
  await db().prepare('UPDATE vault SET locked=CASE WHEN failures>=4 THEN ? ELSE 0 END, failures=(failures+1)%5 WHERE id=? AND salt=?').bind(now+900000,id,v!.salt).run()
  return fail('Incorrect sign-in details. Try again.',403)
 }
 if(action==='login'&&(stage==='login'||stage==='start')){
  if(v.temporary&&v.expires<=now)return fail('Temporary password expired. Reload for a fresh one.',410)
  if(!same(await derive(password,v.salt),v.verifier)||typeof data.username!=='string'||data.username.toLowerCase().trim()!==username.toLowerCase())return incorrect()
  const ttl=v.temporary?Math.max(1,Math.floor((v.expires-now)/1000)):43200
  const scope=v.temporary?'change':'ready'
  const token=random()
  const result=await db().batch([db().prepare('UPDATE vault SET failures=0,locked=0 WHERE id=? AND salt=?').bind(id,v.salt),
    db().prepare('DELETE FROM sessions WHERE expires<=? OR (owner=? AND version<>?)').bind(now,id,v.salt),
    session(id,await digest(token),v.salt,ttl,scope,c.member?.version)])
  if(!result[2].meta.changes)return fail('Reload and try again.',409)
  return json({stage:scope,username},200,cookie(token,ttl))
 }
 if(action==='change'&&(stage==='change'||stage==='ready')){
  if(stage==='ready'&&(typeof data.current!=='string'||data.current.length>256||!same(await derive(data.current,v.salt),v.verifier)))return incorrect()
  if(password.trim().length<15||password.toLowerCase().trim()===username.toLowerCase())return fail('Choose a password with at least 15 characters that differs from your username or email.')
  if(same(await derive(password,v.salt),v.verifier))return fail('Choose a different password.')
  const token=random(),salt=random(16),verifier=await derive(password,salt)
  const results=await db().batch([db().prepare('UPDATE vault SET salt=?,verifier=?,temporary=0,expires=0,locked=0,failures=0 WHERE id=? AND salt=? AND EXISTS(SELECT 1 FROM sessions WHERE proof=? AND owner=? AND expires>?)').bind(salt,verifier,id,v.salt,proof,id,Date.now()),
    db().prepare('DELETE FROM sessions WHERE owner=? AND version=?').bind(id,v.salt),
    session(id,await digest(token),salt,43200,'ready',c.member?.version)])
  if(!results[0].meta.changes)return fail('Your session expired. Reload to sign in.',409)
  return json({stage:'ready'},200,cookie(token,43200))
 }
 return fail('Reload to sign in again.',403)
}
