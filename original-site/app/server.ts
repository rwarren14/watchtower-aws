import {env} from 'cloudflare:workers'
import {getChatGPTUser} from './chatgpt-auth'
import type {Stage,Role} from './model'
const bytes=(x:string)=>new TextEncoder().encode(x)
const hex=(b:ArrayBuffer)=>Array.from(new Uint8Array(b),x=>x.toString(16).padStart(2,'0')).join('')
export const random=(n=32)=>hex(crypto.getRandomValues(new Uint8Array(n)).buffer)
export const digest=async (v:string)=>hex(await crypto.subtle.digest('SHA-256',bytes(v)))
export const db=()=>env.DB!
export function json(value:unknown,status=200,cookie?:string){
 return Response.json(value,{status,headers:{'Cache-Control':'private, no-store, max-age=0','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer',...(cookie?{'Set-Cookie':cookie}:{})}})
}
export const fail=(error:string,status=400)=>json({error},status)
export const cookie=(value:string,ttl:number)=>'__Host-watch='+value+'; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age='+ttl
export function safePost(req:Request){
 return req.headers.get('X-Watch')==='browser'&&req.headers.get('Content-Type')?.split(';')[0]==='application/json'&&
   (!req.headers.get('Sec-Fetch-Site')||req.headers.get('Sec-Fetch-Site')==='same-origin')&&
   (!req.headers.get('Origin')||new URL(req.url).origin===req.headers.get('Origin'))
}
export async function derive(password:string,salt:string){
 const pepper=env.WATCH_PEPPER||(import.meta.env.DEV?'development-only':null)
 if(!pepper) throw Error('Missing configuration')
 const mac=await crypto.subtle.importKey('raw',bytes(pepper),{name:'HMAC',hash:'SHA-256'},false,['sign'])
 const input=await crypto.subtle.sign('HMAC',mac,bytes(password.normalize('NFC')))
 const key=await crypto.subtle.importKey('raw',input,'PBKDF2',false,['deriveBits'])
 return hex(await crypto.subtle.deriveBits({name:'PBKDF2',iterations:100000,salt:bytes(salt),hash:'SHA-256'},key,256))
}
export function same(a:string,b:string){
 if(a.length!==b.length)return false
 let d=0
 for(let i=0;i<a.length;i++)d|=a.charCodeAt(i)^b.charCodeAt(i)
 return d===0
}
export type Vault={id:string;temporary:number;salt:string;verifier:string;expires:number;failures:number;locked:number}
export type Member = {
 email:string; user_id:string|null; role:Role; disabled:number
 expires:number|null; version:string; delivery:string; issue:string|null; sent_at:number|null; changed:number
}
export const ownerLogin=()=>env.WATCH_LOGIN?.trim()||(import.meta.env.DEV?'preview@example.com':'')
export const reservedEmail=(email:string)=>[ownerLogin(),env.WATCH_OWNER_EMAIL].some(e=>e?.trim().toLowerCase()===email)
export const inviteSender=env.WATCH_INVITE_SENDER || ownerLogin()
export function sender(c:{owner:boolean;username:string}){
 return c.owner?inviteSender:c.username.includes('@')?c.username:''
}

// Invitation addresses and public logins occupy disjoint namespaces. A
// handle is never a verified contact address or an invitation destination.
export const validHandle=(s:string)=>/^[a-z][a-z0-9_-]{3,31}$/.test(s)
export const selfRegistered=(m:Member|null)=>m?.delivery==='self'
export function activeMember(m:Member|null):m is Member & {user_id:string}{
 if(!m?.user_id||m.disabled||reservedEmail(m.email))return false
 if(selfRegistered(m))return m.user_id.startsWith('self_')&&validHandle(m.email)&&m.role==='analyst'
 return m.email.includes('@')&&!m.user_id.startsWith('self_')&&['viewer','analyst','admin'].includes(m.role)
}
// The owner predates the members table. Only the pinned vault ID is eligible,
// even if an older vault has the same password or a similar identifier.
async function pinnedOwner(id:string){
 return !!ownerLogin() && !!env.WATCH_OWNER_HASH && same(await digest(id),env.WATCH_OWNER_HASH)
}
export async function passwordOwnerId(){
 const candidates=await db().prepare(`SELECT id FROM vault v WHERE v.temporary=0
   AND NOT EXISTS (SELECT 1 FROM members WHERE user_id=v.id)`).all<{id:string}>()
 for(const {id} of candidates.results)if(await pinnedOwner(id))return id
 return null
}

// Old owner cookies remain bound to the original platform session. Only a
// fresh, successful password login or password change issues this new proof.
export const ownerProof=(key:string)=>digest('owner-password:v1:'+key)

export async function context(req:Request){
 const now=Date.now()
 const key=req.headers.get('cookie')?.match(/(?:^|;\s*)__Host-watch=([0-9a-f]{64})(?:;|$)/)?.[1]||''
 const proof=key?await digest(key):''
 // Resolve password sessions before looking for a legacy or setup session.
 if(proof){
  const signed=await ownerProof(key)
  const owner=await db().prepare(`SELECT v.* FROM sessions s
    JOIN vault v ON v.id=s.owner AND v.salt=s.version
    WHERE s.proof=? AND s.scope='ready' AND s.expires>? AND v.temporary=0
    AND NOT EXISTS (SELECT 1 FROM members WHERE user_id=s.owner)`)
    .bind(signed,now).first<Vault>()
  if(owner&&await pinnedOwner(owner.id)){
   return {id:owner.id,username:ownerLogin(),owner:true,member:null,role:'admin' as Role,
     v:owner,proof:signed,stage:'ready' as Stage}
  }
  const m=await db().prepare(`SELECT m.* FROM sessions s
   JOIN members m ON m.user_id=s.owner
   JOIN vault v ON v.id=s.owner AND v.salt=s.version
   WHERE s.proof=? AND s.scope='ready' AND s.expires>? AND v.temporary=0 AND m.disabled=0`)
   .bind(proof,now).first<Member>()
  if(activeMember(m)){
   const v=await db().prepare('SELECT * FROM vault WHERE id=?').bind(m.user_id).first<Vault>()
   if(v&&!v.temporary)return {id:m.user_id,username:m.email,owner:false,member:m,role:m.role,v,proof,stage:'ready' as Stage}
  }
 }
 const user=await getChatGPTUser()
 const id=user?.userId
 if(!id||!await pinnedOwner(id))return null
 const v=await db().prepare('SELECT * FROM vault WHERE id=?').bind(id).first<Vault>()
 let stage:Stage=v&&!v.temporary?'login':'start'
 if(v&&proof&&(!v.temporary||v.expires>now)){
  const s=await db().prepare('SELECT scope FROM sessions WHERE owner=? AND proof=? AND expires>? AND version=?')
   .bind(id,proof,now,v.salt).first<{scope:string}>()
  if(s)stage=v.temporary?'change':s.scope==='ready'?'ready':'login'
 }
 return {id,username:ownerLogin(),owner:true,member:null,role:'admin' as Role,v,proof,stage}
}
export type Access=NonNullable<Awaited<ReturnType<typeof context>>>

// Recheck session and membership in the same SQL statement as a privileged
// write so that a concurrent demotion or suspension also stops that write.
export function writeGuard(c:Access) {
 const guard="EXISTS (SELECT 1 FROM sessions WHERE proof=? AND owner=? AND scope='ready' AND expires>? AND version=?)"
 const args=[c.proof,c.id,Date.now(),c.v!.salt]
 if(c.owner)return {guard,args}
 return {
  guard:guard+' AND EXISTS (SELECT 1 FROM members AS actor WHERE actor.user_id=? AND actor.role=? AND actor.disabled=0 AND actor.version=?)',
  args:[...args,c.id,c.role,c.member!.version]
 }
}
export function session(id:string,key:string,version:string,ttl:number,scope:Stage,memberVersion?:string){
 const check=memberVersion?' AND EXISTS (SELECT 1 FROM members WHERE user_id=? AND version=? AND disabled=0)':''
 const now=Date.now()
 const eligible=scope==='ready'?'temporary=0':'temporary=1 AND expires>?'
 return db().prepare(`INSERT INTO sessions (proof,owner,scope,expires,version)
  SELECT ?,?,?,?,? WHERE EXISTS (SELECT 1 FROM vault WHERE id=? AND salt=? AND locked<=? AND ${eligible})`+check)
  .bind(key,id,scope,now+1000*ttl,version,id,version,now,...(scope==='ready'?[]:[now]),...(memberVersion?[id,memberVersion]:[]))
}
export const needsIdentity=()=>fail('Sign in or create a Watchtower account.',401)
