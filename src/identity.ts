// SPDX-License-Identifier: Apache-2.0
import { scrypt, timingSafeEqual } from 'node:crypto'
import { z } from 'zod'
import { validRecipient } from '../web/ioc-mail.ts'
import { check, get, list, put, remove, write, type Row } from './store.ts'

import { audit,commit,current,decision,deviceKey,devices,hash,keyFor,migrateIdentity,retireSession,
  revision,revokedKey,secret,ttl,type Mutation } from './account-ledger.ts'
import { factorKey,issueChallenge,newCodes,verifyFactor } from './passkeys.ts'
import { controls } from './controls.ts'
export { audit } from './account-ledger.ts'

const role = z.enum(['viewer', 'analyst', 'admin'])
const address = z.string().trim().toLowerCase().min(3).refine(validRecipient)
// Handles and invited email addresses occupy disjoint account namespaces.
const handle = z.string().trim().regex(/^[A-Za-z][A-Za-z0-9_-]{3,31}$/).toLowerCase()
const loginName = z.union([handle, address])
const reserved = new Set(['admin', 'administrator', 'owner', 'root', 'system', 'watchtower',
  'support', 'moderator', 'security', 'helpdesk'])
const canRegister = () => process.env.ALLOW_PUBLIC_SIGNUP === 'true'
const version = z.string().regex(/^[a-f0-9]{32}$/)
const nonce = z.string().regex(/^[a-f0-9]{64}$/)
const minute = 60_000
const week = 7 * 24 * 60 * minute
const sessionMs = 12 * 60 * minute
const cookie = (value: string) =>
  `__Host-watch=${value}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${value ? sessionMs / 1000 : 0}`
function respond(data: object, status = 200, token?: string) {
  const headers = new Headers({ 'Cache-Control': 'private, no-store' })
  if (token !== undefined) headers.set('Set-Cookie', cookie(token))
  return Response.json(data, { status, headers })
}
const fail = (error: string, status = 400) => respond({ error }, status)
const stale = () => fail('This account changed. Refresh and try again.', 409)
const invalid = () => fail('Invitation unavailable. Ask an admin for a new link.', 410)
const denied = () => fail('Unable to sign in. Check your username or email and password, or try again later.', 403)
const throttled = () => fail('Too many attempts. Please try again later.', 429)

type User = {
  id: string
  personal?: string
  email: string
  role: z.infer<typeof role>
  rev: string
  owner: boolean
  selfRegistered: boolean
}
const ownerEmail = () => address.parse(process.env.OWNER_EMAIL)
function principal(row?: Row): User | null {
  if (!row?.active || row.disabled || !role.safeParse(row.role).success) return null
  const selfRegistered = row.delivery === 'self'
  // Reject inconsistent records on every session lookup, including valid
  // sessions issued before an account was disabled or altered.
  if (selfRegistered) {
    if (row.role !== 'analyst' || row.owner !== false || !handle.safeParse(row.sk).success) return null
  } else if (!address.safeParse(row.sk).success) return null
  return { id:row.id, personal:selfRegistered ? 'P#id#'+row.id : undefined, email: row.sk, role: row.role, rev: row.rev, owner: row.owner === true, selfRegistered }
}

// Version-bound sessions are immediately invalidated by role, status or password changes.
// IAM for the delivery function deliberately excludes partition S, including verifier rows.
export async function session(req: Request) {
  const token = req.headers.get('Cookie')?.match(/(?:^|;\s*)__Host-watch=([a-f0-9]{64})(?:;|$)/)?.[1]
  if (!token) return null
  const ticket = await get('S', hash(token))
  if (!ticket || ticket.expires <= Date.now()) return null
  if (!ticket.issued || ticket.issued <= (await controls()).revokedBefore) return null
  const [row,ledger,revoked] = await Promise.all([get('U',ticket.email),get('L',keyFor(ticket.email)),get('L',revokedKey(ticket.sk))])
  if(!row || !current(row,ledger) || revoked || row.recovering || (requiresMfa(row) && !ticket.verified))return null
  const user = principal(row)
  if (!row || !user || user.rev !== ticket.version) return null
  return { user, row, ticket }
}
const requiresMfa=(row:Row)=> !!row.factor || !!row.enrollOnly ||
  (row.role==='admin' && process.env.REQUIRE_ADMIN_MFA==='true')
type Live = NonNullable<Awaited<ReturnType<typeof session>>>
export function fresh(live:Live) {
  const since = requiresMfa(live.row) ? live.ticket.verified : live.ticket.issued
  return !!since && since <= Date.now() && Date.now()-since<10*minute
}
const again = () => fail('Sign out and sign in again to confirm this change.',403)
export async function authenticate(req: Request): Promise<User | null> {
  return (await session(req))?.user ?? null
}

const credential = (email: string) => 'credential#' + email
function derive(password: string, salt: string): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    scrypt(password.normalize('NFC'), salt, 64, { N: 131072, r: 8, p: 1, maxmem: 192 * 1024 * 1024 },
      (err, key) => err ? reject(err) : resolve(key))
  })
}
async function matches(password: string, saved?: Row) {
  // Do the same work for unknown accounts.
  const attempt = await derive(password, saved?.salt ?? revision())
  return !!saved && timingSafeEqual(attempt, Buffer.from(saved.verifier, 'hex'))
}
function acceptable(email: string, password: string) {
  const value = password.normalize('NFC').trim()
  return [...value].length >= 15 && value.toLowerCase() !== email
}
async function makeCredential(email: string, password: string) {
  const salt = revision()
  const verifier = (await derive(password, salt)).toString('hex')
  return { pk: 'S', sk: credential(email), rev: revision(), salt, verifier }
}

function notice(row:Row) {
  return put({pk:'Q', sk:'alert#'+revision(), rev:revision(), recipientId:row.id,
    kind:'security', expires:Date.now()+week, ttl:ttl(Date.now()+week)},null)
}
async function signIn(row:Row, mutations:Mutation[], conflict=stale, verified=0, codes?:string[], action='login') {
  const issued=Date.now()
  if(requiresMfa(row) && !verified) {
    const factor = row.factor ? await get('S',factorKey(row.id)) : undefined
    if(row.factor && !factor)return denied()
    const challenge=await issueChallenge(row,factor)
    if(!await commit([...mutations,put(challenge.ticket,null)],row.id,action+'.challenge',row.id))return conflict()
    return respond(challenge.payload)
  }
  const token=secret(), expires=issued+sessionMs
  const ticket={pk:'S',sk:hash(token),rev:revision(),email:row.sk,version:row.rev,
    issued,verified,expires,ttl:ttl(expires)}
  const device={pk:'S',sk:deviceKey(row.id,ticket.sk),rev:revision(),session:ticket.sk,version:row.rev,
    issued,expires,ttl:ttl(expires)}
  if(!await commit([...mutations,put(ticket,null),put(device,null)],row.id,action,row.id))return conflict()
  return respond({stage:'ready',username:row.sk,owner:row.owner===true,codes},200,token)
}

// Fixed windows are enforced by time, even if DynamoDB has not swept expired TTL rows.
// Reserve an attempt before the expensive hash. Contended buckets fail closed.
async function reserve(key: string, max: number, period: number) {
  const sk = hash(key)
  for (let attempt = 0; attempt < 4; attempt++) {
    const old = await get('R', sk)
    const current = old && old.until > Date.now() ? old : undefined
    if (current && current.attempts >= max) return null
    const until = current?.until ?? (Date.now() + period)
    const next = { pk: 'R', sk, rev: revision(), until, ttl: ttl(until), attempts: (current?.attempts ?? 0) + 1 }
    if (await write([put(next, old?.rev ?? null)])) return next
  }
  return null
}

function link(token: string) {
  const origin = process.env.APP_ORIGIN || ''
  const url = new URL(origin)
  if (url.origin !== origin || (url.protocol !== 'https:' && !(process.env.LOCAL_TEST === '1' &&
      url.protocol === 'http:' && ['127.0.0.1', 'localhost'].includes(url.hostname)))) throw Error('Invalid application origin')
  return origin + '/#invite=' + token
}
function activation(email: string, expires: number) {
  const token = secret()
  const digest = hash(token)
  return {
    digest, url: link(token),
    insert: put({ pk: 'I', sk: digest, rev: revision(), email, expires, ttl: ttl(expires) }, null)
  }
}

// This entry point is only for direct, IAM-authorized invocation. A permanent marker
// prevents a subsequent stack parameter change from creating a second owner.
export async function bootstrap() {
  const email = ownerEmail()
  const [marker, existing,ledger] = await Promise.all([get('D', 'owner'), get('U', email),get('L',keyFor(email))])
  if (ledger) throw Error('Owner already initialized.')
  if (marker ? marker.email !== email || !existing?.owner || existing.active || existing.expires > Date.now() : existing) {
    throw Error('Owner already initialized or an unexpired setup link exists.')
  }
  const expires = Date.now() + 15 * minute
  const { digest, url, insert } = activation(email, expires)
  const row = { pk: 'U', sk: email, rev: revision(), role: 'admin', owner: true, active: false,
    disabled: false, delivery: 'sent', expires, digest, created: Date.now() }
  const pin = marker ? check('D', 'owner', marker.rev) : put({ pk: 'D', sk: 'owner', email, rev: revision() }, null)
  if (!await commit([pin, put(row, existing?.rev ?? null), insert],'operator','bootstrap','owner')) throw Error('Owner initialization conflicted.')
  return { url }
}

const password = z.string().max(256)
const actions = z.discriminatedUnion('action', [
  z.object({ action:z.literal('finish'), token:nonce, response:z.record(z.string(),z.unknown()) }).strict(),
  z.object({ action:z.literal('recover'), token:nonce, code:version, password }).strict(),
  z.object({ action:z.literal('emergency'), token:nonce,password }).strict(),
  z.object({ action:z.enum(['security','personal']) }).strict(),
  z.object({ action:z.enum(['enroll','regenerate','delete']), current:password }).strict(),
  z.object({ action:z.literal('revokeSession'), device:version }).strict(),
  z.object({ action: z.literal('inspect'), token: nonce }).strict(),
  z.object({ action: z.literal('accept'), token: nonce, password }).strict(),
  z.object({ action: z.literal('register'), username: handle, password }).strict(),
  z.object({ action: z.literal('login'), username: loginName, password }).strict(),
  z.object({ action: z.literal('change'), current: password, password, confirm: password.optional() }).strict(),
  z.object({ action: z.literal('logout') }).strict()
])
const policy = () => fail('Choose a password with 15–256 characters that differs from your username or email.')

export async function account(req: Request, ip: string): Promise<Response> {
  if (req.method === 'GET') {
    const user = await authenticate(req)
    return respond(user ? { stage: 'ready', username: user.email, owner: user.owner } :
      { stage: 'login', username: '', owner: false, canRegister: canRegister() && !(await controls()).signup })
  }
  if (req.method !== 'POST') return fail('Method unavailable.', 405)
  const body = await req.json().catch(() => null)
  const result=await accountCommand(req,ip,body)
  // Avoid disclosing whether the supplied login name is registered. Keep
  // unknown action names, recovery codes and source IPs out of the journal.
  if(!result.ok) {
    const sensitive=['login','register','accept','recover','finish','emergency','regenerate','delete','change','enroll','revokeSession']
    if(sensitive.includes(body?.action))
      await audit('anonymous',body.action,'account',result.status===429?'throttled':'denied')
  }
  return result
}

async function accountCommand(req:Request,ip:string,body:unknown) {
  if (body && typeof body==='object' && 'action' in body && body.action==='register') {
    if (!canRegister() || (await controls()).signup) return fail('Public registration is closed.', 403)
    if (await session(req)) return fail('Sign out before creating another account.', 403)
    if (!await reserve('register:' + ip, 5, 60 * minute)) return throttled()
  }
  const decoded = actions.safeParse(body)
  if (!decoded.success) return fail('Invalid account request.')
  const input = decoded.data
  if (input.action === 'logout') {
    const live = await session(req)
    if (live && !await commit(await retireSession(live.row,live.ticket),live.user.id,'logout',live.user.id))return stale()
    return respond({ stage: 'login' }, 200, '')
  }
  if (input.action === 'finish' || input.action==='recover' || input.action==='emergency') {
    if(!await reserve('factor:'+ip,12,5*minute))return throttled()
    return finish(input)
  }
  if (input.action==='security' || input.action==='revokeSession' || input.action==='personal' ||
      input.action==='enroll' || input.action==='regenerate' || input.action==='delete')
    return manage(req,input)
  if (input.action!=='login' && input.action!=='inspect' && (await controls()).readOnly) return fail('Watchtower is read-only.',403)
  if (input.action === 'register') {
    const { username, password } = input
    if (reserved.has(username)) return fail('Please choose a different username.')
    if (!acceptable(username, password)) return policy()
    const saved = await makeCredential(username, password)
    const now = Date.now()
    const row = { pk: 'U', sk: username,id:revision(), rev: revision(), owner: false, role: 'analyst',
      active: true, disabled: false, delivery: 'self', expires: null, created: now, changed: now }
    // Only a new username can commit all three rows. A duplicate or racing
    // request never replaces an existing password or creates a session.
    const previous = await get('L',keyFor(username))
    if(previous && !previous.deleted)return fail('That username is unavailable.',409)
    return signIn(row, [put(row, null), put(saved, null),decision(row,previous?.rev ?? null)],
      () => fail('That username is unavailable. Try another one or sign in.', 409))
  }
  if (!await reserve('ip:' + ip, 30, 5 * minute)) return throttled()
  if (input.action === 'inspect' || input.action === 'accept') {
    const digest = hash(input.token)
    const [grant,withdrawn]=await Promise.all([get('I',digest),get('L','invitation#'+digest)])
    if (withdrawn || !grant || grant.expires <= Date.now()) return invalid()
    const row = await get('U', grant.email)
    if (!row || !address.safeParse(row.sk).success || row.active || row.disabled || row.delivery !== 'sent' || row.expires <= Date.now() ||
        row.digest !== digest || !role.safeParse(row.role).success) return invalid()
    if (input.action === 'inspect') return respond({ stage: 'invite', username: row.sk, role: row.role, expires: row.expires })
    if (!acceptable(row.sk, input.password)) return policy()
    const saved = await makeCredential(row.sk, input.password)
    if (grant.expires <= Date.now() || row.expires <= Date.now()) return invalid()
    const previous=await get('L',keyFor(row.sk))
    if(previous && !previous.deleted)return invalid()
    const active = { ...row, id:revision(), rev: revision(), active: true, digest: null, expires: null, changed: Date.now() }
    return signIn(active, [put(active,row.rev),decision(active,previous?.rev??null),remove('I',digest,grant.rev),
      put({pk:'L',sk:'invitation#'+digest,rev:revision(),ttl:ttl(grant.expires)},null),put(saved,null)],
      stale,0,undefined,'invitation.accept')
  }
  if (input.action === 'login') {
    const attempt = await reserve('email:' + input.username, 6, 15 * minute)
    if (!attempt) return throttled()
    const [row, saved] = await Promise.all([get('U', input.username), get('S', credential(input.username))])
    const verified = await matches(input.password,saved)
    const active = verified && row && principal(row) && !row.recovering ? await migrateIdentity(row) : null
    if(!active)return denied()
    return signIn(active,[check('U',active.sk,active.rev),check('L',keyFor(active.sk),active.rev),remove('R',attempt.sk,attempt.rev)])
  }

  const live = await session(req)
  if (!live) return denied()
  const { row, ticket } = live
  if (input.action!=='change' || !fresh(live))return again()
  if (!acceptable(row.sk, input.password)) return policy()
  const attempt = await reserve('email:' + row.sk, 6, 15 * minute)
  if (!attempt) return throttled()
  const previous = await get('S', credential(row.sk))
  if (!previous || !await matches(input.current, previous)) return denied()
  if (input.password.normalize('NFC') === input.current.normalize('NFC')) return fail('Choose a different password.')
  const saved = await makeCredential(row.sk, input.password)
  if (ticket.expires <= Date.now()) return denied()
  const updated = { ...row, rev: revision(), changed: Date.now() }
  return signIn(updated, [put(updated,row.rev),decision(updated,row.rev),put(saved, previous.rev),
    ...await retireSession(row,ticket),remove('R',attempt.sk,attempt.rev)],stale,ticket.verified,undefined,'password.change')
}

const commands = z.union([
  z.object({ action: z.literal('create'), email: address, role }).strict(),
  z.object({ action: z.literal('role'), email: address, version, role }).strict(),
  z.object({ action: z.enum(['send', 'revoke', 'renew']), email: address, version }).strict(),
  z.object({ action: z.enum(['disable', 'restore']), email: loginName, version }).strict()
])

async function roster(actor: User) {
  const [records, heartbeat] = await Promise.all([list('U'), get('D', 'heartbeat')])
  const users = records.sort((a, b) => Number(b.owner) - Number(a.owner) || a.created - b.created)
    .map(row => ({
      email: row.sk, role: row.role, version: row.rev, self: row.sk === actor.email, owner: row.owner,
      status: row.active ? (row.disabled ? 'disabled' : 'active') : (row.expires > Date.now() ? 'pending' : 'expired'),
      selfRegistered: row.delivery === 'self', delivery: row.delivery, sentAt: row.sentAt, issue: row.issue, expires: row.expires
    }))
  return respond({ users, lastCheck: heartbeat?.checked ?? null, sender: process.env.SENDER_EMAIL })
}

export async function users(req: Request): Promise<Response> {
  const live = await session(req)
  if (!live || live.user.role !== 'admin') return fail('Only signed-in admins can manage users.', 403)
  const { user, ticket } = live
  if (req.method === 'GET') return roster(user)
  if (req.method !== 'POST') return fail('Method unavailable.', 405)
  if(!fresh(live))return again()
  if((await controls()).readOnly)return fail('Watchtower is read-only.',403)
  const decoded = commands.safeParse(await req.json().catch(() => null))
  if (!decoded.success) return fail('Choose a valid email, role and action.')
  const command = decoded.data
  const { email, action } = command
  if (email === user.email || email === ownerEmail()) return fail('The owner and your own account are protected.', 403)
  let target = await get('U', email)
  if (target?.owner) return fail('The owner is protected.', 403)
  if (target?.delivery === 'self' && action !== 'disable' && action !== 'restore')
    return fail('Public accounts are limited to the Analyst role.', 403)

  const now = Date.now()
  const change = { changed: now, changedBy: user.id, rev: revision() }
  const mutations: Mutation[] = [check('U', user.email, user.rev), check('S', ticket.sk, ticket.rev)]
  if (command.action === 'create') {
    if (target) return fail('This email is already in Users. Refresh to review the account.', 409)
    mutations.push(put({ pk: 'U', sk: email, role: command.role, owner: false, active: false, disabled: false,
      expires: now + week, delivery: 'draft', created: now, ...change }, null))
  } else {
    if (!target || command.version !== target.rev) return stale()
    if(target.active && !target.id) {
      const migrated=await migrateIdentity(target)
      if(!migrated)return stale()
      target=migrated
    }
    const next: Row = { ...target, ...change }
    switch (command.action) {
      case 'send':
        if (target.active || target.disabled || target.expires <= now ||
            !['draft', 'sent', 'failed'].includes(target.delivery)) return stale()
        if ((await controls()).email)return fail('Invitation delivery is suspended.',403)
        const job=revision()
        mutations.push(put({pk:'Q',sk:job,rev:revision(),email,ttl:ttl(target.expires+week)},null))
        Object.assign(next, { delivery: 'queued', dispatch: job, digest: null, issue: null, sentAt: null })
        break
      case 'revoke':
        if (target.active || (target.delivery === 'sending' && target.expires > now)) return stale()
        mutations.push(remove('U', email, target.rev))
        break
      case 'renew':
        if (target.active || target.expires > now) return stale()
        Object.assign(next, { expires: now + week, delivery: 'draft', digest: null, dispatch: null, issue: null, sentAt: null })
        break
      case 'role':
        if (!target.active || target.disabled || target.role === command.role) return stale()
        next.role = command.role
        break
      case 'disable':
      case 'restore':
        if (!target.active || target.disabled === (action === 'disable')) return stale()
        next.disabled = action === 'disable'
        break
    }
    if(target.digest && nonce.safeParse(target.digest).success && !target.active){
      mutations.push(put({pk:'L',sk:'invitation#'+target.digest,rev:revision(),ttl:ttl(target.expires)},null))
    }
    if (action !== 'revoke') {
      if(target.active)mutations.push(decision(next,target.rev))
      mutations.push(put(next,target.rev))
    }
    // Withdrawal survives restoring the application table from an older backup.
  }
  if (ticket.expires <= Date.now() || !await commit(mutations,user.id,'member.'+action,target?.id??hash(email))) return stale()
  return roster(user)
}

type Send = (email: string, url: string, role: string, expires: number, dispatch: string) => Promise<void>
const uncertain = 'Delivery could not be confirmed. The link is invalid. Review before retrying.'
async function interrupt(row: Row) {
  return write([put({ ...row, rev: revision(), delivery: 'failed', changed: Date.now(), digest: null, issue: uncertain }, row.rev)])
}

// Only an explicit admin action creates a queued dispatch. Each worker must win
// the conditional claim before contacting SES. An ambiguous response stays closed
// until an admin chooses a new dispatch. The SES client must have maxAttempts 1.
type SecurityNotice = (recipient:string)=>Promise<void>

export async function deliver(send: Send,notify?:SecurityNotice) {
  const heartbeat = await get('D', 'heartbeat')
  const checked = Date.now()
  const jobs=await list('Q')
  const counts={checked,sent:0,failed:0,pending:jobs.length}
  const limit=Number(process.env.MAX_MAIL_PER_RUN||50)
  if(!Number.isSafeInteger(limit)||limit<1||limit>500)throw Error('Invalid mail batch size')
  let dispatched=0
  for(const job of jobs) {
    if(dispatched>=limit || (await controls()).email)break
    const done=remove('Q',job.sk,job.rev)
    if(job.kind==='security') {
      if(!notify) continue
      const email=ownerEmail(),owner=await get('U',email)
      if(!await write([done]))continue
      if(!owner?.owner || owner.id!==job.recipientId || job.expires<=Date.now()){counts.failed++;continue}
      dispatched++
      try {
        await notify(email)
        await audit('delivery','security.notify',owner.id)
      } catch {
        counts.failed++
        await audit('delivery','security.notify',owner.id,'uncertain')
      }
      continue
    }
    const row=await get('U',job.email)
    if(!row || row.dispatch!==job.sk || row.owner || row.active || row.disabled || row.expires<=Date.now()
        || !['queued','sending'].includes(row.delivery)) {
      await write([done])
      continue
    }
    if (row.delivery === 'sending' && row.changed <= Date.now() - 30 * minute) {
      if (await interrupt(row)) counts.failed++
      continue
    }
    if (row.delivery !== 'queued' || row.expires <= Date.now()) continue
    if (!address.safeParse(row.sk).success || !role.safeParse(row.role).success ||
        !version.safeParse(row.dispatch).success || !Number.isSafeInteger(row.expires)) {
      if (await interrupt(row)) counts.failed++
      continue
    }
    const grant = activation(row.sk, row.expires)
    const claim = { ...row, rev: revision(), delivery: 'sending', changed: Date.now(), digest: grant.digest }
    if (!await write([put(claim, row.rev), grant.insert])) continue
    try {
      if (row.expires <= Date.now()) throw Error('Expired.')
      dispatched++
      await send(row.sk, grant.url, row.role, row.expires, row.dispatch)
    } catch {
      await interrupt(claim)
      await audit('delivery','invitation.sent',hash(row.sk),'uncertain')
      counts.failed++
      continue
    }
    const sent = { ...claim, rev: revision(), delivery: 'sent', sentAt: Date.now(), changed: Date.now() }
    if (await commit([put(sent, claim.rev),done],'delivery','invitation.sent',hash(row.sk))) counts.sent++
    else counts.failed++
  }
  counts.pending=(await list('Q')).length
  if(!counts.failed)await write([put({pk:'D',sk:'heartbeat',rev:revision(),checked:Date.now()},heartbeat?.rev??null)])
  return counts
}

type Input = z.infer<typeof actions>

// The recovery authority is a distinct IAM function and execution role. The
// public API only redeems grants and cannot invoke this function.
export async function recoverOwner(input:unknown) {
  const command=z.object({confirm:z.literal('RECOVER EXISTING OWNER'),incident:z.string().regex(/^[A-Za-z0-9_-]{4,40}$/)}).strict()
  const request=command.safeParse(input)
  if(process.env.RECOVERY_ENABLED!=='true' || !request.success)throw Error('Recovery denied')
  const email=ownerEmail()
  const [row,pin,ledger]=await Promise.all([get('U',email),get('D','owner'),get('L',keyFor(email))])
  if(!row?.owner || !row.active || row.disabled || pin?.email!==email || !current(row,ledger))
    throw Error('Owner recovery unavailable')
  const token=secret(), expires=Date.now()+10*minute
  const next={...row,rev:revision(),recovering:true,recoveryDigest:hash(token),recoveryExpiry:expires}
  if(!await commit([put(next,row.rev),decision(next,row.rev),notice(row)],'recovery-operator',
        'owner.recovery',row.id,hash(request.data.incident)))throw Error('Recovery conflicted')
  return {expires,url:link(token).replace('#invite=','#recover=')}
}

async function finish(input:Extract<Input,{action:'finish'|'recover'|'emergency'}>) {
  if(input.action==='emergency') {
    const email=ownerEmail()
    const [row,ledger,saved]=await Promise.all([get('U',email),get('L',keyFor(email)),get('S',credential(email))])
    if(!row?.owner || !current(row,ledger) || !row.recovering || row.recoveryDigest!==hash(input.token) ||
       row.recoveryExpiry<=Date.now() || !saved || !acceptable(email,input.password))return denied()
    const next={...row,rev:revision(),factor:false,enrollOnly:true,recovering:false,recoveryDigest:null,recoveryExpiry:null}
    const factor=await get('S',factorKey(row.id))
    const passwordRow=await makeCredential(email,input.password)
    if(row.recoveryExpiry<=Date.now())return denied()
    return signIn(next,[put(next,row.rev),decision(next,row.rev),put(passwordRow,saved.rev),
      ...factor?[remove('S',factor.sk,factor.rev)]:[]],denied,0,undefined,'owner.redeem')
  }
  const t=await get('S','challenge#'+hash(input.token))
  if(!t || t.expires<=Date.now() || t.issued<=(await controls()).revokedBefore)return denied()
  const [row,ledger,previous]=await Promise.all([
    get('U',t.subject),get('L',keyFor(t.subject)),get('S',factorKey(t.id))])
  if(!row || !principal(row) || !current(row,ledger) || row.id!==t.id ||
      row.rev!==t.version || row.recovering)return denied()
  const consume=remove('S',t.sk,t.rev)
  if(input.action==='recover'){
    if(t.enroll || !previous || !await reserve('recovery:'+row.id,5,15*minute) ||
       !previous.verifiers.includes(hash(input.code)) || !acceptable(row.sk,input.password))return denied()
    const saved=await get('S',credential(row.sk))
    if(!saved)return denied()
    const next={...row,rev:revision(),factor:false,enrollOnly:true}
    const newPassword=await makeCredential(row.sk,input.password)
    if(t.expires<=Date.now())return denied()
    // The login challenge proves password verification. Rotate the password,
    // all codes and the old passkey atomically before granting enrollment only.
    return signIn(next,[consume,put(next,row.rev),decision(next,row.rev),remove('S',previous.sk,previous.rev),
      put(newPassword,saved.rev),...row.owner?[notice(row)]:[]],denied,0,undefined,'factor.reset')
  }
  const verified=await verifyFactor(t,input.response,previous).catch(()=>undefined)
  if(!verified || t.expires<=Date.now()) {
    await commit([consume],row.id,'factor.verify',row.id,'denied')
    return denied()
  }
  const ops=[consume,put(verified.factor,previous?.rev??null)]
  if(t.sessionKey) {
    const original=await get('S',t.sessionKey)
    if(!original || original.expires<=Date.now() || original.version!==row.rev ||
      await get('L',revokedKey(original.sk)))return denied()
    ops.push(check('S',original.sk,original.rev))
  }
  if(!t.enroll)return signIn(row,[...ops,check('U',row.sk,row.rev),check('L',ledger!.sk,row.rev)],denied,Date.now(),undefined,'factor.verify')
  const next={...row,rev:revision(),factor:true,enrollOnly:false}
  return signIn(next,[...ops,put(next,row.rev),decision(next,row.rev),...row.owner?[notice(row)]:[]],
    denied,Date.now(),verified.codes,'factor.enroll')
}

async function manage(req:Request,input:Extract<Input,{action:'security'|'personal'|'revokeSession'|'delete'|'enroll'|'regenerate'}>){
  const live=await session(req)
  if(!live)return denied()
  const {row,user,ticket}=live
  if(input.action==='security')return respond({factor:!!row.factor,owner:!!row.owner,username:row.sk,
    devices:(await devices(row)).map(d=>({id:d.rev,issued:d.issued,expires:d.expires,current:d.session===ticket.sk}))})
  if(!fresh(live))return again()
  if(input.action==='revokeSession'){
    const device=(await devices(row)).find(d=>d.rev===input.device)
    const target=device && await get('S',device.session)
    if(!target || target.email!==row.sk || target.version!==row.rev)return stale()
    if(!await commit([check('U',row.sk,row.rev),...await retireSession(row,target)],row.id,'session.revoke',row.id))return stale()
    return target.sk===ticket.sk?respond({stage:'login'},200,''):respond({ok:true})
  }
  const policy=await controls()
  if(input.action==='personal'){
    if(policy.exports)return fail('Exports are suspended.',403)
    const reviews=user.personal ? await list(user.personal):[]
    if(!await session(req) || (await controls()).exports)return denied()
    await audit(user.id,'personal.export',user.id)
    return respond({id:row.id,username:row.sk,created:row.created,role:row.role,
      reviews:reviews.map(r=>({finding:r.sk,status:r.status,saved:r.saved}))})
  }
  if(policy.readOnly || !('current' in input))return fail('Watchtower is read-only.',403)
  const saved=await get('S',credential(row.sk))
  if(!saved || !await reserve('manage:'+user.id,6,15*minute) || !await matches(input.current,saved))return denied()
  const factor=await get('S',factorKey(user.id))
  const ops=[check('S',ticket.sk,ticket.rev)]
  if(input.action==='enroll') {
    const challenge=await issueChallenge(row,factor,true)
    if(!await commit([...ops,check('U',row.sk,row.rev),put({...challenge.ticket,sessionKey:ticket.sk},null)],row.id,'factor.begin',row.id))return stale()
    return respond(challenge.payload)
  }
  if(input.action==='regenerate') {
    if(!factor || !ticket.verified)return again()
    const codes=newCodes()
    const next={...row,rev:revision()}
    return signIn(next,[put(next,row.rev),decision(next,row.rev),put({...factor,rev:revision(),
      verifiers:codes.map(hash)},factor.rev),...await retireSession(row,ticket)],stale,ticket.verified,codes,'codes.rotate')
  }
  if(input.action!=='delete' || row.owner || row.sk===ownerEmail())return fail('The owner is protected.',403)
  const retired={...row,rev:revision(),disabled:true}
  if(!await commit([...ops,remove('U',row.sk,row.rev),remove('S',saved.sk,saved.rev),
      decision(retired,row.rev,true),...factor?[remove('S',factor.sk,factor.rev)]:[]],
      user.id,'account.delete',user.id))return stale()
  if(user.personal)await purgeReviews(user.personal)
  return respond({stage:'login'},200,'')
}

export async function purgeReviews(partition:string) {
  if(!/^P#id#[a-f0-9]{32}$/.test(partition))throw Error('Invalid retired partition')
  const rows=await list(partition)
  for(let i=0;i<rows.length;i+=80)
    if(!await write(rows.slice(i,i+80).map(r=>remove(r.pk,r.sk,r.rev))))throw Error('Review purge incomplete')
}
