import { createHash, randomBytes, scrypt, timingSafeEqual } from 'node:crypto'
import { z } from 'zod'
import { validRecipient } from '../web/ioc-mail.ts'
import { check, get, list, put, remove, write, type Row } from './store.ts'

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
const revision = () => randomBytes(16).toString('hex')
const secret = () => randomBytes(32).toString('hex')
const hash = (s: string) => createHash('sha256').update(s).digest('hex')
const ttl = (ms: number) => Math.ceil(ms / 1000)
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
  return { email: row.sk, role: row.role, rev: row.rev, owner: row.owner === true, selfRegistered }
}

// Version-bound sessions are immediately invalidated by role, status or password changes.
// IAM for the delivery function deliberately excludes partition S, including verifier rows.
export async function session(req: Request) {
  const token = req.headers.get('Cookie')?.match(/(?:^|;\s*)__Host-watch=([a-f0-9]{64})(?:;|$)/)?.[1]
  if (!token) return null
  const ticket = await get('S', hash(token))
  if (!ticket || ticket.expires <= Date.now()) return null
  const row = await get('U', ticket.email)
  const user = principal(row)
  if (!row || !user || user.rev !== ticket.version) return null
  return { user, row, ticket }
}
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

type Mutation = ReturnType<typeof put> | ReturnType<typeof check> | ReturnType<typeof remove>
async function signIn(row: Row, mutations: Mutation[], conflict = stale) {
  const token = secret()
  const expires = Date.now() + sessionMs
  const ticket = { pk: 'S', sk: hash(token), rev: revision(), email: row.sk, version: row.rev, expires, ttl: ttl(expires) }
  if (!await write([...mutations, put(ticket, null)])) return conflict()
  return respond({ stage: 'ready', username: row.sk, owner: row.owner === true }, 200, token)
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
  const [marker, existing] = await Promise.all([get('D', 'owner'), get('U', email)])
  if (marker ? marker.email !== email || !existing?.owner || existing.active || existing.expires > Date.now() : existing) {
    throw Error('Owner already initialized or an unexpired setup link exists.')
  }
  const expires = Date.now() + 15 * minute
  const { digest, url, insert } = activation(email, expires)
  const row = { pk: 'U', sk: email, rev: revision(), role: 'admin', owner: true, active: false,
    disabled: false, delivery: 'sent', expires, digest, created: Date.now() }
  const pin = marker ? check('D', 'owner', marker.rev) : put({ pk: 'D', sk: 'owner', email, rev: revision() }, null)
  if (!await write([pin, put(row, existing?.rev ?? null), insert])) throw Error('Owner initialization conflicted.')
  return { url }
}

const password = z.string().max(256)
const actions = z.discriminatedUnion('action', [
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
      { stage: 'login', username: '', owner: false, canRegister: canRegister() })
  }
  if (req.method !== 'POST') return fail('Method unavailable.', 405)
  const body = await req.json().catch(() => null)
  if (body?.action === 'register') {
    if (!canRegister()) return fail('Public registration is closed.', 403)
    if (await session(req)) return fail('Sign out before creating another account.', 403)
    if (!await reserve('register:' + ip, 5, 60 * minute)) return throttled()
  }
  const decoded = actions.safeParse(body)
  if (!decoded.success) return fail('Invalid account request.')
  const input = decoded.data
  if (input.action === 'logout') {
    const live = await session(req)
    if (live) await write([remove('S', live.ticket.sk, live.ticket.rev)])
    return respond({ stage: 'login' }, 200, '')
  }
  if (input.action === 'register') {
    const { username, password } = input
    if (reserved.has(username)) return fail('Please choose a different username.')
    if (!acceptable(username, password)) return policy()
    const saved = await makeCredential(username, password)
    const now = Date.now()
    const row = { pk: 'U', sk: username, rev: revision(), owner: false, role: 'analyst',
      active: true, disabled: false, delivery: 'self', expires: null, created: now, changed: now }
    // Only a new username can commit all three rows. A duplicate or racing
    // request never replaces an existing password or creates a session.
    return signIn(row, [put(row, null), put(saved, null)],
      () => fail('That username is unavailable. Try another one or sign in.', 409))
  }
  if (!await reserve('ip:' + ip, 30, 5 * minute)) return throttled()
  if (input.action === 'inspect' || input.action === 'accept') {
    const digest = hash(input.token)
    const grant = await get('I', digest)
    if (!grant || grant.expires <= Date.now()) return invalid()
    const row = await get('U', grant.email)
    if (!row || !address.safeParse(row.sk).success || row.active || row.disabled || row.delivery !== 'sent' || row.expires <= Date.now() ||
        row.digest !== digest || !role.safeParse(row.role).success) return invalid()
    if (input.action === 'inspect') return respond({ stage: 'invite', username: row.sk, role: row.role, expires: row.expires })
    if (!acceptable(row.sk, input.password)) return policy()
    const saved = await makeCredential(row.sk, input.password)
    if (grant.expires <= Date.now() || row.expires <= Date.now()) return invalid()
    const active = { ...row, rev: revision(), active: true, digest: null, expires: null, changed: Date.now() }
    return signIn(active, [put(active, row.rev), remove('I', digest, grant.rev), put(saved, null)])
  }
  if (input.action === 'login') {
    const attempt = await reserve('email:' + input.username, 6, 15 * minute)
    if (!attempt) return throttled()
    const [row, saved] = await Promise.all([get('U', input.username), get('S', credential(input.username))])
    if (!await matches(input.password, saved) || !row || !principal(row)) return denied()
    return signIn(row, [check('U', row.sk, row.rev), remove('R', attempt.sk, attempt.rev)])
  }

  const live = await session(req)
  if (!live) return denied()
  const { row, ticket } = live
  if (!acceptable(row.sk, input.password)) return policy()
  const attempt = await reserve('email:' + row.sk, 6, 15 * minute)
  if (!attempt) return throttled()
  const previous = await get('S', credential(row.sk))
  if (!previous || !await matches(input.current, previous)) return denied()
  if (input.password.normalize('NFC') === input.current.normalize('NFC')) return fail('Choose a different password.')
  const saved = await makeCredential(row.sk, input.password)
  if (ticket.expires <= Date.now()) return denied()
  const updated = { ...row, rev: revision(), changed: Date.now() }
  return signIn(updated, [put(updated, row.rev), put(saved, previous.rev), remove('S', ticket.sk, ticket.rev),
    remove('R', attempt.sk, attempt.rev)])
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
  const decoded = commands.safeParse(await req.json().catch(() => null))
  if (!decoded.success) return fail('Choose a valid email, role and action.')
  const command = decoded.data
  const { email, action } = command
  if (email === user.email || email === ownerEmail()) return fail('The owner and your own account are protected.', 403)
  const target = await get('U', email)
  if (target?.owner) return fail('The owner is protected.', 403)
  if (target?.delivery === 'self' && action !== 'disable' && action !== 'restore')
    return fail('Public accounts are limited to the Analyst role.', 403)

  const now = Date.now()
  const change = { changed: now, changedBy: user.email, rev: revision() }
  const mutations: Mutation[] = [check('U', user.email, user.rev), check('S', ticket.sk, ticket.rev)]
  if (command.action === 'create') {
    if (target) return fail('This email is already in Users. Refresh to review the account.', 409)
    mutations.push(put({ pk: 'U', sk: email, role: command.role, owner: false, active: false, disabled: false,
      expires: now + week, delivery: 'draft', created: now, ...change }, null))
  } else {
    if (!target || command.version !== target.rev) return stale()
    const next: Row = { ...target, ...change }
    switch (command.action) {
      case 'send':
        if (target.active || target.disabled || target.expires <= now ||
            !['draft', 'sent', 'failed'].includes(target.delivery)) return stale()
        Object.assign(next, { delivery: 'queued', dispatch: revision(), digest: null, issue: null, sentAt: null })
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
    if (action !== 'revoke') mutations.push(put(next, target.rev))
    // The old invitation index is harmless until TTL cleans it up. Its digest
    // must match the current member row, which was changed or removed above.
  }
  if (ticket.expires <= Date.now() || !await write(mutations)) return stale()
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
export async function deliver(send: Send) {
  const heartbeat = await get('D', 'heartbeat')
  const checked = Date.now()
  const counts = { checked, sent: 0, failed: 0 }
  await write([put({ pk: 'D', sk: 'heartbeat', rev: revision(), checked }, heartbeat?.rev ?? null)])
  for (const row of await list('U')) {
    if (row.owner || row.active || row.disabled) continue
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
      await send(row.sk, grant.url, row.role, row.expires, row.dispatch)
    } catch {
      await interrupt(claim)
      counts.failed++
      continue
    }
    const sent = { ...claim, rev: revision(), delivery: 'sent', sentAt: Date.now(), changed: Date.now() }
    if (await write([put(sent, claim.rev)])) counts.sent++
    else counts.failed++
  }
  return counts
}
