import { strict as assert } from 'node:assert'
import { randomBytes } from 'node:crypto'
import test, { before } from 'node:test'

process.env.LOCAL_TEST = '1'
process.env.OWNER_EMAIL = 'owner@example.test'
process.env.APP_ORIGIN = 'https://app.example.test'
process.env.SENDER_EMAIL = 'invites@example.test'
const { account, authenticate, bootstrap, deliver, users } = await import('../src/identity.ts')
const { get, list, put, write } = await import('../src/store.ts')
const owner = process.env.OWNER_EMAIL
const password = randomBytes(20).toString('hex')
const secret = () => randomBytes(32).toString('hex')
const origin = process.env.APP_ORIGIN
const tokenOf = (url: string) => {
  assert.ok(url.startsWith(origin + '/#invite='))
  const token = new URL(url).hash.slice('#invite='.length)
  assert.match(token, /^[0-9a-f]{64}$/)
  return token
}
function req(cookie = '', body?: object) {
  return new Request(origin, {
    method: body ? 'POST' : 'GET',
    headers: { Cookie: cookie, 'X-Watch': 'browser', 'Content-Type': 'application/json', Origin: origin },
    body: body ? JSON.stringify(body) : undefined
  })
}
async function auth(body: object, cookie = '', ip = '192.0.2.1') {
  return account(req(cookie, body), ip)
}
function ticket(res: Response) {
  assert.equal(res.status, 200)
  const header = res.headers.get('Set-Cookie') || ''
  assert.match(header, /^__Host-watch=[a-f0-9]{64}; HttpOnly; Secure; SameSite=Strict; Path=\/; Max-Age=43200$/)
  return header.split(';')[0]!
}
const accept = (token: string) => auth({ action: 'accept', token, password })
const login = (username: string, value = password) => auth({ action: 'login', username, password: value })
async function row(cookie: string, email: string) {
  const res = await users(req(cookie))
  assert.equal(res.status, 200)
  const roster = await res.json() as { users: { email: string, version: string, delivery: string, status: string }[] }
  const listing = roster.users.find(r => r.email === email)
  assert.ok(listing)
  assert.ok(!('digest' in listing) && !('verifier' in listing))
  return listing
}
async function update(cookie: string, email: string, action: string, role?: string) {
  const version = action === 'create' ? undefined : (await row(cookie, email)).version
  const res = await users(req(cookie, { action, email, version, role }))
  assert.equal(res.status, 200)
}

let admin: string
before(async () => {
  const expired = tokenOf((await bootstrap()).url)
  await assert.rejects(bootstrap)
  const pending = (await get('U', owner))!
  await write([put({ ...pending, expires: Date.now() - 1, rev: secret().slice(0, 32) }, pending.rev)])
  const token = tokenOf((await bootstrap()).url)
  assert.equal((await accept(expired)).status, 410)
  assert.deepEqual(await (await account(req(), '192.0.2.1')).json(), { stage: 'login', username: '', owner: false })
  assert.equal((await auth({ action: 'issue' })).status, 400)
  assert.equal((await auth({ action: 'accept', token, password: 'too short' })).status, 400)
  assert.equal((await auth({ action: 'accept', token, password, role: 'admin' })).status, 400)
  admin = ticket(await accept(token))
  assert.equal((await accept(token)).status, 410)
  assert.equal((await authenticate(req(admin)))?.owner, true)
  assert.equal((await users(req())).status, 403)
  assert.equal((await users(req(admin, { action: 'disable', email: owner, version: (await row(admin, owner)).version }))).status, 403)
  await assert.rejects(bootstrap)
  process.env.OWNER_EMAIL = 'someone-else@example.test'
  await assert.rejects(bootstrap)
  process.env.OWNER_EMAIL = owner
})

test('approved delivery, role enforcement and session revocation', async () => {
  const member = 'analyst@example.test'
  await update(admin, member, 'create', 'analyst')
  let deliveries = 0
  let invite = ''
  const send = async (email: string, href: string, role: string, expires: number, dispatch: string) => {
    deliveries++
    assert.equal(email, member)
    assert.equal(role, 'analyst')
    assert.ok(expires > Date.now())
    assert.match(dispatch, /^[0-9a-f]{32}$/)
    invite = tokenOf(href)
  }
  await deliver(send)
  assert.equal(deliveries, 0)
  const old = await row(admin, member)
  await update(admin, member, 'send')
  assert.equal((await users(req(admin, { action: 'send', email: member, version: old.version }))).status, 409)
  await Promise.all([deliver(send), deliver(send)])
  assert.equal(deliveries, 1)
  assert.equal((await row(admin, member)).delivery, 'sent')
  assert.equal(JSON.stringify(await list('I')).includes(invite), false)
  assert.equal(JSON.stringify(await list('U')).includes(invite), false)
  const inspect = await auth({ action: 'inspect', token: invite })
  assert.equal((await inspect.json() as { role: string }).role, 'analyst')
  const previous = invite
  await update(admin, member, 'send')
  assert.equal((await accept(previous)).status, 410)
  await deliver(send)
  assert.equal(deliveries, 2)
  const results = await Promise.all([accept(invite), accept(invite)])
  const accepted = results.filter(r => r.ok)
  assert.equal(accepted.length, 1)
  const analyst = ticket(accepted[0]!)
  assert.equal((await authenticate(req(analyst)))?.role, 'analyst')
  assert.equal((await users(req(analyst, { action: 'create', email: 'other@example.test', role: 'admin' }))).status, 403)
  await update(admin, member, 'role', 'viewer')
  assert.equal(await authenticate(req(analyst)), null)
  const viewer = ticket(await login(member.toUpperCase()))
  assert.equal((await authenticate(req(viewer)))?.role, 'viewer')
  assert.equal((await users(req(viewer))).status, 403)
  await update(admin, member, 'disable')
  assert.equal((await login(member)).status, 403)
  await update(admin, member, 'restore')
  assert.equal(await authenticate(req(viewer)), null)
  const fresh = ticket(await login(member))
  const replacement = secret()
  const changed = ticket(await auth({ action: 'change', current: password, password: replacement, confirm: replacement }, fresh))
  assert.equal(await authenticate(req(fresh)), null)
  assert.equal((await login(member)).status, 403)
  assert.equal((await authenticate(req(changed)))?.email, member)
  await auth({ action: 'logout' }, changed)
  assert.equal(await authenticate(req(changed)), null)
  assert.equal((await login(member, replacement)).status, 200)
})

test('uncertain SES handoffs, interrupted deliveries, expiration and revocation fail closed', async () => {
  const member = 'second@example.test'
  await update(admin, member, 'create', 'admin')
  await update(admin, member, 'send')
  let count = 0
  let issued = ''
  const send = async (_email: string, url: string) => { count++; issued = tokenOf(url) }
  const result = await deliver(async (email, url) => { await send(email, url); throw Error('SES timed out') })
  assert.equal(result.failed, 1)
  await deliver(send)
  assert.equal(count, 1)
  assert.equal((await accept(issued)).status, 410)
  assert.equal((await row(admin, member)).delivery, 'failed')

  await update(admin, member, 'send')
  const pending = (await get('U', member))!
  await write([put({ ...pending, rev: secret().slice(0, 32), delivery: 'sending', changed: Date.now() - 31 * 60_000 }, pending.rev)])
  assert.equal((await deliver(send)).failed, 1)
  assert.equal(count, 1)
  await update(admin, member, 'send')
  await deliver(send)
  const sent = (await get('U', member))!
  await write([put({ ...sent, rev: secret().slice(0, 32), expires: Date.now() - 1 }, sent.rev)])
  assert.equal((await accept(issued)).status, 410)
  await update(admin, member, 'renew')
  await deliver(send)
  assert.equal(count, 2)
  await update(admin, member, 'send')
  await deliver(send)
  await update(admin, member, 'revoke')
  assert.equal((await accept(issued)).status, 410)
  assert.equal((await get('U', member)), undefined)
})

test('a second admin can manage others, with protected owner and self records', async () => {
  const email = 'delegated@example.test'
  await update(admin, email, 'create', 'admin')
  await update(admin, email, 'send')
  let invite = ''
  await deliver(async (_email, url) => { invite = tokenOf(url) })
  const delegated = ticket(await accept(invite))
  assert.equal((await authenticate(req(delegated)))?.owner, false)
  for (const target of [owner, email]) {
    const version = (await row(delegated, target)).version
    assert.equal((await users(req(delegated, { action: 'disable', email: target, version }))).status, 403)
  }
  await update(delegated, 'draft@example.test', 'create', 'viewer')
  const ticketRow = (await list('S')).find(r => r.email === email)!
  await write([put({ ...ticketRow, expires: Date.now() - 1, rev: secret().slice(0, 32) }, ticketRow.rev)])
  assert.equal((await users(req(delegated))).status, 403)
})

test('per-address and per-account attempts are bounded', async () => {
  const input = { action: 'inspect', token: secret() }
  for (let n = 0; n < 30; n++) assert.equal((await auth(input, '', '192.0.2.31')).status, 410)
  assert.equal((await auth(input, '', '192.0.2.31')).status, 429)
  const missing = { action: 'login', username: 'nobody@example.test', password }
  for (let n = 0; n < 6; n++) assert.equal((await auth(missing, '', '192.0.2.' + (n + 50))).status, 403)
  assert.equal((await auth(missing, '', '192.0.2.70')).status, 429)
})
