// SPDX-License-Identifier: Apache-2.0
import { createHash, randomBytes, randomUUID } from 'node:crypto'
import { get, list, put, remove, write, check, type Row } from './store.ts'

export const revision = () => randomBytes(16).toString('hex')
export const secret = () => randomBytes(32).toString('hex')
export const hash = (s:string) => createHash('sha256').update(s).digest('hex')
export const ttl = (ms:number) => Math.ceil(ms / 1000)
export type Mutation = ReturnType<typeof put>

// L (live decisions) and J (events) are in a separately protected table.
// A restored user version has no authority unless the ledger still agrees.
export const keyFor = (email:string) => 'principal#'+hash(email)
export const decision = (row:Row, expected:string|null, deleted=false) =>
  put({pk:'L', sk:keyFor(row.sk), rev:row.rev, id:row.id, disabled:!!row.disabled, deleted}, expected)
export function current(row:Row, ledger?:Row) {
  return !!row.id && !!ledger && !ledger.deleted && !ledger.disabled &&
    ledger.id===row.id && ledger.rev===row.rev
}

const safeLabel = (v:string) => /^[a-z0-9_.:-]{1,60}$/i.test(v) ? v : hash(v)
export function event(actor:string, action:string, target:string, result='ok') {
  const now = Date.now()
  const retention = Number(process.env.AUDIT_DAYS || 365)
  if (!Number.isInteger(retention) || retention < 1 || retention > 3650) throw Error('Invalid audit retention')
  const payload = {recordVersion:1, pk:'J', sk:now+'#'+randomUUID(), actor:safeLabel(actor), action:safeLabel(action),
    target:safeLabel(target), result:safeLabel(result), time:new Date(now).toISOString(),
    correlation: randomUUID(), ttl:ttl(now + retention*86400000)}
  return {...payload, rev:digest(payload)}
}
function digest(row:Record<string,unknown>) {
  return hash(JSON.stringify(Object.fromEntries(Object.entries(row)
    .filter(([k])=>k!=='rev').sort(([a],[b])=>a.localeCompare(b)))))
}
export function validEvent(row:Row, witnessed:string) { return digest(row)===witnessed && row.rev===witnessed }

// Conditional journal insert and the associated mutation commit or abort together.
// Publish only the receipt for verification against the separate audit log.
export async function commit(ops:Mutation[], actor:string, action:string, target:string, result='ok') {
  const item = event(actor,action,target,result)
  if (!await write([...ops,put(item,null)])) return false
  if (process.env.AWS_LAMBDA_FUNCTION_NAME)
    console.log(JSON.stringify({type:'audit-receipt',event:item.sk,digest:item.rev}))
  return true
}
export async function audit(actor:string, action:string, target:string, outcome='ok') {
  if (!await commit([],actor,action,target,outcome)) throw Error('Could not record security decision')
}

// Only a legacy account with a successful password login and no intervening
// disablement/deletion decision may adopt old reviews. Reserve the destination
// ID before moving records. A retry resumes from the remaining source records.
export async function migrateIdentity(row:Row) {
  const key = keyFor(row.sk)
  const ledger = await get('L',key)
  if (row.id) return current(row,ledger) ? row : undefined
  if (ledger && ledger.migrating!==row.rev) return
  const id = ledger?.id || revision()
  if (!ledger && !await write([check('U',row.sk,row.rev),
      put({pk:'L',sk:key,rev:id,id,migrating:row.rev},null)])) return
  if (row.delivery==='self') {
    const old = await list('P#'+row.sk)
    for(let i=0;i<old.length;i+=40) {
      const batch = old.slice(i,i+40)
      if(!await write([check('U',row.sk,row.rev),check('L',key,id),...batch.flatMap(item=>[
        put({...item,pk:'P#id#'+id},null),remove(item.pk,item.sk,item.rev)
      ])])) return
    }
  }
  const next = {...row,id,rev:revision()}
  if (await commit([put(next,row.rev),decision(next,id)],id,'identity.migrate',id)) return next
}

export const deviceKey=(id:string, tokenHash:string)=>'device#'+id+'#'+tokenHash
export const revokedKey=(tokenHash:string)=>'logout#'+tokenHash
export async function devices(row:Row) {
  const prefix = 'device#'+row.id+'#'
  return (await list('S',Infinity,false,[prefix,prefix+'~'])).filter(d=>d.expires>Date.now()&&d.version===row.rev)
}
export async function retireSession(row:Row, ticket:Row) {
  const ops = [remove('S',ticket.sk,ticket.rev), put({pk:'L',sk:revokedKey(ticket.sk),
    rev:revision(),ttl:ticket.ttl},null)]
  const device = await get('S',deviceKey(row.id,ticket.sk))
  if(device) ops.push(remove('S',device.sk,device.rev))
  return ops
}
