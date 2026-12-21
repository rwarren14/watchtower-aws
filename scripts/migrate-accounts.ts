// SPDX-License-Identifier: Apache-2.0
// Run under an isolated, temporary migration role with writes and mail paused.
// Report only counts. Never import this file in a Lambda handler.
import { pathToFileURL } from 'node:url'
import { check, get, list, put, write } from '../src/store.ts'
import { keyFor, migrateIdentity, revision, ttl } from '../src/account-ledger.ts'

export async function migrateAccounts(apply=false) {
  const counts={legacy:0,unclaimed:0,interrupted:0,blocked:0}
  const users=await list('U')
  for(const row of users) {
    if(row.active){
      const ledger=await get('L',keyFor(row.sk))
      if(row.id) {
        if(!ledger || ledger.id!==row.id || ledger.rev!==row.rev || ledger.deleted ||
          ledger.disabled!==!!row.disabled)counts.blocked++
        continue
      }
      if(ledger && ledger.migrating!==row.rev){counts.blocked++;continue}
      counts.legacy++
      if(apply&&!await migrateIdentity(row))throw Error('Migration conflicted. Stop, inspect and resume.')
      continue
    }
    if(row.delivery!=='queued' && row.delivery!=='sending')continue
    if(row.delivery==='sending')counts.interrupted++
    if(!/^[a-f0-9]{32}$/.test(row.dispatch)||!Number.isSafeInteger(row.expires)) {
      counts.blocked++
      continue
    }
    const job=await get('Q',row.dispatch)
    if(job){if(job.email!==row.sk)counts.blocked++;continue}
    counts.unclaimed++
    if(apply&&!await write([check('U',row.sk,row.rev),put({pk:'Q',sk:row.dispatch,rev:revision(),
        email:row.sk,ttl:ttl(row.expires+7*86400000)},null)]))
      throw Error('Delivery changed. Stop, inspect and resume.')
  }
  return counts
}

if(process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href) {
  if(!process.env.TABLE_NAME || !process.env.SECURITY_TABLE || process.env.TABLE_NAME===process.env.SECURITY_TABLE ||
     process.env.AWS_LAMBDA_FUNCTION_NAME || process.env.LOCAL_TEST)
    throw Error('Specify distinct record and ledger tables outside the application.')
  const plan=await migrateAccounts()
  console.log('Account preflight',plan)
  if(plan.blocked)throw Error('Reconcile security decisions before proceeding.')
  if(process.argv.includes('--apply')) {
    if(process.env.CONFIRM_MIGRATION!==process.env.TABLE_NAME)throw Error('Confirm the reviewed table before migration.')
    await migrateAccounts(true)
    const after=await migrateAccounts()
    console.log('Account check',after)
    if(after.legacy||after.unclaimed||after.blocked)process.exitCode=1
  }
}
