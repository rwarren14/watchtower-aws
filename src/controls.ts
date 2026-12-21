// SPDX-License-Identifier: Apache-2.0
import {randomUUID} from 'node:crypto'
import {commit} from './account-ledger.ts'
import {z} from 'zod'
import {get,put,check} from './store.ts'

const defaults = {readOnly:false, signup:false, collection:false, email:false, exports:false, revokedBefore:0}
export async function controls(){
  const row=await get('L','controls')
  return {...defaults,...row?.settings, rev:row?.rev ?? null} as typeof defaults & {rev:string|null}
}

const command=z.object({
  control:z.enum(['readOnly','signup','collection','email','exports','sessions']),
  suspend:z.boolean(), reason:z.string().trim().min(8).max(180), rev:z.string().uuid().nullable()
}).strict()
// A security change and its evidence must succeed or fail together. Store a
// ticket identifier, never a free-form incident narrative or credential.
export async function operate(req:Request,id:string,account:string,accountRev:string,sk:string,sessionRev:string) {
  const {rev,...settings}=await controls()
  if(req.method==='GET') return Response.json({rev,...settings})
  const input=command.safeParse(await req.json().catch(()=>null))
  if(!input.success || !/^[A-Za-z0-9_-]{8,64}$/.test(input.data.reason))
    return Response.json({error:'Use an incident or change reference of 8–64 letters, digits, underscores or hyphens.'},{status:400})
  const {control,suspend,reason}=input.data
  if(control==='sessions') {
    if(!suspend)return Response.json({error:'Sessions cannot be reinstated.'},{status:400})
    settings.revokedBefore=Date.now()
  } else settings[control]=suspend
  const next=randomUUID()
  if(input.data.rev!==rev || !await commit([
    check('S',sk,sessionRev),check('U',account,accountRev),
    put({pk:'L',sk:'controls',rev:next,settings},rev),
  ], id, 'control.'+control,reason, suspend?'suspend':'resume')) return Response.json({error:'State changed. Reload before trying again.'},{status:409})
  return Response.json({rev:next,...settings})
}
