// SPDX-License-Identifier: Apache-2.0
import {useEffect,useState} from 'react'
const switches={collection:'Feed collection',signup:'Public registration',email:'Outbound email',exports:'Exports',readOnly:'Application writes',sessions:'All sessions'}
type Key=keyof typeof switches
type Flags=Partial<Record<Key,boolean>> & {rev:string|null}
async function request(payload?:object):Promise<Flags>{
  const res=await fetch('/api/controls',{cache:'no-store',method:payload?'POST':'GET',
    headers:{'X-Watch':'browser','X-Watch-Api':'1','Content-Type':'application/json'},body:payload?JSON.stringify(payload):undefined})
  const data=await res.json()
  if(!res.ok)throw Error(data.error||'Controls unavailable')
  return data
}
export function Emergency(){
  const [state,set]=useState<Flags>(),[ref,reference]=useState(''),[msg,say]=useState(''),[busy,wait]=useState(false)
  useEffect(()=>{request().then(set).catch(e=>say(e.message))},[])
  async function change(control:Key){
    if(!state||busy)return
    const suspend=!state[control]
    if(!window.confirm(control==='sessions'?'Sign everyone out, including yourself?':(suspend?'Pause ':'Resume ')+switches[control]+'?'))return
    wait(true)
    try{
      set(await request({control,suspend,reason:ref,rev:state.rev}))
      if(control==='sessions')location.reload()
      reference('');say('Updated. Work already dispatched may finish.')
    } catch(e){say(e instanceof Error?e.message:'Change failed')}
    finally{wait(false)}
  }
  return <div className="reader">
    <p>Use a change or incident reference. Pausing affects new work. Verify pending jobs before resuming.</p>
    <label className="field">Reference<input autoComplete="off" value={ref} onChange={e=>reference(e.target.value)} maxLength={64} placeholder="INC-12345"/></label>
    <p role="status">{msg||'Use 8–64 letters, digits, hyphens or underscores.'}</p>
    {state&&(Object.keys(switches) as Key[]).map(k=><div key={k} className="row" style={{justifyContent:'space-between'}}>
      <span>{switches[k]} {state[k]?' · Paused':''}</span>
      <button className="secondary" disabled={busy||!/^[A-Za-z0-9_-]{8,64}$/.test(ref)} onClick={()=>change(k)}>{k==='sessions'?'Revoke all':state[k]?'Resume':'Pause'}</button>
    </div>)}
  </div>
}
