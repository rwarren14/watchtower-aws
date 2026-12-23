// SPDX-License-Identifier: Apache-2.0
import { startAuthentication,startRegistration,type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON } from '@simplewebauthn/browser'
import { useState,useEffect,useRef,type FormEvent } from 'react'
import { createPortal } from 'react-dom'
import { ShieldCheck,X } from 'lucide-react'
import { download } from './EmailList'

export type Ceremony = {stage:'verify';token:string;options:PublicKeyCredentialRequestOptionsJSON} |
  {stage:'enroll';token:string;options:PublicKeyCredentialCreationOptionsJSON} |
  {stage:'emergency';token:string} | {stage:'codes';codes:string[]}
export function challenge(value:unknown):value is Ceremony {
  return !!value && typeof value==='object' && 'stage' in value && ['enroll','verify'].includes(String(value.stage))
}
async function request(body:object){
  const r=await fetch('/api/account',{method:'POST',cache:'no-store',
    headers:{'Content-Type':'application/json','X-Watch':'browser','X-Watch-Api':'1'},body:JSON.stringify(body)})
  const response=await r.json()
  if(!r.ok)throw Error(response.error||'Unable to verify account.')
  return response
}
const reason=(e:unknown)=>e instanceof Error ? e.message : 'Please try again.'
const reload=()=>location.reload()
export function Passkey({step,back}:{step:Ceremony;back:()=>void}) {
  const [phase,set]=useState(step)
  const [error,report]=useState(''),[busy,wait]=useState(false)
  async function run(work:()=>Promise<any>) {
    wait(true);report('')
    try {
      const data=await work()
      if(challenge(data))set(data)
      else if(data.codes)set({stage:'codes',codes:data.codes})
      else reload()
    }catch(e){report(reason(e))}
    finally{wait(false)}
  }
  if(phase.stage==='codes')return <section>
    <h2>Keep your recovery codes safe</h2>
    <p>Store these codes offline. Each can be used once. Recovering access replaces the entire set.</p>
    <ol>{phase.codes.map(c=><li key={c}><code style={{overflowWrap:'anywhere'}}>{c}</code></li>)}</ol>
    <button className="primary big" onClick={reload}>I saved my codes</button>
  </section>
  async function reset(e:FormEvent<HTMLFormElement>){
    e.preventDefault()
    if(phase.stage==='codes')return
    const {code,password,confirm}=Object.fromEntries(new FormData(e.currentTarget))
    if(confirm!==password)return report('The passwords do not match.')
    const token=phase.token
    await run(()=>request({action:phase.stage==='emergency'?'emergency':'recover',token,code,password}))
  }
  return <section>
    <h2>{phase.stage==='emergency'?'Recover owner access':phase.stage==='verify'?'Confirm your sign-in':'Set up your passkey'}</h2>
    {phase.stage!=='emergency'&&<>
      <p>Approve the browser prompt using your device PIN, biometrics or security key.</p>
      <button type="button" disabled={busy} className="primary big" onClick={()=>run(async()=>{
        const response=phase.stage==='verify' ? await startAuthentication({optionsJSON:phase.options})
          : await startRegistration({optionsJSON:phase.options})
        return request({action:'finish',response,token:phase.token})
      })}>{phase.stage==='verify'?'Use passkey':'Create passkey'}</button>
    </>}
    {phase.stage!=='enroll'&&<details open={phase.stage==='emergency'} style={{marginTop:'1rem'}}>
      <summary>{phase.stage==='emergency'?'Replace password and passkey':'Use a recovery code'}</summary>
      <form onSubmit={reset}>
        {phase.stage==='verify'&&<label className="field">Recovery code<span className="input"><input autoComplete="one-time-code" name="code" required pattern="[a-f0-9]{32}"/></span></label>}
        <label className="field">New password<span className="input"><input type="password" name="password" required minLength={15} maxLength={256} autoComplete="new-password"/></span></label>
        <label className="field">Confirm new password<span className="input"><input type="password" name="confirm" required minLength={15} maxLength={256} autoComplete="new-password"/></span></label>
        <button disabled={busy} className="primary big">Reset and enroll again</button>
      </form>
    </details>}
    {error&&<p role="alert">{error}</p>}
    <button className="link auth-link" disabled={busy} onClick={back}>Cancel</button>
  </section>
}

type SecurityData={username:string;factor:boolean;owner:boolean;devices:{id:string;issued:number;current:boolean}[]}
function Panel({close}:{close:()=>void}) {
  const dialog=useRef<HTMLDialogElement>(null)
  const [data,set]=useState<SecurityData>()
  const [error,report]=useState(''),[busy,wait]=useState(false)
  const [phase,step]=useState<Ceremony>()
  function load(){request({action:'security'}).then(set).catch(e=>report(reason(e)))}
  useEffect(()=>{const d=dialog.current!;d.showModal();load();return ()=>d.close()},[])
  async function manage(action:string,fields:object={}) {
    if(action==='delete'&&!window.confirm('Delete this account and personal review history permanently?'))return
    wait(true);report('')
    try{
      const result=action==='confirm' ? await request({action:'login',username:data?.username,password:(fields as {current:string}).current})
        : await request({action,...fields})
      if(challenge(result))step(result)
      else if(result.codes)step({stage:'codes',codes:result.codes})
      else if(result.stage==='login'||result.stage==='ready')reload()
      else if(action==='personal')download(new Blob([JSON.stringify(result,null,2)],{type:'application/json'}),'watchtower-personal.json')
      else load()
    }catch(e){report(reason(e))}
    finally{wait(false)}
  }
  return <dialog ref={dialog} className="small" aria-label="Account security" onClick={e=>e.stopPropagation()} onCancel={close}>
    <div className="inside"><div className="drawerTop"><b>Account security</b>
      <button className="icon" onClick={close} aria-label="Close"><X/></button></div>
      <div className="reader">{phase?<Passkey step={phase} back={close}/>:data&&<>
        <h2>{data.factor?'Passkey enabled':'Protect your account'}</h2>
        <form onSubmit={e=>{
          e.preventDefault()
          const submitter=(e.nativeEvent as SubmitEvent).submitter
          if(!(submitter instanceof HTMLButtonElement))return
          const {current}=Object.fromEntries(new FormData(e.currentTarget))
          e.currentTarget.reset()
          void manage(submitter.value,{current})
        }}>
          <label className="field">Confirm password<span className="input"><input type="password" name="current" autoComplete="current-password" required/></span></label>
          <div style={{display:'flex',gap:10,flexWrap:'wrap'}}>
            <button className="secondary" disabled={busy} value="confirm">Confirm identity</button>
            <button className="primary" disabled={busy} value="enroll">{data.factor?'Replace passkey':'Add passkey'}</button>
            {data.factor&&<button className="secondary" disabled={busy} value="regenerate">Replace recovery codes</button>}
            {!data.owner&&<button className="secondary" disabled={busy} value="delete">Delete my account</button>}
          </div>
        </form>
        <h3>Active sessions</h3>
        {data.devices.map(d=><p key={d.id}>Started {new Date(d.issued).toLocaleString()} {d.current?'(this device) ':''}
          <button disabled={busy} className="link" onClick={()=>manage('revokeSession',{device:d.id})}>Revoke</button></p>)}
        <button disabled={busy} className="secondary" onClick={()=>manage('personal')}>Download my account data</button>
      </>}{error&&<p role="alert">{error}</p>}</div>
    </div>
  </dialog>
}
export function Security(){
  const [open,toggle]=useState(false)
  return <><button onClick={e=>{e.stopPropagation();toggle(true)}}><ShieldCheck/>Account security</button>
    {open&&createPortal(<Panel close={()=>toggle(false)}/>,document.body)}</>
}
