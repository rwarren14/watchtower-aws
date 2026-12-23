// SPDX-License-Identifier: Apache-2.0
import { generateRegistrationOptions, generateAuthenticationOptions,
  verifyAuthenticationResponse, verifyRegistrationResponse,
  type RegistrationResponseJSON, type AuthenticationResponseJSON } from '@simplewebauthn/server'
import { type Row } from './store.ts'
import { hash,revision,secret,ttl } from './account-ledger.ts'

export function relyingParty() {
  const url = new URL(process.env.APP_ORIGIN || '')
  const local = process.env.LOCAL_TEST==='1' && !process.env.AWS_LAMBDA_FUNCTION_NAME &&
    url.protocol==='http:' && url.hostname==='localhost'
  const rpID = process.env.WEBAUTHN_RP_ID || url.hostname
  if (url.origin!==process.env.APP_ORIGIN || (!local && url.protocol!=='https:') ||
      !/^[a-z0-9.-]+$/.test(rpID) || (rpID!==url.hostname && !url.hostname.endsWith('.'+rpID)))
    throw Error('Invalid passkey origin or RP ID')
  return {origin:url.origin,rpID}
}
export const factorKey = (id:string)=>'passkey#'+id
export const newCodes=()=>Array.from({length:8},revision)

export async function issueChallenge(row:Row, factor?:Row, replace=false) {
  const {origin,rpID} = relyingParty()
  const enroll = !factor || replace
  const options = enroll
    ? await generateRegistrationOptions({rpID,rpName:'Watchtower',userName:row.sk,
        userID:new TextEncoder().encode(row.id),timeout:120000,attestationType:'none',
        authenticatorSelection:{userVerification:'required',residentKey:'preferred'},
        excludeCredentials:factor && factor.rpID===rpID ? [{id:factor.credentialId}] : []})
    : await generateAuthenticationOptions({rpID,userVerification:'required',timeout:120000,
        allowCredentials:[{id:factor.credentialId}]})
  const token = secret(), issued=Date.now(), expires = issued+180000
  return { ticket:{pk:'S',sk:'challenge#'+hash(token),rev:revision(),id:row.id,subject:row.sk,
    version:row.rev,challenge:options.challenge,enroll,issued,expires,origin,rpID,ttl:ttl(expires)},
    payload:{stage:enroll?'enroll':'verify',token,username:row.sk,options} }
}
export async function verifyFactor(ticket:Row, assertion:unknown, factor?:Row) {
  const {origin,rpID} = relyingParty()
  if(ticket.origin!==origin || ticket.rpID!==rpID || ticket.expires<=Date.now())return
  const expected = {expectedOrigin:origin, expectedRPID:rpID, expectedChallenge:ticket.challenge,
    requireUserVerification:true}
  if(ticket.enroll) {
    const registration = await verifyRegistrationResponse({...expected,response:assertion as RegistrationResponseJSON})
    if(!registration.verified || !registration.registrationInfo.userVerified)return
    const {id,publicKey,counter} = registration.registrationInfo.credential
    const codes = newCodes()
    return {codes, factor:{pk:'S',sk:factorKey(ticket.id),rev:revision(),rpID,
      credentialId:id, publicKey:Buffer.from(publicKey).toString('base64url'), counter, verifiers:codes.map(hash)}}
  }
  const response = assertion as AuthenticationResponseJSON
  if(!factor || factor.rpID!==rpID || factor.credentialId!==response.id)return
  const auth = await verifyAuthenticationResponse({...expected,response,
    credential:{id:factor.credentialId,publicKey:Uint8Array.from(Buffer.from(factor.publicKey,'base64url')),counter:factor.counter}})
  if(auth.verified && auth.authenticationInfo.userVerified)
    return {codes:undefined,factor:{...factor,rev:revision(),counter:auth.authenticationInfo.newCounter}}
}
