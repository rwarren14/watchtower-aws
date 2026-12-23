// SPDX-License-Identifier: Apache-2.0
export type Role='admin'|'analyst'|'viewer'
export type Stage='invite'|'login'|'ready'
export type Conf='High'|'Moderate'
export type Review='New'|'In review'|'Reviewed'
export type Lifecycle = 'active'|'aging'|'stale'|'disputed'|'retracted'|'expired'|'archived'
export type Provenance = {
 sourceId:string; reference:string; publication:string; collected:number; verified:number;
 fingerprint:string; parser:string; snapshot:string
}
export type Finding={
 provenance?:Provenance; lifecycle?:Lifecycle
 id:string; title:string; published:string; updatedOn?:string; observed?:string;
 category:'DNS exploitation'|'Malicious host'|'Shared service';
 cve?:string; kevAdded?:string; confidence:Conf; summary:string; evidence:string;
 indicators:{name:string;role:string;confidence:Conf;evidence:string;infoblox?:InfobloxEvidence[]}[];
 gap?:string; checks:string[]; sources:{name:string;url:string}[]
}
export type Entry=Finding & {status:Review; saved:boolean; updated:number; revision:string; baseline:boolean}
export type Lead={sourceId?:string;title:string;url:string;published:string}
export type Run={id:string;checked:number;outcome:'Complete'|'Partial'|'Baseline';catalog:string;total:number;detail:string;count:number;leads?:Lead[];sources?:SourceHealth[]}
export type Feed={
 version?:string; refreshSeconds?:number
 snapshot?:{id:string;count:number}; generation?:string; importing?:boolean
 role?:Role; owner?:boolean; personalReviews?:boolean; iocSender:string
 alerts:Entry[]; runs:Run[]; lastComplete:number|null
}
export const defang=(s:string)=>s.replaceAll('.','[.]')

export type SourceHealth = {
 id:string; name:string
 state:'ok'|'unchanged'|'failed'|'invalid'|'stale'|'incomplete'|'unknown'|'quarantined'|'paused'
 attempted:number; success?:number; newest?:string; count:number
 candidate?:{digest:string; count:number; newest?:string; rejected?:number; detected:number}
 reason?:string; endpoint?:string; digest?:string
}
export type InfobloxEvidence = {provenance?:Provenance; lifecycle?:Lifecycle;classification:'malicious'|'suspicious';detected:string}
export type InfobloxRow = {name:string;evidence:InfobloxEvidence[]}
export const infobloxDataset = 'https://github.com/infobloxopen/threat-intelligence/blob/main/indicators/combined.csv'
export const infobloxLicense = 'https://creativecommons.org/licenses/by/4.0/'
export const infobloxCredit = 'Infoblox Threat Intel (' + infobloxDataset + '), CC BY 4.0 (' + infobloxLicense +
 '). Watchtower selected, normalized, grouped and defanged domain records.'
