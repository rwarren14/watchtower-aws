export type Role='admin'|'analyst'|'viewer'
export type Stage='invite'|'login'|'ready'
export type Conf='High'|'Moderate'
export type Review='New'|'In review'|'Reviewed'
export type Finding={
 id:string; title:string; published:string; updatedOn?:string; observed?:string;
 category:'DNS exploitation'|'Malicious host'|'Shared service';
 cve?:string; kevAdded?:string; confidence:Conf; summary:string; evidence:string;
 indicators:{name:string;role:string;confidence:Conf;evidence:string}[];
 gap:string; checks:string[]; sources:{name:string;url:string}[]
}
export type Entry=Finding & {status:Review; saved:boolean; updated:number; revision:string; baseline:boolean}
export type Lead={title:string;url:string;published:string}
export type Run={id:string;checked:number;outcome:'Complete'|'Partial'|'Baseline';catalog:string;total:number;detail:string;count:number;leads?:Lead[]}
export type Feed={role?:Role;owner?:boolean;personalReviews?:boolean;iocSender:string;alerts:Entry[];runs:Run[];lastComplete:number|null}
export const defang=(s:string)=>s.replaceAll('.','[.]')
