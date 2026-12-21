// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict'
import { globSync, readFileSync, lstatSync, readdirSync } from 'node:fs'
import { parse } from 'yaml'

const read = file => readFileSync(file,'utf8')
const pkg = JSON.parse(read('package.json'))
const lock = JSON.parse(read('package-lock.json'))
assert.equal(pkg.version, lock.version)
assert.match(pkg.version,/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/)
assert(read('CHANGELOG.md').includes(pkg.version),'Changelog missing release')
for(const [name,version] of Object.entries({...pkg.dependencies,...pkg.devDependencies})){
  assert.equal(version,lock.packages['node_modules/'+name].version, 'Unpinned package '+name)
}
const workflows=globSync('.github/workflows/*.{yml,yaml}')
assert(workflows.length)
for(const file of workflows){
  const content=read(file), workflow=parse(content)
  assert.deepEqual(workflow.permissions,{contents:'read'})
  assert(!/pull_request_target|secrets\.|id-token:|self-hosted|workflow_run|\.aws\/credentials/i.test(content),'Privileged workflow '+file)
  for(const job of Object.values(workflow.jobs)){
    assert(!job.permissions&&!job.environment&&!job.uses)
    for(const step of job.steps) if(step.uses) assert.match(step.uses,/^actions\/[\w-]+@[a-f0-9]{40}$/)
  }
}
const findings=[]
// Check the source tree even in an extracted archive without Git metadata.
function checkPlanningFiles(dir='.') {
  for(const entry of readdirSync(dir,{withFileTypes:true})){
    const path=dir+'/'+entry.name
    if(entry.isDirectory()){
      if(dir==='.' && ['.git','dist','node_modules','screenshots.local'].includes(entry.name))continue
      checkPlanningFiles(path)
    } else if(/prompt.*\.(md|markdown|txt)$/i.test(entry.name)){
      findings.push('Remove planning document from public source '+path)
    }
  }
}
checkPlanningFiles()
for(const file of globSync(['*','.github/**/*','.github/*','{src,web,scripts,tests,docs,original-site}/**/*'])){
  const entry=lstatSync(file)
  if(entry.isDirectory())continue
  assert(entry.isFile(),'Review unexpected file type '+file)
  if(!/\.(?:[mc]?[jt]sx?|css|html|svg|ya?ml|toml|json|md|txt|sql)$/.test(file))continue
  const content=read(file)
  if(/(?:AKIA|ASIA)[A-Z0-9]{16}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,}|-----BEGIN (?:EC |RSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----|arn:aws[\w-]*:[\w-]+:[\w-]*:\d{12}:/.test(content))
    findings.push('secret or account identifier in '+file)
  if(/^(src|web)\//.test(file)&&/\beval\s*\(|\bnew Function\s*\(|dangerouslySetInnerHTML|node:child_process|\.innerHTML\s*=/.test(content))
    findings.push('unsafe execution or markup in '+file)
}
assert.deepEqual(findings,[])
console.log('Release version, direct dependency pins, workflow privileges, secret patterns and runtime source checks passed.')
