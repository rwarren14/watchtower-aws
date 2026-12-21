// SPDX-License-Identifier: Apache-2.0
import { build as bundle } from 'esbuild'
import { build as buildWeb } from 'vite'
import { rm, mkdir, writeFile } from 'node:fs/promises'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

process.chdir(fileURLToPath(new URL('..',import.meta.url)))
await rm('dist',{recursive:true,force:true})
await buildWeb({
  configFile:false, root:resolve('web'), envDir:false,
  build:{outDir:resolve('dist/api/public'),emptyOutDir:true,sourcemap:false}
})
const bundles={api:'src/api.ts',monitor:'src/monitor.ts',bootstrap:'src/bootstrap.ts',delivery:'src/delivery.ts'}
for(const [name,entry] of Object.entries(bundles)){
  const dir='dist/'+name
  await mkdir(dir,{recursive:true})
  await bundle({entryPoints:[entry],bundle:true,platform:'node',format:'cjs',target:'node24',
    outfile:dir+'/index.js',minify:true,legalComments:'eof',logLevel:'warning'})
  await writeFile(dir+'/package.json','{"type":"commonjs","private":true}\n')
}

await import('./release.mjs')
