// SPDX-License-Identifier: Apache-2.0
import { bootstrap,recoverOwner } from './identity.ts'
export async function handler(event:unknown) {
  return process.env.RECOVERY_ENABLED==='true'? recoverOwner(event) : bootstrap()
}
