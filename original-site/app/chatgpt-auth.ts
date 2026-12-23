// SPDX-License-Identifier: Apache-2.0
// The original hosting proxy is absent. Only the offline tests inject an identity.
export async function getChatGPTUser(): Promise<{ userId: string } | null> {
  return null
}
