// SPDX-License-Identifier: Apache-2.0
import { DynamoDBClient } from '@aws-sdk/client-dynamodb'
import { DynamoDBDocumentClient, BatchGetCommand, GetCommand, QueryCommand, TransactWriteCommand } from '@aws-sdk/lib-dynamodb'

export type Row = { pk: string, sk: string, rev: string, [key: string]: any }
type Key = Pick<Row, 'pk' | 'sk'>
type Op = { kind: 'put', row: Row, expected: string | null } |
  { kind: 'check' | 'remove', row: Key, expected: string | null }

// Missing version fields denote pre-1.3 rows. Never rewrite a future schema.
export function compatible<T extends Row | undefined>(row:T):T {
  if(row && ((row.recordVersion!==undefined && row.recordVersion!==1) ||
    (row.evidenceVersion!==undefined && row.evidenceVersion!==1))) throw Error('Unsupported data format')
  return row
}
export const put = (row: Row, expected: string | null): Op => ({ kind:'put', expected,
  row:{...compatible(row),recordVersion:1,...(['A','B','M'].includes(row.pk)?{evidenceVersion:1}:{})} })
export const remove = (pk: string, sk: string, expected: string): Op => ({ kind: 'remove', row: { pk, sk }, expected })
export const check = (pk: string, sk: string, expected: string | null): Op => ({ kind: 'check', row: { pk, sk }, expected })

const offline = () => process.env.LOCAL_TEST === '1' && !process.env.AWS_LAMBDA_FUNCTION_NAME
let localReads = 0
export function localReadCount(){return localReads}
const memory = new Map<string, Row>()
const key = (r: Key) => JSON.stringify([r.pk, r.sk])
let client: DynamoDBDocumentClient
function db() {
  if (!process.env.TABLE_NAME) throw Error('Missing DynamoDB binding')
  return client ??= DynamoDBDocumentClient.from(new DynamoDBClient({}), { marshallOptions: { removeUndefinedValues: true } })
}

function table(pk: string) {
  const name = pk === 'L' || pk === 'J' || pk === 'F' ? process.env.SECURITY_TABLE : process.env.TABLE_NAME
  if (!name) throw Error('Missing persistence binding')
  return name
}

export async function batchGet(pk: string, keys: string[]): Promise<Row[]> {
  const unique = [...new Set(keys)]
  if (offline()) return unique.flatMap(sk => {
    const row = memory.get(key({pk,sk}))
    return row ? [structuredClone(compatible(row))] : []
  })
  const name = table(pk)
  const rows: Row[] = []
  for (let offset = 0; offset < unique.length; offset += 100) {
    let pending: Key[] = unique.slice(offset,offset+100).map(sk => ({pk, sk}))
    for (let attempt = 0; pending.length; attempt++) {
      if (attempt === 6) throw Error('Incomplete batch read')
      if (attempt) await new Promise(resolve => setTimeout(resolve, Math.random()*25*2**attempt))
      const response = await db().send(new BatchGetCommand({
        RequestItems: { [name]: {Keys: pending, ConsistentRead: true} }
      }))
      rows.push(...(response.Responses?.[name] || []) as Row[])
      pending = (response.UnprocessedKeys?.[name]?.Keys || []) as Key[]
    }
  }
  return rows.map(compatible)
}

export async function get(pk: string, sk: string): Promise<Row | undefined> {
  if (offline()) localReads++
  if (offline()) return compatible(structuredClone(memory.get(key({ pk, sk }))))
  const result = await db().send(new GetCommand({ TableName: table(pk), Key: { pk, sk }, ConsistentRead: true }))
  return compatible(result.Item as Row | undefined)
}

// An AWS query can stop after one MiB, before the requested item count.
type Bounds = readonly [first: string, last: string]
export async function page(pk: string, cursor?: string, limit = 100, descending = false, bounds?: Bounds) {
  if (offline()) {
    localReads++
    const rows = [...memory.values()].filter(r => r.pk === pk &&
      (!bounds || (r.sk >= bounds[0] && r.sk <= bounds[1])) &&
      (!cursor || (descending ? r.sk < cursor : r.sk > cursor)))
      .sort((a,b) => (a.sk < b.sk ? -1 : 1) * (descending ? -1 : 1))
    return { rows: structuredClone(rows.slice(0,limit).map(compatible)), next: rows.length > limit ? rows[limit-1].sk : undefined }
  }
  const result = await db().send(new QueryCommand({
    TableName: table(pk), ConsistentRead: true, Limit: limit, ScanIndexForward: !descending,
    KeyConditionExpression: bounds ? 'pk = :pk AND sk BETWEEN :lo AND :hi' : 'pk = :pk',
    ExpressionAttributeValues: bounds ? { ':pk': pk, ':lo': bounds[0], ':hi': bounds[1] } : { ':pk': pk },
    ExclusiveStartKey: cursor ? { pk, sk: cursor } : undefined
  }))
  return { rows: ((result.Items ?? []) as Row[]).map(compatible), next: result.LastEvaluatedKey?.sk as string | undefined }
}

export async function list(pk: string, limit = Infinity, descending = false, bounds?: Bounds) {
  const items: Row[] = []
  let cursor: string | undefined
  do {
    const result = await page(pk, cursor, Math.min(100, limit-items.length), descending, bounds)
    items.push(...result.rows)
    cursor = result.next
  } while (cursor && items.length < limit)
  return items
}

export async function write(ops: Op[]): Promise<boolean> {
  if (!ops.length || ops.length > 100 || new Set(ops.map(op => key(op.row))).size !== ops.length)
    throw Error('Invalid transaction size or duplicate key')
  if (offline()) {
    if (ops.some(op => (memory.get(key(op.row))?.rev ?? null) !== op.expected)) return false
    for (const {kind,row} of ops) {
      if (kind === 'put') memory.set(key(row), structuredClone(row))
      else if (kind === 'remove') memory.delete(key(row))
    }
    return true
  }
  const TransactItems = ops.map(({kind,row,expected}) => {
    const common = {
      TableName: table(row.pk),
      ConditionExpression: expected === null ? 'attribute_not_exists(pk)' : '#version = :expected',
      ExpressionAttributeNames: expected === null ? undefined : { '#version': 'rev' },
      ExpressionAttributeValues: expected === null ? undefined : { ':expected': expected }
    }
    const Key = {pk: row.pk, sk: row.sk}
    if (kind === 'put') return { Put: {...common,Item:row} }
    if (kind === 'check') return { ConditionCheck: {...common,Key} }
    return { Delete: {...common,Key} }
  })
  try {
    await db().send(new TransactWriteCommand({ TransactItems }))
    return true
  } catch (e) {
    const err = e as { name?:string, CancellationReasons?: {Code?:string}[] }
    if (err.name === 'TransactionCanceledException' &&
        err.CancellationReasons?.some(r=>r.Code==='ConditionalCheckFailed'||r.Code==='TransactionConflict')) return false
    throw e
  }
}
