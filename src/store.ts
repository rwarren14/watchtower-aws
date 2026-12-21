import { DynamoDBClient } from '@aws-sdk/client-dynamodb'
import { DynamoDBDocumentClient, GetCommand, QueryCommand, TransactWriteCommand } from '@aws-sdk/lib-dynamodb'

export type Row = { pk: string, sk: string, rev: string, [key: string]: any }
type Key = Pick<Row, 'pk' | 'sk'>
type Op = { kind: 'put', row: Row, expected: string | null } |
  { kind: 'check' | 'remove', row: Key, expected: string }

export const put = (row: Row, expected: string | null): Op => ({ kind: 'put', row, expected })
export const remove = (pk: string, sk: string, expected: string): Op => ({ kind: 'remove', row: { pk, sk }, expected })
export const check = (pk: string, sk: string, expected: string): Op => ({ kind: 'check', row: { pk, sk }, expected })

const offline = () => process.env.LOCAL_TEST === '1' && !process.env.AWS_LAMBDA_FUNCTION_NAME
const memory = new Map<string, Row>()
const key = (r: Key) => JSON.stringify([r.pk, r.sk])
let client: DynamoDBDocumentClient
function db() {
  if (!process.env.TABLE_NAME) throw Error('Missing DynamoDB binding')
  return client ??= DynamoDBDocumentClient.from(new DynamoDBClient({}), { marshallOptions: { removeUndefinedValues: true } })
}

export async function get(pk: string, sk: string): Promise<Row | undefined> {
  if (offline()) return structuredClone(memory.get(key({ pk, sk })))
  const result = await db().send(new GetCommand({ TableName: process.env.TABLE_NAME, Key: { pk, sk }, ConsistentRead: true }))
  return result.Item as Row | undefined
}

// An AWS query can stop after one MiB, before the requested item count.
type Bounds = readonly [first: string, last: string]
export async function page(pk: string, cursor?: string, limit = 100, descending = false, bounds?: Bounds) {
  if (offline()) {
    const rows = [...memory.values()].filter(r => r.pk === pk &&
      (!bounds || (r.sk >= bounds[0] && r.sk <= bounds[1])) &&
      (!cursor || (descending ? r.sk < cursor : r.sk > cursor)))
      .sort((a,b) => (a.sk < b.sk ? -1 : 1) * (descending ? -1 : 1))
    return { rows: structuredClone(rows.slice(0,limit)), next: rows.length > limit ? rows[limit-1].sk : undefined }
  }
  const result = await db().send(new QueryCommand({
    TableName: process.env.TABLE_NAME, ConsistentRead: true, Limit: limit, ScanIndexForward: !descending,
    KeyConditionExpression: bounds ? 'pk = :pk AND sk BETWEEN :lo AND :hi' : 'pk = :pk',
    ExpressionAttributeValues: bounds ? { ':pk': pk, ':lo': bounds[0], ':hi': bounds[1] } : { ':pk': pk },
    ExclusiveStartKey: cursor ? { pk, sk: cursor } : undefined
  }))
  return { rows: (result.Items ?? []) as Row[], next: result.LastEvaluatedKey?.sk as string | undefined }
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
      TableName: process.env.TABLE_NAME,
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
