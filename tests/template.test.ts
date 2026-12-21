// These checks cover the app's contracts. cfn-lint checks SAM transforms and resource schemas.
import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { parseDocument } from 'yaml'

const doc = parseDocument(readFileSync(new URL('../template.yaml', import.meta.url), 'utf8'))
assert.deepEqual(doc.errors, [])
// CloudFormation resolves intrinsic functions at deployment. Here we check their arguments.
const { Resources: r, Globals: globals, Parameters: params, Outputs: outputs } = doc.toJS()
const functions = ['Api', 'Monitor', 'Delivery', 'Bootstrap']
const ofType = (type: string) => Object.keys(r).filter(k => r[k].Type === type)
const statements = (f: string): Record<string, any>[] => r[f + 'Role'].Properties.Policies
  .flatMap((p: Record<string, any>) => p.PolicyDocument.Statement)

test('only the browser adapter is public, bootstrap is IAM only and schedules are independent', () => {
  assert.deepEqual(ofType('AWS::Serverless::Function').sort(), [...functions].sort())
  assert.deepEqual(ofType('AWS::ApiGatewayV2::Integration'), ['WebIntegration'])
  assert.equal(r.WebIntegration.Properties.IntegrationUri, 'Api.Arn')
  assert.equal(r.WebIntegration.Properties.PayloadFormatVersion, '2.0')
  assert.ok(r.WebStage.Properties.DefaultRouteSettings.ThrottlingRateLimit > 0)
  assert.deepEqual(ofType('AWS::Lambda::Url'), [])
  assert.deepEqual(ofType('AWS::Lambda::Permission'), ['AllowHttp'])
  assert.equal(r.AllowHttp.Properties.FunctionName, 'Api')
  assert.equal(r.AllowHttp.Properties.Principal, 'apigateway.amazonaws.com')
  assert.match(r.AllowHttp.Properties.SourceArn, /\$\{HttpApi\}/)
  assert.equal(globals.Function.Handler, 'index.handler')
  for (const f of functions) {
    const config = r[f].Properties
    assert.equal(config.CodeUri, 'dist/' + f.toLowerCase() + '/')
    assert.equal(config.Role, f + 'Role.Arn')
    assert.equal(r[config.LoggingConfig.LogGroup].Properties.RetentionInDays, 30)
    assert.deepEqual(r[f + 'Errors'].Properties.AlarmActions, ['Alerts'])
    if (f === 'Api' || f === 'Bootstrap') assert.equal(config.Events, undefined)
    else {
      assert.deepEqual(Object.keys(config.Events), ['Hourly'])
      assert.equal(config.Events.Hourly.Type, 'Schedule')
      assert.equal(config.Events.Hourly.Properties.Schedule, 'rate(1 hour)')
      assert.deepEqual(config.Events.Hourly.Properties.State,
        [f === 'Monitor' ? 'MonitoringEnabled' : 'DeliveryEnabled', 'ENABLED', 'DISABLED'])
    }
  }
  assert.equal(outputs.BootstrapFunction.Value, 'Bootstrap')
  assert.equal(outputs.AppUrl.Value, globals.Function.Environment.Variables.APP_ORIGIN)
})

test('DynamoDB retention, partition scoping and sender isolation', () => {
  const table = r.Records
  assert.equal(table.DeletionPolicy, 'Retain')
  assert.equal(table.UpdateReplacePolicy, 'Retain')
  assert.ok(table.Properties.PointInTimeRecoverySpecification.PointInTimeRecoveryEnabled)
  assert.deepEqual(table.Properties.TimeToLiveSpecification, { AttributeName: 'ttl', Enabled: true })
  const access: Record<string, string> = { Api: 'USIRDAHMB', Monitor: 'AHMB', Delivery: 'UID', Bootstrap: 'UID' }
  for (const f of functions) {
    const granted = new Set<string>()
    for (const s of statements(f)) {
      assert.equal(s.Effect, 'Allow')
      assert.notEqual(s.Resource, '*')
      for (const action of [s.Action].flat()) {
        if (action.startsWith('dynamodb:')) {
          assert.equal(s.Resource, 'Records.Arn')
          assert.equal(s.Condition.Null['dynamodb:LeadingKeys'], 'false')
          assert.match(action, /^dynamodb:(GetItem|Query|PutItem|DeleteItem|ConditionCheckItem)$/)
          if (s.Condition['ForAllValues:StringLike']) {
            assert.equal(f, 'Api')
            assert.deepEqual(s.Condition['ForAllValues:StringLike']['dynamodb:LeadingKeys'], ['P#*'])
            assert.match(action, /^dynamodb:(GetItem|Query|PutItem)$/)
            continue
          }
          for (const key of s.Condition['ForAllValues:StringEquals']['dynamodb:LeadingKeys']) {
            granted.add(key)
            if (f === 'Api' && key === 'B') assert.equal(action, 'dynamodb:GetItem')
            if (f === 'Api' && ['H', 'M', 'D'].includes(key)) {
              assert.match(action, /^dynamodb:(GetItem|Query|ConditionCheckItem)$/)
            }
          }
        } else if (action === 'ses:SendEmail') {
          assert.equal(f, 'Delivery')
          assert.equal(s.Condition.StringEquals['ses:FromAddress'], 'SenderEmail')
          assert.match(s.Resource, /:identity\/\$\{SenderEmail\}$/)
        } else if (action === 'sns:Publish') {
          assert.equal(f, 'Monitor')
          assert.equal(s.Resource, 'Alerts')
        } else assert.match(action, /^logs:(CreateLogStream|PutLogEvents)$/)
      }
    }
    assert.deepEqual(granted, new Set(access[f]))
  }
  for (const field of ['OwnerEmail', 'SenderEmail']) {
    assert.equal(params[field].Default, undefined)
    const pattern = new RegExp(params[field].AllowedPattern)
    assert.ok(pattern.test('name+test@example.org'))
    assert.ok(!pattern.test('Name@example.org'))
    assert.ok(!pattern.test('a@b.example,other@example.org'))
  }
})

test('only the API can opt into public signup and store personal reviews', () => {
  assert.equal(params.AllowPublicSignup.Default, 'false')
  assert.deepEqual(params.AllowPublicSignup.AllowedValues, ['true', 'false'])
  assert.equal(globals.Function.Environment.Variables.ALLOW_PUBLIC_SIGNUP, undefined)
  for (const f of functions) {
    const setting = r[f].Properties.Environment?.Variables?.ALLOW_PUBLIC_SIGNUP
    assert.equal(setting, f === 'Api' ? 'AllowPublicSignup' : undefined)
    const reviewOps = statements(f).filter(s=>s.Condition?.['ForAllValues:StringLike']?.['dynamodb:LeadingKeys']?.includes('P#*'))
    assert.deepEqual(reviewOps.flatMap(s=>s.Action).sort(), f === 'Api' ?
      ['dynamodb:GetItem','dynamodb:PutItem','dynamodb:Query'] : [])
  }
})
