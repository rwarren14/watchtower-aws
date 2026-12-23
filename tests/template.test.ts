// SPDX-License-Identifier: Apache-2.0
// These checks cover the app's contracts. cfn-lint checks SAM transforms and resource schemas.
import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { parseDocument } from 'yaml'

const doc = parseDocument(readFileSync(new URL('../template.yaml', import.meta.url), 'utf8'))
assert.deepEqual(doc.errors, [])
// CloudFormation resolves intrinsic functions at deployment. Here we check their arguments.
const { Resources: r, Globals: globals, Parameters: params, Outputs: outputs } = doc.toJS()
const functions = ['Api', 'Monitor', 'Delivery', 'Bootstrap','Recovery']
const ofType = (type: string) => Object.keys(r).filter(k => r[k].Type === type)
const statements = (f: string): Record<string, any>[] => r[f + 'Role'].Properties.Policies
  .flatMap((p: Record<string, any>) => p.PolicyDocument.Statement)

test('only the browser adapter is public, bootstrap is IAM only and schedules are independent', () => {
  assert.deepEqual(ofType('AWS::Serverless::Function').sort(), [...functions].sort())
  assert.deepEqual(ofType('AWS::ApiGatewayV2::Integration'), ['WebIntegration'])
  assert.equal(r.WebIntegration.Properties.IntegrationUri, 'Api.Arn')
  assert.equal(r.WebIntegration.Properties.PayloadFormatVersion, '2.0')
  assert.equal(r.WebStage.Properties.DefaultRouteSettings.ThrottlingRateLimit,'DefaultRate')
  assert.ok(params.DefaultRate.Default>0)
  assert.deepEqual(ofType('AWS::Lambda::Url'), [])
  assert.deepEqual(ofType('AWS::Lambda::Permission'), ['AllowHttp'])
  assert.equal(r.AllowHttp.Properties.FunctionName, 'Api')
  assert.equal(r.AllowHttp.Properties.Principal, 'apigateway.amazonaws.com')
  assert.match(r.AllowHttp.Properties.SourceArn, /\$\{HttpApi\}/)
  assert.equal(globals.Function.Handler, 'index.handler')
  for (const f of functions) {
    const config = r[f].Properties
    assert.equal(config.CodeUri, 'dist/' + (f==='Recovery'?'bootstrap':f.toLowerCase()) + '/')
    assert.equal(config.Role, f + 'Role.Arn')
    assert.equal(r[config.LoggingConfig.LogGroup].Properties.RetentionInDays, 'RetentionDays')
    assert.deepEqual(r[f + 'Errors'].Properties.AlarmActions, ['Alerts'])
    if (!['Monitor','Delivery'].includes(f)) assert.equal(config.Events, undefined)
    else {
      assert.deepEqual(Object.keys(config.Events), ['Hourly'])
      assert.equal(config.Events.Hourly.Type, 'Schedule')
      assert.deepEqual(config.Events.Hourly.Properties.Schedule, ['Schedule','ScheduleMinutes','Rate'])
      assert.deepEqual(config.Events.Hourly.Properties.State,
        [f === 'Monitor' ? 'MonitoringEnabled' : 'DeliveryEnabled', 'ENABLED', 'DISABLED'])
    }
  }
  assert.equal(outputs.BootstrapFunction.Value, 'Bootstrap')
  assert.deepEqual(outputs.AppUrl.Value, globals.Function.Environment.Variables.APP_ORIGIN)
})

test('DynamoDB retention, partition scoping and sender isolation', () => {
  const table = r.Records
  assert.equal(table.DeletionPolicy, 'Retain')
  assert.equal(table.UpdateReplacePolicy, 'Retain')
  assert.ok(table.Properties.PointInTimeRecoverySpecification.PointInTimeRecoveryEnabled)
  assert.deepEqual(table.Properties.TimeToLiveSpecification, { AttributeName: 'ttl', Enabled: true })
  const access: Record<string, string> = { Api:'USIRDAHMBVQLFJ', Monitor:'AHMBLF', Delivery:'UIDQLJ', Bootstrap:'UIDLJ', Recovery:'DULQJ' }
  for (const f of functions) {
    const granted = new Set<string>()
    for (const s of statements(f)) {
      if(Array.isArray(s)){
        assert.equal(f,'Api')
        assert.deepEqual(s,['HasEdge',{Effect:'Allow',Action:'secretsmanager:GetSecretValue',Resource:'OriginSecretArn'},'AWS::NoValue'])
        continue
      }
      assert.equal(s.Effect, 'Allow')
      assert.notEqual(s.Resource, '*')
      for (const action of [s.Action].flat()) {
        if (action.startsWith('dynamodb:')) {
          const keys:string[]=s.Condition['ForAllValues:StringEquals']?.['dynamodb:LeadingKeys']||['P#*']
          if(keys.every(key=>['J','F','L'].includes(key)))assert.equal(s.Resource,'Ledger.Arn')
          else {
            assert.ok(keys.every(key=>!['J','F','L'].includes(key)))
            assert.deepEqual(s.Resource,['UseTable','arn:${AWS::Partition}:dynamodb:${AWS::Region}:${AWS::AccountId}:table/${TableOverride}','Records.Arn'])
          }
          if(keys.includes('J'))assert.equal(action,'dynamodb:PutItem')
          if(action==='dynamodb:BatchGetItem'){assert.equal(f,'Monitor');assert.deepEqual(keys,['A'])}
          assert.equal(s.Condition.Null['dynamodb:LeadingKeys'], 'false')
          assert.match(action, /^dynamodb:(GetItem|BatchGetItem|Query|PutItem|DeleteItem|ConditionCheckItem)$/)
          if (s.Condition['ForAllValues:StringLike']) {
            assert.equal(f, 'Api')
            assert.deepEqual(s.Condition['ForAllValues:StringLike']['dynamodb:LeadingKeys'], ['P#*'])
            assert.match(action, /^dynamodb:(GetItem|Query|PutItem|DeleteItem)$/)
            continue
          }
          for (const key of s.Condition['ForAllValues:StringEquals']['dynamodb:LeadingKeys']) {
            granted.add(key)
            if (f === 'Api' && key === 'B') assert.match(action,/^dynamodb:(GetItem|Query|ConditionCheckItem)$/)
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
        } else if(action==='sqs:SendMessage'){
          assert.ok(['Monitor','Delivery'].includes(f))
          assert.equal(s.Resource,f+'ExecutionFailures.Arn')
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
      ['dynamodb:DeleteItem','dynamodb:GetItem','dynamodb:PutItem','dynamodb:Query'] : [])
  }
})

test('fresh installations, independent recovery and failure routing',()=>{
  assert.equal(params.RetentionDays.Default,30)
  assert.equal(params.Production.Default,'true')
  assert.equal(params.ScheduleMinutes.Default,60)
  assert.equal(params.SnapshotDays.Default,90)
  assert.equal(params.AuditDays.Default,365)
  for(const table of [r.Ledger,r.Records]){
    assert.equal(table.DeletionPolicy,'Retain')
    assert.equal(table.UpdateReplacePolicy,'Retain')
    assert.equal(table.Properties.DeletionProtectionEnabled,true)
    assert.equal(table.Properties.PointInTimeRecoverySpecification.PointInTimeRecoveryEnabled,true)
  }
  assert.deepEqual(outputs.TableName.Value,globals.Function.Environment.Variables.TABLE_NAME)
  assert.deepEqual(outputs.TableName.Value,['UseTable','TableOverride','Records'])
  assert.equal(globals.Function.Environment.Variables.SECURITY_TABLE,'Ledger')
  assert.equal(r.Recovery.Properties.Environment.Variables.RECOVERY_ENABLED,'true')
  assert.equal(r.Bootstrap.Properties.Environment.Variables.RECOVERY_ENABLED,undefined)
  const allowed=r.AlarmPublisher.Properties.PolicyDocument.Statement[0].Condition.ArnEquals['aws:SourceArn']
  assert.deepEqual(new Set(allowed),new Set(ofType('AWS::CloudWatch::Alarm').map(a=>a+'.Arn')))
  for(const f of ['Delivery','Monitor']){
    assert.equal(params[f==='Monitor'?'EnableMonitoring':'EnableDelivery'].Default,'false')
    const invoke=r[f].Properties.EventInvokeConfig
    assert.equal(invoke.MaximumRetryAttempts,f==='Delivery'?0:1)
    assert.equal(invoke.DestinationConfig.OnFailure.Destination,f+'ExecutionFailures.Arn')
    assert.equal(r[f].Properties.Events.Hourly.Properties.DeadLetterConfig.Arn,f+'TargetFailures.Arn')
    assert.equal(r[f+'Missed'].Properties.Metrics[1].Expression,'FILL(completions, 0)')
    assert.equal(r[f+'Missed'].Properties.Metrics[0].MetricStat.Period,300)
    assert.equal(r[f+'Missed'].Properties.TreatMissingData,'breaching')
    assert.equal(r[f+'Missed'].Properties.ActionsEnabled[2],false)
    for(const label of ['Target','Execution']) assert.equal(r[f+label+'Failures'].Properties.SqsManagedSseEnabled,true)
  }
  assert.ok(!/cookie|queryString|body|authorization/i.test(r.WebStage.Properties.AccessLogSettings.Format))
})
