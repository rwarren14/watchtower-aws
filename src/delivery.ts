import { SESv2Client, SendEmailCommand } from '@aws-sdk/client-sesv2'
import { deliver } from './identity.ts'

export async function handler() {
  const sender = process.env.SENDER_EMAIL
  if (!sender) throw Error('Sender configuration is missing.')
  const ses = new SESv2Client({maxAttempts:1})
  const summary = await deliver(async (email,url,role,expires,id) => {
    const text = [
      'You have been invited to Watchtower as '+(role==='viewer'?'a ':'an ')+role+'.',
      'Open this single-use link to set your password before '+new Date(expires).toUTCString()+'.',
      url, 'After setup, sign in with this email address and your Watchtower password.',
      'If you were not expecting this invitation, ignore it and keep the link private.'
    ]
    const result = await ses.send(new SendEmailCommand({
      FromEmailAddress:sender, Destination:{ToAddresses:[email]},
      Content:{Simple:{Subject:{Data:'Watchtower invitation ('+id+')'},Body:{Text:{Data:text.join('\n\n'),Charset:'UTF-8'}}}}
    }))
    if (!result.MessageId) throw Error('Delivery unconfirmed.')
  })
  if (summary.failed) throw Error('Delivery requires admin review. Check the Users screen.')
  return summary
}
