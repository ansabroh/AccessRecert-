"""Generate synthetic, pseudonymous fixtures. Never upload real account data."""
import json, hashlib
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
def save(name, obj):
    (ROOT/'fixtures'/name).write_text(json.dumps(obj, indent=2)+'\n')
p = {'organization':'example-org','period_start':1795824000,'review_deadline':1795910400,
     'evidence_deadline':1796515200,'submitter':'0x'+'2'*40,'attestor':'0x'+'3'*40,
     'challenge_seconds':3600,'roles':{'production-admin':{
         'permissions':['deploy','read-logs'],'approvers':['manager-7','security-4'],
         'justification_rule':'Retain only for an active on-call engineer responsible for production incident response. Revoke if no longer on call.',
         'revoke_seconds':3600}},
     'scope':[{'id':'grant-1','subject':'user-17','role':'production-admin'},
              {'id':'grant-2','subject':'user-18','role':'production-admin'}]}
r = {'id':'grant-1','subject':'user-17','role':'production-admin','permissions':['deploy','read-logs'],
     'decision':'RETAIN','reviewed_at':1795900000,
     'approvals':[{'approver':'manager-7','at':1795900100},{'approver':'security-4','at':1795900200}],
     'revoked_at':0,'justification':'Active on-call engineer for production incident response during this review period.'}
r2 = dict(r, id='grant-2',subject='user-18',permissions=[],decision='REVOKE',revoked_at=1795900300,
          justification='Engineer is no longer on call; production administrative access must be revoked.')
b = {'organization':p['organization'],'snapshot_at':1795910500,'records':[r,r2]}
a = json.dumps(b,sort_keys=True,separators=(',',':'))
b['source']={'provider':'synthetic-idp','export_id':'export-2026-11','commit':'a'*40,
             'artifact':a,'artifact_bytes':len(a.encode()),'artifact_sha256':hashlib.sha256(a.encode()).hexdigest()}
save('policy.json',p);save('compliant-bundle.json',b)
save('semantic-pass.json',{'items':[{'id':x['id'],'status':'PASS','quote':x['justification'],'reason':'Justification meets locked role rule.'} for x in [r,r2]]})
