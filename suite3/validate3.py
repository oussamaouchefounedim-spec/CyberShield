from pathlib import Path
import json,hashlib
root=Path(__file__).parent
d=json.loads((root/'suite/shared.json').read_text('utf8'))
for key,vals in d.items():
 if key not in ('marker','light','dark','max'):
  assert len(vals)==4 and all(isinstance(s,str) and s.strip() for s in vals),key
for name,src in [('shared.json','shared.json'),('domain.json','extension/domain.json')]:
 assert (root/'suite'/src).read_bytes()==(root/'mobile/assets'/name).read_bytes()
print('PASS 4 locales, shared rules and mobile assets',len(d)-4)
