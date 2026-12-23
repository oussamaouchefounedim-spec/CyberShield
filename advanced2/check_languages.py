import re
from pathlib import Path

src=Path('console/advanced.js').read_text('utf8')
rows=src.split('const glossary=new Map(`')[1].split('`.split')[0].splitlines()
keys=set()
for r in rows:
    a=r.split('|')
    assert len(a)==5 and all(v.strip() for v in a),r
    assert a[0] not in keys
    keys.add(a[0])
joined=src+Path('console/v2.js').read_text('utf8')+Path('console/usb.js').read_text('utf8')+Path('console/modules.js').read_text('utf8')+'\n'+Path('console/ui.js').read_text('utf8')
labels=re.findall(r"'([^'\n]*\|[^'\n]+)'",joined)
for x in labels:
    if '||' not in x:assert len(x.split('|'))==4 and all(x.split('|')),x
for x in re.findall(r"^page\('([^']+)'",joined,re.MULTILINE):
    assert x in ('AMSI','USB','EDR') or len(x.split('|'))==4,x
print('I PASS',len(rows),'glossary rows;',len(labels),'language groups. Technical text requires manual review.')


from pathlib import Path

src=Path('console/index.html').read_text('utf8')
scripts=re.findall('<script src="([^"]+)"',src)
assert len(scripts)==len(set(scripts))==5
assert all((Path('console')/x.lstrip('/')).exists() for x in scripts)
print('PASS unique scripts')

