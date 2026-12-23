import csv
import os
import sys
from importlib.metadata import distributions
from pathlib import Path

sys.path.insert(0,str(Path(__file__).parent/'.deps'))
with open('../proofs/deps-'+os.name+'.csv','w',encoding='utf-8-sig',newline='') as f:
 w=csv.writer(f)
 w.writerow(['distribution','version','licence déclarée','notices déclarées','portée'])
 for d in distributions():
  m=d.metadata
  w.writerow([m.get('Name'),d.version,(m.get('License-Expression') or m.get('License') or 'inconnue').splitlines()[0][:130],','.join(m.get_all('License-File') or []),'Environnement de compilation, redistribution à confirmer'])

