import json
import tempfile
from pathlib import Path
from unittest.mock import patch

import main as m

app=m.QApplication([])
with tempfile.TemporaryDirectory() as td:
 path=Path(td);w=m.UI(path/'profile');w.show()
 w.q.put(m.url('http://127.0.0.1/?private=hidden'))
 w.poll()
 for i in range(4):
  w.lang=i;w.light=i%2;w.draw(2);app.processEvents()
  out=path/f'{i}.json'
  with patch.object(m.QFileDialog,'getSaveFileName',return_value=(str(out),'')),patch.object(w,'msg') as result:
   w.report();result.assert_called_once_with('done')
  raw=out.read_text('utf8');obj=json.loads(raw)
  assert len(obj)==1 and obj[0]['label']==m.S['warn'][i] and '127.0.0.1' not in raw and 'hidden' not in raw
  print('PASS JSON',i,'redacted URL + translated risk')
  w.centralWidget().findChild(m.QLineEdit).setText('xyz');assert w.centralWidget().findChild(m.QTableWidget).rowCount()==0
  w.centralWidget().findChild(m.QLineEdit).setText('URL');assert w.centralWidget().findChild(m.QTableWidget).rowCount()==1
 w.close()
