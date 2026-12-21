"""Isolated publisher-to-reader compatibility, using a fresh key in memory."""
import tempfile,time,json
from pathlib import Path
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from build_definitions24 import encode
from rules24 import RuleLedger
with tempfile.TemporaryDirectory() as d:
    key=Ed25519PrivateKey.generate()
    local=Fernet.generate_key()
    store=RuleLedger(Path(d),lab_key=local)
    (store.home/'trust.pub').write_bytes(key.public_key().public_bytes_raw())
    for version in [1,2]:
        packet=encode(dict(version=version,hashes=[],license='CC0-1.0',domains=['test.invalid']),'fixture',key)
        store.install(packet)
    reopened=RuleLedger(Path(d),lab_key=local)
    assert reopened.policy()['version']==2
    assert 'Indicateur signé' in reopened.url('https://test.invalid/')['indicators']
    reopened.activate(1)
    assert reopened.policy()['version']==1
    try:reopened.install(packet)
    except ValueError:pass
    else:raise AssertionError('replay')
    print('publisher -> encrypted journal -> reopen -> URL -> rollback -> reject replay OK')
