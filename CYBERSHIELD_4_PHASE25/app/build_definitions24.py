"""Offline publisher for approved definitions. Never exports the signing key."""
import argparse
import base64
import getpass
import hashlib
import json
import time
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from rules24 import RuleLedger
from update23 import fields


def encode(definitions,source,key,days=7):
    if not isinstance(key,Ed25519PrivateKey):raise TypeError('Ed25519 required')
    if type(days)!=int or not 1<=days<=31:raise ValueError('days')
    if type(source)!=str or not source.strip() or len(source)>200 or not source.isprintable():raise ValueError('source')
    RuleLedger.validate_definitions(None,definitions)
    now=int(time.time())
    def canonical(d):return json.dumps(d,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
    public=key.public_key().public_bytes_raw()
    payload=canonical({'format': 'cybershield-definitions-24','target': '4.0.24','issued': now,'expires': now+86400*days,
                           'source': source,'signer': hashlib.sha256(public).hexdigest(),
                           'definitions': definitions,'sha256': hashlib.sha256(canonical(definitions)).hexdigest()})
    packet=canonical({'payload': base64.b64encode(payload).decode(),'signature': base64.b64encode(key.sign(payload)).decode()})
    if len(packet)>4194304:raise ValueError('size')
    return packet

if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('input',type=Path)
    parser.add_argument('output',type=Path)
    parser.add_argument('--encrypted-pem',type=Path,required=True)
    parser.add_argument('--source',required=True)
    parser.add_argument('--days',type=int,default=7)
    args=parser.parse_args()
    if args.input.stat().st_size>4194304:raise ValueError('size')
    definitions=json.loads(args.input.read_bytes(),object_pairs_hook=fields)
    key=serialization.load_pem_private_key(args.encrypted_pem.read_bytes(),getpass.getpass('Passphrase: ').encode())
    data=encode(definitions,args.source,key,args.days)
    with args.output.open('xb') as f:f.write(data)
    print(hashlib.sha256(data).hexdigest())
