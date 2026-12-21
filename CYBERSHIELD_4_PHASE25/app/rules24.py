"""Fresh, signed definitions for the desktop and the experimental service."""
import base64, hashlib, json, time
from pathlib import Path
from intel import Ledger
from update23 import fields
from privacy21 import no_links
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

class RuleLedger(Ledger):
    def verify(self, raw):
        if not 0 < len(raw) <= 4194304:
            raise ValueError("Taille du paquet invalide")
        blob=json.loads(raw.decode("utf8"),object_pairs_hook=fields)
        if type(blob)!=dict or set(blob)!={"payload","signature"}:
            raise ValueError("Enveloppe invalide")
        key=self.home/"trust.pub"
        no_links(key)
        if not key.is_file() or key.stat().st_nlink!=1 or key.stat().st_size!=32:
            raise ValueError("Clé publique de laboratoire absente ou invalide")
        pub=key.read_bytes()
        payload=base64.b64decode(blob["payload"],validate=True)
        Ed25519PublicKey.from_public_bytes(pub).verify(base64.b64decode(blob["signature"],validate=True),payload)
        data=json.loads(payload.decode("utf8"),object_pairs_hook=fields)
        if type(data)!=dict or data.get("format")!="cybershield-definitions-24":
            raise ValueError("Format 24 requis")
        start,end=data["issued"],data["expires"]
        if type(start)!=int or type(end)!=int or not start<=time.time()<end<=start+31*86400:
            raise ValueError("Date invalide ou paquet expiré")
        if type(data["source"])!=str or not data["source"].strip() or len(data["source"])>200 or not data["source"].isprintable():
            raise ValueError("Provenance invalide")
        if data.get("target")!="4.0.24" or data["signer"]!=hashlib.sha256(pub).hexdigest():
            raise ValueError("Cible ou clé incorrecte")
        rules=data["definitions"]
        if set(data)!={"format","target","signer","source","issued","expires","definitions","sha256"}:
            raise ValueError("Métadonnées inconnues")
        digest=hashlib.sha256(json.dumps(rules,sort_keys=True,separators=(',',':'),allow_nan=False).encode()).hexdigest()
        if digest!=data["sha256"]:raise ValueError("Contenu incohérent")
        self.validate_definitions(rules)
        return dict(rules,expires=end,source=data["source"])

    def versions(self):
        with self.db() as db:
            return db.execute("SELECT version,active FROM bundles ORDER BY version DESC").fetchall()

    def policy(self):
        with self.db() as db:
            rows=db.execute("SELECT version,raw FROM bundles WHERE active=1").fetchall()
        if not rows:return {}
        if len(rows)!=1:raise ValueError("Plusieurs politiques actives")
        version,raw=rows[0]
        policy=self.verify(self.cipher.decrypt(raw))
        if version!=policy['version']:raise ValueError("Version incohérente")
        return policy
