# Lot 01 — Revue finale D3 du 20 décembre 2026

**VERIFIED ciblé sur Windows, sous réserve de revue humaine. Lot 01 FAILED. Lot 02 fermé.** Étape 1 seulement. Aucun changement de code applicatif, de l’installation ou des preuves antérieures. Aucun push. D4-C1 et D5 non rejoués, D6 BLOCKED.

La sonde historique temporaires.py de l’annexe vérifie le défaut antérieur au correctif en interceptant os.rename. Le chemin Windows actuel utilise _publish_windows. La sonde de la section « Clarification D3 » a été extraite dans une copie isolée des modules Python et complétée uniquement dans cette copie pour contrôler explicitement le SHA-256, le coffre, les temporaires et le nombre de traces après reprise.

## Décision par critère

- Deux arrêts avant publication laissent chacun un temporaire de 120 octets. La lecture reste possible mais le bloc correspond exactement au contenu chiffré du coffre. La note complète de 25 octets est absente et le déchiffrement authentifié restitue la note.
- Deux tentatives de nettoyage par arrêt sous verrou Windows donnent quatre refus explicites. Le contenu ne change pas. Le nettoyage réussit après libération.
- Après publication, la note est à destination, sans temporaire. Sur les trois reprises, le SHA-256 correspond, le coffre et les temporaires sont vides et une seule restauration figure au journal par base.
- test_late_destination confirme le refus d’écraser une note tierce. test_exclusive_and_failure vérifie le refus de lecture de la destination pendant l’écriture et la suppression lors d’une erreur forcée.

Ces essais sur notes inoffensives ne couvrent pas les anciens temporaires, la compromission de la clé, les coupures électriques, les autres systèmes de fichiers, les partages réseau, Linux ou l’effacement physique. Les octets chiffrés changent à chaque exécution. Le contrôle ne certifie pas le produit.

## Reproduction

Dans une copie des modules avec les dépendances du projet, enregistrer la sonde ci-dessous en UTF-8 dans controle.py. Utiliser Python sans optimisation. Les sorties forcées concernent uniquement les enfants de test.

~~~powershell
$env:QT_QPA_PLATFORM='offscreen'
$env:PYTHONIOENCODING='utf8'
python -B -m unittest -fv test_d3_windows test_lot01.Lot01.test_d3_late_close test_lot01.Lot01.test_d3_retry_after_denied_cleanup
python -B controle.py
~~~

## Résultats individuels et octets observés

~~~text
test_crash_after_cleartext_flush (test_d3_windows.WindowsRestore.test_crash_after_cleartext_flush) ... ok
test_crash_after_publication (test_d3_windows.WindowsRestore.test_crash_after_publication) ... ok
test_exclusive_and_failure (test_d3_windows.WindowsRestore.test_exclusive_and_failure) ... ok
test_late_destination (test_d3_windows.WindowsRestore.test_late_destination) ... ok
test_locked_stage (test_d3_windows.WindowsRestore.test_locked_stage) ... ok
test_d3_late_close (test_lot01.Lot01.test_d3_late_close) ... ok
test_d3_retry_after_denied_cleanup (test_lot01.Lot01.test_d3_retry_after_denied_cleanup) ... ok

----------------------------------------------------------------------
Ran 7 tests in 3.021s

OK

note 25 e67d8b368b0d47f98a26c5086344f09bc06928a696793b55a010a95a724fe9bd
1 81 tmp 1 destination False
octets 120 sha256 32abb9dc4e481db71f205d6d19c3f3a85e8d7e4dbb2a5dd8e33bdb49a41a1c09
67414141414142724a7a373671475446647173555864745070325f5f2d4e5a4c4b4141725669644561317366384f44706a434b6849513658447a32554879425a34393265705179416b5276503632323672584d51594a32326a365841694763347a346a50644554515f4a717a36666f7256744b657376773d
2 refus, bloc identique, déchiffrement conforme
reprise OK, SHA-256 conforme, coffre=0, temporaire=0, traces=1
2 81 tmp 1 destination False
octets 120 sha256 47edcecffe3a5b136bc561f36ab8a3e0530ba26ce955fa8ff158359bc0cf6484
67414141414142724a7a3737686f5535484b752d4d614d3150314d335162485a78687055317038594f366a2d426738576f41626f79796172734f69635832414a6a45623644614f646361507a70785570727765714631636d4f67584965364167386c58796458584c7647574664743759755465526c51633d
2 refus, bloc identique, déchiffrement conforme
reprise OK, SHA-256 conforme, coffre=0, temporaire=0, traces=1
published 83 tmp 0 destination True
reprise OK, SHA-256 conforme, coffre=0, temporaire=0, traces=1

~~~

## SHA-256 des fichiers bruts

Les quatre modules correspondent au rapport antérieur et au dépôt local lors de la copie.

~~~text
0bd11b48c80e0a6666aa7bbf98bd70d602bea28c793cca4451526eacd35fae5e  AUDIT_FINAL_CIBLE_LOT_01.md
d6bd0d23628fc43e9bfb405ec020020138ac3c96294e48115fb5f1a557cdd789  engine.py
de80fb94fedac1cf2b24809bd1c707402c00dcd9c8b9e4876cf8ffe17549fa08  app.py
dc8496d9aeea8d06b5fc2ac923de5089bedbdcb961622bdbaacd320d489a5cc7  test_d3_windows.py
62acfd255e5b7b1f78411f0caa198527179249972ef242fce52d5aff8278e988  test_lot01.py
34fed376a7129fe5f2f892fa8ceaccb90af8c906a4e9ba9d19bd84935b571c82  controle.py
cb918b7f2f1f81c21bb37c31d74bb76e7049014f405d7dfd9bde8a2684459f57  tests.log
51c0b6435e76ec02f257ad7f0ee760936c9585b9cbfec7d5025809006850b353  controle.log
~~~

## Sonde complémentaire

~~~python
from test_d3_windows import DATA, Store, TEST
from pathlib import Path
import tempfile, subprocess, sys, hashlib, ctypes
from ctypes import wintypes as w
k=ctypes.WinDLL("kernel32",use_last_error=True)
k.CreateFileW.argtypes=[w.LPCWSTR,w.DWORD,w.DWORD,w.LPVOID,w.DWORD,w.DWORD,w.HANDLE]
k.CreateFileW.restype=w.HANDLE
k.CloseHandle.argtypes=[w.HANDLE]
assert hashlib.sha256(DATA).hexdigest()==TEST
print("note",len(DATA),TEST)
for stage in ("1","2","published"):
    with tempfile.TemporaryDirectory() as d:
        root=Path(d).resolve()
        p=root/"note"
        p.write_bytes(DATA)
        s=Store(root/"db")
        s.isolate(p,TEST,"D3")
        uid,blob=s.db.execute("SELECT id,payload FROM vault").fetchone()
        s.db.close()
        rc=subprocess.run([sys.executable,"-B","test_d3_windows.py",d,stage],timeout=20).returncode
        assert rc==(83 if stage=="published" else 81)
        files=list(root.glob(".cs-*.tmp"))
        print(stage,rc,"tmp",len(files),"destination",p.exists())
        if stage=="published":
            assert not files and p.read_bytes()==DATA
        else:
            assert not p.exists()
            tmp,=files
            raw=tmp.read_bytes()
            assert raw==blob and DATA not in raw
            print("octets",len(raw),"sha256",hashlib.sha256(raw).hexdigest())
            print(raw.hex())
            h=k.CreateFileW(str(tmp),0x80000000,1,None,3,128,None)
            assert h!=w.HANDLE(-1).value
            try:
                for i in range(2):
                    s=Store(root/"db")
                    try:
                        assert s.recover_restores()==1
                        assert tmp.read_bytes()==raw and s.cipher.decrypt(raw)==DATA
                    finally:
                        s.db.close()
            finally:
                assert k.CloseHandle(h)
            print("2 refus, bloc identique, déchiffrement conforme")
        s=Store(root/"db")
        try:
            assert s.recover_restores()==0 and not list(root.glob(".cs-*.tmp"))
            s.release(uid,True)
            assert p.read_bytes()==DATA
            assert hashlib.sha256(p.read_bytes()).hexdigest()==TEST
            assert not list(s.vault_rows()) and not list(root.glob(".cs-*.tmp"))
            assert s.db.execute("SELECT COUNT(*) FROM audit WHERE action='Restauration'").fetchone()==(1,)
            print("reprise OK, SHA-256 conforme, coffre=0, temporaire=0, traces=1")
        finally:
            s.db.close()

~~~
