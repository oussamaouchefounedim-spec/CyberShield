# CyberShield — Revue finale D4-C1 du 20 décembre 2026

**FAILED — arrêt au premier essai à 20 concurrents.** Lot 01 maintenu FAILED. D3 accepté dans son périmètre, D5 et D6 hors revue, Lot 02 fermé. Aucun changement applicatif, aucune installation, aucun push. Preuves antérieures conservées.

## Observation et impact

Une note inoffensive, un identifiant de coffre, 20 fils synchronisés par barrière et 20 connexions Store distinctes. La sonde observe les retours de _publish_windows en appelant la méthode réelle. Un seul retour de publication, un seul succès de release (nº 7), une trace Restauration et un fichier note.txt dont l’empreinte correspond à la note initiale. Dix-huit refus WinError 80 et une exception SQLite IntegrityError sur restore_files.id (nº 6). Aucun double succès observé.

**Défaut de cohérence après concurrence, distinct du double succès historique.** Au retour des vingt appels, il reste .cs-b1023ab18bb349afaa4a0e67d3b68d55.tmp de 0 octet et une ligne vault_ops malgré zéro ligne dans vault, restore_identity et restore_files. Le temporaire vide ne démontre aucune fuite de contenu. PRAGMA integrity_check renvoie ok, ce qui ne vérifie pas la cohérence métier. Risques de résidus sans suivi et d’erreur technique exposée à l’appelant.

Le premier terme de l’assertion de race.py ligne 25 a échoué, car deux noms étaient présents. Le SHA-256, le nombre de traces, les compteurs SQLite et le contrôle d’intégrité ont été imprimés avant l’arrêt. Les assertions suivantes, notamment le nombre de liens et la comparaison de l’identité publiée, n’ont pas été exécutées. Le code Python a levé AssertionError. Le statut de la commande PowerShell englobante provient de la lecture ultérieure du journal.

## Cause probable et proposition soumise à autorisation

Dans engine.py, Store.release peut lire la même entrée sur plusieurs connexions avant qu’une opération la retire. Il réinscrit la phase restore et crée un temporaire avant son inscription dans restore_files. Une collision de clé peut donc laisser un fichier vide sans ligne propre. Store._cleanup_restore recherche par identifiant partagé et peut viser la réservation d’un autre appel. Une écriture tardive de vault_ops pourrait expliquer la ligne résiduelle. L’ordre SQL exact entre fils n’a pas été tracé. Rien ne rattache avec certitude le temporaire au fil nº 6.

Proposition non appliquée — réserver atomiquement l’opération avant création, sous condition que l’entrée du coffre existe encore. Distinguer une tentative active d’une reprise après panne par un jeton de propriété. Conditionner le nettoyage et les transitions au propriétaire, supprimer uniquement le temporaire dont l’identité est attestée même si son inscription échoue. Transformer les conflits attendus en refus explicites. Conserver la vérification transactionnelle du nombre de suppressions et la reprise après interruption. Après autorisation, ajouter une régression déterministe et rejouer les contrôles suspendus.

## Reproduction et limites

Windows, copie isolée des modules Python sous %TEMP%/D4-C1-final-20261220-A, données de test sous tmpk8rqg8f5. La base et les fichiers ont été laissés en place. Conserver ce dossier et choisir un nouveau chemin pour toute reproduction autorisée. Un seul ordonnancement observé, fréquence inconnue. Aucune conclusion sur deux clics dans une fenêtre ou sur une panne physique.

Commandes depuis CyberShield, sonde reproduite ci-dessous enregistrée en UTF-8 avec BOM par Set-Content. Les empreintes de journaux dépendent de l’encodage et du déroulement.

~~~powershell
$env:PYTHONUTF8='1'
$env:PYTHONIOENCODING='utf8'
$p=(Resolve-Path build/env01/Scripts/python.exe).Path
$r=Join-Path $env:TEMP 'D4-C1-final-20261220-A'
New-Item -ItemType Directory $r | Out-Null
Copy-Item *.py $r
Set-Location $r
if ((Get-FileHash engine.py).Hash -ne 'd6bd0d23628fc43e9bfb405ec020020138ac3c96294e48115fb5f1a557cdd789') { throw 'hash' }
# Enregistrer ici la sonde dans race.py
& $p -B -u race.py 1> race.log
Get-Content race.log
~~~

## Résultats individuels

Ordre des tentatives par numéro, indépendant de l’ordre temporel. Compteurs dans l’ordre vault, vault_ops, restore_identity, restore_files.

~~~text
race 20 10020502656b45d4b4d5752b6ff4f662
1 FileExistsError [WinError 80] Le fichier existe.
2 FileExistsError [WinError 80] Le fichier existe.
3 FileExistsError [WinError 80] Le fichier existe.
4 FileExistsError [WinError 80] Le fichier existe.
5 FileExistsError [WinError 80] Le fichier existe.
6 IntegrityError UNIQUE constraint failed: restore_files.id
7 OK
8 FileExistsError [WinError 80] Le fichier existe.
9 FileExistsError [WinError 80] Le fichier existe.
10 FileExistsError [WinError 80] Le fichier existe.
11 FileExistsError [WinError 80] Le fichier existe.
12 FileExistsError [WinError 80] Le fichier existe.
13 FileExistsError [WinError 80] Le fichier existe.
14 FileExistsError [WinError 80] Le fichier existe.
15 FileExistsError [WinError 80] Le fichier existe.
16 FileExistsError [WinError 80] Le fichier existe.
17 FileExistsError [WinError 80] Le fichier existe.
18 FileExistsError [WinError 80] Le fichier existe.
19 FileExistsError [WinError 80] Le fichier existe.
20 FileExistsError [WinError 80] Le fichier existe.
publications [5629499534893077] success 1
sha e67d8b368b0d47f98a26c5086344f09bc06928a696793b55a010a95a724fe9bd files ['.cs-b1023ab18bb349afaa4a0e67d3b68d55.tmp', 'note.txt'] audit 1 tables [0, 1, 0, 0] integrity [('ok',)]

race.py ligne 57 → race(20) → ligne 53 check(s,p) → ligne 25
AssertionError
~~~

**Suspendus sans exécution** — course séparée à deux, interruptions forcées, injection d’échecs transactionnels, redémarrages et reprises, destination tierce et autres régressions. La collision SQLite spontanée ne remplace pas ces essais.

## SHA-256

~~~text
d6bd0d23628fc43e9bfb405ec020020138ac3c96294e48115fb5f1a557cdd789  engine.py
da18f0794678276d5e71f409f354b2b3e94914dbff9e40bb6ca81fa400408d9e  race.py
c6a4998632bc588532fba4f96af12d088a018807573af64cbfd6e8354574f51b  race.log
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  .cs-b1023ab18bb349afaa4a0e67d3b68d55.tmp
e67d8b368b0d47f98a26c5086344f09bc06928a696793b55a010a95a724fe9bd  note.txt
~~~

## Sonde exacte

~~~python
import os,sys,hashlib,threading,sqlite3,subprocess,tempfile
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from engine import Store, TEST

data=b'CyberShield harmless test'
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def count(s):
    return s.db.execute("SELECT count(*) FROM audit WHERE action='Restauration'").fetchone()[0]
def new():
    r=Path(tempfile.mkdtemp(dir=Path.cwd()))
    p=r/'note.txt'
    p.write_bytes(data)
    s=Store(r/'db')
    s.isolate(p,TEST,'D4-C1')
    uid=next(s.vault_rows())[0]
    assert not p.exists()
    return s,p,uid
def check(s,p):
    tables=['vault','vault_ops','restore_identity','restore_files']
    counts=[s.db.execute('SELECT count(*) FROM '+t).fetchone()[0] for t in tables]
    integrity=s.db.execute('PRAGMA integrity_check').fetchall()
    files=[f.name for f in p.parent.iterdir() if f.is_file()]
    print('sha',digest(p) if p.exists() else None,'files',files,'audit',count(s),'tables',counts,'integrity',integrity)
    assert files==[p.name] and digest(p)==TEST and p.stat().st_nlink==1
    assert count(s)==1 and s.db.execute("SELECT sha FROM audit WHERE action='Restauration'").fetchone()==(TEST,)
    assert counts==[0]*4 and integrity==[('ok',)]
    s.db.close()
def race(n):
    s,p,uid=new()
    print('race',n,uid)
    gate=threading.Barrier(n,timeout=30)
    publications=[]
    def attempt(i):
        a=Store(p.parent/'db')
        real=a._publish_windows
        def publish(*args):
            f=real(*args)
            publications.append(f.st_ino)
            return f
        a._publish_windows=publish
        try:
            gate.wait()
            try:a.release(uid,True)
            except (ValueError,OSError,sqlite3.Error) as e:
                return type(e).__name__+' '+str(e)
            return 'OK'
        finally:a.db.close()
    with ThreadPoolExecutor(n) as pool:
        results=list(pool.map(attempt,range(1,n+1)))
    for i,result in enumerate(results,1):print(i,result)
    print('publications',publications,'success',results.count('OK'))
    check(s,p)
    assert results.count('OK')==1 and publications==[p.stat().st_ino]
    assert not any(x.startswith('OperationalError') for x in results)
if __name__=='__main__':
    race(20)
    race(2)

~~~
