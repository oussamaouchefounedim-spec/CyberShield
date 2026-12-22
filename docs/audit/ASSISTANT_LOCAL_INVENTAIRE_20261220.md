# CyberShield — Assistant hors ligne et inventaire des secrets

## Portée

Projet de développement local CyberShield. Le retrait couvre le client HTTP, les commandes, les variables propres au projet, le formulaire, la mémorisation, les messages d’erreur et de facturation, les thèmes associés, les quatre pages web et les tests actifs. Le lanceur source ne bascule plus automatiquement vers un ancien exécutable. Les quatre modes restent disponibles. MiniLM oriente les questions vers les fiches et peut s’abstenir. Le code local a été adapté à partir de la variante isolée de Phase 2, en excluant sa suppression automatique de clé et ses changements de quarantaine, de signature et de diffusion. La classe retirée devient une abstention. Poids ONNX et moteur inchangés.

## Inventaire sans valeurs

| Emplacement | Résultat et action |
|---|---|
| Profil Windows de CyberShield, fichier historique openai.dpapi | Aucun fichier trouvé dans le profil ou le projet. Pas de suppression. |
| Sauvegardes locales CyberShield-Backups et paramètres de profil | Aucun fichier portant le nom recherché. Neuf configurations et journaux sans marqueur de secret recherché. |
| SQLite | Six schémas consultés en lecture seule, y compris les sauvegardes. Aucun champ ou table de configuration de fournisseur identifié. Aucune lecture des contenus du coffre. |
| Variables de processus, utilisateur et machine | Aucun nom de variable OpenAI détecté. |
| Gestionnaire d’identifiants Windows | Aucune entrée dont la ligne d’inventaire contient à la fois le projet et le fournisseur. Les secrets des autres applications restent intacts. |
| Sources, configuration, CI, extension, compilation et documentation | Aucun secret reconnu. Pas de .env ou .env.local à la racine. Deux CSV de signature contiennent le nom de l’éditeur de DLL. Ces métadonnées historiques ont été conservées. |
| Historique Git local | 354 objets de fichiers distincts parcourus via les références et reflogs. 68 avec mentions historiques. Aucun motif de clé réel identifié. Aucun changement de l’historique. |
| Environnements et anciens builds | Références dans des copies anciennes, caches Python et modules tiers. Marqueurs de tests factices et fragments de noms de bibliothèques. Aucun SDK dédié dans les deux environnements vérifiés. Les dépendances indirectes utilisées par le tokenizer ont été conservées. |

Aucun secret local attribuable trouvé ou supprimé. Les recherches sont fondées sur les noms et motifs, sans déchiffrement des secrets DPAPI ni inspection de la mémoire, des historiques distants ou du contenu de tous les binaires. Une clé avait été partagée en conversation. La révoquer dans le compte émetteur. Aucune révocation distante effectuée. Si une clé est identifiée ultérieurement dans Git, la révoquer, inventorier les références touchées puis faire approuver séparément tout traitement de l’historique.

## Vérification

Sur copie isolée, interface Qt hors écran, appels de base simulés pour les modes contextuels, connexion Python bloquée pendant les essais de l’assistant. Le contrôle des questions inclut une vraie inférence. Aucun test de démarrage sur le profil utilisateur. La suite intégrale SQLite et les tests de restauration ne font pas partie de cette vérification.

- python -B -m unittest -v test_assistant test_offline.LocalModels.test_shortcuts test_offline.LocalModels.test_detector test_web test_ember_release
- python -B app.py --test-local-models, succès dans les deux environnements et nouvelle vérification dans le projet
- python -B site_integrity.py, succès sur les quatre langues
- python -B -m pip install --dry-run --no-index --no-cache-dir -r requirements.txt et pip check, succès dans l’environnement de build existant. Ce contrôle ne constitue pas une réinstallation vierge.
- Contrôle Ruff de assistant_ai.py, test_assistant.py et test_offline.py réussi.
- Mesures recalculées avec les corpus français après retrait du thème distant. Sur 42 questions finales, 31 orientations correctes, 2 erreurs, 9 abstentions. 10 rejets sur 15 hors sujet. Sur 56 questions de développement, 37 correctes, 9 erreurs et 10 abstentions. 11 rejets sur 12 hors sujet.

~~~text
test_context_requires_selected_alert_or_completed_scan (test_assistant.AssistantTests.test_context_requires_selected_alert_or_completed_scan) ... ok
test_explanation_advice_and_report_are_local (test_assistant.AssistantTests.test_explanation_advice_and_report_are_local) ... ok
test_local_advice_does_not_need_network (test_assistant.AssistantTests.test_local_advice_does_not_need_network) ... ok
test_local_free_question_uses_only_local_classifier (test_assistant.AssistantTests.test_local_free_question_uses_only_local_classifier) ... ok
test_missing_model (test_assistant.AssistantTests.test_missing_model) ... ok
test_only_local_controls (test_assistant.AssistantTests.test_only_local_controls) ... ok
test_real_private_question (test_assistant.AssistantTests.test_real_private_question) ... ok
test_shortcuts (test_offline.LocalModels.test_shortcuts) ... ok
test_detector (test_offline.LocalModels.test_detector) ... ok
test_indicators (test_web.WebTests.test_indicators) ... ok
test_invalid (test_web.WebTests.test_invalid) ... ok
test_manifest (test_web.WebTests.test_manifest) ... ok
test_never_connect (test_web.WebTests.test_never_connect) ... ok
test_temporal_features (test_web.WebTests.test_temporal_features) ... ok
test_allowed_assets (test_ember_release.TestEmberRelease.test_allowed_assets) ... ok
test_excess (test_ember_release.TestEmberRelease.test_excess) ... ok
test_only_ember_for_mz (test_ember_release.TestEmberRelease.test_only_ember_for_mz) ... ok
test_tamper (test_ember_release.TestEmberRelease.test_tamper) ... ok

----------------------------------------------------------------------
Ran 18 tests in 2.675s

OK

~~~

## SHA-256 des fichiers de travail après modification

~~~text
88e95ec32435c00afc70066e9e0b12e96f02ec24c06ba1801303d27c55da873b  app.py
39f1dacbd5635b6c562b51a95936af17981991f9a849738330a4add73ee46df5  assistant_ai.py
7f4efafc92bbd76648a687097127ae4a736825b0ceda851368dceecb20af2752  test_assistant.py
78d655af36f41ff136f893b0c6c32bb98d91598df6de3ca12af0cc15545f060d  test_offline.py
b59d68e69a261384f74e645b84c69c0aa2bc8e7f3d51cd2a4ca7311a7cf510b8  topics.py
e7db944a251a215eab3e202e005bfc625fe88d474b36ad6858224e5bb805ac54  questions_fr.py
9b28adedd63d40928e624adc8805e2b53b3b2418bf41c2ef649a1755520197d4  audit_fr.py
7b0679ef43a21c85f483c970105399603b282b44e700d54fc781ae010b626fa6  models/topics.json
0e244302235588e35a08e71800d5a3b573a6b3717fd95c8ebab3aff7e44dfce6  models/checksums.json
70bd0f05f4822425b1fb4cad26b29b42674a47386c2b578ac9daf0f234b2ed58  models/audit_fr.json
fb55a2fb479c99cd36c5b783ee11e2ad7879132534e83dab2034a8cd852d61c0  models/fr_metrics.json
0877ebd208104d3f0039a41520f74083e470ec5ceb23da25d4365146fa40c94a  release_assets.py
04488c94c112bd7192155f1defe1f3cb83fd1eb662c188d26d74d45b5f914402  README.md
8a0007cdf8cda4833b76ca25ef1558fb43a4e442d09dfaffa08634d754ade7ee  Lancer.cmd
82ffd78c6ba9e69254674b610ffd3538be1d10eedb6f252b9eb3da02096f3fb3  docs/index.html
13f0865ba330281dd289c18f515418f81cbbe331e2f5ed165ef3d1a618667159  docs/en/index.html
418b108d90cc9d43cb36d761aa6c83041d8ea053b11fa6fbb3f70db307ca33b7  docs/es/index.html
1e58db298540d08860e308888c3b451b229b5dfa2bfd12a688c5953342de3234  docs/ar/index.html
6745a4665bfd83828456ace514de3cfb3b539af5cabba67d749fb97508974801  docs/AI_TRAINING_GUIDE.md
c8065a68d70b1e985254a9d0b848e8c4a669c32094cf4e9e08a50f8758ba480b  docs/audit/PROJECT_INVENTORY.md
fb21144b12df9a70d9ab63356c74e7efb9c27371149a0ece58428318300412b2  docs/audit/SECURITY_FINDINGS.md
~~~

L’installation, les anciens installateurs et archives, les autres copies, les services Windows et GitHub n’ont pas été remplacés. Aucune validation globale du Lot 01. Lot 02 fermé.
