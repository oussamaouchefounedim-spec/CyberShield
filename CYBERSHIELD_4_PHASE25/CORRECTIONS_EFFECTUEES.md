# Corrections et reprises · CyberShield 4.0.24 · Phase 25

- C01 **app/update23.py** — Version booléenne acceptée comme entier. Exiger un entier strict. Contrôle bool_version dans proofs/before23.txt, puis proofs/after23.txt.
- C02 **app/update23.py** — Entier hors plage SQLite. Borner avant persistance. Contrôle large_version dans proofs/before23.txt, puis proofs/after23.txt.
- C03 **app/update23.py** — Contrôles dans la provenance. Valider la chaîne. Contrôle metadata_controls dans proofs/before23.txt, puis proofs/after23.txt.
- C04 **app/update23.py** — Expiration entre vérification et activation. Revérifier avant publication. Contrôle expired_at_commit dans proofs/before23.txt, puis proofs/after23.txt.
- C05 **app/privacy21.py** — Référence invalide. Contrôler la référence avant lecture. Contrôle invalid_ref dans proofs/before24.txt, puis proofs/after24.txt.
- C06 **app/privacy21.py** — Deux copies concurrentes. Sérialiser la transaction. Contrôle parallel_copy dans proofs/before24.txt, puis proofs/after24.txt.
- C07 **app/privacy21.py** — Écriture directe interrompue. Publier après contrôle du temporaire. Contrôle interrupted_restore dans proofs/before24.txt, puis proofs/after24.txt.
- C08 **app/watch4.py** — Sous-répertoire interne admis. Exclure les deux sens de recouvrement. Contrôle confined_watch dans proofs/before24.txt, puis proofs/after24.txt.
- C09 **app/browser_ui.py** — Clés JSON répétées acceptées. Refuser les doublons à la lecture. Contrôle raw_duplicate_manifest dans proofs/before-browser.txt, puis proofs/rules-linux.txt.
- C10 **app/restart23.py** — Navigation initiale concurrente. Reprendre le test après ouverture de setup.html. Contrôle redémarrage dans proofs/restart-before.txt, puis proofs/restart.txt.

C10 concerne le banc uniquement. Le partage Android a été validé sans changement applicatif. Pour rejouer dans un environnement de développement isolé, exécuter depuis app les commandes python tests23.py puis python tests24.py. Consulter MODIFICATIONS.csv pour les fichiers modifiés et TESTS_REGRESSION.csv pour les essais distincts.
