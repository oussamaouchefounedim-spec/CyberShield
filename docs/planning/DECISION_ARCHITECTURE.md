# DÃ©cision dâ€™architecture â€” recommandation prÃ©alable

## Options

| Option | Avantages | InconvÃ©nients / risques | Maintenance |
|---|---|---|---|
| A. Promouvoir la Phase 26 native comme base | Qt natif, navigation rÃ©cente, Ledger26, profil isolÃ©. | Pages et fonctions incomplÃ¨tes, cycle de vie navigateur Ã  reprendre, Linux DPAPI/Secret Service et package non qualifiÃ©s, architecture plus jeune. | CoÃ»t initial Ã©levÃ©; migration historique importante. |
| B. Garder le socle racine 0.5 et y porter sÃ©lectivement les fonctions Ã©prouvÃ©es de P26 | Suite racine 107 tests PASS, CI existante, modules et plateformes plus largement documentÃ©s. | UI et version historiques, ne reprend pas directement lâ€™interface Qt 4.0.24; portage peut perdre des parcours. | Risque de migration maÃ®trisable avec contrats. |
| C. Fusionner les deux arbres immÃ©diatement | Apparence dâ€™intÃ©gration rapide. | Doublons `engine/core`, profils, journaux, UI et rapports; migrations risquÃ©es; impossible de savoir quel moteur sâ€™exÃ©cute. | TrÃ¨s Ã©levÃ©, dÃ©conseillÃ©. |

## DÃ©cision du propriÃ©taire (22 dÃ©cembre 2026)

Le propriÃ©taire a confirmÃ© **lâ€™option B : socle racine 0.5 modernisÃ©** comme base technique du produit public. La Phase 26 et les phases 21â€“25 restent des sources Ã  Ã©valuer; les modules ne seront portÃ©s quâ€™aprÃ¨s adaptation aux contrats et tests diffÃ©rentiels.

Les dÃ©cisions associÃ©es sont : produit Â« CYBERSHIELD 4.0 Â» pour analyse locale et sÃ©curitÃ©; Windows 10/11 x64 MVP, Linux ensuite, Android Ã©dition sÃ©parÃ©e/adaptÃ©e; Chrome et Edge en premier; FR/EN/AR; USB demande confirmation; mises Ã  jour signÃ©es sans inventer de feed officiel; pas de prÃ©vention avant exÃ©cution/ransomware promise dans le MVP; aucune revendication dâ€™efficacitÃ© avant campagne indÃ©pendante.

## Ã‰tat de branche et filet de sÃ©curitÃ©

La branche courante est dÃ©jÃ  `main`. Un snapshot du delta local suivi, de lâ€™Ã©tat Git complet et des documents de planification est conservÃ© dans `un chemin local hors dépôt`; son manifeste a Ã©tÃ© vÃ©rifiÃ©. Les arbres non suivis sont conservÃ©s sur place, non copiÃ©s ni modifiÃ©s. Le dÃ©pÃ´t possÃ¨de dÃ©jÃ  des modifications locales antÃ©rieures : elles ne seront ni Ã©crasÃ©es ni considÃ©rÃ©es comme faites dans cette Ã©tape.

## CritÃ¨res dâ€™architecture

Pas de fusion directe avec Phase 26. La premiÃ¨re intÃ©gration commence par un contrat de donnÃ©es et un adaptateur isolÃ©, puis tests, avant tout portage fonctionnel. Phase 26 demeure non promue tant que son dÃ©faut Qt navigateur et ses parcours UI nâ€™ont pas leur preuve propre.
