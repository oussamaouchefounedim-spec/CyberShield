"""Editorial content for the multilingual CyberShield website redesign."""

ARCH_META = {
    "fr": ("Fonctionnement et architecture — CyberShield", "Du fichier sélectionné au rapport local : étapes, moteurs et limites de l’architecture candidate."),
    "en": ("How CyberShield works — architecture", "From selected file to local report: candidate scan stages, engines and known limits."),
    "es": ("Cómo funciona CyberShield — arquitectura", "Del archivo seleccionado al informe local: etapas del análisis, motores y límites conocidos."),
    "ar": ("كيف يعمل CyberShield — المعمارية", "من اختيار الملف إلى التقرير المحلي: مراحل الفحص والمحركات والقيود المعروفة."),
}

# Each tuple is number, title, plain-language explanation, technical boundary.
ARCH = {
"fr": {
 "eyebrow":"Fonctionnement · architecture","title":"Du fichier au résultat, étape par étape","lead":"Le client desktop orchestre le parcours localement. Un contrôle indisponible ou interrompu reste incomplet; il ne devient pas un résultat propre.",
 "flow_title":"Le trajet d’un scan","flow_intro":"Les moteurs optionnels dépendent des ressources et paquets actifs.",
 "steps":[
 ("01","Demande","L’utilisateur choisit un fichier ou un périmètre. Le gestionnaire capture une politique et vérifie que la demande correspond aux cibles prévues.","Un événement fichier reste limité à la cible; il ne s’étend pas en parcours de dossier."),
 ("02","Accès et snapshot","Les chemins parents et l’accès sont vérifiés, puis le contenu est lu dans une vue bornée pour les contrôles concernés.","Un fichier remplacé, inaccessible ou trop grand produit une erreur ou un état incomplet, jamais une preuve d’innocuité."),
 ("03","SHA-256 et heuristiques","L’empreinte porte sur les octets lus. Des indices locaux examinent notamment le nom, l’en-tête MZ et l’entropie.","L’empreinte identifie le contenu comparé; elle ne prouve ni son origine ni sa sûreté."),
 ("04","Règles YARA","Quand un paquet actif existe, YARA compare le contenu à ses motifs sous délai d’exécution.","Sans paquet, après un délai dépassé ou une erreur, le contrôle n’est pas déclaré exécuté."),
 ("05","Modèle PE","EMBER/LightGBM est appelé sur des exécutables PE compatibles lorsque le paquet requis est disponible.","Le signal est expérimental et limité au périmètre PE. MiniLM n’est pas branché à l’analyse de fichiers."),
 ("06","Archives","Les formats reconnus peuvent être inspectés récursivement avec des budgets de temps, taille, entrées et profondeur.","Une limite atteinte ou un format non pris en charge rend le résultat partiel."),
 ("07","Résultat et traces","Scores, raisons, états de contrôle et événements des moteurs sont persistés localement dans SQLite.","Un score n’est pas une probabilité. L’absence d’indice ne garantit pas la sécurité."),
 ("08","Action utilisateur","L’utilisateur peut examiner l’historique, exporter un rapport ou demander une mise en quarantaine.","La quarantaine est une action explicite et vérifiée; le moteur ne bloque pas globalement les fichiers avant exécution.")],
 "status_title":"Lire les états sans surinterpréter","statuses":[
 ("COMPLETE","Le contrat de scan s’est terminé sans erreur, exclusion, contrôle incomplet ni limite de parcours connue."),
 ("PARTIAL","Au moins un élément est incomplet, exclu, inaccessible, interrompu ou affecté par une limite. Ne pas conclure « propre »."),
 ("FAILED","Une erreur fatale a empêché l’achèvement du contrat de scan."),
 ("CANCELLED","Le scan a été interrompu avant sa fin."),
 ("UNKNOWN","État initial ou indéterminé; ce n’est pas un verdict positif."),
 ("Score","Un score positif décrit un signal interne, pas une probabilité validée de menace.")],
 "stack_title":"Où chaque composant intervient","stack":[
 ("Python · PySide6","Interface desktop, orchestration, workers et présentation des résultats."),
 ("YARA","Correspondance de règles locales si un paquet est actif; délai appliqué à l’exécution."),
 ("EMBER · LightGBM","Signal expérimental pour des exécutables PE compatibles; la dépendance vulnérable reste auditée."),
 ("MiniLM","Oriente une question vers un thème de l’assistant local. Il n’analyse pas directement les fichiers."),
 ("SQLite · Fernet","Historique et contrats locaux; les données de quarantaine sont chiffrées avant isolation. La base et ses métadonnées restent locales."),
 ("CI · Ruff · mypy · pip-audit · CycloneDX","Vérifications automatisées et preuves de dépendances; un succès technique ne ferme pas la CVE ni le contrôle NO-GO.")],
 "example_title":"Exemple de lecture","example":"Si un fichier PE est lisible mais qu’aucun paquet de règles actif n’existe, l’empreinte et certains signaux heuristiques peuvent être calculés tandis que YARA et EMBER sont indisponibles. L’état reste partiel. Un score nul ne signifie alors pas « fichier sain ».","links_title":"Continuer","links":[("product","Fonctionnalités et limites"),("security","Sécurité et confidentialité"),("guide","Guides et vérifications")]
},
"en": {
 "eyebrow":"How it works · architecture","title":"From file to result, step by step","lead":"The desktop client orchestrates the flow locally. An unavailable or interrupted check stays incomplete; it never becomes a clean result.","flow_title":"A scan’s path","flow_intro":"Optional engines depend on the resources and packages available.",
 "steps":[
 ("01","Request","The user selects a file or scope. The manager captures a policy and checks that the request matches its intended targets.","A file event stays limited to its target; it does not expand into a directory traversal."),
 ("02","Access and snapshot","Parent paths and access are checked, then content is read into a bounded view for the relevant checks.","A replaced, inaccessible or oversized file becomes an error or incomplete state, never proof that it is safe."),
 ("03","SHA-256 and heuristics","The digest covers the bytes read. Local signals inspect items such as the filename, MZ header and entropy.","A digest identifies the compared content; it does not prove origin or safety."),
 ("04","YARA rules","When an active package exists, YARA compares content with its patterns under an execution timeout.","Without a package, after a timeout or an error, the check is not reported as executed."),
 ("05","PE model","EMBER/LightGBM runs on compatible PE executables when its required package is available.","The signal is experimental and limited to PE scope. MiniLM is not connected to file scanning."),
 ("06","Archives","Recognized formats can be inspected recursively under time, size, entry and depth budgets.","A reached limit or unsupported format makes the result partial."),
 ("07","Result and evidence","Scores, reasons, check states and engine events are stored locally in SQLite.","A score is not a probability. No observed signal does not guarantee safety."),
 ("08","User action","The user can review history, export a report or request quarantine.","Quarantine is an explicit, verified action; the engine does not globally block files before execution.")],
 "status_title":"Read states without overclaiming","statuses":[
 ("COMPLETE","The scan contract ended without an error, exclusion, incomplete check or known traversal limit."),
 ("PARTIAL","At least one item was incomplete, excluded, inaccessible, interrupted or affected by a limit. Do not conclude it is clean."),
 ("FAILED","A fatal error prevented the scan contract from completing."),
 ("CANCELLED","The scan was stopped before completion."),
 ("UNKNOWN","An initial or undetermined state; it is not a positive verdict."),
 ("Score","A positive score describes an internal signal, not a validated threat probability.")],
 "stack_title":"Where each component fits","stack":[
 ("Python · PySide6","Desktop interface, orchestration, workers and result presentation."),
 ("YARA","Local rule matching when a rules package is active; execution is time-bounded."),
 ("EMBER · LightGBM","Experimental signal for compatible PE executables; the vulnerable dependency remains under audit."),
 ("MiniLM","Routes a question to a topic in the local assistant. It does not directly scan files."),
 ("SQLite · Fernet","Local history and contracts; quarantine data is encrypted before isolation. The database and metadata stay local."),
 ("CI · Ruff · mypy · pip-audit · CycloneDX","Automated checks and dependency evidence; a technical pass does not close the CVE or NO-GO gate.")],
 "example_title":"How to read a result","example":"If a readable PE file has no active rules package, its digest and some heuristic signals may be calculated while YARA and EMBER are unavailable. The state stays partial. A zero score in that situation does not mean «safe file».","links_title":"Continue exploring","links":[("product","Features and limits"),("security","Security and privacy"),("guide","Guides and verification")]
},
"es": {
 "eyebrow":"Funcionamiento · arquitectura","title":"Del archivo al resultado, paso a paso","lead":"El cliente de escritorio coordina el proceso localmente. Un control no disponible o interrumpido permanece incompleto; nunca se convierte en un resultado limpio.","flow_title":"Recorrido de un análisis","flow_intro":"Los motores opcionales dependen de los recursos y paquetes disponibles.",
 "steps":[
 ("01","Solicitud","El usuario selecciona un archivo o alcance. El gestor captura una política y comprueba que la solicitud coincide con los objetivos previstos.","Un evento de archivo se limita a su objetivo; no se convierte en un recorrido de carpetas."),
 ("02","Acceso y snapshot","Se comprueban las rutas superiores y el acceso; después se lee una vista acotada del contenido para los controles pertinentes.","Un archivo sustituido, inaccesible o demasiado grande genera error o estado incompleto, nunca una prueba de seguridad."),
 ("03","SHA-256 y heurísticas","La huella cubre los bytes leídos. Las señales locales examinan aspectos como el nombre, la cabecera MZ y la entropía.","La huella identifica el contenido comparado; no demuestra origen ni seguridad."),
 ("04","Reglas YARA","Si hay un paquete activo, YARA compara el contenido con sus patrones dentro de un límite de tiempo.","Sin paquete, ante un tiempo agotado o un error, el control no se declara ejecutado."),
 ("05","Modelo PE","EMBER/LightGBM se ejecuta en ejecutables PE compatibles cuando está disponible el paquete requerido.","La señal es experimental y se limita al alcance PE. MiniLM no está conectado al análisis de archivos."),
 ("06","Archivos comprimidos","Los formatos reconocidos pueden inspeccionarse recursivamente con límites de tiempo, tamaño, entradas y profundidad.","Al alcanzar un límite o encontrar un formato incompatible, el resultado es parcial."),
 ("07","Resultado y evidencias","Puntuaciones, motivos, estados de controles y eventos de motores se guardan localmente en SQLite.","La puntuación no es una probabilidad. No observar señales no garantiza seguridad."),
 ("08","Acción del usuario","El usuario puede revisar el historial, exportar un informe o solicitar la cuarentena.","La cuarentena es explícita y verificada; el motor no bloquea globalmente archivos antes de ejecutarlos.")],
 "status_title":"Interpretar los estados con cautela","statuses":[
 ("COMPLETE","El contrato terminó sin errores, exclusiones, controles incompletos ni límites conocidos de recorrido."),
 ("PARTIAL","Algún elemento quedó incompleto, excluido, inaccesible, interrumpido o afectado por un límite. No equivale a limpio."),
 ("FAILED","Un error fatal impidió completar el contrato de análisis."),
 ("CANCELLED","El análisis se detuvo antes de terminar."),
 ("UNKNOWN","Estado inicial o indeterminado; no es un veredicto positivo."),
 ("Puntuación","Una puntuación positiva describe una señal interna, no una probabilidad validada de amenaza.")],
 "stack_title":"Función de cada componente","stack":[
 ("Python · PySide6","Interfaz de escritorio, coordinación, workers y presentación de resultados."),
 ("YARA","Coincidencia con reglas locales cuando hay un paquete activo; la ejecución tiene límite de tiempo."),
 ("EMBER · LightGBM","Señal experimental para ejecutables PE compatibles; la dependencia vulnerable sigue auditándose."),
 ("MiniLM","Asigna una pregunta a un tema del asistente local. No analiza archivos directamente."),
 ("SQLite · Fernet","Historial y contratos locales; los datos de cuarentena se cifran antes del aislamiento. La base y sus metadatos permanecen locales."),
 ("CI · Ruff · mypy · pip-audit · CycloneDX","Controles automatizados y evidencias de dependencias; un resultado técnico positivo no cierra la CVE ni el NO-GO.")],
 "example_title":"Ejemplo de interpretación","example":"Si se puede leer un archivo PE pero no existe un paquete activo de reglas, pueden calcularse la huella y algunas señales heurísticas, mientras YARA y EMBER no están disponibles. El estado sigue siendo parcial. Una puntuación cero no significa «archivo seguro».","links_title":"Seguir explorando","links":[("product","Funciones y límites"),("security","Seguridad y privacidad"),("guide","Guías y verificaciones")]
},
"ar": {
 "eyebrow":"آلية العمل · المعمارية","title":"من الملف إلى النتيجة، خطوة بخطوة","lead":"ينسق تطبيق سطح المكتب المسار محليًا. يظل الفحص غير المتاح أو المنقطع غير مكتمل، ولا يتحول إلى نتيجة سليمة.","flow_title":"مسار الفحص","flow_intro":"تعتمد المحركات الاختيارية على الموارد والحزم المتاحة.",
 "steps":[
 ("01","الطلب","يختار المستخدم ملفًا أو نطاقًا. يلتقط المدير سياسة الفحص ويتحقق من مطابقة الطلب للأهداف المحددة.","تظل أحداث الملف محصورة في الهدف المطلوب ولا تتحول إلى اجتياز لمجلد."),
 ("02","الوصول واللقطة","يتحقق الكود من المسارات الأب وإمكانية الوصول، ثم يقرأ عرضًا محدودًا من المحتوى للفحوص المعنية.","يؤدي استبدال الملف أو تعذر الوصول أو تجاوز الحجم إلى خطأ أو حالة غير مكتملة، وليس إلى إثبات السلامة."),
 ("03","SHA-256 والاستدلالات","تغطي البصمة البايتات المقروءة. وتفحص الإشارات المحلية عناصر مثل الاسم وترويسة MZ والإنتروبيا.","تحدد البصمة المحتوى الذي تتم مقارنته، لكنها لا تثبت المصدر أو السلامة."),
 ("04","قواعد YARA","عند وجود حزمة فعالة، تقارن YARA المحتوى بأنماطها ضمن مهلة تنفيذ.","دون حزمة أو عند انتهاء المهلة أو الخطأ، لا يعلن الفحص على أنه نُفذ."),
 ("05","نموذج PE","يعمل EMBER/LightGBM على ملفات PE المتوافقة عند توفر الحزمة المطلوبة.","الإشارة تجريبية ومحدودة بنطاق PE. لا يرتبط MiniLM بفحص الملفات."),
 ("06","الأرشيفات","يمكن فحص الصيغ المعروفة تكراريًا ضمن حدود الوقت والحجم وعدد الملفات والعمق.","يؤدي بلوغ حد أو وجود صيغة غير مدعومة إلى نتيجة جزئية."),
 ("07","النتيجة والأدلة","تُحفظ الدرجات والأسباب وحالات الفحوص وأحداث المحركات محليًا في SQLite.","الدرجة ليست احتمالًا. وعدم رصد إشارة لا يضمن السلامة."),
 ("08","إجراء المستخدم","يمكن للمستخدم مراجعة السجل أو تصدير تقرير أو طلب العزل.","العزل إجراء صريح ومتحقق منه؛ ولا يحظر المحرك الملفات عالميًا قبل تشغيلها.")],
 "status_title":"قراءة الحالات دون مبالغة","statuses":[
 ("COMPLETE","انتهى عقد الفحص دون خطأ أو استثناء أو فحص غير مكتمل أو حد معروف لمسار الاجتياز."),
 ("PARTIAL","هناك عنصر غير مكتمل أو مستثنى أو متعذر الوصول أو منقطع أو متأثر بحد. لا تستنتج أنه سليم."),
 ("FAILED","منع خطأ جسيم اكتمال عقد الفحص."),
 ("CANCELLED","توقف الفحص قبل اكتماله."),
 ("UNKNOWN","حالة أولية أو غير محددة؛ وليست حكمًا إيجابيًا."),
 ("الدرجة","تصف الدرجة الإيجابية إشارة داخلية، ولا تمثل احتمالًا مثبتًا للتهديد.")],
 "stack_title":"موضع كل مكوّن","stack":[
 ("Python · PySide6","واجهة سطح المكتب والتنسيق والعاملون وعرض النتائج."),
 ("YARA","مطابقة القواعد المحلية عند تفعيل حزمة؛ مع مهلة للتنفيذ."),
 ("EMBER · LightGBM","إشارة تجريبية لملفات PE المتوافقة؛ وما زال تدقيق التبعية المعرضة للخطر قائمًا."),
 ("MiniLM","يوجه السؤال إلى موضوع في المساعد المحلي، ولا يفحص الملفات مباشرة."),
 ("SQLite · Fernet","السجل وعقود الفحص محليًا؛ وتُشفّر بيانات العزل قبل عزل الملف. تظل قاعدة البيانات وبياناتها الوصفية محلية."),
 ("CI · Ruff · mypy · pip-audit · CycloneDX","فحوص آلية وأدلة تبعيات؛ ولا تغلق النتيجة التقنية الإيجابية CVE أو حالة NO-GO.")],
 "example_title":"مثال على قراءة النتيجة","example":"إذا أمكن قراءة ملف PE ولم توجد حزمة قواعد فعالة، فقد تُحسب بصمته وبعض الإشارات بينما لا يتوفر YARA وEMBER. يجب أن تظل الحالة جزئية. ولا تعني الدرجة الصفرية «ملفًا آمنًا».","links_title":"تابع الاستكشاف","links":[("product","الميزات والقيود"),("security","الأمان والخصوصية"),("guide","الأدلة والتحقق")]
}}

# 25 questions requested for the public FAQ, translated by a human-readable
# source table in every locale. Answers distinguish implementation from claims.
FAQ = {
"fr":[
("Qu’est-ce que CyberShield ?","Un projet open source de client desktop pour l’analyse locale et l’examen de signaux. La candidate 4.0 est en cours de qualification, pas un antivirus certifié."),
("À qui s’adresse le projet ?","Aux personnes qui veulent examiner des fichiers et comprendre les signaux, ainsi qu’aux développeurs qui étudient le code. Il ne convient pas comme unique protection d’un poste."),
("Quelles plateformes sont supportées ?","Windows 10/11 et Ubuntu. La CI teste Python 3.12 et 3.13 sur les deux plateformes. Aucun paquet 4.0 n’est publié."),
("Comment fonctionne un scan ?","Le client vérifie la cible, lit les données accessibles, calcule SHA-256 et applique des heuristiques locales. YARA et EMBER dépendent des paquets actifs; les archives ont des limites."),
("Pourquoi calculer un SHA-256 ?","Pour comparer l’identité des octets lus à une empreinte connue. Cela ne prouve ni que le contenu est malveillant ou sûr, ni qui l’a produit."),
("Quelle différence entre YARA et une heuristique ?","YARA compare un contenu à des motifs de règles. Les heuristiques examinent ici le nom, l’en-tête MZ et l’entropie. Les deux peuvent manquer un fichier ou produire un indice à vérifier."),
("Quel est le rôle de l’IA ?","EMBER/LightGBM fournit un signal expérimental sur certains exécutables PE. MiniLM oriente les questions vers des thèmes; il ne classe pas directement les fichiers."),
("CyberShield fonctionne-t-il sans Internet ?","Les analyses locales peuvent fonctionner hors ligne une fois les ressources requises disponibles. Préparer les modèles absents peut nécessiter un téléchargement."),
("Où les fichiers sont-ils traités ?","Les analyses sont exécutées sur l’appareil; le moteur n’envoie pas le contenu à un service d’analyse externe. L’historique local peut conserver chemins et métadonnées."),
("Comment fonctionne la quarantaine ?","Après consentement, le client vérifie l’original, chiffre une copie locale, vérifie cette copie puis recontrôle le fichier avant de retirer l’original."),
("Comment restaurer un fichier ?","La restauration vérifie l’intégrité et refuse d’écraser un chemin déjà occupé. Gardez une sauvegarde indépendante et contrôlez les métadonnées non restaurées."),
("Que signifie CLEAN ?","CLEAN n’est pas un état contractuel. Une absence d’indice ou un score nul ne prouve pas qu’un fichier est sûr."),
("Que signifie DETECTED ?","Le moteur rapporte des scores et raisons, pas une preuve universelle. Une correspondance est un signal à examiner dans son contexte."),
("Que signifie SUSPICIOUS ?","Un indice mérite une revue. Une double extension ou une entropie élevée ne démontre pas à elle seule une activité malveillante."),
("Que signifie UNKNOWN ?","Dans le contrat de scan, c’est un état initial ou indéterminé, ni propre ni malveillant."),
("Que signifie PARTIAL ?","Un contrôle est incomplet, une limite est atteinte ou un élément est exclu. Ne présentez pas ce résultat comme un scan propre complet."),
("Pourquoi un fichier peut-il ne pas être analysé ?","Permissions, modification concurrente, taille, format, limites d’archive, paquet absent ou erreur peuvent empêcher un contrôle. Les raisons disponibles sont conservées."),
("CyberShield bloque-t-il les ransomwares ?","Aucune prévention exhaustive n’est démontrée. La surveillance est réactive et limitée, sans arrêt automatique de processus. Gardez vos protections système actives."),
("Remplace-t-il Microsoft Defender ou un antivirus ?","Non. Il ne promet ni couverture complète, ni protection permanente, ni blocage avant exécution. Ne désactivez pas la protection système."),
("CyberShield est-il certifié ?","Aucune certification n’est revendiquée. L’autorisation de publication reste NO-GO tant que CVE-2026-92786 liée à LightGBM est ouverte."),
("Est-il disponible sur macOS ?","Non. macOS n’est ni supporté, ni qualifié, ni distribué."),
("Est-il disponible sur Android ?","Non. Aucun client Android n’est supporté ou distribué; le prototype est archivé hors du dépôt."),
("Comment signaler un problème ?","Ouvrez une issue GitHub pour un problème non sensible. Pour une vulnérabilité, suivez SECURITY.md et son canal privé; ne joignez pas de fichier suspect."),
("Comment suivre le développement ?","Consultez le dépôt GitHub. Les artefacts anciens sont distingués des paquets 4.0, qui ne sont pas publiés. Aucun calendrier n’est annoncé."),
("Où trouver le code source ?","Dans le dépôt GitHub lié en haut et en bas de chaque page. Vérifiez branche et commit avant de considérer un changement comme une version publiée.")],
"en":[
("What is CyberShield?","An open-source desktop client project for local analysis and signal inspection. Candidate 4.0 is under qualification, not a certified antivirus."),
("Who is it for?","People who want to inspect files and understand signals, and developers studying the code. It is not suitable as a workstation’s only protection."),
("Which platforms are supported?","Windows 10/11 and Ubuntu. CI tests Python 3.12 and 3.13 on both. No 4.0 package is published."),
("How does a scan work?","The client checks the target, reads accessible data, calculates SHA-256 and applies local heuristics. YARA and EMBER depend on active packages; archive checks are bounded."),
("Why calculate SHA-256?","To compare the identity of bytes read with a known digest. It does not prove content is malicious or safe, or who produced it."),
("How do YARA and heuristics differ?","YARA matches content against rule patterns. These heuristics inspect the name, MZ header and entropy. Either may miss a file or produce a signal needing review."),
("What does AI do?","EMBER/LightGBM provides an experimental signal for some PE executables. MiniLM routes questions to topics; it does not directly classify files."),
("Does it work offline?","Local scans can run offline once required resources are available. Preparing missing models may require a download."),
("Where are files processed?","Scans run on the device; the engine does not send content to an external analysis service. Local history may retain paths and metadata."),
("How does quarantine work?","After consent, the client verifies the original, encrypts a local copy, verifies that copy and checks the file again before removing the original."),
("How do I restore a file?","Restore verifies integrity and refuses to overwrite an occupied destination. Keep an independent backup and check metadata that is not restored."),
("What does CLEAN mean?","CLEAN is not a scan-contract state. No signal or a zero score does not prove a file is safe."),
("What does DETECTED mean?","The engine reports scores and reasons, not universal proof. A match is a signal to review in context."),
("What does SUSPICIOUS mean?","A signal merits review. A double extension or high entropy alone does not demonstrate malicious activity."),
("What does UNKNOWN mean?","In the scan contract it is an initial or undetermined state, neither clean nor malicious."),
("What does PARTIAL mean?","A check is incomplete, a limit was reached or an item was excluded. Do not present it as a complete clean scan."),
("Why might a file not be scanned?","Permissions, concurrent changes, size, format, archive limits, missing packages or an error can prevent a check. Available reasons are retained."),
("Does CyberShield block ransomware?","No exhaustive prevention is demonstrated. Monitoring is reactive and limited and does not automatically stop processes. Keep system protections enabled."),
("Does it replace Microsoft Defender or antivirus software?","No. It promises neither complete coverage, continuous protection nor pre-execution blocking. Do not disable system protection."),
("Is CyberShield certified?","No certification is claimed. Publication authorization remains NO-GO while LightGBM-related CVE-2026-92786 is open."),
("Is it available on macOS?","No. macOS is unsupported, unqualified and not distributed."),
("Is it available on Android?","No Android client is supported or distributed; the prototype is archived outside the repository."),
("How do I report a problem?","Open a GitHub issue for non-sensitive problems. For a vulnerability follow SECURITY.md and its private channel; do not attach suspicious files."),
("How can I follow development?","Review the GitHub repository. Older artifacts are distinguished from unpublished 4.0 packages. No release schedule is announced."),
("Where is the source code?","In the GitHub repository linked at the top and bottom of every page. Check branch and commit before treating a change as a published version.")],
"es":[
("¿Qué es CyberShield?","Un proyecto de cliente de escritorio de código abierto para análisis local e inspección de señales. La candidata 4.0 está en cualificación, no es un antivirus certificado."),
("¿A quién va dirigido?","A quienes quieren examinar archivos y entender señales, y a desarrolladores que estudian el código. No debe ser la única protección del equipo."),
("¿Qué plataformas son compatibles?","Windows 10/11 y Ubuntu. CI prueba Python 3.12 y 3.13 en ambas. No se ha publicado ningún paquete 4.0."),
("¿Cómo funciona un análisis?","El cliente valida el objetivo, lee datos accesibles, calcula SHA-256 y aplica heurísticas locales. YARA y EMBER dependen de paquetes activos; los archivos comprimidos tienen límites."),
("¿Por qué calcular SHA-256?","Para comparar la identidad de los bytes leídos con una huella conocida. No demuestra que el contenido sea malicioso o seguro ni quién lo creó."),
("¿Qué diferencia hay entre YARA y una heurística?","YARA compara el contenido con patrones de reglas. Estas heurísticas examinan el nombre, la cabecera MZ y la entropía. Ambas pueden omitir archivos o generar señales que requieren revisión."),
("¿Qué función tiene la IA?","EMBER/LightGBM ofrece una señal experimental para algunos ejecutables PE. MiniLM dirige preguntas a temas; no clasifica archivos directamente."),
("¿Funciona sin Internet?","Los análisis locales pueden funcionar sin conexión cuando están disponibles los recursos necesarios. Preparar modelos ausentes puede requerir una descarga."),
("¿Dónde se procesan los archivos?","Los análisis se ejecutan en el dispositivo; el motor no envía contenido a un servicio externo. El historial local puede guardar rutas y metadatos."),
("¿Cómo funciona la cuarentena?","Con consentimiento, el cliente verifica el original, cifra una copia local, la verifica y vuelve a comprobar el archivo antes de retirar el original."),
("¿Cómo restauro un archivo?","La restauración verifica la integridad y no sobrescribe un destino ocupado. Conserva una copia independiente y revisa los metadatos no restaurados."),
("¿Qué significa CLEAN?","CLEAN no es un estado del contrato de análisis. No observar señales o tener puntuación cero no demuestra que un archivo sea seguro."),
("¿Qué significa DETECTED?","El motor informa de puntuaciones y motivos, no de una prueba universal. Una coincidencia es una señal que debe revisarse en contexto."),
("¿Qué significa SUSPICIOUS?","Una señal merece revisión. Una doble extensión o alta entropía no demuestra por sí sola actividad maliciosa."),
("¿Qué significa UNKNOWN?","En el contrato de análisis es un estado inicial o indeterminado, ni limpio ni malicioso."),
("¿Qué significa PARTIAL?","Un control está incompleto, se alcanzó un límite o se excluyó algo. No equivale a un análisis completo y limpio."),
("¿Por qué puede no analizarse un archivo?","Permisos, cambios simultáneos, tamaño, formato, límites de archivos comprimidos, paquetes ausentes o errores pueden impedirlo. Se conservan los motivos disponibles."),
("¿CyberShield bloquea ransomware?","No se demuestra prevención exhaustiva. La vigilancia es reactiva y limitada y no detiene procesos automáticamente. Mantén activas las protecciones del sistema."),
("¿Sustituye a Microsoft Defender u otro antivirus?","No. No promete cobertura completa, protección continua ni bloqueo previo a la ejecución. No desactives la protección del sistema."),
("¿Está certificado CyberShield?","No se afirma certificación. La autorización de publicación sigue en NO-GO mientras continúe abierta la CVE-2026-92786 relacionada con LightGBM."),
("¿Está disponible para macOS?","No. macOS no es compatible, no está cualificado ni se distribuye."),
("¿Está disponible para Android?","No se admite ni distribuye cliente Android; el prototipo está archivado fuera del repositorio."),
("¿Cómo informo de un problema?","Abre una incidencia de GitHub para problemas no sensibles. Para vulnerabilidades sigue SECURITY.md y su canal privado; no adjuntes archivos sospechosos."),
("¿Cómo sigo el desarrollo?","Consulta el repositorio de GitHub. Los artefactos antiguos se distinguen de los paquetes 4.0 no publicados. No hay calendario anunciado."),
("¿Dónde está el código fuente?","En el repositorio de GitHub enlazado arriba y abajo de cada página. Comprueba rama y commit antes de tratar un cambio como versión publicada.")],
"ar":[
("ما CyberShield؟","مشروع عميل مفتوح المصدر لسطح المكتب للفحص المحلي ومراجعة الإشارات. ما زال المرشح 4.0 قيد التأهيل، وليس مضاد فيروسات معتمدًا."),
("لمن صُمم؟","لمن يريد فحص الملفات وفهم الإشارات، وللمطورين الذين يدرسون الشيفرة. لا يصلح ليكون الحماية الوحيدة للجهاز."),
("ما المنصات المدعومة؟","Windows 10/11 وUbuntu. تختبر CI إصداري Python 3.12 و3.13 على كليهما. لم تُنشر حزمة 4.0."),
("كيف يعمل الفحص؟","يتحقق العميل من الهدف ويقرأ البيانات المتاحة ويحسب SHA-256 ويطبق استدلالات محلية. يعتمد YARA وEMBER على الحزم الفعالة؛ وللأرشيفات حدود."),
("لماذا نحسب SHA-256؟","لمقارنة البايتات المقروءة ببصمة معروفة. لا تثبت أن المحتوى ضار أو آمن ولا تحدد مصدره."),
("ما الفرق بين YARA والاستدلال؟","تقارن YARA المحتوى بأنماط القواعد. وتفحص الاستدلالات الاسم وترويسة MZ والإنتروبيا. قد يفوت كلاهما ملفًا أو ينتج إشارة تحتاج للمراجعة."),
("ما دور الذكاء الاصطناعي؟","يقدم EMBER/LightGBM إشارة تجريبية لبعض ملفات PE. يوجه MiniLM الأسئلة إلى موضوعات ولا يصنف الملفات مباشرة."),
("هل يعمل دون إنترنت؟","يمكن إجراء الفحوص المحلية بعد توفر الموارد المطلوبة. وقد يتطلب تجهيز النماذج الناقصة تنزيلًا."),
("أين تُعالج الملفات؟","يُنفذ الفحص على الجهاز؛ ولا يرسل المحرك المحتوى إلى خدمة خارجية. قد يحفظ السجل المحلي المسارات والبيانات الوصفية."),
("كيف يعمل العزل؟","بعد الموافقة، يتحقق العميل من الأصل ويشفّر نسخة محلية ويتحقق منها ثم يعيد فحص الملف قبل إزالة الأصل."),
("كيف أستعيد ملفًا؟","تتحقق الاستعادة من السلامة وترفض استبدال مسار مستخدم. احتفظ بنسخة مستقلة وتحقق من البيانات الوصفية غير المستعادة."),
("ماذا تعني CLEAN؟","ليست CLEAN حالة في عقد الفحص. لا يثبت غياب الإشارات أو الدرجة الصفرية سلامة الملف."),
("ماذا تعني DETECTED؟","يعرض المحرك درجات وأسبابًا لا إثباتًا عامًا. التطابق إشارة ينبغي مراجعتها ضمن سياقها."),
("ماذا تعني SUSPICIOUS؟","تعني إشارة تستحق المراجعة. لا يثبت الامتداد المزدوج أو ارتفاع الإنتروبيا وحده نشاطًا ضارًا."),
("ماذا تعني UNKNOWN؟","هي حالة أولية أو غير محددة في عقد الفحص؛ ولا تعني السلامة أو الضرر."),
("ماذا تعني PARTIAL؟","الفحص غير مكتمل أو تم بلوغ حد أو استثناء عنصر. لا تعرضها كفحص كامل وسليم."),
("لماذا قد لا يُفحص ملف؟","قد تمنع الأذونات أو التغيير المتزامن أو الحجم أو الصيغة أو حدود الأرشيف أو غياب الحزمة أو خطأ المحرك الفحص. تحفظ الأسباب المتاحة."),
("هل يمنع CyberShield برامج الفدية؟","لم تثبت وقاية شاملة. المراقبة تفاعلية ومحدودة ولا توقف العمليات تلقائيًا. أبق حماية النظام مفعّلة."),
("هل يحل محل Microsoft Defender أو مضاد فيروسات؟","لا. لا يَعِد بتغطية كاملة أو حماية مستمرة أو منع التشغيل. لا تعطل حماية النظام."),
("هل CyberShield معتمد؟","لا توجد شهادة مُدعاة. يظل إذن النشر NO-GO ما دامت CVE-2026-92786 المرتبطة بـLightGBM مفتوحة."),
("هل يتوفر على macOS؟","لا. macOS غير مدعوم وغير مؤهل ولا يوزع."),
("هل يتوفر على Android؟","لا يوجد عميل Android مدعوم أو موزع؛ النموذج الأولي محفوظ خارج المستودع."),
("كيف أبلغ عن مشكلة؟","افتح issue في GitHub للمشكلات غير الحساسة. اتبع SECURITY.md وقناته الخاصة للثغرات؛ ولا ترفق ملفات مشبوهة."),
("كيف أتابع التطوير؟","راجع مستودع GitHub. تميز الملفات القديمة عن حزم 4.0 غير المنشورة. لا يوجد موعد معلن."),
("أين أجد الشيفرة المصدرية؟","في مستودع GitHub المرتبط أعلى وأسفل كل صفحة. تحقق من الفرع والالتزام قبل اعتبار التغيير إصدارًا منشورًا.")]
}

HOME = {
"fr":{"pill":"Candidat · qualification en cours","title":"Comprendre les signaux. Garder la maîtrise.","lead":"CyberShield explore une approche locale de l’analyse de fichiers : règles, heuristiques, modèles limités et résultats traçables. Le site décrit le code présent, ses prérequis et ce qu’il ne garantit pas.","primary":"Découvrir les fonctions","secondary":"Voir le fonctionnement","repo":"Code source GitHub","features_title":"Des outils d’analyse, pas une promesse absolue","features_lead":"Chaque composant apporte un signal différent; les contrôles indisponibles et les limites restent visibles.","why_title":"La transparence fait partie du produit","why":[("Voir les raisons","Les résultats conservent les motifs et l’état des moteurs pour distinguer un indice, un contrôle interrompu et une erreur."),("Garder les données près de l’utilisateur","L’analyse desktop est locale. L’historique et certains chemins peuvent rester localement; préparer un modèle peut nécessiter un téléchargement."),("Séparer analyse et réponse","Un signal ne lance pas une suppression automatique. La quarantaine demande une action et vérifie l’intégrité."),("Afficher les limites","Un scan partiel, une règle indisponible ou un modèle manquant n’est pas présenté comme une validation de sécurité.")],"flow_title":"Le trajet d’un fichier","flow":["Sélection et contrôle d’accès","Empreinte SHA-256","Règles et heuristiques disponibles","Signal PE expérimental si disponible","Résultat, état et historique local"],"status_title":"État du projet","status":[("Windows 10/11","Supporté · CI Python 3.12 et 3.13"),("Ubuntu","Supporté · CI Python 3.12 et 3.13"),("Distribution 4.0","Aucun installateur ni paquet 4.0 publié"),("Autorisation de publication","NO-GO · CVE-2026-92786 LightGBM ouverte")],"next_title":"Explorer le projet"},
"en":{"pill":"Candidate · qualification in progress","title":"Understand the signals. Stay in control.","lead":"CyberShield explores a local approach to file analysis: rules, heuristics, scoped models and traceable results. This site describes the code that exists, its prerequisites and what it does not guarantee.","primary":"Explore features","secondary":"See how it works","repo":"GitHub source","features_title":"Analysis tools, not an absolute promise","features_lead":"Each component adds a different signal; unavailable checks and limits remain visible.","why_title":"Transparency is part of the product","why":[("See the reasons","Results keep reasons and engine states so a signal can be distinguished from an interrupted check or an error."),("Keep data close to the user","Desktop analysis is local. History and some paths may remain in local storage; preparing models may require a download."),("Separate analysis from response","A signal does not trigger automatic deletion. Quarantine requires an action and verifies integrity."),("Show the limits","A partial scan, unavailable rules or a missing model is not presented as a security validation.")],"flow_title":"A file’s path","flow":["Selection and access check","SHA-256 digest","Available rules and heuristics","Experimental PE signal when available","Local result, state and history"],"status_title":"Project status","status":[("Windows 10/11","Supported · CI Python 3.12 and 3.13"),("Ubuntu","Supported · CI Python 3.12 and 3.13"),("4.0 distribution","No 4.0 installer or package published"),("Publication authorization","NO-GO · CVE-2026-92786 LightGBM remains open")],"next_title":"Explore the project"},
"es":{"pill":"Candidata · cualificación en curso","title":"Entender las señales. Mantener el control.","lead":"CyberShield explora un enfoque local del análisis de archivos: reglas, heurísticas, modelos acotados y resultados trazables. Este sitio describe el código existente, sus requisitos y lo que no garantiza.","primary":"Explorar funciones","secondary":"Ver cómo funciona","repo":"Código en GitHub","features_title":"Herramientas de análisis, no una promesa absoluta","features_lead":"Cada componente aporta una señal distinta; los controles no disponibles y los límites siguen visibles.","why_title":"La transparencia forma parte del producto","why":[("Ver los motivos","Los resultados conservan los motivos y estados de los motores para distinguir una señal de un control interrumpido o un error."),("Mantener los datos cerca del usuario","El análisis de escritorio es local. El historial y algunas rutas pueden permanecer localmente; preparar modelos puede requerir una descarga."),("Separar análisis y respuesta","Una señal no provoca una eliminación automática. La cuarentena requiere una acción y verifica la integridad."),("Mostrar los límites","Un análisis parcial, reglas no disponibles o un modelo ausente no se presenta como validación de seguridad.")],"flow_title":"Recorrido de un archivo","flow":["Selección y comprobación de acceso","Huella SHA-256","Reglas y heurísticas disponibles","Señal PE experimental si está disponible","Resultado, estado e historial local"],"status_title":"Estado del proyecto","status":[("Windows 10/11","Compatible · CI Python 3.12 y 3.13"),("Ubuntu","Compatible · CI Python 3.12 y 3.13"),("Distribución 4.0","No se ha publicado instalador ni paquete 4.0"),("Autorización de publicación","NO-GO · CVE-2026-92786 de LightGBM abierta")],"next_title":"Explorar el proyecto"},
"ar":{"pill":"مرشح · التأهيل مستمر","title":"افهم الإشارات. واحتفظ بالتحكم.","lead":"يستكشف CyberShield نهجًا محليًا لفحص الملفات: قواعد واستدلالات ونماذج محدودة ونتائج قابلة للتتبع. يشرح الموقع الشيفرة الموجودة ومتطلباتها وما لا تضمنه.","primary":"استكشف الميزات","secondary":"تعرّف على آلية العمل","repo":"الشيفرة على GitHub","features_title":"أدوات للفحص، لا وعد مطلق","features_lead":"يضيف كل مكوّن إشارة مختلفة؛ وتظل الفحوص غير المتاحة والقيود ظاهرة.","why_title":"الشفافية جزء من المنتج","why":[("اعرف الأسباب","تحفظ النتائج الأسباب وحالات المحركات للتمييز بين الإشارة والفحص المنقطع والخطأ."),("إبقاء البيانات قرب المستخدم","تحليل سطح المكتب محلي. وقد يبقى السجل وبعض المسارات محليًا؛ وقد يتطلب تجهيز النماذج تنزيلًا."),("فصل التحليل عن الاستجابة","لا تؤدي الإشارة إلى حذف تلقائي. يتطلب العزل إجراءً من المستخدم ويتحقق من السلامة."),("إظهار القيود","لا يُعرض الفحص الجزئي أو القواعد غير المتاحة أو النموذج المفقود على أنه تحقق أمني.")],"flow_title":"مسار الملف","flow":["الاختيار والتحقق من الوصول","بصمة SHA-256","القواعد والاستدلالات المتاحة","إشارة PE تجريبية عند توفرها","النتيجة والحالة والسجل المحلي"],"status_title":"حالة المشروع","status":[("Windows 10/11","مدعوم · CI مع Python 3.12 و3.13"),("Ubuntu","مدعوم · CI مع Python 3.12 و3.13"),("توزيع 4.0","لم يُنشر مثبت أو حزمة 4.0"),("إذن النشر","NO-GO · ما زالت CVE-2026-92786 الخاصة بـLightGBM مفتوحة")],"next_title":"استكشف المشروع"}
}

# The examples and limits shown with each feature are derived from the current
# root desktop candidate; they are not claims about historical app generations.
PRODUCT_NOTES = {
"fr":[
("Exemple : comparer l’empreinte affichée à une référence obtenue d’une source de confiance.","Limite : une empreinte identique n’authentifie pas l’éditeur et ne prouve pas l’innocuité."),
("Exemple : une règle locale peut reconnaître un marqueur de démonstration; une heuristique peut relever une double extension.","Limite : aucun catalogue exhaustif de menaces n’est fourni; faux positifs et fichiers inconnus restent possibles."),
("Exemple : le modèle EMBER vise certains exécutables PE x86/x64 lorsque ses ressources sont prêtes.","Limite : ce signal est expérimental, spécifique au PE et lié à une dépendance dont une CVE reste ouverte."),
("Exemple : poser une question sur un résultat de scan pour obtenir une réponse issue de fiches locales.","Limite : MiniLM route vers 14 thèmes; il n’est ni un modèle génératif général ni un moteur d’analyse de fichier."),
("Exemple : demander l’isolation d’un fichier, puis restaurer après vérification si nécessaire.","Limite : action explicite, stockage local; la surveillance est réactive et s’arrête avec la session."),
("Exemple : préparer les modèles manquants avant un usage hors ligne.","Limite : le premier téléchargement peut contacter des dépôts; chemins et historiques peuvent rester dans SQLite.")],
"en":[
("Example: compare the displayed digest with a reference obtained from a trusted source.","Limit: a matching digest does not authenticate the publisher or prove a file is safe."),
("Example: a local rule can match a harmless demo marker; a heuristic can flag a double extension.","Limit: no exhaustive threat catalogue is supplied; false positives and unknown files remain possible."),
("Example: EMBER targets some x86/x64 PE executables when its resources are ready.","Limit: this signal is experimental, PE-specific and depends on a library with an open CVE."),
("Example: ask about a scan result and receive an answer based on local topic sheets.","Limit: MiniLM routes among 14 topics; it is not a general generative model or a file scanner."),
("Example: request file quarantine and restore it after review if needed.","Limit: explicit action and local storage; monitoring is reactive and ends with the session."),
("Example: prepare missing models before offline use.","Limit: first-time downloads may contact repositories; paths and history may remain in SQLite.")],
"es":[
("Ejemplo: comparar la huella mostrada con una referencia obtenida de una fuente de confianza.","Límite: una huella coincidente no autentica al editor ni demuestra que el archivo sea seguro."),
("Ejemplo: una regla local puede reconocer un marcador de demostración; una heurística puede señalar una doble extensión.","Límite: no se incluye un catálogo exhaustivo de amenazas; puede haber falsos positivos y archivos desconocidos."),
("Ejemplo: EMBER se dirige a algunos ejecutables PE x86/x64 cuando están disponibles sus recursos.","Límite: la señal es experimental, específica de PE y depende de una biblioteca con una CVE abierta."),
("Ejemplo: preguntar por un resultado y recibir una respuesta basada en fichas temáticas locales.","Límite: MiniLM enruta entre 14 temas; no es un modelo generativo general ni un analizador de archivos."),
("Ejemplo: solicitar la cuarentena de un archivo y restaurarlo tras revisarlo si hace falta.","Límite: acción explícita y almacenamiento local; la vigilancia es reactiva y termina con la sesión."),
("Ejemplo: preparar los modelos ausentes antes de trabajar sin conexión.","Límite: la primera descarga puede contactar repositorios; las rutas y el historial pueden permanecer en SQLite.")],
"ar":[
("مثال: قارن البصمة المعروضة بمرجع من مصدر موثوق.","الحد: لا تثبت البصمة المتطابقة هوية الناشر ولا سلامة الملف."),
("مثال: قد تتعرف قاعدة محلية على علامة تجريبية غير ضارة، وقد يرصد الاستدلال امتدادًا مزدوجًا.","الحد: لا يوجد فهرس شامل للتهديدات؛ وما زالت الإيجابيات الكاذبة والملفات المجهولة ممكنة."),
("مثال: يستهدف EMBER بعض ملفات PE التنفيذية x86/x64 عند توفر موارده.","الحد: الإشارة تجريبية ومحدودة بصيغة PE وتعتمد على مكتبة ذات CVE مفتوحة."),
("مثال: اسأل عن نتيجة فحص لتحصل على إجابة مبنية على بطاقات موضوعات محلية.","الحد: يوجه MiniLM الأسئلة إلى 14 موضوعًا؛ وليس نموذجًا توليديًا عامًا أو ماسح ملفات."),
("مثال: اطلب عزل ملف ثم استعده بعد المراجعة عند الحاجة.","الحد: إجراء صريح وتخزين محلي؛ والمراقبة تفاعلية وتنتهي مع الجلسة."),
("مثال: جهز النماذج الناقصة قبل الاستخدام دون اتصال.","الحد: قد تتصل التنزيلات الأولية بالمستودعات؛ وقد تبقى المسارات والسجلات في SQLite.")]
}

SECURITY_EXTRA = {
"fr":[
("Vérification des modèles","Les ressources de modèle sont contrôlées par empreinte avant leur chargement. Cela détecte une différence par rapport à la référence attendue, sans certifier la qualité ou l’innocuité du modèle."),
("Isolation de la formation","Les deux environnements de formation utilisent des conteneurs Linux bornés : utilisateur non privilégié, réseau désactivé, racine en lecture seule, capacités retirées, limites de ressources et sorties temporaires. Un conteneur partage le noyau de l’hôte et ne corrige pas LightGBM."),
("Dépendances et décision","CycloneDX et pip-audit conservent les preuves de dépendances. CVE-2026-92786 reste ouverte; le contrôle d’autorisation de publication demeure NO-GO. Les rapports d’audit détaillés restent privés.")]
,"en":[
("Model verification","Model resources are checked against expected digests before loading. This detects a mismatch with the expected reference; it does not certify model quality or safety."),
("Training isolation","Both training environments use bounded Linux containers: an unprivileged user, disabled network, read-only root, dropped capabilities, resource limits and temporary outputs. A container shares the host kernel and does not fix LightGBM."),
("Dependencies and decision","CycloneDX and pip-audit retain dependency evidence. CVE-2026-92786 remains open; publication authorization stays NO-GO. Detailed audit reports remain private.")]
,"es":[
("Verificación de modelos","Los recursos de modelos se comparan con huellas esperadas antes de cargarlos. Detecta diferencias frente a la referencia esperada, pero no certifica su calidad ni seguridad."),
("Aislamiento del entrenamiento","Ambos entornos de entrenamiento usan contenedores Linux acotados: usuario sin privilegios, red desactivada, raíz de solo lectura, capacidades retiradas, límites de recursos y salidas temporales. El contenedor comparte el núcleo del anfitrión y no corrige LightGBM."),
("Dependencias y decisión","CycloneDX y pip-audit conservan evidencias de dependencias. La CVE-2026-92786 sigue abierta y la autorización de publicación continúa en NO-GO. Los informes detallados de auditoría son privados.")]
,"ar":[
("التحقق من النماذج","تُقارن موارد النموذج ببصمات متوقعة قبل التحميل. يكشف ذلك الاختلاف عن المرجع المتوقع، لكنه لا يشهد بجودة النموذج أو سلامته."),
("عزل التدريب","تستخدم بيئتا التدريب حاويات Linux محدودة: مستخدم غير مميز، شبكة معطلة، نظام جذر للقراءة فقط، إزالة القدرات، حدود للموارد ومخرجات مؤقتة. تشارك الحاوية نواة المضيف ولا تصلح LightGBM."),
("التبعيات والقرار","تحفظ CycloneDX وpip-audit أدلة التبعيات. ما زالت CVE-2026-92786 مفتوحة، ويظل إذن النشر NO-GO. تقارير التدقيق التفصيلية خاصة.")]
}
