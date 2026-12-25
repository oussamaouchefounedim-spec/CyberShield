"""Build the static, translated GitHub Pages site from one source of truth."""
from __future__ import annotations

import base64
import hashlib
import html
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from manual_content import (
    MANUAL_CONTENT,
    MANUAL_LABELS,
    MANUAL_META,
    MANUAL_NAV,
    SCREENSHOT_COPY,
    SCREENSHOT_INVENTORY,
)
from premium_content import ARCH, ARCH_META, FAQ, HOME, PRODUCT_NOTES, SECURITY_EXTRA

from product_metadata import PRODUCT_METADATA, validate_product_metadata
from social_links import SOCIAL_LINKS, SOCIAL_SITE_COPY

ROOT = Path(__file__).resolve().parent
validate_product_metadata()
REPO = SOCIAL_LINKS["repository_url"]
REPO_OWNER = REPO.removeprefix("https://github.com/").split("/", 1)[0]
REPO_NAME = REPO.rstrip("/").rsplit("/", 1)[-1]
BASE = f"https://{REPO_OWNER}.github.io/{REPO_NAME}/"
PAGES = (
    "index", "product", "architecture", "windows", "linux", "macos", "android",
    "extension", "downloads", "gallery", "guide", "install", "update", "latest",
    "changelog", "troubleshooting", "faq", "about", "security",
)
LOCALES = ("fr", "en", "es", "ar")

NAV = {
"fr": ("Accueil", "Produit", "Plateformes", "Guide", "Téléchargements", "À propos", "Menu", "Langue", "Changer de thème"),
"en": ("Home", "Product", "Platforms", "Guides", "Downloads", "About", "Menu", "Language", "Change theme"),
"es": ("Inicio", "Producto", "Plataformas", "Guías", "Descargas", "Acerca de", "Menú", "Idioma", "Cambiar tema"),
"ar": ("الرئيسية", "المنتج", "المنصات", "الأدلة", "التنزيلات", "حول المشروع", "القائمة", "اللغة", "تغيير المظهر"),
}

# Every public statement is source content. Labels, download data and page text
# are translated here so the generated pages cannot drift independently.
DATA = {
"fr": {
  "index": ("", "", "Project status", "Paused", "", []),
"product": ("Produit et fonctionnalités — CyberShield", "Fonctionnement réel, architecture candidate et limites de CyberShield." , "Produit", "Une analyse locale avec des limites visibles", "La candidate est l’application Python/PySide6 de la racine. Elle rassemble l’interface, le moteur local, SQLite, l’assistant à base de fiches et des intégrations distinctes. Les anciens arbres ne sont pas automatiquement interchangeables.", [("SHA-256 et empreintes", "Le hash identifie exactement les octets lus. Il ne prouve pas qu’un fichier est malveillant ou sûr. Une liste locale doit provenir d’une source de confiance."), ("Règles YARA et heuristiques", "Les règles et heuristiques recherchent des motifs ou caractéristiques locales. Certaines signatures servent aux essais inoffensifs; aucune base exhaustive de renseignements sur les menaces n’est fournie."), ("EMBER et ONNX", "Le modèle EMBER est ciblé sur des caractéristiques d’exécutables PE compatibles. Les modèles ONNX optionnels ont leur propre périmètre. Aucun ne couvre toutes les plateformes et familles."), ("MiniLM", "MiniLM classe/oriente une question vers des thèmes; des fiches et données de scan fournissent la réponse. Il n’écrit pas une analyse libre comme un grand modèle génératif."), ("Quarantaine et surveillance", "La quarantaine est une action volontaire; la surveillance est une observation réactive limitée à la session et aux événements accessibles. Aucun blocage global avant exécution n’est démontré."), ("Confidentialité", "Les analyses desktop sont conçues pour rester locales. La préparation de ressources manquantes peut télécharger des modèles; le site et GitHub reçoivent les requêtes de page/téléchargement. Les chemins et événements peuvent rester dans la base locale.")]),
  "windows": ('CyberShield pour Windows 10/11 — compatibilité', 'Windows 10/11 est officiellement supporté par CyberShield 4.0.', 'Plateforme supportée', 'Windows 10/11 — supporté', 'Le périmètre officiel de CyberShield 4.0 inclut Windows 10/11. La CI teste Python 3.12 et 3.13. Aucun installateur 4.0 n’est publié.', [('Tests CI', 'Windows 10/11 est testé avec Python 3.12 et 3.13.'), ('Distribution', 'Aucun installateur CyberShield 4.0 n’est actuellement publié. Les artefacts antérieurs sont historiques.'), ('Limites', 'La compatibilité de la plateforme ne constitue pas une certification de protection ni une promesse de détection exhaustive.')]),
  "linux": ('CyberShield pour Ubuntu — compatibilité', 'Ubuntu est officiellement supporté par CyberShield 4.0.', 'Plateforme supportée', 'Ubuntu — supporté', 'Le périmètre officiel de CyberShield 4.0 inclut Ubuntu. La CI teste Python 3.12 et 3.13. Aucun paquet 4.0 n’est publié.', [('Tests CI', 'Ubuntu est testé avec Python 3.12 et 3.13.'), ('Distribution', 'Aucun paquet CyberShield 4.0 n’est actuellement publié. Les anciens paquets Debian sont historiques.'), ('Limites', 'La compatibilité de la plateforme ne constitue pas une certification de protection ni une promesse de détection exhaustive.')]),
  "macos": ('CyberShield pour macOS — non supporté', 'macOS n’est pas une plateforme supportée par CyberShield 4.0.', 'Plateforme non supportée', 'macOS — non supporté', 'CyberShield 4.0 ne prend pas en charge macOS. Aucune qualification Intel ou Apple Silicon ni distribution macOS n’est maintenue.', [('Compatibilité', 'macOS est hors du périmètre officiel.'), ('Tests', 'Aucun test macOS ne fait partie de la CI Windows et Ubuntu.'), ('Distribution', 'Aucun installateur macOS n’est fourni.')]),
  "android": ('CyberShield pour Android — non supporté', 'Android n’est pas une plateforme supportée par CyberShield 4.0.', 'Plateforme non supportée', 'Android — non supporté', 'CyberShield 4.0 ne fournit pas de client Android. Le prototype a été archivé et sa qualification ainsi que sa distribution sont abandonnées.', [('Application', 'Aucune application CyberShield Android n’est supportée ni distribuée.'), ('Prototype', 'Le prototype et ses outils de compilation ont été archivés hors du dépôt avant leur retrait.'), ('Analyse de fichiers APK', 'Le moteur desktop peut inspecter un fichier APK comme archive sous Windows ou Ubuntu; cela ne signifie pas qu’un client Android est supporté.')]),
  "extension": ("", "", "Extension", "Not qualified", "", []),
  "downloads": ("", "", "Downloads", "No stable version", "", []),
  "guide": ("", "", "Documentation", "No stable download", "", []),
  "faq": ('FAQ CyberShield — versions, plateformes, sécurité', 'Réponses factuelles sur disponibilité, analyse locale, modèles, quarantaine et limites.', 'FAQ', 'Questions fréquentes', 'CyberShield 4.0 est en développement. Les réponses ci-dessous distinguent code présent, packages publiés et capacités réellement vérifiées.', [('CyberShield 4.0 est-il disponible ?', 'Non. Le socle racine 0.5 est la base candidate selon le plan du dépôt. L’ancienne release publique est 0.4.0 expérimentale.'), ('CyberShield remplace-t-il un antivirus ?', 'Non. Il ne garantit pas la détection exhaustive, la protection permanente, le blocage avant exécution ou la prévention ransomware. Gardez les protections du système actives.'), ('Fonctionne-t-il hors ligne ?', 'Les analyses locales peuvent fonctionner hors ligne une fois les ressources nécessaires disponibles. La préparation initiale de modèles manquants peut demander une connexion. Le site et les téléchargements passent par GitHub.'), ('Utilise-t-il OpenAI ?', 'Aucune API OpenAI n’est identifiée dans la candidate racine. MiniLM oriente des questions vers des fiches locales; ce n’est pas un assistant génératif général.'), ('Android est-il supporté ?', 'Non. Android n’est pas supporté; le prototype est archivé et aucune application Android n’est distribuée.'), ('Puis-je signaler un faux positif ou une vulnérabilité ?', 'Utilisez les issues GitHub pour les problèmes non sensibles. Pour une vulnérabilité, suivez SECURITY.md et le canal privé GitHub; n’envoyez pas de fichier suspect ni de données personnelles.')]),
  "about": ("", "", "About", "Project paused", "", []),
"security": ("Sécurité et confidentialité CyberShield", "Traitement local, stockage, téléchargement, divulgation responsable et limites de sécurité." , "Sécurité", "Sécurité et confidentialité", "La sécurité du site et du logiciel repose sur des contrôles précis, pas sur une promesse absolue. Les pages indiquent le périmètre connu et les validations manquantes.", [("Données locales", "Le desktop conserve historique et certains chemins dans un stockage utilisateur local. Les rapports exportés et empreintes peuvent être sensibles. La politique de purge n’est pas générale."), ("Clés et quarantaine", "Les clés locales ne protègent pas contre un compte utilisateur compromis. La quarantaine doit être utilisée avec consentement et après vérification; certains attributs de fichiers peuvent ne pas être restaurés."), ("Site", "Pages statiques, sans scripts tiers ni analytics. CSP restrictive, SRI pour CSS/JS, liens externes explicitement visibles et pas de formulaire d’envoi de fichier."), ("Signalement", "Pour vulnérabilités, utilisez le signalement privé GitHub décrit dans SECURITY.md. N’incluez ni malware réel, ni secrets, ni données personnelles dans une issue publique.")]),
},
"en": {
  "index": ("", "", "Project status", "Paused", "", []),
"product": ("Product and features — CyberShield", "Real behavior, candidate architecture and limitations of CyberShield.", "Product", "Local analysis with visible limits", "The candidate is the root Python/PySide6 desktop app. It combines UI, local engine, SQLite, a sheet-based assistant and separate integrations. Historical trees are not interchangeable by default.", [("SHA-256 and hashes", "A hash identifies the exact bytes read. It does not prove a file is malicious or safe. A local list must come from a trusted source."), ("YARA and heuristics", "Rules and heuristics look for local patterns and characteristics. Some signatures are harmless test markers; no exhaustive threat-intelligence database is supplied."), ("EMBER and ONNX", "EMBER targets PE executable features. Optional ONNX models have their own scope. Neither covers all platforms or threat families."), ("MiniLM", "MiniLM routes a question to a topic; local sheets and scan data provide the response. It does not freely generate an analysis like a general large language model."), ("Quarantine and monitoring", "Quarantine is user-controlled; monitoring is reactive observation limited to the session and accessible events. No global pre-execution blocking is demonstrated."), ("Privacy", "Desktop analysis is designed to stay local. Preparing missing resources may download models; site and GitHub receive page/download requests. Paths and events may remain in the local database.")]),
  "windows": ('CyberShield for Windows 10/11 — compatibility', 'Windows 10/11 is officially supported by CyberShield 4.0.', 'Supported platform', 'Windows 10/11 — supported', 'CyberShield 4.0 officially supports Windows 10/11. CI tests Python 3.12 and 3.13. No 4.0 installer is published.', [('CI tests', 'Windows 10/11 is tested with Python 3.12 and 3.13.'), ('Distribution', 'No CyberShield 4.0 installer is currently published. Older artifacts are historical.'), ('Limits', 'Platform compatibility is not a security certification or a promise of complete detection.')]),
  "linux": ('CyberShield for Ubuntu — compatibility', 'Ubuntu is officially supported by CyberShield 4.0.', 'Supported platform', 'Ubuntu — supported', 'CyberShield 4.0 officially supports Ubuntu. CI tests Python 3.12 and 3.13. No 4.0 package is published.', [('CI tests', 'Ubuntu is tested with Python 3.12 and 3.13.'), ('Distribution', 'No CyberShield 4.0 package is currently published. Older Debian packages are historical.'), ('Limits', 'Platform compatibility is not a security certification or a promise of complete detection.')]),
  "macos": ('CyberShield for macOS — unsupported', 'macOS is not supported by CyberShield 4.0.', 'Unsupported platform', 'macOS — not supported', 'CyberShield 4.0 does not support macOS. Intel and Apple Silicon qualification and macOS distribution have ended.', [('Compatibility', 'macOS is outside the official scope.'), ('Tests', 'macOS tests are not part of the Windows and Ubuntu CI.'), ('Distribution', 'No macOS installer is provided.')]),
  "android": ('CyberShield for Android — unsupported', 'Android is not supported by CyberShield 4.0.', 'Unsupported platform', 'Android — not supported', 'CyberShield 4.0 has no Android client. The prototype is archived, and its qualification and distribution have ended.', [('Application', 'No CyberShield Android app is supported or distributed.'), ('Prototype', 'The prototype and its build tools were archived outside the repository before removal.'), ('APK file analysis', 'The desktop engine can inspect an APK archive on Windows or Ubuntu; that does not mean an Android client is supported.')]),
  "extension": ("", "", "Extension", "Not qualified", "", []),
  "downloads": ("", "", "Downloads", "No stable version", "", []),
  "guide": ("", "", "Documentation", "No stable download", "", []),
  "faq": ('CyberShield FAQ — versions, platforms, security', 'Factual answers about availability, local analysis, models, quarantine and limits.', 'FAQ', 'Frequently asked questions', 'CyberShield 4.0 is in development. These answers distinguish code, published packages and verified capabilities.', [('Is CyberShield 4.0 available?', 'No. The root 0.5 foundation is the candidate according to the repository plan. The older public release is experimental 0.4.0.'), ('Does CyberShield replace antivirus software?', 'No. It does not guarantee exhaustive detection, continuous protection, pre-execution blocking or ransomware prevention. Keep system protections enabled.'), ('Does it work offline?', 'Local checks can run offline once required resources are available. Preparing missing models may require a connection. Site and downloads use GitHub.'), ('Does it use OpenAI?', 'No OpenAI API is identified in the root candidate. MiniLM routes questions to local sheets; it is not a general generative assistant.'), ('Is Android supported?', 'No. Android is not supported; the prototype is archived and no Android app is distributed.'), ('How do I report a false positive or vulnerability?', "Use GitHub issues for non-sensitive problems. For vulnerabilities, follow SECURITY.md and GitHub's private reporting channel; do not send suspicious files or personal data.")]),
  "about": ("", "", "About", "Project paused", "", []),
"security": ("CyberShield security and privacy", "Local processing, storage, downloads, responsible disclosure and security limits.", "Security", "Security and privacy", "Site and software security rely on specific controls, not absolute promises. These pages state known scope and missing validation.", [("Local data", "Desktop stores history and some paths in user-local storage. Exports and hashes can be sensitive. A general retention/purge policy is not established."), ("Keys and quarantine", "Local keys do not protect against a compromised user account. Use quarantine only with consent and after checking the item; some file attributes may not be restored."), ("Website", "Static pages, no third-party scripts or analytics. Restrictive CSP, SRI for CSS/JS, visible external links and no file-upload form."), ("Reporting", "For vulnerabilities, use the private GitHub reporting channel described in SECURITY.md. Do not include real malware, secrets or personal data in public issues.")]),
},
"es": {
  "index": ("", "", "Project status", "Paused", "", []),
"product": ("Producto y funciones — CyberShield", "Comportamiento real, arquitectura candidata y límites de CyberShield.", "Producto", "Análisis local con límites visibles", "La candidata es la aplicación de escritorio Python/PySide6 de la raíz. Combina interfaz, motor local, SQLite, asistente basado en fichas e integraciones separadas. Los árboles históricos no son intercambiables por defecto.", [("SHA-256 y huellas", "El hash identifica los bytes leídos. No demuestra que un archivo sea malicioso o seguro. Una lista local debe proceder de una fuente de confianza."), ("YARA y heurísticas", "Las reglas y heurísticas buscan patrones y características locales. Algunas firmas son marcadores de prueba inocuos; no se incluye una base exhaustiva de amenazas."), ("EMBER y ONNX", "EMBER se centra en características de ejecutables PE. Los modelos ONNX opcionales tienen su propio alcance. Ninguno cubre todas las plataformas o amenazas."), ("MiniLM", "MiniLM dirige una pregunta a un tema; las fichas y los datos del análisis aportan la respuesta. No genera libremente análisis como un modelo generativo general."), ("Cuarentena y vigilancia", "La cuarentena depende del usuario; la vigilancia es observación reactiva limitada a la sesión y eventos accesibles. No se demuestra bloqueo global antes de ejecutar."), ("Privacidad", "El análisis de escritorio está diseñado para ser local. Preparar recursos ausentes puede descargar modelos; las peticiones de web/descargas llegan a GitHub. Rutas y eventos pueden quedar en la base local.")]),
  "windows": ('CyberShield para Windows 10/11 — compatibilidad', 'Windows 10/11 tiene soporte oficial en CyberShield 4.0.', 'Plataforma compatible', 'Windows 10/11 — compatible', 'CyberShield 4.0 ofrece soporte oficial para Windows 10/11. CI prueba Python 3.12 y 3.13. No hay instalador 4.0 publicado.', [('Pruebas CI', 'Windows 10/11 se prueba con Python 3.12 y 3.13.'), ('Distribución', 'No se ha publicado un instalador CyberShield 4.0. Los artefactos anteriores son históricos.'), ('Límites', 'La compatibilidad no es una certificación de seguridad ni garantiza detección completa.')]),
  "linux": ('CyberShield para Ubuntu — compatibilidad', 'Ubuntu tiene soporte oficial en CyberShield 4.0.', 'Plataforma compatible', 'Ubuntu — compatible', 'CyberShield 4.0 ofrece soporte oficial para Ubuntu. CI prueba Python 3.12 y 3.13. No hay paquete 4.0 publicado.', [('Pruebas CI', 'Ubuntu se prueba con Python 3.12 y 3.13.'), ('Distribución', 'No se ha publicado un paquete CyberShield 4.0. Los paquetes Debian antiguos son históricos.'), ('Límites', 'La compatibilidad no es una certificación de seguridad ni garantiza detección completa.')]),
  "macos": ('CyberShield para macOS — no compatible', 'macOS no tiene soporte en CyberShield 4.0.', 'Plataforma no compatible', 'macOS — no compatible', 'CyberShield 4.0 no es compatible con macOS. Se han abandonado la cualificación Intel y Apple Silicon y la distribución para macOS.', [('Compatibilidad', 'macOS queda fuera del alcance oficial.'), ('Pruebas', 'macOS no forma parte de CI para Windows y Ubuntu.'), ('Distribución', 'No se ofrece instalador de macOS.')]),
  "android": ('CyberShield para Android — no compatible', 'Android no tiene soporte en CyberShield 4.0.', 'Plataforma no compatible', 'Android — no compatible', 'CyberShield 4.0 no ofrece cliente Android. El prototipo está archivado y se han abandonado su cualificación y distribución.', [('Aplicación', 'No se ofrece soporte ni distribución de una aplicación Android.'), ('Prototipo', 'El prototipo y sus herramientas se archivaron fuera del repositorio antes de retirarlos.'), ('Análisis de APK', 'El motor de escritorio puede inspeccionar un APK en Windows o Ubuntu; eso no implica soporte para una aplicación Android.')]),
  "extension": ("", "", "Extension", "Not qualified", "", []),
  "downloads": ("", "", "Downloads", "No stable version", "", []),
  "guide": ("", "", "Documentation", "No stable download", "", []),
  "faq": ('FAQ CyberShield — versiones, plataformas y seguridad', 'Respuestas sobre disponibilidad, análisis local, modelos, cuarentena y límites.', 'FAQ', 'Preguntas frecuentes', 'CyberShield 4.0 está en desarrollo. Las respuestas distinguen código, paquetes publicados y capacidades verificadas.', [('¿Está disponible CyberShield 4.0?', 'No. El plan del repositorio elige la base raíz 0.5 como candidata. La release pública anterior es 0.4.0 experimental.'), ('¿Sustituye a un antivirus?', 'No. No garantiza detección exhaustiva, protección continua, bloqueo previo a la ejecución ni prevención de ransomware. Mantén activadas las protecciones del sistema.'), ('¿Funciona sin conexión?', 'Los controles locales pueden funcionar sin conexión cuando los recursos están disponibles. Preparar modelos ausentes puede requerir conexión. El sitio y las descargas usan GitHub.'), ('¿Usa OpenAI?', 'No se identifica una API OpenAI en la candidata raíz. MiniLM dirige preguntas a fichas locales; no es un asistente generativo general.'), ('¿Android tiene soporte?', 'No. Android no tiene soporte; el prototipo está archivado y no se distribuye ninguna aplicación Android.'), ('¿Cómo informar de falso positivo o vulnerabilidad?', 'Usa GitHub Issues para problemas no sensibles. Para vulnerabilidades, sigue SECURITY.md y el canal privado de GitHub; no envíes archivos sospechosos ni datos personales.')]),
  "about": ("", "", "About", "Project paused", "", []),
"security": ("Seguridad y privacidad CyberShield", "Tratamiento local, almacenamiento, descargas, divulgación responsable y límites.", "Seguridad", "Seguridad y privacidad", "La seguridad del sitio y del software depende de controles concretos, no de promesas absolutas. Se indican el alcance conocido y las validaciones pendientes.", [("Datos locales", "El escritorio conserva historial y algunas rutas en almacenamiento del usuario. Los informes exportados y hashes pueden ser sensibles. No hay una política general de purga establecida."), ("Claves y cuarentena", "Las claves locales no protegen ante una cuenta comprometida. Usa cuarentena con consentimiento y tras verificar el elemento; algunos atributos podrían no restaurarse."), ("Sitio", "Páginas estáticas, sin scripts de terceros ni analytics. CSP restrictiva, SRI para CSS/JS, enlaces externos visibles y sin formulario de subida."), ("Informes", "Para vulnerabilidades, usa el canal privado GitHub descrito en SECURITY.md. No incluyas malware real, secretos ni datos personales en incidencias públicas.")]),
},
"ar": {
  "index": ("", "", "Project status", "Paused", "", []),
"product": ("المنتج والوظائف — CyberShield", "السلوك الفعلي والمعمارية المرشحة والقيود.", "المنتج", "تحليل محلي بقيود واضحة", "المرشح هو تطبيق سطح المكتب Python/PySide6 في جذر المستودع. يجمع الواجهة والمحرك المحلي وSQLite ومساعد البطاقات وتكاملات منفصلة. لا تتبادل الأجيال القديمة العمل تلقائيًا.", [("SHA-256 والبصمات", "تحدد البصمة البايتات المقروءة؛ لا تثبت أن الملف ضار أو آمن. يجب أن تأتي القائمة المحلية من مصدر موثوق."), ("YARA والاستدلالات", "تبحث القواعد والاستدلالات عن أنماط وخصائص محلية. بعض البصمات علامات اختبار غير ضارة؛ لا توجد قاعدة شاملة لمعلومات التهديدات."), ("EMBER وONNX", "يستهدف EMBER خصائص ملفات PE التنفيذية المتوافقة. للنماذج الاختيارية نطاقات مختلفة؛ ولا يغطي أي منها كل المنصات والتهديدات."), ("MiniLM", "يصنف MiniLM السؤال ويوجهه إلى موضوع؛ وتستخدم بطاقات محلية وبيانات الفحص للإجابة. لا يولّد تحليلًا مفتوحًا كمساعد عام."), ("العزل والمراقبة", "العزل بإجراء من المستخدم، والمراقبة رصد تفاعلي محدود بالجلسة والأحداث المتاحة. لم يثبت وجود حظر شامل قبل التنفيذ."), ("الخصوصية", "صُمم تحليل سطح المكتب ليبقى محليًا. قد يتطلب تجهيز الموارد الناقصة تنزيل نماذج؛ ويتلقى الموقع وGitHub طلبات الصفحات والتنزيل. قد تحفظ المسارات والأحداث محليًا.")]),
  "windows": ('CyberShield لنظام Windows 10/11 — التوافق', 'يدعم CyberShield 4.0 نظام Windows 10/11 رسمياً.', 'منصة مدعومة', 'Windows 10/11 — مدعوم', 'يدعم CyberShield 4.0 نظام Windows 10/11 رسمياً. تختبر CI إصداري Python 3.12 و3.13. لم يُنشر مثبّت 4.0.', [('اختبارات CI', 'يُختبر Windows 10/11 مع Python 3.12 و3.13.'), ('التوزيع', 'لم يُنشر مثبّت CyberShield 4.0. الملفات الأقدم تاريخية.'), ('الحدود', 'دعم المنصة ليس شهادة أمان ولا ضماناً لكشف جميع التهديدات.')]),
  "linux": ('CyberShield لنظام Ubuntu — التوافق', 'يدعم CyberShield 4.0 نظام Ubuntu رسمياً.', 'منصة مدعومة', 'Ubuntu — مدعوم', 'يدعم CyberShield 4.0 نظام Ubuntu رسمياً. تختبر CI إصداري Python 3.12 و3.13. لم تُنشر حزمة 4.0.', [('اختبارات CI', 'يُختبر Ubuntu مع Python 3.12 و3.13.'), ('التوزيع', 'لم تُنشر حزمة CyberShield 4.0. حزم Debian الأقدم تاريخية.'), ('الحدود', 'دعم المنصة ليس شهادة أمان ولا ضماناً لكشف جميع التهديدات.')]),
  "macos": ('CyberShield لنظام macOS — غير مدعوم', 'لا يدعم CyberShield 4.0 نظام macOS.', 'منصة غير مدعومة', 'macOS — غير مدعوم', 'لا يدعم CyberShield 4.0 نظام macOS. انتهى تأهيل Intel وApple Silicon وتوزيع macOS.', [('التوافق', 'macOS خارج النطاق الرسمي.'), ('الاختبارات', 'اختبارات macOS ليست ضمن CI لنظامي Windows وUbuntu.'), ('التوزيع', 'لا يتوفر مثبّت macOS.')]),
  "android": ('CyberShield لنظام Android — غير مدعوم', 'لا يدعم CyberShield 4.0 نظام Android.', 'منصة غير مدعومة', 'Android — غير مدعوم', 'لا يوفر CyberShield 4.0 تطبيق Android. حُفظ النموذج الأولي وأوقف تأهيله وتوزيعه.', [('التطبيق', 'لا يُدعم ولا يُوزع تطبيق CyberShield لنظام Android.'), ('النموذج الأولي', 'حُفظ النموذج الأولي وأدوات البناء خارج المستودع قبل إزالتها.'), ('تحليل APK', 'يمكن لمحرك سطح المكتب فحص ملف APK على Windows أو Ubuntu؛ وهذا لا يعني دعم تطبيق Android.')]),
  "extension": ("", "", "Extension", "Not qualified", "", []),
  "downloads": ("", "", "Downloads", "No stable version", "", []),
  "guide": ("", "", "Documentation", "No stable download", "", []),
  "faq": ('الأسئلة الشائعة — الإصدارات والمنصات والأمان', 'إجابات حول التوفر والتحليل المحلي والنماذج والعزل والقيود.', 'الأسئلة الشائعة', 'أسئلة شائعة', 'CyberShield 4.0 قيد التطوير. تميز الإجابات بين الشيفرة والحزم المنشورة والقدرات المثبتة.', [('هل يتوفر CyberShield 4.0؟', 'لا. اختارت خطة المستودع قاعدة 0.5 مرشحًا. الإصدار العام الأقدم هو 0.4.0 التجريبي.'), ('هل يستبدل برنامج مكافحة الفيروسات؟', 'لا. لا يضمن الاكتشاف الشامل أو الحماية المستمرة أو الحظر قبل التنفيذ أو منع الفدية. أبق حماية النظام مفعّلة.'), ('هل يعمل دون اتصال؟', 'يمكن للفحوص المحلية العمل بعد توفر الموارد المطلوبة. قد يتطلب تجهيز النماذج الناقصة اتصالًا. يستخدم الموقع والتنزيل GitHub.'), ('هل يستخدم OpenAI؟', 'لم يُحدد API لـ OpenAI في المرشح الجذري. يوجه MiniLM الأسئلة إلى بطاقات محلية؛ وليس مساعدًا توليديًا عامًا.'), ('هل نظام Android مدعوم؟', 'لا. Android غير مدعوم؛ النموذج الأولي محفوظ ولا يوزع تطبيق Android.'), ('كيف أبلغ عن كشف خاطئ أو ثغرة؟', 'استخدم GitHub Issues للمشكلات غير الحساسة. اتبع SECURITY.md وقناة GitHub الخاصة للثغرات؛ ولا ترسل ملفات مشبوهة أو بيانات شخصية.')]),
  "about": ("", "", "About", "Project paused", "", []),
"security": ("الأمان والخصوصية في CyberShield", "المعالجة المحلية والتخزين والتنزيل والإبلاغ المسؤول والقيود الأمنية.", "الأمان", "الأمان والخصوصية", "يعتمد أمان الموقع والبرنامج على ضوابط محددة، لا وعود مطلقة. توضح الصفحات النطاق المعروف والتحقق الناقص.", [("البيانات المحلية", "يحفظ تطبيق سطح المكتب السجل وبعض المسارات في مساحة المستخدم. قد تكون التقارير والبصمات حساسة. لم تثبت سياسة عامة للاحتفاظ والحذف."), ("المفاتيح والعزل", "لا تحمي المفاتيح المحلية من اختراق حساب المستخدم. استخدم العزل بموافقة وبعد التحقق؛ وقد لا تستعاد بعض خصائص الملف."), ("الموقع", "صفحات ثابتة دون نصوص طرف ثالث أو تحليلات. CSP مقيدة وSRI لـ CSS/JS وروابط خارجية ظاهرة ولا يوجد نموذج رفع ملفات."), ("الإبلاغ", "للثغرات، استخدم قناة GitHub الخاصة المذكورة في SECURITY.md. لا تضع برمجيات ضارة حقيقية أو أسرارًا أو بيانات شخصية في المشكلات العامة.")]),
},
}

LABELS = {
"fr": {"status":"EN D\u00c9VELOPPEMENT", "platforms":"\u00c9tat des plateformes", "read":"Lire la page", "old":"Ancienne release exp\u00e9rimentale", "preview":"Préversion publique expérimentale", "unavailable":"Non disponible", "experimental":"Exp\u00e9rimental", "sha":"SHA-256", "size":"Taille", "date":"Publication", "tag":"Tag", "signature":"Signature du paquet", "signature_status":{"signed_verified":"Sign\u00e9e et v\u00e9rifi\u00e9e", "unsigned_documented":"Non sign\u00e9e - indiqu\u00e9 dans la documentation", "signature_not_verified":"Signature non v\u00e9rifi\u00e9e", "not_established":"Non \u00e9tablie"}, "check":"Empreinte publi\u00e9e par GitHub; non recalcul\u00e9e ici et distincte d\u2019une signature cryptographique de l\u2019\u00e9diteur", "source":"Commit source", "artifact":"Fichier", "format":"Format", "architecture":"Architecture", "security":"S\u00e9curit\u00e9", "faq":"FAQ", "license":"Licence GPL-3.0-only", "repo":"D\u00e9p\u00f4t GitHub", "issues":"Signaler un probl\u00e8me", "footer":"Code source et \u00e9tat du projet", "image":"Image", "actual":"Capture r\u00e9elle ancienne", "illustration":"Illustration promotionnelle", "page_note":"CyberShield 4.0 n\u2019a pas encore de version ni de paquet publi\u00e9s.", "menu":"Navigation"},
"en": {"status":"IN DEVELOPMENT", "platforms":"Platform status", "read":"Read the page", "old":"Older experimental release", "preview":"Experimental public prerelease", "unavailable":"Not available", "experimental":"Experimental", "sha":"SHA-256", "size":"Size", "date":"Published", "tag":"Tag", "signature":"Package signature", "signature_status":{"signed_verified":"Signed and verified", "unsigned_documented":"Unsigned - documented", "signature_not_verified":"Signature not verified", "not_established":"Not established"}, "check":"GitHub-published digest; not recalculated here and distinct from publisher signature", "source":"Source commit", "artifact":"File", "format":"Format", "architecture":"Architecture", "security":"Security", "faq":"FAQ", "license":"GPL-3.0-only license", "repo":"GitHub repository", "issues":"Report an issue", "footer":"Source code and project status", "image":"Image", "actual":"Older real screenshot", "illustration":"Promotional illustration", "page_note":"CyberShield 4.0 does not have a published version or package yet.", "menu":"Navigation"},
"es": {"status":"EN DESARROLLO", "platforms":"Estado de las plataformas", "read":"Ver la p\u00e1gina", "old":"Release experimental anterior", "preview":"Versión preliminar pública experimental", "unavailable":"No disponible", "experimental":"Experimental", "sha":"SHA-256", "size":"Tama\u00f1o", "date":"Publicaci\u00f3n", "tag":"Tag", "signature":"Firma del paquete", "signature_status":{"signed_verified":"Firmado y verificado", "unsigned_documented":"Sin firma - indicado en la documentaci\u00f3n", "signature_not_verified":"Firma no verificada", "not_established":"No establecida"}, "check":"Huella publicada por GitHub; no recalculada aqu\u00ed y distinta de la firma del editor", "source":"Commit de origen", "artifact":"Archivo", "format":"Formato", "architecture":"Arquitectura", "security":"Seguridad", "faq":"FAQ", "license":"Licencia GPL-3.0-only", "repo":"Repositorio GitHub", "issues":"Informar de un problema", "footer":"C\u00f3digo fuente y estado del proyecto", "image":"Imagen", "actual":"Captura real antigua", "illustration":"Ilustraci\u00f3n promocional", "page_note":"CyberShield 4.0 a\u00fan no tiene versi\u00f3n ni paquete publicados.", "menu":"Navegaci\u00f3n"},
"ar": {"status":"\u0642\u064a\u062f \u0627\u0644\u062a\u0637\u0648\u064a\u0631", "platforms":"\u062d\u0627\u0644\u0629 \u0627\u0644\u0645\u0646\u0635\u0627\u062a", "read":"\u0639\u0631\u0636 \u0627\u0644\u0635\u0641\u062d\u0629", "old":"\u0625\u0635\u062f\u0627\u0631 \u062a\u062c\u0631\u064a\u0628\u064a \u0623\u0642\u062f\u0645", "preview":"إصدار تجريبي عام أولي", "unavailable":"\u063a\u064a\u0631 \u0645\u062a\u0627\u062d", "experimental":"\u062a\u062c\u0631\u064a\u0628\u064a", "sha":"SHA-256", "size":"\u0627\u0644\u062d\u062c\u0645", "date":"\u062a\u0627\u0631\u064a\u062e \u0627\u0644\u0646\u0634\u0631", "tag":"\u0627\u0644\u0648\u0633\u0645", "signature":"\u062a\u0648\u0642\u064a\u0639 \u0627\u0644\u062d\u0632\u0645\u0629", "signature_status":{"signed_verified":"\u0645\u0648\u0642\u0651\u0639 \u0648\u062a\u0645 \u0627\u0644\u062a\u062d\u0642\u0642 \u0645\u0646\u0647", "unsigned_documented":"\u063a\u064a\u0631 \u0645\u0648\u0642\u0651\u0639 - \u0645\u0648\u0636\u062d \u0641\u064a \u0627\u0644\u0648\u062b\u0627\u0626\u0642", "signature_not_verified":"\u0644\u0645 \u064a\u062a\u0645 \u0627\u0644\u062a\u062d\u0642\u0642 \u0645\u0646 \u0627\u0644\u062a\u0648\u0642\u064a\u0639", "not_established":"\u063a\u064a\u0631 \u0645\u062b\u0628\u062a"}, "check":"\u0628\u0635\u0645\u0629 \u0645\u0646\u0634\u0648\u0631\u0629 \u0645\u0646 GitHub\u061b \u0644\u0645 \u064a\u064f\u0639\u062f \u062d\u0633\u0627\u0628\u0647\u0627 \u0647\u0646\u0627 \u0648\u0647\u064a \u0645\u062e\u062a\u0644\u0641\u0629 \u0639\u0646 \u062a\u0648\u0642\u064a\u0639 \u0627\u0644\u0646\u0627\u0634\u0631", "source":"\u0627\u0644\u062a\u0632\u0627\u0645 \u0627\u0644\u0645\u0635\u062f\u0631", "artifact":"\u0627\u0644\u0645\u0644\u0641", "format":"\u0627\u0644\u062a\u0646\u0633\u064a\u0642", "architecture":"\u0627\u0644\u0645\u0639\u0645\u0627\u0631\u064a\u0629", "security":"\u0627\u0644\u0623\u0645\u0627\u0646", "faq":"\u0627\u0644\u0623\u0633\u0626\u0644\u0629 \u0627\u0644\u0634\u0627\u0626\u0639\u0629", "license":"\u062a\u0631\u062e\u064a\u0635 GPL-3.0-only", "repo":"\u0645\u0633\u062a\u0648\u062f\u0639 GitHub", "issues":"\u0627\u0644\u0625\u0628\u0644\u0627\u063a \u0639\u0646 \u0645\u0634\u0643\u0644\u0629", "footer":"\u0627\u0644\u0634\u064a\u0641\u0631\u0629 \u0648\u062d\u0627\u0644\u0629 \u0627\u0644\u0645\u0634\u0631\u0648\u0639", "image":"\u0627\u0644\u0635\u0648\u0631\u0629", "actual":"\u0644\u0642\u0637\u0629 \u062d\u0642\u064a\u0642\u064a\u0629 \u0623\u0642\u062f\u0645", "illustration":"\u0631\u0633\u0645 \u062a\u0631\u0648\u064a\u062c\u064a", "page_note":"\u0644\u0645 \u064a\u064f\u0646\u0634\u0631 \u0625\u0635\u062f\u0627\u0631 \u0623\u0648 \u062d\u0632\u0645\u0629 \u0644\u0640 CyberShield 4.0 \u0628\u0639\u062f.", "menu":"\u0627\u0644\u062a\u0646\u0642\u0644"},
}

PLATFORM = {
"fr": [("Windows 10/11", "Supporté"), ("Ubuntu", "Supporté"), ("macOS", "Non supporté"), ("Android", "Non supporté")],
"en": [("Windows 10/11", "Supported"), ("Ubuntu", "Supported"), ("macOS", "Not supported"), ("Android", "Not supported")],
"es": [("Windows 10/11", "Compatible"), ("Ubuntu", "Compatible"), ("macOS", "No compatible"), ("Android", "No compatible")],
"ar": [("Windows 10/11", "مدعوم"), ("Ubuntu", "مدعوم"), ("macOS", "غير مدعوم"), ("Android", "غير مدعوم")],
}

DOWNLOADS: list[dict[str, object]] = []

PAUSE_BANNER = {
    "fr": "Projet open source individuel · développement temporairement en pause · aucune version stable au téléchargement.",
    "en": "Individual open-source project · development temporarily paused · no stable version available for download.",
    "es": "Proyecto individual de código abierto · desarrollo temporalmente en pausa · no hay una versión estable para descargar.",
    "ar": "مشروع فردي مفتوح المصدر · التطوير متوقف مؤقتًا · لا يتوفر إصدار مستقر للتنزيل.",
}

PAUSE_HOME = {
    "fr": {"pill": "Développement temporairement en pause", "title": "CyberShield est en pause.", "lead": "CyberShield est un projet open source individuel. Le code source reste accessible publiquement, mais aucune version stable n’est actuellement proposée au téléchargement.", "primary": "État du projet", "secondary": "Contrôles de sécurité", "status_title": "État actuel", "status": [("Développement", "Temporairement en pause"), ("Windows 10/11 et Ubuntu", "Plateformes ciblées; aucun paquet stable publié"), ("macOS et Android", "Non supportés"), ("Autorisation de publication", "NO-GO · risque LightGBM ouvert")]},
    "en": {"pill": "Development temporarily paused", "title": "CyberShield is paused.", "lead": "CyberShield is an individual open-source project. Its source code remains publicly available, but no stable version is currently offered for download.", "primary": "Project status", "secondary": "Security checks", "status_title": "Current status", "status": [("Development", "Temporarily paused"), ("Windows 10/11 and Ubuntu", "Target platforms; no stable package published"), ("macOS and Android", "Not supported"), ("Publication authorization", "NO-GO · open LightGBM risk")]},
    "es": {"pill": "Desarrollo temporalmente en pausa", "title": "CyberShield está en pausa.", "lead": "CyberShield es un proyecto individual de código abierto. El código fuente sigue disponible públicamente, pero no se ofrece ninguna versión estable para descargar.", "primary": "Estado del proyecto", "secondary": "Controles de seguridad", "status_title": "Estado actual", "status": [("Desarrollo", "Temporalmente en pausa"), ("Windows 10/11 y Ubuntu", "Plataformas objetivo; no hay paquete estable"), ("macOS y Android", "No compatibles"), ("Autorización de publicación", "NO-GO · riesgo LightGBM abierto")]},
    "ar": {"pill": "التطوير متوقف مؤقتًا", "title": "CyberShield في فترة توقف.", "lead": "CyberShield مشروع فردي مفتوح المصدر. تبقى الشيفرة المصدرية متاحة علنًا، لكن لا يتوفر حاليًا أي إصدار مستقر للتنزيل.", "primary": "حالة المشروع", "secondary": "فحوص الأمان", "status_title": "الحالة الحالية", "status": [("التطوير", "متوقف مؤقتًا"), ("Windows 10/11 وUbuntu", "منصتان مستهدفتان؛ لا توجد حزمة مستقرة"), ("macOS وAndroid", "غير مدعومين"), ("إذن النشر", "NO-GO · خطر LightGBM مفتوح")]},
}

PAUSE_DOCS = {
    "fr": {
        "latest": ("État de publication CyberShield", "Aucune version stable CyberShield n’est actuellement disponible au téléchargement.", "État du projet", "Aucune version stable disponible", "Le développement est temporairement en pause. Le code source reste public; aucune distribution n’est autorisée tant que les contrôles requis ne sont pas satisfaits.", [("Version stable", "Aucune version CyberShield 4.0 stable et autorisée n’est publiée. Les anciennes releases restent historiques et ne sont pas recommandées."), ("Plateformes", "Windows 10/11 et Ubuntu sont les plateformes ciblées. macOS et Android ne sont pas supportés. Aucun navigateur n’est qualifié pour une extension distribuée comme stable."), ("Sécurité", "La publication reste NO-GO tant que le risque LightGBM demeure ouvert. Consultez la page Sécurité pour l’identifiant et le statut du risque.")]),
        "install": ("Installation de CyberShield", "Aucun installateur stable CyberShield n’est actuellement disponible.", "Installation", "Aucun installateur disponible", "Le projet est en pause et aucune distribution stable n’est proposée. Le dépôt source est accessible pour consultation, mais il ne constitue pas un installateur qualifié.", [("Windows 10/11", "Aucun installateur CyberShield 4.0 stable n’est publié."), ("Ubuntu", "Aucun paquet CyberShield 4.0 stable n’est publié."), ("Prudence", "N’installez pas une ancienne release ou un build de développement en supposant qu’il s’agit d’une version prise en charge. Gardez les protections de votre système actives.")]),
        "update": ("Mises à jour CyberShield", "Aucune version stable ou mise à jour automatique n’est actuellement proposée.", "Mise à jour", "Aucune mise à jour stable disponible", "CyberShield est temporairement en pause. Il n’existe pas de canal de mise à jour stable; les anciennes releases ne sont pas recommandées.", [("État actuel", "Aucun installateur, paquet ou mise à jour automatique CyberShield 4.0 n’est publié."), ("Reprise", "Vérifiez les annonces et les informations de version dans le dépôt source avant d’utiliser une future distribution."), ("Sécurité", "L’autorisation reste NO-GO tant que le risque LightGBM est ouvert.")]),
    },
    "en": {
        "latest": ("CyberShield publication status", "No stable CyberShield version is currently available for download.", "Project status", "No stable version available", "Development is temporarily paused. Source code remains public; no distribution is authorized until the required checks are satisfied.", [("Stable version", "No authorized stable CyberShield 4.0 release is published. Previous releases are historical and are not recommended."), ("Platforms", "Windows 10/11 and Ubuntu are the target platforms. macOS and Android are unsupported. No browser is qualified for a stable extension distribution."), ("Security", "Publication remains NO-GO while the LightGBM risk is open. See the Security page for the risk identifier and status.")]),
        "install": ("Install CyberShield", "No stable CyberShield installer is currently available.", "Installation", "No installer available", "The project is paused and no stable distribution is offered. The source repository is available for inspection, but it is not a qualified installer.", [("Windows 10/11", "No stable CyberShield 4.0 installer is published."), ("Ubuntu", "No stable CyberShield 4.0 package is published."), ("Caution", "Do not install an older release or development build as if it were a supported version. Keep your system protections enabled.")]),
        "update": ("CyberShield updates", "No stable release or automatic update is currently offered.", "Updates", "No stable update available", "CyberShield is temporarily paused. There is no stable update channel; older releases are not recommended.", [("Current status", "No CyberShield 4.0 installer, package or automatic updater is published."), ("Resuming work", "Check release and status information in the source repository before using any future distribution."), ("Security", "Authorization remains NO-GO while the LightGBM risk is open.")]),
    },
    "es": {
        "latest": ("Estado de publicación de CyberShield", "No hay una versión estable de CyberShield disponible para descargar.", "Estado del proyecto", "No hay una versión estable", "El desarrollo está temporalmente en pausa. El código fuente sigue siendo público; no se autoriza ninguna distribución hasta completar los controles requeridos.", [("Versión estable", "No se ha publicado una versión estable y autorizada de CyberShield 4.0. Las releases anteriores son históricas y no se recomiendan."), ("Plataformas", "Windows 10/11 y Ubuntu son las plataformas objetivo. macOS y Android no son compatibles. Ningún navegador está cualificado para distribuir la extensión como estable."), ("Seguridad", "La publicación sigue en NO-GO mientras permanezca abierto el riesgo de LightGBM. Consulte Seguridad para ver el identificador y el estado.")]),
        "install": ("Instalar CyberShield", "No hay un instalador estable de CyberShield disponible.", "Instalación", "No hay instalador disponible", "El proyecto está en pausa y no se ofrece ninguna distribución estable. El repositorio fuente está disponible para consulta, pero no es un instalador cualificado.", [("Windows 10/11", "No se ha publicado ningún instalador estable de CyberShield 4.0."), ("Ubuntu", "No se ha publicado ningún paquete estable de CyberShield 4.0."), ("Precaución", "No instale una release antigua o una compilación de desarrollo como si fuera una versión compatible. Mantenga activas las protecciones del sistema.")]),
        "update": ("Actualizaciones de CyberShield", "No se ofrece actualmente una versión estable ni actualización automática.", "Actualización", "No hay actualización estable", "CyberShield está temporalmente en pausa. No existe un canal estable de actualizaciones; las versiones antiguas no se recomiendan.", [("Estado actual", "No se ha publicado instalador, paquete ni actualizador automático de CyberShield 4.0."), ("Reanudación", "Compruebe los anuncios y el estado en el repositorio fuente antes de usar una distribución futura."), ("Seguridad", "La autorización sigue en NO-GO mientras el riesgo de LightGBM permanezca abierto.")]),
    },
    "ar": {
        "latest": ("حالة نشر CyberShield", "لا يتوفر حاليًا إصدار مستقر من CyberShield للتنزيل.", "حالة المشروع", "لا يتوفر إصدار مستقر", "التطوير متوقف مؤقتًا. تظل الشيفرة المصدرية علنية؛ ولا يُسمح بالتوزيع حتى استيفاء الفحوص المطلوبة.", [("الإصدار المستقر", "لم يُنشر إصدار CyberShield 4.0 مستقر ومصرح به. الإصدارات السابقة تاريخية وغير موصى بها."), ("المنصات", "Windows 10/11 وUbuntu هما المنصتان المستهدفتان. macOS وAndroid غير مدعومين. لم يُؤهّل أي متصفح لتوزيع الإضافة كإصدار مستقر."), ("الأمان", "يظل النشر NO-GO ما دام خطر LightGBM مفتوحًا. راجع صفحة الأمان لمعرّف الخطر وحالته.")]),
        "install": ("تثبيت CyberShield", "لا يتوفر حاليًا مثبت مستقر لـCyberShield.", "التثبيت", "لا يتوفر مثبت", "المشروع متوقف مؤقتًا ولا يُعرض أي توزيع مستقر. مستودع المصدر متاح للاطلاع، لكنه ليس مثبتًا مؤهلًا.", [("Windows 10/11", "لم يُنشر مثبت مستقر لـCyberShield 4.0."), ("Ubuntu", "لم تُنشر حزمة مستقرة لـCyberShield 4.0."), ("تنبيه", "لا تثبّت إصدارًا قديمًا أو بناء تطوير على أنه إصدار مدعوم. أبقِ حماية النظام مفعّلة.")]),
        "update": ("تحديثات CyberShield", "لا يتوفر حاليًا إصدار مستقر أو تحديث تلقائي.", "التحديث", "لا يتوفر تحديث مستقر", "تطوير CyberShield متوقف مؤقتًا. لا توجد قناة تحديث مستقرة؛ والإصدارات القديمة غير موصى بها.", [("الحالة الحالية", "لم يُنشر مثبت أو حزمة أو محدث تلقائي لـCyberShield 4.0."), ("استئناف العمل", "تحقق من الإعلانات ومعلومات الحالة في مستودع المصدر قبل استخدام أي توزيع مستقبلي."), ("الأمان", "يظل الإذن NO-GO ما دام خطر LightGBM مفتوحًا.")]),
    },
}

PAUSE_DOWNLOADS = {
    "fr": "Aucune version stable de CyberShield n’est actuellement disponible au téléchargement. Le projet est en pause; les distributions précédentes sont historiques et ne sont pas recommandées.",
    "en": "No stable CyberShield version is currently available for download. The project is paused; previous distributions are historical and are not recommended.",
    "es": "No hay una versión estable de CyberShield disponible para descargar. El proyecto está en pausa; las distribuciones anteriores son históricas y no se recomiendan.",
    "ar": "لا يتوفر حاليًا إصدار مستقر من CyberShield للتنزيل. المشروع متوقف مؤقتًا؛ والتوزيعات السابقة تاريخية وغير موصى بها.",
}

PAUSE_FAQ_ANSWERS = {
    "fr": "Projet open source individuel; le développement est temporairement en pause. Aucune version stable n’est disponible au téléchargement et aucune certification antivirus n’est revendiquée.",
    "en": "Individual open-source project; development is temporarily paused. No stable version is available for download and no antivirus certification is claimed.",
    "es": "Proyecto individual de código abierto; el desarrollo está temporalmente en pausa. No hay una versión estable disponible para descargar y no se afirma certificación antivirus.",
    "ar": "مشروع فردي مفتوح المصدر؛ التطوير متوقف مؤقتًا. لا يتوفر إصدار مستقر للتنزيل ولا ندّعي شهادة مضاد فيروسات.",
}
for _lang in LOCALES:
    FAQ[_lang][0] = (FAQ[_lang][0][0], PAUSE_FAQ_ANSWERS[_lang])

PAUSE_DATA = {
    "fr": {
        "index": ("CyberShield — projet en pause", "CyberShield est temporairement en pause. Aucune version stable n’est disponible au téléchargement."),
        "downloads": ("Téléchargements CyberShield", "Aucune distribution stable de CyberShield n’est actuellement disponible.", "Téléchargements", "Aucune version stable disponible", PAUSE_DOWNLOADS["fr"], [("Windows 10/11 et Ubuntu", "Plateformes ciblées; aucun paquet stable n’est publié."), ("macOS et Android", "Non supportés."), ("Code source", "Le dépôt GitHub reste accessible pour consulter le projet; le code source n’est pas un installateur final.")]),
        "extension": ("Extension CyberShield — qualification", "Aucun navigateur n’est qualifié pour une distribution stable de l’extension.", "Composant · Extension", "Aucune extension stable qualifiée", "Les anciennes extensions restent historiques sur GitHub et ne sont pas recommandées. Aucun navigateur n’est actuellement qualifié pour une distribution stable.", [("Portée connue", "Le code d’extension Chromium existe dans le dépôt, mais son fonctionnement ne vaut pas qualification de distribution."), ("Navigateurs", "N’annoncez pas Chrome, Edge ou un autre navigateur comme supporté pour une release stable sans qualification dédiée."), ("Distribution", "Aucune extension n’est proposée ici au téléchargement.")]),
        "guide": ("Guide CyberShield", "État de pause et limites avant toute installation ou utilisation.", "Documentation", "Aucun téléchargement stable", "Le projet est en pause. Les anciennes archives et les builds de développement ne sont pas des distributions prises en charge.", [("Avant toute utilisation", "Aucune version stable n’est disponible au téléchargement. Ne traitez pas une ancienne release ou une copie de développement comme un produit qualifié."), ("Plateformes", "Windows 10/11 et Ubuntu sont ciblés; macOS et Android ne sont pas supportés. Aucun navigateur n’est qualifié pour une extension distribuée comme stable."), ("Protection", "CyberShield ne revendique aucune certification antivirus et ne remplace pas les protections du système.")]),
        "about": ("À propos de CyberShield", "Projet open source individuel temporairement en pause.", "À propos", "Un projet open source en pause", "CyberShield est un projet open source individuel dont le développement est temporairement en pause. Le code source reste accessible publiquement; aucune version stable n’est proposée au téléchargement.", [("Périmètre", "Windows 10/11 et Ubuntu sont les plateformes ciblées. macOS et Android ne sont pas supportés."), ("Distribution", "Aucune version CyberShield 4.0 stable n’est autorisée. Les versions antérieures sont historiques et ne sont pas recommandées."), ("Limites", "Aucune certification antivirus ou EDR n’est revendiquée. CyberShield n’est pas présenté comme remplacement garanti d’une protection commerciale ou du système.")]),
    },
    "en": {
        "index": ("CyberShield — project paused", "CyberShield is temporarily paused. No stable version is available for download."),
        "downloads": ("CyberShield downloads", "No stable CyberShield distribution is currently available.", "Downloads", "No stable version available", PAUSE_DOWNLOADS["en"], [("Windows 10/11 and Ubuntu", "Target platforms; no stable package is published."), ("macOS and Android", "Unsupported."), ("Source code", "The GitHub repository remains available for project inspection; source code is not a final installer.")]),
        "extension": ("CyberShield extension — qualification", "No browser is qualified for a stable extension distribution.", "Component · Extension", "No qualified stable extension", "Older extensions remain historical on GitHub and are not recommended. No browser is currently qualified for a stable distribution.", [("Known scope", "Chromium extension code exists in the repository, but that does not qualify it for distribution."), ("Browsers", "Do not claim Chrome, Edge or another browser as supported for a stable release without dedicated qualification."), ("Distribution", "No extension is offered for download here.")]),
        "guide": ("CyberShield guide", "Pause status and limits before installation or use.", "Documentation", "No stable download", "The project is paused. Older archives and development builds are not supported distributions.", [("Before use", "No stable version is available for download. Do not treat an older release or development checkout as a qualified product."), ("Platforms", "Windows 10/11 and Ubuntu are targeted; macOS and Android are unsupported. No browser is qualified for a stable extension distribution."), ("Protection", "CyberShield claims no antivirus certification and does not replace system protections.")]),
        "about": ("About CyberShield", "Individual open-source project temporarily paused.", "About", "An open-source project on pause", "CyberShield is an individual open-source project whose development is temporarily paused. Source code remains publicly available; no stable version is offered for download.", [("Scope", "Windows 10/11 and Ubuntu are the target platforms. macOS and Android are unsupported."), ("Distribution", "No stable CyberShield 4.0 version is authorized. Previous versions are historical and are not recommended."), ("Limits", "No antivirus or EDR certification is claimed. CyberShield is not presented as a guaranteed replacement for commercial or system protection.")]),
    },
    "es": {
        "index": ("CyberShield — proyecto en pausa", "CyberShield está temporalmente en pausa. No hay una versión estable disponible para descargar."),
        "downloads": ("Descargas de CyberShield", "No hay ninguna distribución estable de CyberShield disponible.", "Descargas", "No hay una versión estable", PAUSE_DOWNLOADS["es"], [("Windows 10/11 y Ubuntu", "Plataformas objetivo; no hay ningún paquete estable publicado."), ("macOS y Android", "No compatibles."), ("Código fuente", "El repositorio de GitHub sigue disponible para consultar el proyecto; el código fuente no es un instalador final.")]),
        "extension": ("Extensión CyberShield — cualificación", "Ningún navegador está cualificado para una distribución estable de la extensión.", "Componente · Extensión", "No hay extensión estable cualificada", "Las extensiones anteriores son históricas en GitHub y no se recomiendan. Ningún navegador está actualmente cualificado para una distribución estable.", [("Alcance conocido", "El código de la extensión Chromium existe en el repositorio, pero eso no cualifica su distribución."), ("Navegadores", "No anuncie Chrome, Edge u otro navegador como compatible con una release estable sin una cualificación específica."), ("Distribución", "Aquí no se ofrece ninguna extensión para descargar.")]),
        "guide": ("Guía de CyberShield", "Estado de pausa y límites antes de instalar o utilizar el proyecto.", "Documentación", "No hay descarga estable", "El proyecto está en pausa. Los archivos antiguos y las compilaciones de desarrollo no son distribuciones compatibles.", [("Antes de usar", "No hay una versión estable disponible para descargar. No trate una release antigua o una copia de desarrollo como un producto cualificado."), ("Plataformas", "Windows 10/11 y Ubuntu son objetivo; macOS y Android no son compatibles. Ningún navegador está cualificado para distribuir la extensión como estable."), ("Protección", "CyberShield no afirma certificación antivirus ni sustituye las protecciones del sistema.")]),
        "about": ("Acerca de CyberShield", "Proyecto individual de código abierto temporalmente en pausa.", "Acerca de", "Un proyecto de código abierto en pausa", "CyberShield es un proyecto individual de código abierto cuyo desarrollo está temporalmente en pausa. El código fuente sigue disponible públicamente; no se ofrece ninguna versión estable para descargar.", [("Alcance", "Windows 10/11 y Ubuntu son las plataformas objetivo. macOS y Android no son compatibles."), ("Distribución", "No está autorizada ninguna versión estable de CyberShield 4.0. Las versiones anteriores son históricas y no se recomiendan."), ("Límites", "No se afirma certificación antivirus ni EDR. CyberShield no se presenta como sustituto garantizado de la protección comercial o del sistema.")]),
    },
    "ar": {
        "index": ("CyberShield — المشروع متوقف مؤقتًا", "تطوير CyberShield متوقف مؤقتًا. لا يتوفر إصدار مستقر للتنزيل."),
        "downloads": ("تنزيلات CyberShield", "لا يتوفر حاليًا أي توزيع مستقر من CyberShield.", "التنزيلات", "لا يتوفر إصدار مستقر", PAUSE_DOWNLOADS["ar"], [("Windows 10/11 وUbuntu", "منصتان مستهدفتان؛ لم تُنشر حزمة مستقرة."), ("macOS وAndroid", "غير مدعومين."), ("الشيفرة المصدرية", "يبقى مستودع GitHub متاحًا للاطلاع على المشروع؛ والشيفرة المصدرية ليست مثبتًا نهائيًا.")]),
        "extension": ("إضافة CyberShield — التأهيل", "لم يُؤهّل أي متصفح لتوزيع مستقر للإضافة.", "المكوّن · الإضافة", "لا توجد إضافة مستقرة مؤهلة", "تبقى الإضافات الأقدم تاريخية على GitHub وغير موصى بها. لم يُؤهّل أي متصفح حاليًا لتوزيع مستقر.", [("النطاق المعروف", "يوجد كود إضافة Chromium في المستودع، لكن وجوده لا يؤهل توزيعه."), ("المتصفحات", "لا تعلن دعم Chrome أو Edge أو أي متصفح آخر لإصدار مستقر دون تأهيل مخصص."), ("التوزيع", "لا تُعرض أي إضافة للتنزيل هنا.")]),
        "guide": ("دليل CyberShield", "حالة التوقف والقيود قبل أي تثبيت أو استخدام.", "التوثيق", "لا يتوفر تنزيل مستقر", "المشروع متوقف مؤقتًا. الأرشيفات القديمة وبناءات التطوير ليست توزيعات مدعومة.", [("قبل الاستخدام", "لا يتوفر إصدار مستقر للتنزيل. لا تعتبر إصدارًا قديمًا أو نسخة تطوير منتجًا مؤهلًا."), ("المنصات", "Windows 10/11 وUbuntu مستهدفتان؛ وmacOS وAndroid غير مدعومين. لم يُؤهّل أي متصفح لتوزيع الإضافة كإصدار مستقر."), ("الحماية", "لا يدّعي CyberShield شهادة مضاد فيروسات ولا يحل محل حماية النظام.")]),
        "about": ("حول CyberShield", "مشروع فردي مفتوح المصدر متوقف مؤقتًا.", "حول المشروع", "مشروع مفتوح المصدر في فترة توقف", "CyberShield مشروع فردي مفتوح المصدر وتطويره متوقف مؤقتًا. تبقى الشيفرة المصدرية متاحة علنًا؛ ولا يتوفر أي إصدار مستقر للتنزيل.", [("النطاق", "Windows 10/11 وUbuntu هما المنصتان المستهدفتان. macOS وAndroid غير مدعومين."), ("التوزيع", "لا يوجد إصدار CyberShield 4.0 مستقر ومصرح به. الإصدارات السابقة تاريخية وغير موصى بها."), ("القيود", "لا ندّعي شهادة مضاد فيروسات أو EDR. ولا نقدم CyberShield كبديل مضمون للحماية التجارية أو حماية النظام.")]),
    },
}

for _lang, _pages in PAUSE_DATA.items():
    for _page, _content in _pages.items():
        if _page == "index":
            DATA[_lang][_page] = (*_content, *DATA[_lang][_page][2:])
        else:
            DATA[_lang][_page] = _content
    PAUSE_DOCS[_lang]["guide"] = _pages["guide"]

for _lang in LOCALES:
    _title, _desc, _kicker, _heading, _lead, _blocks = DATA[_lang]["security"]
    _cve_text = {
        "fr": "CVE-2026-92786 — LightGBM : vulnérabilité ouverte. Les audits et les SBOM conservent ce risque; l’autorisation de publication reste NO-GO.",
        "en": "CVE-2026-92786 — LightGBM: vulnerability remains open. Audits and SBOMs retain this risk; publication authorization remains NO-GO.",
        "es": "CVE-2026-92786 — LightGBM: la vulnerabilidad sigue abierta. Las auditorías y SBOM conservan este riesgo; la autorización de publicación sigue en NO-GO.",
        "ar": "CVE-2026-92786 — LightGBM: ما زالت الثغرة مفتوحة. تحفظ عمليات التدقيق وSBOM هذا الخطر؛ ويظل إذن النشر NO-GO.",
    }[_lang]
    DATA[_lang]["security"] = (_title, _desc, _kicker, _heading, _lead, [*_blocks, ("CVE-2026-92786 · LightGBM", _cve_text)])


def esc(s: str) -> str:
    return html.escape(s, quote=True)

def locale_dir(lang: str) -> str:
    return "" if lang == "fr" else lang + "/"

def href(lang: str, page: str) -> str:
    d = locale_dir(lang)
    if page == "index":
        return "./"
    return ("../" if d else "./") + page + ".html"

def locale_href(current: str, target: str, page: str) -> str:
    current_dir = "" if current == "fr" else current + "/"
    target_dir = "" if target == "fr" else target + "/"
    prefix = "./" if current_dir == target_dir else ("../" if current != "fr" else "./")
    if target_dir and current_dir != target_dir:
        prefix += target_dir
    elif target_dir and current_dir == target_dir:
        prefix = "./"
    return prefix if page == "index" else prefix + page + ".html"

def asset(lang: str, filename: str) -> str:
    return ("../" if lang != "fr" else "./") + filename

def relative_page(lang: str, page: str) -> str:
    return href(lang, page)

def page_meta(lang: str, page: str):
    if page in PAUSE_DOCS[lang]:
        title, description, *_ = PAUSE_DOCS[lang][page]
        return title, description
    if page == "architecture":
        return ARCH_META[lang]
    if page in MANUAL_META[lang]:
        title, description, *_ = MANUAL_META[lang][page]
        return title, description
    title, desc, *_ = DATA[lang][page]
    return title, desc


def pause_banner(lang: str) -> str:
    return f'<div class="pause-banner" role="status"><div class="wrap"><strong>{esc(PAUSE_BANNER[lang])}</strong></div></div>'

def rel_and_sri(filename: str, lang: str):
    raw = (ROOT / filename).read_bytes()
    sri = "sha384-" + base64.b64encode(hashlib.sha384(raw).digest()).decode()
    v = hashlib.sha256(raw).hexdigest()[:16]
    return asset(lang, filename) + "?v=" + v, sri

def header(lang: str, page: str):
    n = NAV[lang]
    home = href(lang, "index")
    labels = {
        "home": n[0],
        "product": n[1],
        "architecture": {"fr": "Fonctionnement", "en": "How it works", "es": "Funcionamiento", "ar": "آلية العمل"}[lang],
        "windows": "Windows 10/11",
        "linux": "Ubuntu",
        "macos": {"fr": "macOS · non supporté", "en": "macOS · unsupported", "es": "macOS · no compatible", "ar": "macOS · غير مدعوم"}[lang],
        "android": {"fr": "Android · non supporté", "en": "Android · unsupported", "es": "Android · no compatible", "ar": "Android · غير مدعوم"}[lang],
        "extension": {"fr": "Extension navigateur", "en": "Browser extension", "es": "Extensión del navegador", "ar": "إضافة المتصفح"}[lang],
        "gallery": {"fr": "Captures d’écran", "en": "Screenshots", "es": "Capturas", "ar": "لقطات الشاشة"}[lang],
        "downloads": n[4],
        "faq": LABELS[lang]["faq"],
        "about": n[5],
        "security": {"fr": "Sécurité", "en": "Security", "es": "Seguridad", "ar": "الأمان"}[lang],
    }
    labels.update(MANUAL_NAV[lang])

    def nav_link(text, slug):
        current = ' aria-current="page"' if slug == page else ""
        return f'<a href="{href(lang, slug)}"{current}>{esc(text)}</a>'

    menu_slugs = (
        "product", "architecture", "windows", "linux", "extension", "gallery",
        "guide", "install", "update", "latest", "changelog", "troubleshooting",
        "downloads", "faq", "about", "security",
    )
    mobile_items = [(labels["home"], "index")] + [(labels[key], key) for key in menu_slugs]
    mobile_links = "".join(nav_link(text, slug) for text, slug in mobile_items)
    platform_label = {"fr": "Plateformes", "en": "Platforms", "es": "Plataformas", "ar": "المنصات"}[lang]
    resources_label = {"fr": "Explorer", "en": "Explore", "es": "Explorar", "ar": "استكشف"}[lang]
    platform_links = "".join(nav_link(labels[key], key) for key in ("windows", "linux"))
    resource_slugs = (
        "architecture", "extension", "gallery", "guide", "install", "update",
        "latest", "changelog", "troubleshooting", "downloads", "faq", "about", "security",
    )
    resource_links = "".join(nav_link(labels[key], key) for key in resource_slugs)
    desktop_links = "".join((
        nav_link(labels["home"], "index"),
        nav_link(labels["product"], "product"),
        f'<details class="menu"><summary>{esc(platform_label)}</summary><div>{platform_links}</div></details>',
        f'<details class="menu"><summary>{esc(resources_label)}</summary><div>{resource_links}</div></details>',
    ))
    selector = "".join(
        f'<option value="{esc(locale_href(lang, target, page))}"'
        + (" selected" if target == lang else "")
        + f'>{name}</option>'
        for target, name in (("fr", "Français"), ("en", "English"), ("es", "Español"), ("ar", "العربية"))
    )
    skip = {"fr": "Aller au contenu", "en": "Skip to content", "es": "Ir al contenido", "ar": "تجاوز إلى المحتوى"}[lang]
    return f'''<a class="skip" href="#main">{esc(skip)}</a>
<header class="site-header"><div class="wrap header-row"><a class="brand" href="{home}"><img src="{asset(lang, 'icon.svg')}" width="40" height="40" alt=""><span>CyberShield</span></a>
<nav class="desktop-nav" aria-label="{esc(n[6])}">{desktop_links}</nav>
<div class="controls"><label class="sr-only" for="language">{esc(n[7])}</label><select id="language" aria-label="{esc(n[7])}">{selector}</select><button id="theme" type="button" aria-pressed="false" aria-label="{esc(n[8])}">◐</button></div>
<details class="mobile-nav"><summary>{esc(n[6])}</summary><nav aria-label="{esc(n[6])}">{mobile_links}</nav></details></div></header>'''

def footer(lang: str):
    t = LABELS[lang]
    labels = {
        "fr": ("Projet open source individuel · aucune certification de sécurité annoncée.", "Explorer", "Code source", "Compatibilité", "© CyberShield · GPL-3.0-only"),
        "en": ("Individual open-source project · no security certification claimed.", "Explore", "Source code", "Compatibility", "© CyberShield · GPL-3.0-only"),
        "es": ("Proyecto individual de código abierto · no se afirma certificación de seguridad.", "Explorar", "Código fuente", "Compatibilidad", "© CyberShield · GPL-3.0-only"),
        "ar": ("مشروع فردي مفتوح المصدر · لا ندّعي شهادة أمنية.", "استكشف", "الشيفرة المصدرية", "التوافق", "© CyberShield · GPL-3.0-only"),
    }[lang]
    year = datetime.now(UTC).year
    platform_joiner = {"fr": " et ", "en": " and ", "es": " y ", "ar": " و "}[lang]
    platform_names = platform_joiner.join(PRODUCT_METADATA["supported_platforms"])
    nav_links = "".join(
        f'<a href="{href(lang, slug)}">{esc(text)}</a>'
        for slug, text in (
            ("product", NAV[lang][1]),
            ("architecture", {"fr": "Fonctionnement", "en": "How it works", "es": "Funcionamiento", "ar": "آلية العمل"}[lang]),
            ("gallery", MANUAL_NAV[lang]["gallery"]),
            ("guide", MANUAL_NAV[lang]["guide"]),
            ("install", MANUAL_NAV[lang]["install"]),
            ("update", MANUAL_NAV[lang]["update"]),
            ("latest", MANUAL_NAV[lang]["latest"]),
            ("changelog", MANUAL_NAV[lang]["changelog"]),
            ("troubleshooting", MANUAL_NAV[lang]["troubleshooting"]),
            ("security", t["security"]),
            ("faq", t["faq"]),
        )
    )
    social = social_links_html(lang, include_repository=False, compact=True)
    return f'''<footer class="site-footer"><div class="wrap"><div class="footer-grid"><section class="footer-brand"><a class="brand" href="{href(lang, 'index')}"><img src="{asset(lang, 'icon.svg')}" width="36" height="36" alt=""><span>CyberShield</span></a><p>{esc(labels[0])}</p><span class="footer-platforms">{esc(labels[3])}: <bdi dir="ltr">{esc(platform_names)}</bdi></span></section><nav aria-label="{esc(labels[1])}"><h2>{esc(labels[1])}</h2>{nav_links}</nav><section><h2>{esc(t['footer'])}</h2><a href="{REPO}">{esc(t['repo'])}</a><a href="{REPO}/issues">{esc(t['issues'])}</a><a href="{REPO}/blob/main/SECURITY.md">{esc(t['security'])}</a><a href="{REPO}/blob/main/LICENSE">{esc(t['license'])}</a></section><section class="footer-social"><h2>{esc(SOCIAL_SITE_COPY[lang]['footer_title'])}</h2>{social}</section></div><div class="footer-note">{esc(labels[4])} <time data-current-year datetime="{year}">{year}</time> · <a href="{href(lang, 'security')}">{esc(t['security'])}</a> · <a href="{href(lang, 'faq')}">{esc(t['faq'])}</a></div></div></footer>'''


def social_links_html(lang: str, *, include_repository: bool, compact: bool):
    cards = []
    icons = {
        "github": '<svg viewBox="0 0 24 24" focusable="false"><path d="M12 1.2a10.8 10.8 0 0 0-3.4 21c.5.1.7-.2.7-.5v-2c-3 .7-3.7-1.2-3.7-1.2-.5-1.2-1.2-1.5-1.2-1.5-1-.7.1-.7.1-.7 1 .1 1.7 1.1 1.7 1.1 1 .1.7 1.9 2.8 1.3.1-.8.4-1.3.8-1.6-2.5-.3-5.2-1.2-5.2-5.5 0-1.2.4-2.2 1.1-3-.1-.3-.5-1.4.1-3 0 0 .9-.3 3.1 1.1a10.8 10.8 0 0 1 5.7 0c2.2-1.4 3.1-1.1 3.1-1.1.6 1.6.2 2.7.1 3 .7.8 1.1 1.8 1.1 3 0 4.3-2.7 5.2-5.2 5.5.4.3.8 1 .8 2v3c0 .3.2.6.7.5A10.8 10.8 0 0 0 12 1.2Z"/></svg>',
        "linkedin": "in",
        "instagram": '<svg viewBox="0 0 24 24" focusable="false"><rect class="icon-outline" x="3" y="3" width="18" height="18" rx="5"/><circle class="icon-outline" cx="12" cy="12" r="4.2"/><circle cx="17.7" cy="6.5" r="1.1"/></svg>',
        "tiktok": '<svg viewBox="0 0 24 24" focusable="false"><path d="M14 2h3c.2 2 1.2 3.7 3.5 4.6v3.2a9 9 0 0 1-3.5-1.4v6.8a6.7 6.7 0 1 1-6.7-6.7c.5 0 1 .1 1.4.2v3.5a3.3 3.3 0 1 0 2.3 3.2V2Z"/></svg>',
    }
    for social in SOCIAL_LINKS["items"]:
        name = esc(social["name"])
        handle = esc(social["handle"])
        description = esc(social["description"][lang])
        card_class = "social-card social-card--compact" if compact else "social-card"
        icon = icons[social["id"]]
        mark_class = "social-mark social-mark--linkedin" if social["id"] == "linkedin" else "social-mark"
        cards.append(
            f'<a class="{card_class} social-card--{social["id"]}" '
            f'href="{esc(social["url"])}" rel="noopener noreferrer" '
            f'><span class="{mark_class}" aria-hidden="true">'
            f'{icon}</span><span class="social-copy"><strong>{name}</strong>'
            f'<span class="social-handle">{handle}</span>'
            f'<span class="social-description">{description}</span></span>'
            '<span class="social-arrow" aria-hidden="true">↗</span></a>'
        )
    if include_repository:
        copy = SOCIAL_SITE_COPY[lang]
        cards.append(
            f'<a class="social-star" href="{esc(SOCIAL_LINKS["repository_url"])}" '
            f'rel="noopener noreferrer">★ {esc(copy["github_star"])}</a>'
        )
    return '<div class="social-grid">' + "".join(cards) + "</div>"


def social_section_html(lang: str):
    copy = SOCIAL_SITE_COPY[lang]
    cards = social_links_html(lang, include_repository=True, compact=False)
    return (
        '<section class="social-feature band"><div class="wrap section">'
        f'<div class="social-feature-copy"><p class="eyebrow">04 · {esc(copy["footer_title"])}</p>'
        f'<h2>{esc(copy["title"])}</h2><p>{esc(copy["body"])}</p></div>'
        f'{cards}</div></section>'
    )

def cards(lang: str, blocks):
    return '<div class="cards">'+''.join(f'<article class="card"><span class="eyebrow">{esc(DATA[lang]["index"][2])}</span><h2>{esc(h)}</h2><p>{esc(p)}</p></article>' for h,p in blocks)+'</div>'

def downloads_html(lang: str):
    source_label = {"fr":"Consulter le code source sur GitHub", "en":"View the source repository on GitHub", "es":"Consultar el código fuente en GitHub", "ar":"عرض مستودع الشيفرة المصدرية على GitHub"}[lang]
    return f'<aside class="callout warning download-empty"><strong>{esc(PAUSE_DOWNLOADS[lang])}</strong><p><a href="{REPO}" rel="noopener noreferrer">{esc(source_label)}</a></p></aside>'

def gallery_html(lang: str):
    t = MANUAL_LABELS[lang]
    cards = []
    for index, key in enumerate(("dashboard", "scan-selection")):
        title, alt, description = SCREENSHOT_COPY[lang][key]
        filename = f"assets/screenshots/windows/{key}.jpg"
        source = asset(lang, filename)
        cards.append(
            f'''<figure class="gallery-item"><button class="gallery-open" type="button" data-gallery-index="{index}" data-gallery-src="{source}" data-gallery-alt="{esc(alt)}" data-gallery-caption="{esc(title)}" data-gallery-description="{esc(description)}" aria-label="{esc(t['open'])}: {esc(title)}"><img src="{source}" loading="lazy" width="1182" height="812" alt="{esc(alt)}"></button><figcaption><strong>{esc(title)}</strong><span>{esc(description)}</span><small>{esc(t['windows'])} · {esc(t['version'])} · {esc(t['captured'])}</small></figcaption></figure>'''
        )
    dialog_label = {"fr":"Galerie agrandie", "en":"Expanded screenshot gallery", "es":"Galería ampliada", "ar":"معرض الصور المكبر"}[lang]
    first_title, first_alt, first_description = SCREENSHOT_COPY[lang]["dashboard"]
    first_source = asset(lang, "assets/screenshots/windows/dashboard.jpg")
    dialog = f'''<dialog class="lightbox" id="gallery-lightbox" aria-label="{esc(dialog_label)}"><div class="lightbox-panel"><button class="lightbox-close" type="button" data-lightbox-close aria-label="{esc(t['close'])}">×</button><button class="lightbox-step lightbox-prev" type="button" data-lightbox-prev aria-label="{esc(t['previous'])}">←</button><figure><img id="lightbox-image" src="{first_source}" alt="{esc(first_alt)}"><figcaption id="lightbox-caption"><strong>{esc(first_title)}</strong><span>{esc(first_description)}</span></figcaption></figure><button class="lightbox-step lightbox-next" type="button" data-lightbox-next aria-label="{esc(t['next'])}">→</button></div></dialog>'''
    ubuntu = f'''<aside class="callout warning"><strong>{esc({"fr":"Captures Ubuntu", "en":"Ubuntu screenshots", "es":"Capturas de Ubuntu", "ar":"لقطات Ubuntu"}[lang])}</strong><p>{esc(t['not_captured'])} {esc({"fr":"Les tests CI Ubuntu ne remplacent pas une capture de l’interface graphique.", "en":"Ubuntu CI tests are not a substitute for a desktop UI capture.", "es":"Las pruebas CI de Ubuntu no sustituyen una captura de la interfaz gráfica.", "ar":"لا تعوّض اختبارات CI على Ubuntu لقطة من الواجهة الرسومية."}[lang])}</p></aside>'''
    return '<div class="gallery-grid">' + "".join(cards) + "</div>" + ubuntu + dialog


def manual_html(lang: str, page: str):
    _, _, kicker, heading, lead = MANUAL_META[lang][page]
    sections = MANUAL_CONTENT[lang][page]
    labels = MANUAL_LABELS[lang]
    toc = "".join(
        f'<a href="#{page}-topic-{index}">{esc(section["title"])}</a>'
        for index, section in enumerate(sections, 1)
    )
    rendered = []
    for index, section in enumerate(sections, 1):
        body = "".join(f'<p>{esc(text)}</p>' for text in section.get("body", ()))
        if "steps" in section:
            body += '<ol class="guide-steps">' + "".join(
                f'<li><h3>{esc(step_title)}</h3><p>{esc(step_body)}</p></li>'
                for step_title, step_body in section["steps"]
            ) + "</ol>"
        if "bullets" in section:
            body += '<ul class="manual-list">' + "".join(
                f'<li>{esc(item)}</li>' for item in section["bullets"]
            ) + "</ul>"
        if "table" in section:
            headers, rows = section["table"]
            body += '<div class="manual-table-wrap"><table class="manual-table"><thead><tr>'
            body += "".join(f'<th scope="col">{esc(value)}</th>' for value in headers)
            body += "</tr></thead><tbody>"
            body += "".join(
                f'<tr><th scope="row">{esc(row[0])}</th>'
                + "".join(f"<td>{esc(value)}</td>" for value in row[1:])
                + "</tr>"
                for row in rows
            ) + "</tbody></table></div>"
        for caption, code in section.get("code", ()):
            body += f'<div class="manual-code"><h3>{esc(caption)}</h3><pre><code>{esc(code)}</code></pre></div>'
        for image_key in section.get("images", ()):
            image_title, image_alt, image_description = SCREENSHOT_COPY[lang][image_key]
            image_path = asset(lang, f"assets/screenshots/windows/{image_key}.jpg")
            body += f'<figure class="manual-figure"><img src="{image_path}" loading="lazy" width="1182" height="812" alt="{esc(image_alt)}"><figcaption><strong>{esc(image_title)}</strong><span>{esc(image_description)}</span></figcaption></figure>'
        rendered.append(
            f'<section class="manual-section" id="{page}-topic-{index}"><p class="eyebrow">{index:02d} / {len(sections):02d}</p><h2>{esc(section["title"])}</h2>{body}</section>'
        )
    keep_in_mind = {"fr":"À retenir", "en":"Keep in mind", "es":"A tener en cuenta", "ar":"تذكّر"}[lang]
    candidate = {"fr":"Projet en pause", "en":"Project paused", "es":"Proyecto en pausa", "ar":"??????? ????? ??????"}[lang]
    no_package = PAUSE_DOWNLOADS[lang]
    return f'''<main id="main"><section class="page-hero"><div class="wrap page-hero-grid"><div><p class="eyebrow">{esc(kicker)}</p><h1>{esc(heading)}</h1><p class="lead">{esc(lead)}</p></div><div class="hero-side-card"><span class="status-kicker">{esc(keep_in_mind)}</span><strong>{esc(candidate)}</strong><p>{esc(no_package)}</p></div></div></section><div class="wrap manual-layout"><aside class="manual-toc"><strong>{esc(labels['contents'])}</strong><nav aria-label="{esc(labels['contents'])}">{toc}</nav></aside><div class="manual-content">{"".join(rendered)}</div></div></main>'''


def home_platforms(lang: str):
    return '<div class="platform-grid supported-grid">'+''.join(
        f'<a class="platform-card" href="{href(lang,slug)}"><span class="platform-icon" aria-hidden="true">{icon}</span><span class="platform-status">{esc({"fr":"Supporté","en":"Supported","es":"Compatible","ar":"مدعوم"}[lang])}</span><h3>{esc(name)}</h3><p>{esc(text)}</p><span class="text-link">{esc(LABELS[lang]["read"])} →</span></a>'
        for (_, text), slug, icon, name in zip(PLATFORM[lang][:2], ("windows", "linux"), ("W", "U"), PRODUCT_METADATA["supported_platforms"])
    )+'</div>'

def home_visual_html(lang: str):
    dashboard_title, dashboard_alt, dashboard_description = SCREENSHOT_COPY[lang]["dashboard"]
    scan_title, scan_alt, scan_description = SCREENSHOT_COPY[lang]["scan-selection"]
    note = {
        "fr": "Captures réelles Windows · aucun résultat d’analyse n’est montré.",
        "en": "Real Windows captures · no scan result is shown.",
        "es": "Capturas reales de Windows · no se muestra ningún resultado.",
        "ar": "لقطات Windows حقيقية · لا تعرض أي نتيجة فحص.",
    }[lang]
    dashboard_path = asset(lang, "assets/screenshots/windows/dashboard.jpg")
    scan_path = asset(lang, "assets/screenshots/windows/scan-selection.jpg")
    image_note = MANUAL_LABELS[lang]["image_note"]
    version = MANUAL_LABELS[lang]["version"]
    captured = MANUAL_LABELS[lang]["captured"]
    windows = MANUAL_LABELS[lang]["windows"]
    return (
        '<div class="hero-visual hero-captures">'
        f'<figure class="hero-capture hero-capture-main"><img src="{dashboard_path}" '
        f'width="1182" height="812" fetchpriority="high" decoding="async" alt="{esc(dashboard_alt)}">'
        f'<figcaption><strong>{esc(dashboard_title)}</strong><span>{esc(dashboard_description)}</span>'
        f'<small>{esc(windows)} · {esc(version)} · {esc(captured)} · {esc(image_note)}</small></figcaption></figure>'
        f'<figure class="hero-capture hero-capture-secondary"><img src="{scan_path}" '
        f'width="1182" height="812" loading="lazy" decoding="async" alt="{esc(scan_alt)}">'
        f'<figcaption><strong>{esc(scan_title)}</strong><span>{esc(scan_description)}</span>'
        f'</figcaption></figure><p class="hero-capture-note">{esc(note)}</p></div>'
    )


def home_html(lang: str):
    h = HOME[lang] | PAUSE_HOME[lang]
    supported = PRODUCT_METADATA["supported_platforms"]
    candidate_eyebrow = {
        "fr": "ÉTAT DU PROJET · PAUSE",
        "en": "PROJECT STATUS · PAUSED",
        "es": "ESTADO DEL PROYECTO · EN PAUSA",
        "ar": "حالة المشروع · متوقف مؤقتًا",
    }[lang]
    platform_label = {
        "fr": f"{supported[0]} et {supported[1]}",
        "en": f"{supported[0]} and {supported[1]}",
        "es": f"{supported[0]} y {supported[1]}",
        "ar": f"{supported[0]} \u0648{supported[1]}",
    }[lang]
    package_note = {
        "fr": "Aucune version stable disponible",
        "en": "No stable version available",
        "es": "No hay versión estable disponible",
        "ar": "لا يتوفر إصدار مستقر",
    }[lang]
    feature_blocks=DATA[lang]["product"][5]
    status_items=''.join(f'<li><span>{esc(a)}</span><strong>{esc(b)}</strong></li>' for a,b in h["status"])
    reasons=''.join(f'<article class="reason-item"><span class="editorial-index">{i:02d}</span><div><h3>{esc(title)}</h3><p>{esc(body)}</p></div></article>' for i,(title,body) in enumerate(h["why"],1))
    features=''.join(f'<article class="capability"><span class="capability-index">{i:02d}</span><h3>{esc(title)}</h3><p>{esc(body)}</p></article>' for i,(title,body) in enumerate(feature_blocks,1))
    flow=''.join(f'<li><span>{i:02d}</span><strong>{esc(step)}</strong></li>' for i,step in enumerate(h["flow"],1))
    next_links=(("architecture",h["next_title"],{"fr":"Voir le parcours du scan.","en":"Follow the scan flow.","es":"Sigue el recorrido del análisis.","ar":"تعرّف على مسار الفحص."}[lang]),("security",LABELS[lang]["security"],{"fr":"Risque ouvert et contrôles de publication.","en":"Open risk and publication controls.","es":"Riesgo abierto y controles de publicación.","ar":"الخطر المفتوح وضوابط النشر."}[lang]),("downloads",NAV[lang][4],{
        "fr": "Aucun téléchargement stable; releases passées historiques.",
        "en": "No stable downloads; past releases are historical.",
        "es": "Sin descargas estables; las releases anteriores son históricas.",
        "ar": "لا توجد تنزيلات مستقرة؛ الإصدارات السابقة تاريخية.",
    }[lang]))
    exploration=''.join(f'<a class="explore-link" href="{href(lang,slug)}"><span>{esc(title)}</span><p>{esc(desc)}</p><b aria-hidden="true">↗</b></a>' for slug,title,desc in next_links)
    repo_label=h["repo"]
    return f'''<main id="main">
<section class="hero"><div class="wrap hero-inner"><div class="hero-copy"><span class="badge candidate">{esc(h["pill"])}</span><p class="eyebrow">{esc(candidate_eyebrow)}</p><h1>{esc(h["title"])}</h1><p class="lead">{esc(h["lead"])}</p><div class="actions"><a class="button primary" href="{href(lang,'latest')}">{esc(h["primary"])} <span aria-hidden="true">→</span></a><a class="button secondary" href="{href(lang,'security')}">{esc(h["secondary"])} <span aria-hidden="true">↗</span></a><a class="button text-button" href="{REPO}" rel="noopener noreferrer">{esc(repo_label)}</a></div><div class="hero-trust"><span><i aria-hidden="true"></i>{esc(platform_label)}</span><span>{esc(package_note)}</span></div></div>{home_visual_html(lang)}</div><div class="wrap hero-status"><div><span class="eyebrow">{esc(h["status_title"])}</span><ul>{status_items}</ul></div></div></section>
<section class="wrap section"><div class="section-heading"><p class="eyebrow">01 · {esc(NAV[lang][1])}</p><h2>{esc(h["features_title"])}</h2><p class="section-lead">{esc(h["features_lead"])}</p></div><div class="capability-grid">{features}</div><p class="section-link"><a href="{href(lang,'product')}">{esc(LABELS[lang]['read'])} →</a></p></section>
<section class="band"><div class="wrap section"><div class="section-heading"><p class="eyebrow">02 · {esc({"fr":"Principes du projet","en":"Project principles","es":"Principios del proyecto","ar":"مبادئ المشروع"}[lang])}</p><h2>{esc(h["why_title"])}</h2></div><div class="reason-grid">{reasons}</div></div></section>
<section class="wrap section"><div class="section-heading"><p class="eyebrow">03 · {esc({"fr":"Parcours d’analyse","en":"Analysis flow","es":"Proceso de análisis","ar":"مسار التحليل"}[lang])}</p><h2>{esc(h["flow_title"])}</h2></div><ol class="flow-strip">{flow}</ol><p class="section-link"><a href="{href(lang,'architecture')}">{esc({"fr":"Lire l’explication complète","en":"Read the full explanation","es":"Leer la explicación completa","ar":"اقرأ الشرح الكامل"}[lang])} →</a></p></section>
<section class="band"><div class="wrap section"><div class="section-heading"><p class="eyebrow">04 · {esc({"fr":"Compatibilité","en":"Compatibility","es":"Compatibilidad","ar":"التوافق"}[lang])}</p><h2>{esc({"fr":"Deux plateformes dans le périmètre officiel","en":"Two platforms in the official scope","es":"Dos plataformas dentro del alcance oficial","ar":"منصتان ضمن النطاق الرسمي"}[lang])}</h2></div>{home_platforms(lang)}</div></section>
<section class="wrap section"><div class="section-heading"><p class="eyebrow">05 · {esc({"fr":"À explorer","en":"Explore next","es":"Para explorar","ar":"للاستكشاف"}[lang])}</p><h2>{esc(h["next_title"])}</h2></div><div class="explore-grid">{exploration}</div></section>{social_section_html(lang)}</main>'''

def architecture_html(lang: str):
    d=ARCH[lang]
    steps=''.join(f'<li class="flow-step"><span class="flow-number">{num}</span><div class="flow-copy"><h3>{esc(title)}</h3><p>{esc(simple)}</p><aside class="limit-note"><b>{esc({"fr":"Frontière","en":"Boundary","es":"Límite","ar":"الحد"}[lang])}</b><span>{esc(limit)}</span></aside></div></li>' for num,title,simple,limit in d["steps"])
    statuses=''.join(f'<div class="status-row"><code>{esc(name)}</code><p>{esc(text)}</p></div>' for name,text in d["statuses"])
    stack=''.join(f'<article class="stack-item"><span class="stack-dot" aria-hidden="true"></span><div><h3>{esc(name)}</h3><p>{esc(text)}</p></div></article>' for name,text in d["stack"])
    related=''.join(f'<a class="explore-link" href="{href(lang,slug)}"><span>{esc(label)}</span><b aria-hidden="true">↗</b></a>' for slug,label in d["links"])
    return f'''<main id="main"><section class="page-hero"><div class="wrap page-hero-grid"><div><p class="eyebrow">{esc(d["eyebrow"])}</p><h1>{esc(d["title"])}</h1><p class="lead">{esc(d["lead"])}</p></div><div class="hero-side-card"><span class="status-kicker">{esc({"fr":"Principe de lecture","en":"Reading principle","es":"Principio de lectura","ar":"قاعدة القراءة"}[lang])}</span><strong>{esc({"fr":"Incomplet ≠ propre","en":"Incomplete ≠ clean","es":"Incompleto ≠ limpio","ar":"غير مكتمل ≠ سليم"}[lang])}</strong><p>{esc({"fr":"Un contrôle indisponible reste visible dans l’état et les raisons.","en":"An unavailable check remains visible in state and reasons.","es":"Un control no disponible permanece visible en el estado y los motivos.","ar":"يبقى الفحص غير المتاح ظاهرًا في الحالة والأسباب."}[lang])}</p></div></div></section>
<section class="wrap section architecture-section"><div class="section-heading"><p class="eyebrow">01 · 08</p><h2>{esc(d["flow_title"])}</h2><p class="section-lead">{esc(d["flow_intro"])}</p></div><ol class="architecture-flow">{steps}</ol></section>
<section class="band"><div class="wrap section"><div class="section-heading"><p class="eyebrow">02 · {esc({"fr":"Contrat de scan","en":"Scan contract","es":"Contrato de análisis","ar":"عقد الفحص"}[lang])}</p><h2>{esc(d["status_title"])}</h2></div><div class="status-table">{statuses}</div></div></section>
<section class="wrap section"><div class="section-heading"><p class="eyebrow">03 · {esc({"fr":"Composants réels","en":"Actual components","es":"Componentes reales","ar":"المكونات الفعلية"}[lang])}</p><h2>{esc(d["stack_title"])}</h2></div><div class="stack-list">{stack}</div></section>
<section class="wrap section"><aside class="callout example-callout"><span class="eyebrow">{esc(d["example_title"])}</span><p>{esc(d["example"])}</p></aside><div class="related-block"><h2>{esc(d["links_title"])}</h2><div class="explore-grid">{related}</div></div></section></main>'''

def pause_doc_html(lang: str, page: str):
    _, _, kicker, heading, lead, blocks = PAUSE_DOCS[lang][page]
    items = "".join(
        f'<article class="editorial-item"><span class="editorial-index">{index:02d}</span><div class="editorial-copy"><p class="eyebrow">{esc(kicker)}</p><h2>{esc(title)}</h2><p>{esc(body)}</p></div></article>'
        for index, (title, body) in enumerate(blocks, 1)
    )
    return f'<main id="main"><section class="page-hero"><div class="wrap"><p class="eyebrow">{esc(kicker)}</p><h1>{esc(heading)}</h1><p class="lead">{esc(lead)}</p></div></section><section class="wrap page-content"><div class="editorial-list">{items}</div></section></main>'


def page_body(lang: str, page: str):
    if page == "index":
        return home_html(lang)
    if page == "architecture":
        return architecture_html(lang)
    if page in PAUSE_DOCS[lang]:
        return pause_doc_html(lang, page)
    if page == "gallery":
        _, _, kicker, heading, lead = MANUAL_META[lang][page]
        return f'''<main id="main"><section class="page-hero"><div class="wrap page-hero-grid"><div><p class="eyebrow">{esc(kicker)}</p><h1>{esc(heading)}</h1><p class="lead">{esc(lead)}</p></div><div class="hero-side-card"><span class="status-kicker">{esc(MANUAL_LABELS[lang]['demo'])}</span><strong>{esc(MANUAL_LABELS[lang]['version'])}</strong><p>{esc(MANUAL_LABELS[lang]['image_note'])}</p></div></div></section><div class="wrap page-content">{gallery_html(lang)}</div></main>'''
    if page in MANUAL_CONTENT[lang]:
        return manual_html(lang, page)
    _title,_desc,kicker,heading,lead,blocks=DATA[lang][page]
    t=LABELS[lang]
    if page=="downloads":
        extra=downloads_html(lang)
    elif page=="gallery":
        extra=gallery_html(lang)
    elif page=="faq":
        extra='<div class="faq-list">'+''.join(f'<details class="faq-item"><summary><span class="faq-number">{i:02d}</span><span>{esc(h)}</span><span class="faq-chevron" aria-hidden="true">+</span></summary><p>{esc(p)}</p></details>' for i,(h,p) in enumerate(FAQ[lang],1))+'</div>'
    elif page=="windows":
        extra='<div class="platform-action"><span class="badge supported-badge">'+esc({"fr":"Windows 10/11 · supporté","en":"Windows 10/11 · supported","es":"Windows 10/11 · compatible","ar":"Windows 10/11 · مدعوم"}[lang])+'</span><a class="button secondary" href="'+href(lang,'downloads')+'">'+esc(NAV[lang][4])+' →</a></div>'+cards(lang,blocks)
    elif page=="linux":
        extra='<div class="platform-action"><span class="badge supported-badge">'+esc({"fr":"Ubuntu · supporté","en":"Ubuntu · supported","es":"Ubuntu · compatible","ar":"Ubuntu · مدعوم"}[lang])+'</span><a class="button secondary" href="'+href(lang,'downloads')+'">'+esc(NAV[lang][4])+' →</a></div>'+cards(lang,blocks)
    elif page=="guide":
        extra='<ol class="guide-steps">'+''.join(f'<li><h2>{esc(title)}</h2><p>{esc(body)}</p></li>' for title,body in blocks)+'</ol>'
    else:
        if page == "product":
            extra='<div class="feature-detail-grid">'+''.join(f'<article class="feature-detail"><span class="editorial-index">{i:02d}</span><h2>{esc(item[0])}</h2><p>{esc(item[1])}</p><dl><div><dt>{esc({"fr":"Exemple","en":"Example","es":"Ejemplo","ar":"مثال"}[lang])}</dt><dd>{esc(PRODUCT_NOTES[lang][i-1][0])}</dd></div><div><dt>{esc({"fr":"Limite","en":"Limit","es":"Límite","ar":"الحد"}[lang])}</dt><dd>{esc(PRODUCT_NOTES[lang][i-1][1])}</dd></div></dl></article>' for i,item in enumerate(blocks,1))+'</div>'
        else:
            extra='<div class="editorial-list">'+''.join(f'<article class="editorial-item"><span class="editorial-index">{i:02d}</span><div class="editorial-copy"><p class="eyebrow">{esc(kicker)}</p><h2>{esc(h)}</h2><p>{esc(p)}</p></div></article>' for i,(h,p) in enumerate(blocks,1))+'</div>'
        if page == "security":
            extra+='<div class="security-detail-grid">'+''.join(f'<article class="security-detail"><p class="eyebrow">{esc({"fr":"Contrôle et limite","en":"Control and boundary","es":"Control y límite","ar":"التحقق والحد"}[lang])}</p><h2>{esc(title)}</h2><p>{esc(body)}</p></article>' for title,body in SECURITY_EXTRA[lang])+'</div>'
    notice=''
    if page in ("macos","android"):
        notice=f'<aside class="callout warning"><strong>{esc(t["unavailable"])}</strong><p>{esc({"fr":"Plateforme non supportée; aucune qualification ni distribution.","en":"Unsupported platform; no qualification or distribution.","es":"Plataforma no compatible; sin cualificación ni distribución.","ar":"منصة غير مدعومة؛ لا تأهيل ولا توزيع."}[lang])}</p></aside>'
    release_gate=''
    if page=="security":
        release_gate=f'<aside class="callout warning release-gate"><span class="eyebrow">{esc({"fr":"État de publication","en":"Publication state","es":"Estado de publicación","ar":"حالة النشر"}[lang])}</span><strong>NO-GO</strong><p>{esc({"fr":"Un risque de dépendance LightGBM reste ouvert; l’autorisation de publication demeure bloquée.","en":"A LightGBM dependency risk remains open; publication authorization remains blocked.","es":"Sigue abierto un riesgo de dependencia de LightGBM; la autorización de publicación permanece bloqueada.","ar":"ما زال خطر تبعية LightGBM مفتوحًا؛ ويظل إذن النشر محظورًا."}[lang])}</p></aside>'
    related_map={"product":("architecture","security","guide"),"windows":("linux","downloads","guide"),"linux":("windows","downloads","guide"),"macos":("windows","linux","faq"),"android":("windows","linux","faq"),"extension":("guide","security","downloads"),"downloads":("windows","linux","security"),"gallery":("product","guide","about"),"guide":("product","architecture","downloads"),"faq":("architecture","security","about"),"about":("product","architecture","faq"),"security":("architecture","faq","guide")}
    relabel={"fr":{"architecture":"Fonctionnement","security":"Sécurité","guide":"Guide","downloads":"Téléchargements","product":"Produit","faq":"FAQ","about":"À propos","windows":"Windows 10/11","linux":"Ubuntu"},"en":{"architecture":"How it works","security":"Security","guide":"Guide","downloads":"Downloads","product":"Product","faq":"FAQ","about":"About","windows":"Windows 10/11","linux":"Ubuntu"},"es":{"architecture":"Funcionamiento","security":"Seguridad","guide":"Guía","downloads":"Descargas","product":"Producto","faq":"FAQ","about":"Acerca de","windows":"Windows 10/11","linux":"Ubuntu"},"ar":{"architecture":"آلية العمل","security":"الأمان","guide":"الدليل","downloads":"التنزيلات","product":"المنتج","faq":"الأسئلة الشائعة","about":"حول المشروع","windows":"Windows 10/11","linux":"Ubuntu"}}
    rels=related_map.get(page,())
    related_html=f'<div class="related-block"><h2>{esc({"fr":"Pour aller plus loin","en":"Explore next","es":"Seguir explorando","ar":"تابع الاستكشاف"}[lang])}</h2><div class="explore-grid">'+''.join(f'<a class="explore-link" href="{href(lang,s)}"><span>{esc(relabel[lang][s])}</span><b aria-hidden="true">↗</b></a>' for s in rels)+'</div></div>' if rels else ''
    return f'''<main id="main"><section class="page-hero"><div class="wrap page-hero-grid"><div><p class="eyebrow">{esc(kicker)}</p><h1>{esc(heading)}</h1><p class="lead">{esc(lead)}</p></div><div class="hero-side-card"><span class="status-kicker">{esc({"fr":"À retenir","en":"Keep in mind","es":"A tener en cuenta","ar":"تذكّر"}[lang])}</span><strong>{esc({"fr":"Projet en pause","en":"Project paused","es":"Proyecto en pausa","ar":"\u0627\u0644\u0645\u0634\u0631\u0648\u0639 \u0645\u062a\u0648\u0642\u0641 \u0645\u0624\u0642\u062a\u064b\u0627"}[lang])}</strong><p>{esc({"fr":"Le code, la distribution et le niveau de validation sont trois choses distinctes.","en":"Code, distribution and qualification status are distinct.","es":"El código, la distribución y la cualificación son aspectos distintos.","ar":"الشيفرة والتوزيع وحالة التأهيل أمور مختلفة."}[lang])}</p></div>{notice}</div></section><div class="wrap page-content">{release_gate}{extra}{related_html}</div></main>'''

def render(lang: str, page: str):
    title,desc=page_meta(lang,page)
    canonical=BASE+(locale_dir(lang) if page=="index" else locale_dir(lang)+page+".html")
    css,css_sri=rel_and_sri("style.css",lang)
    theme_js,theme_js_sri=rel_and_sri("theme-bootstrap.js",lang)
    js,js_sri=rel_and_sri("language.js",lang)
    dir="rtl" if lang=="ar" else "ltr"
    alt="".join(f'<link rel="alternate" hreflang="{l}" href="{BASE}{locale_dir(l) if page=="index" else locale_dir(l)+page+".html"}">' for l in LOCALES)
    main=page_body(lang,page)
    content=f'''<!doctype html>
<html lang="{lang}" dir="{dir}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src '{theme_js_sri}' '{js_sri}'; script-src-attr 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; object-src 'none'; form-action 'none'; connect-src 'none'; frame-src 'none'; worker-src 'none'; upgrade-insecure-requests">
<meta name="referrer" content="no-referrer"><meta name="color-scheme" content="dark light"><meta name="description" content="{esc(desc)}"><meta name="robots" content="index,follow">
<title>{esc(title)}</title><link rel="canonical" href="{canonical}">{alt}
<meta property="og:type" content="website"><meta property="og:site_name" content="CyberShield"><meta property="og:title" content="{esc(title)}"><meta property="og:description" content="{esc(desc)}"><meta property="og:url" content="{canonical}"><meta property="og:image" content="{BASE}hero.svg">
<link rel="icon" href="{asset(lang,'icon.svg')}"><script src="{theme_js}" integrity="{theme_js_sri}"></script><link rel="stylesheet" href="{css}" integrity="{css_sri}"><script defer src="{js}" integrity="{js_sri}"></script></head><body id="top">{header(lang,page)}{pause_banner(lang)}{main}{footer(lang)}</body></html>'''
    return content

def main():
    inventory = {
        "schema_version": 1,
        "captures": [
            {
                **capture,
                "captions": {
                    lang: dict(zip(("title", "alt", "description"), SCREENSHOT_COPY[lang][capture["id"]]))
                    for lang in LOCALES
                },
            }
            for capture in SCREENSHOT_INVENTORY
        ],
    }
    inventory_path = ROOT / "assets" / "screenshots" / "inventory.json"
    inventory_path.parent.mkdir(parents=True, exist_ok=True)
    inventory_path.write_text(json.dumps(inventory, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    for lang in LOCALES:
        outdir=ROOT if lang=="fr" else ROOT/lang
        outdir.mkdir(parents=True,exist_ok=True)
        for page in PAGES:
            name="index.html" if page=="index" else page+".html"
            (outdir/name).write_text(render(lang,page),encoding="utf-8",newline="\n")
    css, css_sri = rel_and_sri("style.css", "fr")
    theme_js, theme_js_sri = rel_and_sri("theme-bootstrap.js", "fr")
    js, js_sri = rel_and_sri("language.js", "fr")
    notfound = f'''<!doctype html>
<html lang="fr" dir="ltr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src '{theme_js_sri}' '{js_sri}'; script-src-attr 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; object-src 'none'; form-action 'none'; connect-src 'none'; frame-src 'none'; worker-src 'none'; upgrade-insecure-requests">
<meta name="referrer" content="no-referrer"><meta name="color-scheme" content="dark light"><meta name="description" content="Cette adresse CyberShield n’existe pas. Revenez à l’accueil du site."><meta name="robots" content="noindex,follow">
<title>Page introuvable — CyberShield</title><link rel="icon" href="./icon.svg"><script src="{theme_js}" integrity="{theme_js_sri}"></script><link rel="stylesheet" href="{css}" integrity="{css_sri}"><script defer src="{js}" integrity="{js_sri}"></script></head><body id="top">{header('fr','index')}{pause_banner('fr')}<main id="main"><section class="page-hero"><div class="wrap"><p class="eyebrow">Erreur 404</p><h1>Page introuvable</h1><p class="lead">Cette adresse ne correspond à aucune page du site.</p><a class="button primary" href="./">Retour à l’accueil</a></div></section></main>{footer('fr')}</body></html>'''
    (ROOT/"404.html").write_text(notfound,encoding="utf-8",newline="\n")
    urls=[BASE]+[BASE+p+".html" for p in PAGES if p!="index"]
    for lang in LOCALES[1:]:
        urls.append(BASE+lang+"/")
        urls.extend(BASE+lang+"/"+p+".html" for p in PAGES if p!="index")
    sitemap='<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'+''.join(f'<url><loc>{u}</loc></url>' for u in urls)+'</urlset>'
    (ROOT/"sitemap.xml").write_text(sitemap,encoding="utf-8",newline="\n")
    (ROOT/"robots.txt").write_text("User-agent: *\nAllow: /\nSitemap: "+BASE+"sitemap.xml\n",encoding="ascii",newline="\n")

if __name__ == "__main__":
    main()
