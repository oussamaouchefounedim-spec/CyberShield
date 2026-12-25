"""Single source of truth for CyberShield social links and promotion copy."""

from __future__ import annotations

from urllib.parse import urlsplit

SOCIAL_LINKS = {
    "repository_url": "https://github.com/oussamaouchefounedim-spec/CyberShield",
    "items": (
        {
            "id": "github",
            "name": "GitHub",
            "icon": "GH",
            "handle": "oussamaouchefounedim-spec",
            "url": "https://github.com/oussamaouchefounedim-spec",
            "description": {
                "fr": "Projets, code source et actualités du développement.",
                "en": "Projects, source code and development updates.",
                "es": "Proyectos, código fuente y novedades del desarrollo.",
                "ar": "المشاريع والشيفرة المصدرية وأخبار التطوير.",
            },
            "message": {
                "fr": "Vous appréciez CyberShield ? Découvrez mes projets sur GitHub.",
                "en": "Enjoying CyberShield? Explore my projects on GitHub.",
                "es": "¿Te gusta CyberShield? Descubre mis proyectos en GitHub.",
                "ar": "هل أعجبك CyberShield؟ اكتشف مشاريعي على GitHub.",
            },
            "button": {
                "fr": "Visiter le profil GitHub",
                "en": "Visit GitHub profile",
                "es": "Visitar el perfil de GitHub",
                "ar": "زيارة ملف GitHub",
            },
        },
        {
            "id": "linkedin",
            "name": "LinkedIn",
            "icon": "in",
            "handle": "oussama-ouchefounedim-703275280",
            "url": "https://www.linkedin.com/in/oussama-ouchefounedim-703275280/",
            "description": {
                "fr": "Parcours professionnel et évolutions du projet.",
                "en": "Professional updates and project progress.",
                "es": "Trayectoria profesional y avances del proyecto.",
                "ar": "المسار المهني وتطورات المشروع.",
            },
            "message": {
                "fr": "Suivez le développement de CyberShield et les prochaines évolutions.",
                "en": "Follow CyberShield's development and upcoming changes.",
                "es": "Sigue el desarrollo de CyberShield y sus próximas mejoras.",
                "ar": "تابع تطوير CyberShield وتحديثاته القادمة.",
            },
            "button": {
                "fr": "Ouvrir LinkedIn",
                "en": "Open LinkedIn",
                "es": "Abrir LinkedIn",
                "ar": "فتح LinkedIn",
            },
        },
        {
            "id": "instagram",
            "name": "Instagram",
            "icon": "◎",
            "handle": "ossamaouchefoun",
            "url": "https://www.instagram.com/ossamaouchefoun/",
            "description": {
                "fr": "Coulisses du projet et actualités.",
                "en": "Project snapshots and updates.",
                "es": "Entresijos del proyecto y novedades.",
                "ar": "كواليس المشروع وأخباره.",
            },
            "message": {
                "fr": "Découvrez les coulisses et les actualités de CyberShield.",
                "en": "See behind the scenes and CyberShield updates.",
                "es": "Descubre las novedades y el día a día de CyberShield.",
                "ar": "اكتشف كواليس CyberShield وأخباره.",
            },
            "button": {
                "fr": "Ouvrir Instagram",
                "en": "Open Instagram",
                "es": "Abrir Instagram",
                "ar": "فتح Instagram",
            },
        },
        {
            "id": "tiktok",
            "name": "TikTok",
            "icon": "♪",
            "handle": "@ouch_ouss",
            "url": "https://www.tiktok.com/@ouch_ouss",
            "description": {
                "fr": "Vidéos et démonstrations du projet.",
                "en": "Project videos and demonstrations.",
                "es": "Vídeos y demostraciones del proyecto.",
                "ar": "مقاطع وعروض توضيحية للمشروع.",
            },
            "message": {
                "fr": "Retrouvez des contenus et démonstrations de CyberShield.",
                "en": "Find CyberShield videos and demonstrations.",
                "es": "Encuentra vídeos y demostraciones de CyberShield.",
                "ar": "شاهد مقاطع وعروض CyberShield التوضيحية.",
            },
            "button": {
                "fr": "Ouvrir TikTok",
                "en": "Open TikTok",
                "es": "Abrir TikTok",
                "ar": "فتح TikTok",
            },
        },
    ),
}

SOCIAL_DIALOG_COPY = {
    "fr": {
        "title": "Suivre le développement",
        "close": "Fermer",
        "github_repository": "Donner une étoile au dépôt CyberShield",
        "open_error": "Le navigateur n'a pas pu être ouvert. Vous pouvez réessayer.",
        "save_error": "Le lien s'est ouvert, mais sa mémorisation locale a échoué.",
        "privacy": "Invitation facultative · aucune donnée n'est envoyée.",
    },
    "en": {
        "title": "Follow the project",
        "close": "Close",
        "github_repository": "Star the CyberShield repository",
        "open_error": "The browser could not be opened. You can try again.",
        "save_error": "The link opened, but its local state could not be saved.",
        "privacy": "Optional invitation · no data is sent.",
    },
    "es": {
        "title": "Sigue el proyecto",
        "close": "Cerrar",
        "github_repository": "Da una estrella al repositorio CyberShield",
        "open_error": "No se pudo abrir el navegador. Puedes intentarlo de nuevo.",
        "save_error": "El enlace se abrió, pero no se pudo guardar localmente.",
        "privacy": "Invitación opcional · no se envían datos.",
    },
    "ar": {
        "title": "تابع المشروع",
        "close": "إغلاق",
        "github_repository": "أضف نجمة إلى مستودع CyberShield",
        "open_error": "تعذر فتح المتصفح. يمكنك المحاولة مجددًا.",
        "save_error": "فُتح الرابط، لكن تعذر حفظ حالته محليًا.",
        "privacy": "دعوة اختيارية · لا تُرسل أي بيانات.",
    },
}

SOCIAL_SITE_COPY = {
    "fr": {
        "title": "Suivre le projet",
        "body": "Retrouvez les actualités et les projets du développeur sur ses profils publics.",
        "github_star": "Étoiler le dépôt CyberShield",
        "footer_title": "Réseaux sociaux",
    },
    "en": {
        "title": "Follow the project",
        "body": "Find project updates and the developer's work on these public profiles.",
        "github_star": "Star the CyberShield repository",
        "footer_title": "Social profiles",
    },
    "es": {
        "title": "Sigue el proyecto",
        "body": "Consulta novedades y proyectos del desarrollador en sus perfiles públicos.",
        "github_star": "Da una estrella al repositorio CyberShield",
        "footer_title": "Redes sociales",
    },
    "ar": {
        "title": "تابع المشروع",
        "body": "اطّلع على أخبار المشروع وأعمال المطور عبر ملفاته العامة.",
        "github_star": "أضف نجمة إلى مستودع CyberShield",
        "footer_title": "الحسابات الاجتماعية",
    },
}

SOCIAL_PROMOTION_POLICY = {
    "minimum_runtime_seconds": 300,
    "minimum_idle_seconds": 60,
    "minimum_interval_hours": 72,
    "probability_per_eligible_session": 0.2,
    "maximum_promotions_per_session": 1,
    "check_interval_ms": 30_000,
}


def locale_for_name(locale_name: str) -> str:
    language = locale_name.replace("-", "_").split("_", 1)[0].lower()
    return language if language in SOCIAL_DIALOG_COPY else "fr"


def validate_social_catalog() -> None:
    items = SOCIAL_LINKS["items"]
    ids = {item["id"] for item in items}
    if ids != {"github", "linkedin", "instagram", "tiktok"}:
        raise ValueError("The social catalog must contain exactly four known profiles")
    if set(SOCIAL_DIALOG_COPY) != {"fr", "en", "es", "ar"}:
        raise ValueError("Social dialog copy must cover all website locales")
    if set(SOCIAL_SITE_COPY) != set(SOCIAL_DIALOG_COPY):
        raise ValueError("Social site copy must cover all website locales")

    expected_urls = {
        "github": "https://github.com/oussamaouchefounedim-spec",
        "linkedin": "https://www.linkedin.com/in/oussama-ouchefounedim-703275280/",
        "instagram": "https://www.instagram.com/ossamaouchefoun/",
        "tiktok": "https://www.tiktok.com/@ouch_ouss",
    }
    for item in items:
        if set(item["description"]) != set(SOCIAL_DIALOG_COPY):
            raise ValueError(f"Missing localized description for {item['id']}")
        if set(item["message"]) != set(SOCIAL_DIALOG_COPY):
            raise ValueError(f"Missing localized message for {item['id']}")
        if set(item["button"]) != set(SOCIAL_DIALOG_COPY):
            raise ValueError(f"Missing localized button for {item['id']}")
        parts = urlsplit(item["url"])
        if (
            parts.scheme != "https"
            or item["url"] != expected_urls[item["id"]]
            or parts.hostname != urlsplit(expected_urls[item["id"]]).hostname
            or parts.username
            or parts.password
            or parts.port
            or parts.query
            or parts.fragment
        ):
            raise ValueError(f"Social URL is outside the configured HTTPS host: {item['id']}")

    repository = urlsplit(SOCIAL_LINKS["repository_url"])
    github = next(item for item in items if item["id"] == "github")
    profile = urlsplit(github["url"])
    if (
        repository.scheme != "https"
        or repository.hostname != "github.com"
        or repository.path != "/oussamaouchefounedim-spec/CyberShield"
        or profile.path != "/oussamaouchefounedim-spec"
        or repository.query
        or repository.fragment
    ):
        raise ValueError("GitHub profile/repository URLs do not match the verified project")

    if SOCIAL_LINKS["repository_url"] != (
        "https://github.com/oussamaouchefounedim-spec/CyberShield"
    ):
        raise ValueError("GitHub repository URL does not match the verified project")

    if SOCIAL_PROMOTION_POLICY["maximum_promotions_per_session"] != 1:
        raise ValueError("Social promotions may be shown at most once per session")
    probability = SOCIAL_PROMOTION_POLICY["probability_per_eligible_session"]
    if type(probability) not in (int, float) or not 0 < probability < 1:
        raise ValueError("Social promotion probability must be between zero and one")


validate_social_catalog()
