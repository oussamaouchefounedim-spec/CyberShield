"""Add the reviewed desktop design note to each localized download page."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PAGES = {
    "docs/index.html": (
        '<section class="wrap" id="design-system"><span class="tag">Interface CyberShield 4.0</span>'
        "<h2>Un style cohérent sur Windows et Linux</h2>"
        "<p>L’application de bureau partage une palette, des composants et une navigation harmonisés sur Windows et Linux. "
        "Les contrôles et les résultats affichés restent liés aux données réelles de CyberShield.</p>"
        "<p>Android nécessite une édition dédiée adaptée au tactile ; elle n’est pas encore proposée au téléchargement.</p></section>"
    ),
    "docs/en/index.html": (
        '<section class="wrap" id="design-system"><span class="tag">CyberShield 4.0 interface</span>'
        "<h2>A consistent look on Windows and Linux</h2>"
        "<p>The desktop app shares a coordinated palette, components and navigation on Windows and Linux. "
        "Displayed controls and results remain connected to real CyberShield data.</p>"
        "<p>Android requires a dedicated touch-friendly edition; it is not yet available for download.</p></section>"
    ),
    "docs/es/index.html": (
        '<section class="wrap" id="design-system"><span class="tag">Interfaz CyberShield 4.0</span>'
        "<h2>Un diseño coherente en Windows y Linux</h2>"
        "<p>La aplicación de escritorio comparte una paleta, componentes y navegación armonizados en Windows y Linux. "
        "Los controles y resultados mostrados siguen conectados a datos reales de CyberShield.</p>"
        "<p>Android requiere una edición específica adaptada al tacto; todavía no está disponible para descargar.</p></section>"
    ),
    "docs/ar/index.html": (
        '<section class="wrap" id="design-system"><span class="tag">واجهة CyberShield 4.0</span>'
        "<h2>تصميم متناسق على Windows وLinux</h2>"
        "<p>يشترك تطبيق سطح المكتب في الألوان والمكوّنات والتنقّل على Windows وLinux. "
        "وتظل النتائج المعروضة مرتبطة ببيانات CyberShield الفعلية.</p>"
        "<p>يتطلب Android إصدارًا مستقلًا ملائمًا للمس؛ وهو غير متاح للتنزيل حاليًا.</p></section>"
    ),
}
NEEDLE = '<div class="band"><section class="wrap split" id="tour">'


def update_site(root: Path = ROOT) -> None:
    for relative, section in PAGES.items():
        page = root / relative
        content = page.read_text(encoding="utf-8")
        if 'id="design-system"' in content:
            if section not in content:
                raise ValueError(
                    f"Design section differs from expected content: {relative}"
                )
            continue
        if content.count(NEEDLE) != 1:
            raise ValueError(f"Unexpected site structure: {relative}")
        page.write_text(content.replace(NEEDLE, section + NEEDLE, 1), encoding="utf-8")


if __name__ == "__main__":
    update_site()
