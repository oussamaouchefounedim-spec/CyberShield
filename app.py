import json
import os
import queue
import sqlite3
import sys
import threading
import time
import uuid
from collections import deque
from datetime import UTC, datetime
from pathlib import Path

import psutil
from cryptography.fernet import InvalidToken
from PySide6.QtCore import (
    QBuffer,
    QEvent,
    QIODevice,
    QLocale,
    QLockFile,
    QStandardPaths,
    QTimer,
    QUrl,
)
from PySide6.QtGui import QDesktopServices, QFont, QPageSize, QPainter, QPdfWriter
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QFileDialog,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QProgressBar,
    QSystemTrayIcon,
    QTableWidget,
    QTableWidgetItem,
    QWidget,
)

import activity
import offline
import protection
from about_dialog import AboutDialog
from assistant_ai import Assistant
from contracts import ScanReport, ScanRequest, ScanState
from design import (
    AMBER,
    BLUE,
    CSS,
    MINT,
    Hero,
    QColor,
    QFrame,
    Qt,
    box,
    brand_icon,
    button,
    card,
    glyph,
    label,
)
from engine import IncidentWriter, Store, regular
from product_metadata import PRODUCT_METADATA
from security_core import Core, State, health
from social_dialog import SocialInvitationDialog
from social_links import SOCIAL_LINKS, SOCIAL_PROMOTION_POLICY, locale_for_name
from social_promotions import SocialPromotionScheduler, SocialPromotionStore
from url_dialog import URLDialog

MUTED = "#98aac7"
PAGES = [
    ("home", "Vue d’ensemble"),
    ("scan", "Analyses"),
    ("alert", "Alertes"),
    ("pulse", "Surveillance"),
    ("lock", "Quarantaine"),
    ("time", "Historique"),
    ("list", "Journal"),
    ("gear", "Paramètres"),
]
STATS = """SELECT s.id,datetime(s.started,'localtime'),s.root,s.state,
 coalesce(sum(r.score>=0 AND t.status IS NULL),0),coalesce(sum(r.score>0),0),
 coalesce(sum(t.status='excluded'),0),coalesce(sum(t.status IN ('partial','error')),0),
 coalesce(sum(r.score<0 AND t.status IS NULL),0)
 FROM scans s LEFT JOIN results r ON r.scan=s.id LEFT JOIN result_status t ON t.scan=r.scan AND t.entry=r.rowid """


def export_report(db, sid, path, ext):
    report = ScanReport.from_store(db, sid)
    public_report = report.to_dict(redact_paths=True)
    policy_text = (
        f" · politique {report.policy.policy_id} v{report.policy.policy_version} "
        f"#{report.policy.fingerprint[:16]}"
        if report.policy
        else " · politique historique inconnue"
    )
    summary = (
        f"Analyse {sid} • {report.state.value} • {report.files_analyzed} fichiers analysés"
        + policy_text
    )
    counts = (
        f"{report.results_persisted} résultats / {len(report.findings)} indices / "
        f"{report.excluded} exclus / {report.errors} erreurs / "
        f"{report.errors + report.incomplete} incomplets "
        f"({report.errors} erreurs, {report.incomplete} moteurs/limites) / "
        f"{report.duration_ms if report.duration_ms is not None else 'inconnue'} ms"
    )
    rows = db.execute(
        "SELECT r.score,r.sha,r.entropy FROM results r "
        "WHERE r.scan=? ORDER BY r.rowid",
        (sid,),
    )
    public_entries = public_report["entries"]
    if ext == "json":
        document = {
            "analyse": summary,
            "bilan": counts,
            "rapport": public_report,
            "r\u00e9sultats": [
                {
                    "fichier": public_entries[index - 1]["path"],
                    "score": row[0],
                    "sha256": row[1],
                    "entropie": row[2],
                    "motif": public_entries[index - 1]["reason"],
                    "\u00e9tat": public_entries[index - 1]["status"],
                }
                for index, row in enumerate(rows, 1)
            ],
        }
        with open(path, "xb") as output:
            output.write(json.dumps(document, ensure_ascii=False, indent=2).encode("utf-8"))
        return

    # Qt creates the PDF in memory first so the final path is still opened
    # exclusively; an existing report is never overwritten.
    buffer = QBuffer()
    buffer.open(QIODevice.OpenModeFlag.WriteOnly)
    pdf = QPdfWriter(buffer)
    pdf.setPageSize(QPageSize(QPageSize.PageSizeId.A4))
    pdf.setResolution(72)
    painter = QPainter(pdf)
    if not painter.isActive():
        buffer.close()
        raise OSError("Impossible d'initialiser le g\u00e9n\u00e9rateur PDF")

    page_width = pdf.width()
    page_height = pdf.height()
    bottom = page_height - 48

    def header(painter):
        painter.setFont(QFont("Sans Serif", 18, QFont.Weight.Bold))
        painter.drawText(32, 48, "CyberShield    /    Rapport local")
        painter.setFont(QFont("Sans Serif", 10))
        painter.drawText(32, 78, summary[: page_width // 5])
        painter.drawText(
            32,
            96,
            f"D\u00e9but {report.started_at or 'inconnu'} | Fin {report.finished_at or 'inconnue'} | Cible {report.target_type}",
        )
        painter.drawText(32, 114, counts[: page_width // 5])
        policy = public_report.get("policy")
        y_status = 132
        if policy:
            settings = {setting["name"]: setting["value"] for setting in policy["settings"]}
            key_settings = (
                f"Limite {settings['scan.max_file_bytes']} octets | "
                f"YARA {settings['yara.timeout_seconds']} s | "
                f"fichiers simultan\u00e9s {settings['scan.file_workers']} | "
                f"archives d\u00e9compress\u00e9es {settings['archives.decompress']} | "
                f"liens suivis {settings['filesystem.follow_symlinks']} | "
                f"paquet v{settings['rules.active_pack_version']}"
            )
            painter.setFont(QFont("Sans Serif", 8))
            painter.drawText(32, y_status, key_settings[: page_width // 5])
            y_status += 14
        painter.setFont(QFont("Sans Serif", 8))
        for engine in public_report["engines"]:
            line = f"{engine['name']}: {engine['status']} - {engine['reason']}"
            painter.drawText(32, y_status, line[: page_width // 5])
            y_status += 12
        return y_status + 12

    try:
        y = header(painter)
        for index, (score, sha, entropy) in enumerate(rows, 1):
            item = public_entries[index - 1]
            if y + 32 > bottom:
                if not pdf.newPage():
                    raise OSError("Impossible de cr\u00e9er une page PDF")
                y = header(painter)
            painter.setFont(QFont("Sans Serif", 9))
            painter.drawText(
                32,
                y,
                f"{score} [{item['status']}] {item['path']}  {item['reason'][:45]}",
            )
            painter.setFont(QFont("Monospace", 8))
            painter.drawText(32, y + 13, sha)
            y += 34
    finally:
        painter.end()

    del painter
    del pdf
    pdf_bytes = bytes(buffer.data())
    buffer.close()
    with open(path, "xb") as output:
        output.write(pdf_bytes)


class App(QWidget):
    def __init__(self, base):
        super().__init__()
        self.store = Store(base)
        self.db = self.store.db
        with self.db:
            interrupted = self.db.execute(
                "SELECT id FROM scans WHERE state='En cours'"
            ).fetchall()
            self.db.execute(
                "UPDATE scans SET state='Interrompue' WHERE state='En cours'"
            )
            recovered_at = datetime.now(UTC).isoformat()
            for (scan_id,) in interrupted:
                details = self.db.execute(
                    "SELECT limits_json FROM scan_contracts WHERE scan=?", (scan_id,)
                ).fetchone()
                if details:
                    limits = json.loads(details[0])
                    limits.append("L'application précédente s'est arrêtée avant la fin")
                    self.db.execute(
                        "UPDATE scan_contracts SET state='FAILED',finished_at=?,"
                        "limits_json=?,duration_ms=NULL WHERE scan=?",
                        (recovered_at, json.dumps(limits, ensure_ascii=False), scan_id),
                    )
        self.setWindowTitle("CyberShield • Centre de sécurité")
        self.setWindowIcon(brand_icon(48))
        self.setStyleSheet(CSS)
        area = QApplication.primaryScreen().availableGeometry()
        self.resize(min(1180, area.width() - 20), min(780, area.height() - 50))
        self.setMinimumSize(950, 620)
        self.busy = False
        self.watch = None
        self.stop = threading.Event()
        self.events = queue.Queue()
        self.sid = None
        self.page = 0
        self.trail = deque(maxlen=80)
        self.table_view = None
        self.processes = set()
        self.volumes = set()
        self.security_events = queue.Queue()
        self.installer = None
        self.tracked = []
        self.processed = self.skipped = self.detected = self.partial_count = 0
        self.install_state = "Arrêtée"
        self.net_worker = None
        self.socket_rows = []
        self.net_state = "Lecture des connexions…"
        self.core = Core(self.store.base)
        self.notifications = self.core.notifications
        self.social_store = SocialPromotionStore(self.store.base)
        self.social_scheduler = SocialPromotionScheduler(self.social_store)
        self.social_session_id = uuid.uuid4().hex
        self.social_locale = locale_for_name(QLocale.system().name())
        self.social_started_at = time.monotonic()
        self.last_user_interaction = self.social_started_at
        self.social_dialog = None
        self.last_health = {}
        self.watch_failed = self.install_failed = self.install_ready = False
        self.model_state = State.LOADING
        self.state_labels = {}
        self.structured = False
        self.tray = QSystemTrayIcon(self.windowIcon(), self)
        self.tray.setToolTip("CyberShield")
        self.incident_notified = {}
        self.notification_page = 2
        self.tray.messageClicked.connect(self.open_notification)
        self.tray.activated.connect(
            lambda reason: (
                self.open_alerts() if reason == QSystemTrayIcon.Trigger else None
            )
        )
        if QSystemTrayIcon.isSystemTrayAvailable():
            self.tray.show()
        outer = box(self, True, 0, 0)
        rail = QFrame()
        rail.setObjectName("rail")
        rail.setFixedWidth(220)
        outer.addWidget(rail)
        nav = box(rail, False, 14, 4)
        logo = box(None, True, 5, 8)
        brand_mark = QLabel()
        brand_mark.setPixmap(brand_icon(32).pixmap(32, 32))
        brand_mark.setAccessibleName("Icône officielle CyberShield")
        logo.addWidget(brand_mark)
        logo.addWidget(label("CyberShield", 20, "white", 700))
        logo.addStretch()
        nav.addLayout(logo)
        self.links = []
        for i, (sym, name) in enumerate(PAGES):
            if i in (0, 5):
                nav.addSpacing(12)
                nav.addWidget(
                    label("   PROTECTION" if not i else "   GESTION", 11, MUTED, 700)
                )
                nav.addSpacing(4)
            b = button("  " + name, lambda i=i: self.show_page(i), sym, "nav")
            b.setCheckable(True)
            nav.addWidget(b)
            self.links.append(b)
        nav.addStretch()
        about_button = button("  À propos", self.show_about)
        about_button.setIcon(brand_icon(24))
        about_button.setAccessibleName("À propos de CyberShield")
        nav.addWidget(about_button)
        self.urls = URLDialog(self)
        nav.addWidget(button("  Web et e-mails", self.urls.open, "scan"))
        self.assistant = Assistant(self)
        nav.addWidget(
            button("  Assistant IA", self.assistant.open_mode, "pulse", "primary")
        )
        nav.addWidget(label("  ●   Moteur local", 13, MINT, 600))
        nav.addWidget(label(f"  v{PRODUCT_METADATA['app_ui_version']}   /   Expérimental", 12, MUTED))
        self.main = box(None, False, 25, 15)
        outer.addLayout(self.main, 1)
        top = box(None, True)
        self.back = button("←  Retour", self.go_back)
        self.back.setShortcut("Alt+Left")
        self.back.setToolTip("Revenir à l’écran précédent (Alt + ←)")
        top.addWidget(self.back)
        self.title = label("", 26, "white", 700)
        top.addWidget(self.title)
        top.addStretch()
        self.badge = label("", 13, MINT, 600)
        top.addWidget(self.badge)
        self.main.addLayout(top)
        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setTextVisible(False)
        self.progress.setFixedHeight(5)
        self.progress.hide()
        self.main.addWidget(self.progress)
        self.body = None
        status = box(None, True)
        self.status = label(
            "Version expérimentale  •  Gardez votre antivirus actif", 13, MUTED
        )
        status.addWidget(self.status, 1)
        self.cancel = button("Annuler", self.stop.set)
        self.cancel.hide()
        status.addWidget(self.cancel)
        self.main.addLayout(status)
        self.core_warning = label("", 13, AMBER)
        self.core_warning.setWordWrap(True)
        self.main.addWidget(self.core_warning)
        recovered_quarantines = self.store.recover_quarantines()
        self.show_page(0)
        if self.store.recover_restores():
            self.status.setText(
                "Nettoyage de restauration incomplet · vérifiez le coffre"
            )
        elif recovered_quarantines:
            self.status.setText(
                f"{recovered_quarantines} opération(s) de quarantaine interrompue(s) · vérification requise"
            )
        self.incident_writer = IncidentWriter(self.store.base)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.poll)
        self.timer.start(300)
        self.monitor = QTimer(self)
        self.monitor.timeout.connect(self.sample)
        self.monitor.start(3000)
        self.application = QApplication.instance()
        self.application.installEventFilter(self)
        self.social_timer = QTimer(self)
        self.social_timer.setInterval(SOCIAL_PROMOTION_POLICY["check_interval_ms"])
        self.social_timer.timeout.connect(self.check_social_promotion)
        self.social_timer.start()

    def eventFilter(self, watched, event):
        if event.type() in (
            QEvent.Type.MouseButtonPress,
            QEvent.Type.KeyPress,
            QEvent.Type.Wheel,
            QEvent.Type.TouchBegin,
            QEvent.Type.TabletPress,
        ):
            self.last_user_interaction = time.monotonic()
        return super().eventFilter(watched, event)

    def social_prompt_is_safe(self):
        status_text = self.status.text().casefold()
        critical_status_markers = (
            "erreur",
            "?chec",
            "?chou?",
            "incomplet",
            "impossible",
            "failed",
            "error",
            "critical",
        )
        if any(marker in status_text for marker in critical_status_markers):
            return False
        if (
            not self.isVisible()
            or not self.isActiveWindow()
            or self.isMinimized()
            or self.page != 0
            or self.busy
            or self.progress.isVisible()
            or self.watch is not None
            or (self.installer is not None and self.installer.is_alive())
            or self.watch_failed
            or self.install_failed
            or bool(self.core_warning.text().strip())
            or self.model_state in (State.LOADING, State.ERROR)
            or (self.social_dialog is not None and self.social_dialog.isVisible())
        ):
            return False
        if self.application.activeModalWidget() or self.application.activePopupWidget():
            return False
        return not isinstance(self.application.focusWidget(), QLineEdit)

    def check_social_promotion(self):
        if self.social_dialog is not None:
            return
        now = time.monotonic()
        social_id = self.social_scheduler.choose(
            now=datetime.now(UTC),
            runtime_seconds=now - self.social_started_at,
            idle_seconds=now - self.last_user_interaction,
            safe_to_show=self.social_prompt_is_safe(),
            session_id=self.social_session_id,
        )
        if social_id is None:
            return
        self.social_dialog = SocialInvitationDialog(
            social_id,
            open_target=self.open_social_target,
            locale=self.social_locale,
            parent=self,
        )
        self.social_dialog.finished.connect(self.social_dialog_finished)
        self.social_dialog.show()

    def open_social_target(self, social_id, target):
        item = next(
            (entry for entry in SOCIAL_LINKS["items"] if entry["id"] == social_id),
            None,
        )
        if item is None:
            return False
        if target == "profile":
            url = item["url"]
        elif social_id == "github" and target == "repository":
            url = SOCIAL_LINKS["repository_url"]
        else:
            return False
        if not QDesktopServices.openUrl(QUrl(url)):
            return False
        try:
            self.social_store.mark_opened(social_id)
        except (OSError, PermissionError, ValueError):
            return None
        return True

    def show_about(self):
        dialog = AboutDialog(open_target=self.open_social_target, parent=self)
        dialog.exec()

    def social_dialog_finished(self, _result):
        self.social_dialog = None
        self.last_user_interaction = time.monotonic()

    def go_back(self):
        if not self.trail:
            return
        page, sid, query, selected = self.trail.pop()
        self.show_page(page, sid=sid, returning=True)
        if self.table_view is not None:
            self.search.setText(query)
            if selected is not None:
                for i in range(self.table_view.rowCount()):
                    if self.table_view.item(i, 0).data(Qt.UserRole) == selected:
                        self.table_view.selectRow(i)
                        self.table_view.scrollToItem(self.table_view.item(i, 0))
                        break

    def show_page(self, n, *, sid=None, returning=False):
        if n == 8 and sid is None:
            sid = self.sid
        if not returning and (n, sid) != (self.page, self.sid):
            query, selected = "", None
            if self.table_view is not None:
                query = self.search.text()
                items = self.table_view.selectedItems()
                if items:
                    selected = items[0].data(Qt.UserRole)
            self.trail.append((self.page, self.sid, query, selected))
        self.back.setVisible(bool(self.trail))
        self.table_view = None
        self.sid = sid
        self.page = n
        for i, b in enumerate(self.links):
            b.setChecked(i == n or (n == 8 and i == 1) or (n == 11 and i == 2))
        self.title.setText(PAGES[n][1] if n < 8 else f"Analyse nº {self.sid}")
        if n == 11:
            self.title.setText("Incidents de surveillance")
        if n in (9, 10):
            self.title.setText("Réseau TCP / UDP" if n == 9 else "Installations")
            self.links[3].setChecked(True)
        self.state_labels = {}
        self.refresh_health()
        if self.body:
            self.main.removeWidget(self.body)
            self.body.hide()
            self.body.deleteLater()
        self.body = QWidget()
        self.main.insertWidget(1, self.body, 1)
        self.layout_body = box(self.body, False, 0, 16)
        [
            self.dashboard,
            self.analyses,
            self.results,
            self.guard,
            self.vault,
            self.history,
            self.audit,
            self.settings,
            self.results,
            self.network,
            self.installations,
            self.incidents,
        ][n]()

    def refresh_health(self):
        watch = self.watch
        files = health(
            watch.observer if watch else None,
            failed=self.watch_failed or bool(watch and not watch.folder.is_dir()),
            degraded=bool(watch and watch.degraded),
        )
        install = health(
            self.installer,
            failed=self.install_failed,
            ready=self.install_ready
            and not (self.installer and self.installer.stop_event.is_set()),
        )
        states = {"files": files, "install": install, "models": self.model_state}
        for key, state in states.items():
            if self.last_health.get(key) != state:
                self.core.emit(key, state.name.lower())
            if (
                key in self.state_labels
                and self.state_labels[key].text() != state.value
            ):
                item = self.state_labels[key]
                item.setText(state.value)
                item.setStyleSheet(
                    f"color:{MINT if state == State.ON else AMBER};font-size:13px"
                )
        self.last_health = states
        if State.ERROR in (files, install):
            text = "Surveillance en erreur"
        elif State.LOADING in (files, install):
            text = "Transition en cours"
        elif files == State.DEGRADED:
            text = "Surveillance dégradée · analyse complète conseillée"
        elif files == install == State.ON:
            text = "Fichiers et installations actifs"
        elif files == State.ON:
            text = "Fichiers uniquement"
        elif install == State.ON:
            text = "Installations uniquement"
        else:
            text = "Surveillance inactive"
        if self.badge.text() != text:
            self.badge.setText(text)
            self.badge.setStyleSheet(
                f"color:{MINT if files == install == State.ON else AMBER};font-size:13px;font-weight:600"
            )
        errors = " · ".join(filter(None, [self.core.config_error, self.core.log_error]))
        self.core_warning.setText(errors)
        self.core_warning.setVisible(bool(errors))
        if self.installer and install == State.ERROR:
            self.install_state = "En erreur"

    def dashboard(self):
        l = self.layout_body
        row = self.db.execute(
            STATS + "WHERE s.id=(SELECT max(id) FROM scans) GROUP BY s.id"
        ).fetchone()
        try:
            offline.session("temporal.onnx")
            offline.temporal_threshold()
            self.model_state = State.ON
        except Exception:  # noqa: BLE001 - les moteurs natifs lèvent aussi des erreurs spécifiques
            self.model_state = State.ERROR
        self.refresh_health()
        hero = Hero()
        hero.setMinimumHeight(195)
        content = box(hero, False, 25, 8)
        content.addStretch()
        content.addWidget(
            label(
                "SCANNER LOCAL    /    WINDOWS" if os.name == "nt" else "SCANNER LOCAL",
                11,
                "#89caff",
                700,
            )
        )
        content.addWidget(
            label(
                "Analyse en cours…" if self.busy else "Analyse à la demande",
                28,
                "white",
                700,
            )
        )
        content.addWidget(
            label(
                "Dernière analyse  •  " + row[1] + "  ·  " + row[3]
                if row
                else "Lancez une première analyse de vos téléchargements.",
                14,
                "#c0d2f3",
            )
        )
        content.addSpacing(8)
        actions = box(None, True)
        actions.addWidget(button("  Analyse rapide", self.quick, "scan", "primary"))
        actions.addWidget(button("  Choisir un dossier", self.folder, "folder"))
        actions.addWidget(button("Réseau", lambda: self.show_page(9)))
        actions.addWidget(button("Installations", lambda: self.show_page(10)))
        actions.addStretch()
        content.addLayout(actions)
        content.addStretch()
        l.addWidget(hero, 3)
        metrics = box(None, True, 0, 14)
        count = self.db.execute("SELECT count(*) FROM vault").fetchone()[0]
        for name, val, sym, color in [
            ("Fichiers analysés", row[4] if row else 0, "file", BLUE),
            ("Alertes détectées", row[5] if row else 0, "alert", AMBER),
            ("Copies au coffre", count, "lock", MINT),
        ]:
            f, c = card(True, 16)
            c.addWidget(glyph(sym, color, 27))
            v = box(None, False, 0, 2)
            v.addWidget(label(f"{val:,}".replace(",", " "), 24, "white", 700))
            v.addWidget(label(name, 13, MUTED))
            c.addLayout(v, 1)
            metrics.addWidget(f, 1)
        l.addLayout(metrics)
        bottom = box(None, True, 0, 14)
        f, c = card()
        c.addWidget(label("Activité récente", 17, "white", 650))
        rows = self.db.execute(
            "SELECT id,root,datetime(started,'localtime'),state FROM scans ORDER BY id DESC LIMIT 3"
        ).fetchall()
        if not rows:
            c.addWidget(label("Aucune analyse enregistrée", 14, MUTED))
            c.addWidget(label("Les résultats apparaîtront ici.", 13, MUTED))
        for sid, path, date, state in rows:
            r = box(None, True)
            r.addWidget(glyph("scan", BLUE, 17))
            r.addWidget(label((Path(path).name or path)[:20], 13), 1)
            r.addWidget(label(date[5:16], 12, MUTED))
            r.addWidget(label(state, 12, MINT if state == "Terminée" else AMBER))
            c.addLayout(r)
        c.addStretch()
        c.addWidget(button("  Voir l’historique", lambda: self.show_page(5), "time"))
        bottom.addWidget(f, 6)
        f, c = card()
        c.addWidget(label("État des modules", 17, "white", 650))
        try:
            pack = protection.current(self.db)
        except Exception:  # noqa: BLE001 - les paquets peuvent échouer dans plusieurs bibliothèques natives
            self.core.emit("rules", "error")
            c.addWidget(
                label("Paquet invalide • restaurez la version précédente", 13, AMBER)
            )
            bottom.addWidget(f, 5)
            l.addLayout(bottom, 3)
            return
        for k, key in [
            ("SHA-256 et YARA", None),
            ("Fichiers", "files"),
            ("EMBER · PE32 / PE64", "models"),
            ("Installations", "install"),
        ]:
            r = box(None, True)
            r.addWidget(label(k, 13, MUTED))
            r.addStretch()
            item = label(f"Chargés · v{pack.version}", 13, MINT, 600)
            if key:
                self.state_labels[key] = item
            r.addWidget(item)
            c.addLayout(r)
        self.refresh_health()
        c.addStretch()
        bottom.addWidget(f, 5)
        l.addLayout(bottom, 3)

    def tile(self, title, desc, sym, action, fn):
        f, c = card(True, 16)
        c.addWidget(glyph(sym, BLUE, 26))
        v = box(None, False, 0, 5)
        v.addWidget(label(title, 16, "white", 650))
        d = label(desc, 13, MUTED)
        d.setWordWrap(True)
        v.addWidget(d)
        c.addLayout(v, 1)
        c.addWidget(button(action, fn))
        self.layout_body.addWidget(f)

    def analyses(self):
        self.tile(
            "Analyse rapide",
            "Téléchargements et démarrage utilisateur si disponible.",
            "scan",
            "Lancer",
            self.quick,
        )
        self.tile(
            "Fichier individuel",
            "Vérifier une empreinte et les règles locales.",
            "file",
            "Parcourir",
            self.file,
        )
        self.tile(
            "Dossier ou support USB",
            "Choisir un répertoire ou la racine du support.",
            "folder",
            "Parcourir",
            self.folder,
        )
        self.tile(
            "Volume principal",
            "Toutes les zones accessibles du volume personnel.",
            "drive",
            "Analyser",
            lambda: self.start(Path.home().anchor),
        )
        self.layout_body.addWidget(
            label(
                "Limite de 64 Mio par fichier. Les archives restent compressées.",
                13,
                AMBER,
            )
        )
        self.layout_body.addStretch()

    def quick(self):
        folder = Path(
            QStandardPaths.writableLocation(QStandardPaths.DownloadLocation)
            or Path.home() / "Downloads"
        )
        targets = [folder]
        if os.name == "nt" and os.getenv("APPDATA"):
            startup = (
                Path(os.environ["APPDATA"])
                / "Microsoft/Windows/Start Menu/Programs/Startup"
            )
            if startup.is_dir():
                targets.append(startup)
        self.start(folder, targets, "Rapide")

    def file(self):
        self.start(QFileDialog.getOpenFileName(self, "Choisir un fichier")[0])

    def folder(self):
        self.start(QFileDialog.getExistingDirectory(self, "Dossier ou support USB"))

    def start(self, path, targets=None, source="Manuelle"):
        if not path:
            return
        if self.busy:
            self.status.setText("Une analyse est déjà en cours.")
            return
        self.busy = True
        self.stop.clear()
        self.progress.show()
        self.cancel.show()
        self.status.setText(f"{source}  •  Analyse en cours…")
        if self.page == 0:
            self.show_page(0)

        def run():
            try:
                worker = Store(self.store.base)
                try:
                    normalized_targets = (
                        None if targets is None else tuple(Path(p) for p in targets)
                    )
                    policy = worker.prepare_policy_snapshot(
                        Path(path),
                        excluded=(),
                        targets=normalized_targets,
                        source=source,
                    )
                    request = ScanRequest(
                        root=Path(path),
                        targets=normalized_targets,
                        source=source,
                        schema_version=2,
                        policy_id=policy.policy_id,
                        policy_version=policy.policy_version,
                        policy_fingerprint=policy.fingerprint,
                    )
                    sid = worker.scan(
                        request.root,
                        self.stop,
                        lambda n: self.events.put(("progress", n)),
                        excluded=request.excluded,
                        targets=request.targets,
                        source=request.source,
                        policy_snapshot=policy,
                    )
                    report = ScanReport.from_store(worker.db, sid)
                finally:
                    worker.db.close()
                self.events.put((source, report))
            except Exception as e:  # noqa: BLE001 - frontière du thread de scan, erreur transmise à Qt
                self.events.put(("error", str(e) or type(e).__name__))

        threading.Thread(target=run).start()

    def poll(self):
        self.poll_security()
        self.refresh_health()
        if self.page == 10:
            self.install_stats()
        while not self.events.empty():
            kind, val = self.events.get()
            if kind == "progress":
                self.status.setText(f"Analyse en cours  •  {val} éléments traités")
                continue
            self.busy = False
            self.progress.hide()
            self.cancel.hide()
            if kind == "error":
                self.core.emit("scan", "error")
                self.status.setText("Erreur  •  " + val[:84])
                continue
            sid = val.scan_id
            row = self.db.execute(
                STATS + "WHERE s.id=? GROUP BY s.id", (sid,)
            ).fetchone()
            report = ScanReport.from_store(self.db, sid)
            self.status.setText(
                f"{report.state.value}   /   {report.files_analyzed} analysés   •   "
                f"{len(report.findings)} indices   •   {report.excluded} exclus • "
                f"{report.errors} erreurs • {report.incomplete} incomplets • "
                f"{report.duration_ms if report.duration_ms is not None else 'durée inconnue'} ms"
            )
            if report.state != ScanState.COMPLETE:
                self.core.emit("scan", "warning")
            if kind != "Surveillance":
                self.show_page(8, sid=sid)
            elif self.page == 0:
                self.show_page(0)
            if row[5]:
                self.notify_result(
                    self.db.execute(
                        "SELECT score,path,reason FROM results WHERE scan=? AND score>0 ORDER BY score DESC LIMIT 1",
                        (sid,),
                    ).fetchall(),
                    kind,
                )
        self.drain_watch(take_files=not self.busy)

        if self.incident_writer.changed.is_set():
            self.incident_writer.changed.clear()
            if self.incident_writer.error:
                self.status.setText(self.incident_writer.error)
            if self.page == 11:
                query = self.search.text()
                selected = self.table_view.selectedItems()
                uid = selected[0].data(Qt.UserRole) if selected else None
                self.show_page(11)
                self.search.setText(query)
                if uid is not None:
                    for i in range(self.table_view.rowCount()):
                        if self.table_view.item(i, 0).data(
                            Qt.UserRole
                        ) == uid and not self.table_view.isRowHidden(i):
                            self.table_view.selectRow(i)
                            break

    def drain_watch(self, take_files=False):
        if self.watch:
            paths, flags = self.watch.drain(take_files=take_files and not self.busy)
            for flag, reason in zip(
                flags,
                [
                    self.watch.pattern + " · activité à vérifier, cause inconnue",
                    f"File saturée · {self.watch.last_dropped} événements non analysés · analyse manuelle conseillée",
                ],
            ):
                if flag:
                    metrics = self.watch.metrics()
                    reason += (
                        f" · état {metrics['state']} · événements reçus {metrics['events_received']}"
                        f" · chemins analysés {metrics['paths_processed']}"
                        f" · perdus cumulés {metrics['events_dropped_total']}"
                    )
                    if metrics["alert_latency_p95_ms"] is not None:
                        reason += f" · latence alerte p95 {metrics['alert_latency_p95_ms']} ms"
                    if not self.incident_writer.submit("Surveillance · " + reason):
                        reason += f" · {self.incident_writer.last_refusal} · refus nº {self.incident_writer.refused}"
                    now = time.monotonic()
                    categories = [
                        name
                        for name in (
                            "Renommages",
                            "Suppressions",
                            "Écritures",
                            "File saturée",
                        )
                        if name in reason
                    ]
                    if (
                        self.notifications
                        and any(
                            now >= self.incident_notified.get(k, 0) for k in categories
                        )
                        and self.tray.isVisible()
                        and QSystemTrayIcon.supportsMessages()
                    ):
                        self.incident_notified.update({k: now + 15 for k in categories})
                        self.notification_page = 11
                        self.tray.showMessage(
                            "CyberShield · Surveillance",
                            reason,
                            QSystemTrayIcon.Warning,
                            9000,
                        )
                    self.notice(
                        reason, "overflow" if reason.startswith("File") else "burst"
                    )
            if paths:
                self.start(self.watch.folder, paths, "Surveillance")

    def notice(self, reason, event="notice", result="ok"):
        self.core.emit(event, "warning" if event in ("burst", "overflow") else result)
        self.status.setText(reason)
        QApplication.alert(self)

    def sample(self):
        if self.page == 9:
            self.refresh_network()
        if not self.watch:
            return
        if not self.watch.observer.is_alive() or not self.watch.folder.is_dir():
            self.watch_failed = True
            self.toggle()
            self.notice(
                "Surveillance interrompue • dossier inaccessible", "files", "error"
            )
            return
        volumes = {
            p.mountpoint for p in psutil.disk_partitions() if "removable" in p.opts
        }
        if self.volumes is not None:
            for v in volumes - self.volumes:
                self.notice("Support amovible détecté • " + v, "volume")
        self.volumes = volumes
        processes = {
            (p.pid, p.info["create_time"]): p.info["name"]
            for p in psutil.process_iter(["name", "create_time"])
        }
        if self.processes and processes.keys() - self.processes:
            self.core.emit("process")
        self.processes = set(processes)

    def open_notification(self):
        self.showNormal()
        self.raise_()
        self.activateWindow()
        self.show_page(self.notification_page)

    def open_alerts(self):
        self.showNormal()
        self.raise_()
        self.activateWindow()
        self.show_page(2)

    def notify_result(self, rows, origin):
        if not rows:
            return
        score, path, reason = rows[0][:3]
        if score <= 0:
            return
        self.core.emit("alert", "warning")
        name = Path(path).name
        level = "Alerte" if score >= 60 else "Indice à vérifier"
        message = f"{origin} · {name[:64]} · {score}/100 · {reason[:100]}"
        self.status.setText(f"{level} · {origin} · voir Alertes")
        self.status.setToolTip(message)
        QApplication.alert(self)
        if (
            self.notifications
            and self.tray.isVisible()
            and QSystemTrayIcon.supportsMessages()
        ):
            self.notification_page = 2
            self.tray.showMessage(
                "CyberShield · " + level, message, QSystemTrayIcon.Warning, 9000
            )

    def scan_apps(self):
        roots = activity.app_dirs()
        if not roots:
            self.notice("Aucun dossier logiciel accessible", "scan", "error")
            return
        self.start(roots[0], roots, "Logiciels installés")

    def refresh_network(self):
        if self.net_worker and self.net_worker.is_alive():
            return

        def snapshot():
            try:
                rows = activity.sockets()
                result = (
                    rows,
                    f"{len(rows)} sockets visibles · actualisation toutes les 3 s",
                )
            except (OSError, psutil.Error, ValueError):
                result = ([], "Inventaire réseau indisponible · accès système limité")
            self.security_events.put(("network", result))

        self.net_worker = threading.Thread(target=snapshot, daemon=True)
        self.net_worker.start()

    def network(self):
        self.actions(
            ("Actualiser", self.refresh_network),
            ("Analyser le programme", self.scan_socket),
            ("Tout analyser", self.scan_connected),
            ("Installations", lambda: self.show_page(10)),
        )
        self.net_label = label(self.net_state, 14, MINT)
        self.layout_body.addWidget(self.net_label)
        hint = label(
            "Adresses et processus locaux uniquement. Une IP publique ou un port en écoute ne prouve pas une menace. Aucun paquet intercepté.",
            13,
            MUTED,
        )
        hint.setWordWrap(True)
        self.layout_body.addWidget(hint)
        self.table(
            ["Programme", "PID", "Type", "Locale", "Distante", "État", "Portée"], [], 0
        )
        self.render_sockets()
        self.refresh_network()

    def render_sockets(self):
        t = self.table_view
        selected = t.selectedItems()
        old = selected[0].data(Qt.UserRole) if selected else None
        scroll = t.verticalScrollBar().value()
        t.setUpdatesEnabled(False)
        t.clearSelection()
        rows = self.socket_rows[:2000]
        t.setRowCount(len(rows))
        for i, row in enumerate(rows):
            for j, value in enumerate(row[1:]):
                item = QTableWidgetItem(str(value))
                item.setData(Qt.UserRole, row)
                item.setToolTip(str(value))
                if j == 6 and value == "IP publique":
                    item.setForeground(QColor(MINT))
                t.setItem(i, j, item)
            t.setRowHidden(
                i,
                self.search.text().casefold()
                not in " ".join(map(str, row[1:])).casefold(),
            )
            if old and row == old:
                t.selectRow(i)
        for j, width in enumerate([0, 64, 56, 145, 160, 108, 136]):
            if j:
                t.setColumnWidth(j, width)
        t.verticalScrollBar().setValue(scroll)
        t.setUpdatesEnabled(True)
        self.net_label.setText(
            self.net_state
            + (" · 2 000 affichées" if len(self.socket_rows) > 2000 else "")
        )

    def scan_connected(self):
        paths = sorted(
            {Path(r[0]) for r in self.socket_rows if activity.local_path(r[0])}
        )
        if not paths:
            self.status.setText("Aucun programme réseau accessible.")
            return
        self.start(paths[0], paths, "Programmes réseau")

    def scan_socket(self):
        row = self.selected()
        if not row:
            return
        exe = row[0]
        if not activity.local_path(exe):
            self.status.setText("Chemin du programme inaccessible.")
            return
        try:
            if psutil.Process(row[2]).exe() != exe:
                raise ValueError
        except (psutil.Error, OSError, ValueError, TypeError):
            self.status.setText("Processus terminé ou remplacé. Actualisez la liste.")
            return
        self.start(exe, source="Programme réseau")

    def installations(self):
        active = self.installer is not None
        self.tile(
            "Surveillance des installations",
            "Nouveaux processus toutes les 2 s et fichiers exécutables créés ou modifiés. Protection limitée à cette session.",
            "pulse",
            "Arrêter" if active else "Activer",
            self.toggle_install,
        )
        self.tile(
            "Logiciels installés",
            "Analyse des répertoires standards, y compris les bibliothèques. Limite de 64 Mio par fichier, sans décompression.",
            "scan",
            "Analyser",
            self.scan_apps,
        )
        self.actions(
            (
                "Couper les notifications"
                if self.notifications
                else "Activer les notifications",
                self.toggle_notifications,
            ),
            ("Alertes", lambda: self.show_page(2)),
            ("Historique", lambda: self.show_page(5)),
        )
        self.install_label = label("", 14, MINT, 600)
        self.layout_body.addWidget(self.install_label)
        self.roots_label = label("", 13, MUTED)
        self.roots_label.setWordWrap(True)
        self.layout_body.addWidget(self.roots_label)
        info = label(
            "Les indices ne bloquent pas les installations. Les processus brefs et fichiers inaccessibles peuvent échapper au contrôle. Les notifications système dépendent des réglages du bureau.",
            13,
            AMBER,
        )
        info.setWordWrap(True)
        self.layout_body.addWidget(info)
        self.layout_body.addStretch()
        self.install_stats()

    def install_stats(self):
        self.install_label.setText(
            f"{self.install_state}   ·   {self.processed} analysés   ·   {self.detected} alertes   ·   {self.skipped} exclus · {self.partial_count} incomplets"
        )
        self.roots_label.setText(
            ("Dossiers · " + "  /  ".join(self.tracked))
            if self.tracked
            else "Dossiers logiciels · " + "  /  ".join(map(str, activity.app_dirs()))
        )

    def toggle_notifications(self):
        try:
            self.core.save(not self.notifications)
        except OSError:
            self.status.setText(
                "Paramètres non enregistrés · vérifier la configuration et le disque"
            )
            self.core.emit("config", "error")
            return
        self.notifications = self.core.notifications
        self.core.emit("config")
        self.show_page(10)

    def toggle_install(self):
        if self.installer:
            self.installer.stop_event.set()
            self.install_state = "Arrêt en cours"
        else:
            folder = (
                QStandardPaths.writableLocation(QStandardPaths.DownloadLocation)
                or Path.home() / "Downloads"
            )
            self.tracked = []
            self.processed = self.skipped = self.detected = self.partial_count = 0
            self.install_failed = self.install_ready = False
            self.install_state = "Démarrage"
            self.installer = activity.InstallationMonitor(
                self.store.base, folder, self.security_events
            )
            try:
                self.installer.start()
            except RuntimeError:
                self.installer = None
                self.install_failed = True
                self.install_state = "En erreur"
        self.show_page(10)

    def poll_security(self):
        while not self.security_events.empty():
            kind, val = self.security_events.get()
            if kind == "network":
                self.socket_rows, self.net_state = val
                if self.page == 9:
                    self.render_sockets()
                continue
            if kind == "root":
                self.tracked.append(val)
            elif kind == "ready":
                self.install_ready = val > 0
                self.install_failed |= not self.install_ready
                self.install_state = (
                    "En erreur" if self.install_failed else f"Active · {val} dossiers"
                )
            elif kind == "warning":
                self.install_failed = True
                self.install_state = "En erreur"
                self.status.setText(val)
                QApplication.alert(self)
            elif kind == "batch":
                _, rows = val
                statuses = [
                    r[3] if len(r) > 3 else ("error" if r[0] < 0 else None)
                    for r in rows
                ]
                self.processed += statuses.count(None)
                self.detected += sum(r[0] > 0 for r in rows)
                self.skipped += statuses.count("excluded")
                partial = statuses.count("partial") + statuses.count("error")
                self.partial_count += partial
                if partial:
                    message = f"Installations · {partial} contrôles incomplets"
                    self.core.emit("scan", "warning")
                    self.status.setText(message)
                    if (
                        self.notifications
                        and self.tray.isVisible()
                        and QSystemTrayIcon.supportsMessages()
                    ):
                        self.notification_page = 10
                        self.tray.showMessage(
                            "CyberShield", message, QSystemTrayIcon.Warning, 9000
                        )
                self.notify_result(rows, "Installation / processus")
            elif kind == "end":
                self.installer = None
                self.install_state = "En erreur" if self.install_failed else "Arrêtée"
                self.tracked = []
                if self.page == 10:
                    self.show_page(10)
            if self.page == 10:
                self.install_stats()

    def guard(self):
        self.actions(
            ("Réseau TCP / UDP", lambda: self.show_page(9)),
            ("Installations", lambda: self.show_page(10)),
            ("Analyser les logiciels", self.scan_apps),
        )
        folder = (
            str(self.watch.folder)
            if self.watch
            else "Choisissez un dossier à surveiller pendant cette session."
        )
        self.tile(
            "Surveillance des fichiers",
            folder,
            "pulse",
            "Arrêter" if self.watch else "Activer",
            self.toggle,
        )
        self.tile(
            "Activité des processus",
            "Vérification toutes les 3 secondes. Les démarrages sont regroupés sans nom ni PID dans Événements.",
            "list",
            "Journal",
            lambda: self.show_page(6),
        )
        self.tile(
            "Modifications en série",
            "Une activité intense génère un signal dans le journal. Aucun processus n’est bloqué.",
            "alert",
            "Alertes",
            lambda: self.show_page(2),
        )
        self.layout_body.addWidget(
            label("La surveillance s’arrête à la fermeture de CyberShield.", 13, AMBER)
        )
        self.layout_body.addStretch()

    def toggle(self):
        if self.watch:
            self.watch.close()
            self.drain_watch()
            self.watch = None
            self.notice("Surveillance arrêtée")
        else:
            folder = QFileDialog.getExistingDirectory(self, "Dossier à surveiller")
            if not folder:
                return
            try:
                regular(Path(folder))
                self.watch = protection.Watch(folder, self.store.base)
            except (OSError, ValueError, RuntimeError):
                self.watch_failed = True
                self.refresh_health()
                self.status.setText("Impossible de surveiller ce dossier")
                return
            self.watch_failed = False
            self.processes = set()
            self.volumes = None
            self.notice(
                "Surveillance activée"
                if self.watch.observer.is_alive()
                else "Surveillance indisponible"
            )
        self.show_page(self.page)

    def actions(self, *items):
        r = box(None, True)
        for text, fn in items:
            r.addWidget(button(text, fn))
        r.addStretch()
        self.layout_body.addLayout(r)

    def table(self, columns, rows, stretch=1):
        f, c = card(False, 12)
        search = QLineEdit()
        self.search = search
        search.setPlaceholderText("Rechercher dans les lignes affichées…")
        c.addWidget(search)
        t = QTableWidget(0, len(columns))
        self.table_view = t
        t.setHorizontalHeaderLabels(columns)
        t.verticalHeader().hide()
        t.verticalHeader().setDefaultSectionSize(38)
        t.setShowGrid(False)
        t.setSelectionBehavior(QAbstractItemView.SelectRows)
        t.setSelectionMode(QAbstractItemView.SingleSelection)
        t.setEditTriggers(QAbstractItemView.NoEditTriggers)
        t.horizontalHeader().setSectionResizeMode(stretch, QHeaderView.Stretch)
        t.horizontalHeader().setDefaultAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        for i, row in enumerate(rows):
            t.insertRow(i)
            for j, value in enumerate(row[1:]):
                item = QTableWidgetItem(str(value))
                item.setToolTip(str(value))
                item.setData(Qt.UserRole, row[0])
                if columns[j] == "Score":
                    item.setForeground(
                        QColor(AMBER if value > 0 else MUTED if value < 0 else MINT)
                    )
                t.setItem(i, j, item)
        for j in range(len(columns)):
            if j != stretch:
                t.resizeColumnToContents(j)
                t.setColumnWidth(j, min(t.columnWidth(j) + 15, 210))

        def filter_rows(txt):
            t.clearSelection()
            for i in range(t.rowCount()):
                t.setRowHidden(
                    i,
                    not any(
                        txt.casefold() in t.item(i, j).text().casefold()
                        for j in range(t.columnCount())
                    ),
                )

        search.textChanged.connect(filter_rows)
        c.addWidget(t)
        if not t.rowCount() and self.page != 9:
            c.addWidget(label("Aucun élément à afficher.", 13, MUTED))
        elif t.rowCount() == 2000:
            c.addWidget(label("Affichage limité à 2 000 lignes.", 13, AMBER))
        self.layout_body.addWidget(f, 1)

    def selected(self):
        items = self.table_view.selectedItems()
        if items:
            return items[0].data(Qt.UserRole)
        self.status.setText("Sélectionnez une ligne pour continuer.")

    def history(self):
        self.actions(
            ("Voir les résultats", self.open_scan),
            ("Actualiser", lambda: self.show_page(5)),
        )
        rows = self.db.execute(
            "SELECT id,datetime(started,'localtime'),root,state FROM scans ORDER BY id DESC LIMIT 2000"
        )
        self.table(["Date", "Cible", "État"], rows)
        self.table_view.doubleClicked.connect(self.open_scan)

    def open_scan(self):
        sid = self.selected()
        if sid:
            self.show_page(8, sid=sid)

    def incident_rows(self):
        pending = self.incident_writer.snapshot()
        saved = self.db.execute(
            "SELECT coalesce(i.id,a.rowid),a.at,a.action FROM audit a "
            "LEFT JOIN incident_ids i ON a.rowid=i.entry "
            "WHERE a.action LIKE 'Surveillance · %' ORDER BY a.rowid DESC LIMIT 500"
        ).fetchall()
        known = {row[0] for row in saved}
        waiting = [
            (uid, at, action + " · en attente")
            for uid, at, action in reversed(pending)
            if uid not in known
        ]
        return (waiting + saved)[:500]

    def incidents(self):
        self.actions(
            ("Retour aux alertes", self.go_back),
            ("Actualiser", lambda: self.show_page(11)),
        )
        self.table(
            ["Date UTC", "Événement de surveillance"],
            self.incident_rows(),
        )

    def results(self):
        sql = "SELECT rowid,score,path,reason,sha FROM results "
        acts = [
            ("Détails", self.detail),
            ("Isoler", self.isolate),
            ("Expliquer", self.explain),
        ]
        if self.page == 8:
            acts.extend(
                [
                    ("PDF", lambda: self.export("pdf")),
                    ("JSON", lambda: self.export("json")),
                    ("Rapport IA", lambda: self.assistant.open_mode(3, self.sid)),
                ]
            )
            rows = self.db.execute(
                sql + "WHERE scan=? ORDER BY CASE WHEN score>0 THEN score "
                "WHEN EXISTS(SELECT 1 FROM result_status t WHERE t.scan=results.scan AND t.entry=results.rowid AND t.status IN ('partial','error')) THEN 0.5 ELSE score END DESC LIMIT 2000",
                (self.sid,),
            )
        else:
            acts.append(("Actualiser", lambda: self.show_page(2)))
            acts.append(("Incidents", lambda: self.show_page(11)))
            rows = self.db.execute(sql + "WHERE score>0 ORDER BY rowid DESC LIMIT 2000")
        self.actions(*acts)
        if self.page == 8:
            report = ScanReport.from_store(self.db, self.sid)
            summary = (
                f"État {report.state.value} · début {report.started_at or 'inconnu'} · "
                f"durée {report.duration_ms if report.duration_ms is not None else 'inconnue'} ms · "
                f"{report.files_analyzed} analysés / {report.results_persisted} résultats · "
                f"{report.excluded} exclus / {report.errors} erreurs / {report.incomplete} incomplets"
            )
            self.layout_body.addWidget(label(summary, 13, MINT if report.state.value == "COMPLETE" else AMBER))
            if report.policy:
                important = {
                    setting.name: setting.value for setting in report.policy.settings
                }
                policy_summary = (
                    f"Politique {report.policy.policy_id} v{report.policy.policy_version} · "
                    f"empreinte {report.policy.fingerprint} · "
                    f"limite {important['scan.max_file_bytes']} octets · "
                    f"YARA {important['yara.timeout_seconds']} s · "
                    f"paquet règles v{important['rules.active_pack_version']} · "
                    f"signatures locales {important['signatures.local_count']}"
                )
                policy_label = label(policy_summary, 12, MUTED)
                policy_label.setWordWrap(True)
                policy_label.setToolTip(policy_summary)
                self.layout_body.addWidget(policy_label)
            engine_lines = "\n".join(
                f"{engine.name} — {engine.status.value}: {engine.reason}"
                + (f" · {engine.version}" if engine.version else "")
                for engine in report.engines
            )
            engine_info = label(engine_lines, 12, MUTED)
            engine_info.setWordWrap(True)
            engine_info.setToolTip(engine_lines)
            self.layout_body.addWidget(engine_info)
            if report.limits:
                limits_info = label("Limites : " + " · ".join(report.limits[:8]), 12, AMBER)
                limits_info.setWordWrap(True)
                self.layout_body.addWidget(limits_info)
        self.layout_body.addWidget(
            label(
                "−1 signifie ignoré ou incomplet. Un score nul ne garantit pas l’innocuité.",
                13,
                MUTED,
            )
        )
        self.table(["Score", "Fichier", "Motif", "SHA-256"], rows)
        self.table_view.doubleClicked.connect(self.detail)

    def explain(self):
        rowid = self.selected()
        if rowid is not None:
            sid = self.db.execute(
                "SELECT scan FROM results WHERE rowid=?", (rowid,)
            ).fetchone()[0]
            self.assistant.open_mode(1, sid, rowid)

    def detail(self):
        row = self.db.execute(
            "SELECT path,sha,reason,entropy,scan FROM results WHERE rowid=?",
            (self.selected(),),
        ).fetchone()
        if row:
            QMessageBox.information(
                self,
                "Détails",
                f"Analyse {row[4]}\n{row[0]}\n\n{row[2]}\nEntropie : {row[3]}\nSHA-256\n{row[1]}",
            )

    def isolate(self):
        if self.busy:
            return
        row = self.db.execute(
            "SELECT path,sha,reason,score,scan FROM results WHERE rowid=?",
            (self.selected(),),
        ).fetchone()
        if not row or row[3] <= 0:
            self.status.setText("Sélectionnez une alerte.")
            return
        if self.store.base in Path(row[0]).parents:
            return
        if self.confirm(
            f"Retirer l’original après copie chiffrée ?\n{row[0]}\n{row[2]}"
        ):
            try:
                self.store.isolate(
                    *row[:3],
                    consent_confirmed=True,
                    scan_id=row[4],
                    initial_score=row[3],
                )
            except (ValueError, OSError, InvalidToken, sqlite3.Error):
                self.status.setText(
                    "Isolation non confirmée · vérifiez l’original et la quarantaine"
                )
                return
            self.show_page(4)

    def confirm(self, text):
        return (
            QMessageBox.question(
                self,
                "Confirmer",
                text,
                QMessageBox.Yes | QMessageBox.No,
                QMessageBox.No,
            )
            == QMessageBox.Yes
        )

    def vault(self):
        self.actions(
            ("Restaurer", lambda: self.release(True)),
            ("Supprimer définitivement", lambda: self.release(False)),
            ("Historique des opérations", self.quarantine_history_view),
        )
        self.table(
            ["État", "Motif", "Chemin d’origine", "SHA-256"],
            self.store.vault_rows(),
            stretch=2,
        )

    def release(self, restore):
        uid = self.selected()
        if (
            uid
            and not self.busy
            and self.confirm(
                "Restaurer malgré le risque ?"
                if restore
                else "Supprimer définitivement la copie ?"
            )
        ):
            try:
                self.store.release(uid, restore, consent_confirmed=True)
            except (ValueError, OSError, InvalidToken, sqlite3.Error):
                self.show_page(4)
                self.status.setText(
                    "Opération non confirmée · vérifiez la destination et la quarantaine"
                )
                return
            self.show_page(4)

    def quarantine_history_view(self):
        rows = self.store.quarantine_history(None)
        if not rows:
            QMessageBox.information(self, "Historique de quarantaine", "Aucune opération enregistrée.")
            return
        lines = [
            f"{at} · {quarantine_id[:12]} · {state}"
            for at, quarantine_id, state in rows
        ]
        QMessageBox.information(
            self,
            "Historique de quarantaine",
            "\n".join(lines),
        )

    def core_events(self):
        self.structured = not self.structured
        self.show_page(6)

    def audit(self):
        self.actions(
            ("Actualiser", lambda: self.show_page(6)),
            (
                "Historique SQLite" if self.structured else "Événements",
                self.core_events,
            ),
        )
        if self.structured:
            self.table(
                ["Date UTC", "Composant", "Événement", "Résultat"],
                self.core.recent(),
                stretch=2,
            )
            return
        self.table(
            ["Date", "Action", "Empreinte"],
            self.db.execute(
                "SELECT rowid,datetime(at,'localtime'),action,sha FROM audit ORDER BY rowid DESC LIMIT 2000"
            ),
        )

    def settings(self):
        count = self.db.execute("SELECT count(*) FROM signatures").fetchone()[0]
        self.tile(
            "Signatures locales",
            f"{count} empreintes importées • sources de confiance uniquement",
            "file",
            "Importer",
            self.import_hashes,
        )
        self.tile(
            "Mises à jour hors ligne",
            "Règles, empreintes et modèle ONNX dans un paquet signé.",
            "shield",
            "Installer",
            self.install,
        )
        self.actions(
            ("Version précédente", self.rollback),
            ("Exclure un dossier", self.exclude),
            ("Retirer l’exclusion", self.include),
        )
        social_card, social_layout = card(False, 16)
        social_options = box(None, False, 0, 5)
        social_title = label("Invitation facultative", 16, "white", 650)
        social_options.addWidget(social_title)
        social_options.addWidget(
            label(
                "Une petite invitation peut apparaître occasionnellement. Elle est locale, "
                "facultative et désactivable ici.",
                13,
                MUTED,
            )
        )
        social_options.itemAt(1).widget().setWordWrap(True)
        self.social_promotions_checkbox = QCheckBox("Proposer parfois les profils sociaux")
        self.social_promotions_checkbox.setChecked(
            self.social_store.state.get("promotions_enabled", True)
        )
        self.social_promotions_checkbox.setEnabled(self.social_store.available)
        self.social_promotions_checkbox.toggled.connect(
            self.set_social_promotions_enabled
        )
        social_options.addWidget(self.social_promotions_checkbox)
        social_layout.addLayout(social_options)
        self.layout_body.addWidget(social_card)
        self.table(
            ["Type", "Exclusions permanentes"],
            self.db.execute("SELECT rowid,'Dossier',path FROM exclusions LIMIT 2000"),
        )

    def set_social_promotions_enabled(self, enabled):
        try:
            self.social_store.set_promotions_enabled(enabled)
        except (OSError, PermissionError, ValueError):
            self.notice("Impossible d’enregistrer ce réglage local", "settings")
            self.social_promotions_checkbox.blockSignals(True)
            self.social_promotions_checkbox.setChecked(
                self.social_store.state.get("promotions_enabled", True)
            )
            self.social_promotions_checkbox.blockSignals(False)

    def import_hashes(self):
        path = QFileDialog.getOpenFileName(self, "Liste SHA-256")[0]
        if path:
            values = protection.hashes(Path(path).read_text(encoding="utf-8-sig"))
            with self.db:
                self.db.executemany(
                    "INSERT OR IGNORE INTO signatures VALUES (?)",
                    [(v,) for v in values],
                )
            self.show_page(7)

    def install(self):
        file = QFileDialog.getOpenFileName(self, "Paquet signé JSON")[0]
        if not file:
            return
        key = self.db.execute("SELECT key FROM packs LIMIT 1").fetchone()
        if not key:
            path = QFileDialog.getOpenFileName(
                self, "Clé publique Ed25519 vérifiée (32 octets)"
            )[0]
            if not path:
                return
            key = (Path(path).read_bytes(),)
            if not self.confirm(
                "Faire confiance à cette clé · Vérifiez-la auprès de l’éditeur.\n"
                + key[0].hex()
            ):
                return
        with open(file, "rb") as f:
            protection.install(self.db, f.read(16 * 1024**2 + 1), key[0])
        self.notice("Mise à jour vérifiée et installée", "update")

    def rollback(self):
        if self.confirm("Revenir au paquet précédent ?"):
            protection.rollback(self.db)
            self.notice("Retour à la version précédente", "rollback")

    def exclude(self):
        path = QFileDialog.getExistingDirectory(self, "Exclure un dossier")
        if path and self.confirm(
            "Les prochaines analyses ignoreront ce dossier et ses fichiers. Continuer ?"
        ):
            with self.db:
                self.db.execute("INSERT OR IGNORE INTO exclusions VALUES (?)", (path,))
            self.show_page(7)

    def include(self):
        with self.db:
            self.db.execute("DELETE FROM exclusions WHERE rowid=?", (self.selected(),))
        self.show_page(7)

    def export(self, ext):
        dest = QFileDialog.getSaveFileName(
            self, "Nouveau rapport", f"CyberShield-{self.sid}.{ext}"
        )[0]
        if dest:
            export_report(self.db, self.sid, dest, ext)
            self.status.setText("Rapport enregistré sans les chemins privés.")

    def closeEvent(self, event):
        self.social_timer.stop()
        self.application.removeEventFilter(self)
        if self.social_dialog is not None:
            self.social_dialog.reject()
            self.social_dialog = None
        if self.installer:
            self.installer.stop_event.set()
            if self.installer.is_alive():
                event.ignore()
                QTimer.singleShot(300, self.close)
                return
        if self.watch:
            self.watch.close()
            self.drain_watch()
            self.watch = None
        if self.busy:
            self.stop.set()
            event.ignore()
            QTimer.singleShot(400, self.close)
            return
        if not self.incident_writer.close():
            self.status.setText("Fermeture différée · incidents en attente")
            event.ignore()
            return
        self.timer.stop()
        self.monitor.stop()
        self.tray.hide()
        self.db.close()
        event.accept()


if __name__ == "__main__":
    if sys.argv[1:] == ["--test-local-models"]:
        offline.session("temporal.onnx")
        from webguard import analyse

        analyse("https://example.org")
        offline.check_ember()
        if offline.classify("que signifie entropie élevée") != "entropie":
            sys.exit(2)
        sys.exit(0)
    qt = QApplication(sys.argv)
    qt.setStyle("Fusion")

    def error(kind, value, tb):
        QMessageBox.warning(None, "CyberShield", str(value) or kind.__name__)

    sys.excepthook = error
    base = Path.home() / ".cybershield"
    base.mkdir(exist_ok=True, mode=0o700)
    lock = QLockFile(str(base / "application.lock"))
    lock.setStaleLockTime(0)
    if not lock.tryLock(0):
        QMessageBox.information(None, "CyberShield", "Une instance est déjà ouverte.")
        sys.exit(0)
    win = App(base)
    win.show()
    if sys.argv[1:] == ["--url-guard"]:
        win.urls.tabs.setCurrentIndex(2)
        win.urls.open()
    if sys.argv[1:] == ["--local-advice"]:
        win.assistant.open_mode(2)
        win.assistant.show_local()
    sys.exit(qt.exec())
