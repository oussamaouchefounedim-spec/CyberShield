import json
import os
import queue
import threading
import tkinter as tk
from tkinter import ttk, filedialog as fd, messagebox as msg
from datetime import datetime
from reportlab.pdfgen.canvas import Canvas
from engine import Store, Path, re


class App:
    def __init__(self, win, base):
        self.win = win
        self.store = Store(base)
        self.db = self.store.db
        self.events = queue.Queue()
        self.stop = threading.Event()
        self.busy = False
        self.exclude = set()
        self.watch = None
        win.title("CyberShield • Scanner local")
        win.geometry("1060x660")
        win.configure(bg="#101d32")
        win.protocol("WM_DELETE_WINDOW", self.close)
        tk.Label(win, text="◈  CyberShield     /     Protection locale", bg="#101d32",
                 fg="#71ebcb", font=("Segoe UI", 19, "bold")).pack(anchor="w", padx=22, pady=14)
        self.status = tk.StringVar(value="Prêt")
        tk.Label(win, textvariable=self.status, fg="white", bg="#101d32",
                 font=("Segoe UI", 11)).pack(anchor="w", padx=22)
        tk.Label(win, text="Prototype • IA et protection native inactives • Conservez votre antivirus",
                 fg="#ffcf83", bg="#101d32").pack(anchor="w", padx=22, pady=6)
        self.tabs = ttk.Notebook(win)
        self.tabs.pack(fill="both", expand=True, padx=20, pady=12)
        self.scan = self.page("Analyse", ["Risque","Motif","Fichier","SHA-256","Entropie"], [
            ("Rapide", lambda: self.start(Path.home()/"Downloads")),
            ("Fichier", lambda: self.start(fd.askopenfilename())),
            ("Dossier / USB", lambda: self.start(fd.askdirectory())),
            ("Volume", lambda: self.start(Path.home().anchor)),
            ("Annuler", self.stop.set), ("Isoler", self.isolate),
            ("PDF", lambda: self.export("pdf")), ("JSON", lambda: self.export("json"))])
        self.history = self.page("Historique", ["N°","UTC","Cible","État"], [("Afficher", self.load)])
        self.vault = self.page("Quarantaine", ["Fichier","SHA-256","Motif"],
            [("Restaurer", lambda: self.release(True)), ("Supprimer définitivement", lambda: self.release(False))])
        self.audit = self.page("Journal", ["UTC","Action","SHA-256"], [("Actualiser",self.refresh)])
        self.options = self.page("Paramètres", ["Type","Valeur"], [
            ("Importer SHA-256", self.import_hashes), ("Exclure un dossier",self.exclusion),
            ("Surveiller toutes les 5 min",self.monitor), ("Désactiver",self.disable)])
        self.refresh()
        self.poll()

    def page(self, name, columns, actions):
        frame = ttk.Frame(self.tabs)
        self.tabs.add(frame, text="  "+name+"  ")
        bar = ttk.Frame(frame)
        bar.pack(fill="x", pady=10)
        for label, fn in actions:
            ttk.Button(bar, text=label, command=fn).pack(side="left", padx=3)
        tree = ttk.Treeview(frame, columns=columns, show="headings", selectmode="browse")
        for col in columns:
            tree.heading(col, text=col)
            tree.column(col, width=320 if col in ("Fichier","Cible","Valeur") else 125)
        scroll = ttk.Scrollbar(frame, command=tree.yview)
        scroll.pack(side="right",fill="y")
        tree.configure(yscrollcommand=scroll.set)
        tree.tag_configure("risk", foreground="#ac3024")
        tree.pack(fill="both", expand=True)
        return tree

    def refresh(self):
        for tree, sql in [(self.history,"SELECT id,started,root,state FROM scans ORDER BY id DESC"),
                          (self.vault,"SELECT id,path,sha,reason FROM vault"),
                          (self.audit,"SELECT rowid,at,action,sha FROM audit ORDER BY rowid DESC")]:
            tree.delete(*tree.get_children())
            for row in self.db.execute(sql):
                tree.insert("", "end", iid=str(row[0]), values=row if tree is self.history else row[1:])
        self.options.delete(*self.options.get_children())
        for kind, values in [("Exclusion (session)",self.exclude), ("Surveillance",[self.watch] if self.watch else []),
                             ("SHA-256",[r[0] for r in self.db.execute("SELECT sha FROM signatures")])]:
            for v in values:
                self.options.insert("", "end", values=(kind,str(v)))

    def start(self, path):
        if not path or self.busy:
            return
        self.busy = True
        self.stop.clear()
        self.status.set("Analyse en cours…")
        excluded = tuple(self.exclude)
        def run():
            try:
                worker = Store(self.store.base)
                sid = worker.scan(path, self.stop, lambda n:self.events.put(("progress",n)),excluded)
                worker.db.close()
                self.events.put(("done",sid))
            except Exception as e:
                self.events.put(("error",str(e)))
        threading.Thread(target=run).start()

    def poll(self):
        while not self.events.empty():
            kind, value = self.events.get()
            if kind == "progress":
                self.status.set(f"{value} éléments traités")
            else:
                self.busy = False
                self.refresh()
                if kind == "done":
                    self.history.selection_set(str(value))
                    self.load()
                else:
                    self.status.set("Erreur • "+value)
        self.win.after(150,self.poll)

    def load(self):
        if not self.history.selection():
            return
        self.sid = self.history.selection()[0]
        self.scan.delete(*self.scan.get_children())
        n = alerts = skipped = 0
        for row in self.db.execute("SELECT rowid,score,reason,path,sha,entropy FROM results WHERE scan=? ORDER BY score DESC",(int(self.sid),)):
            n += 1
            alerts += row[1] > 0
            skipped += row[1] < 0
            if n <= 2000:
                self.scan.insert("", "end", iid=str(row[0]), values=row[1:], tags=("risk" if row[1]>0 else "",))
        state = self.db.execute("SELECT state FROM scans WHERE id=?", (self.sid,)).fetchone()[0]
        self.summary = f"#{self.sid} • {state}   |   {n-skipped} analysés   |   {alerts} alertes   |   {skipped} ignorés (-1)"
        self.status.set(self.summary + (" • Affichage limité à 2000" if n>2000 else ""))
        self.tabs.select(0)

    def isolate(self):
        if self.busy or not self.scan.selection():
            return
        path, sha, reason, score = self.db.execute("SELECT path,sha,reason,score FROM results WHERE rowid=?", self.scan.selection()).fetchone()
        if score <= 0 or self.store.base in Path(path).parents:
            return msg.showinfo("Isolation","Sélectionnez une alerte.")
        if msg.askyesno("Retirer le fichier original ?", f"{path}\n{reason}\nConfirmer la mise en quarantaine ?"):
            self.store.isolate(path,sha,reason)
            self.refresh()
            self.tabs.select(2)

    def release(self, restore):
        if not self.busy and self.vault.selection() and msg.askyesno("Confirmation",
            "Restaurer à l’emplacement initial malgré le risque ?" if restore else "Supprimer définitivement la copie ?"):
            self.store.release(self.vault.selection()[0], restore)
            self.refresh()

    def import_hashes(self):
        file = fd.askopenfilename()
        if file:
            hashes = Path(file).read_text(encoding="utf-8-sig").lower().split()
            if not all(re.fullmatch("[a-f0-9]{64}",s) for s in hashes):
                raise ValueError("Format attendu : une empreinte SHA-256 par ligne")
            with self.db:
                self.db.executemany("INSERT OR IGNORE INTO signatures VALUES (?)",[(s,) for s in hashes])
            self.refresh()

    def exclusion(self):
        path = fd.askdirectory()
        if path:
            self.exclude.add(Path(path))
            self.refresh()

    def monitor(self):
        path = fd.askdirectory()
        if path:
            self.disable()
            self.watch = path
            self.tick()
            self.refresh()

    def tick(self):
        self.start(self.watch)
        self.timer = self.win.after(300000,self.tick)

    def disable(self):
        if self.watch:
            self.win.after_cancel(self.timer)
            self.watch = None
        self.exclude.clear()
        self.refresh()

    def export(self, ext):
        if not hasattr(self,"sid"):
            return
        dest = fd.asksaveasfilename(defaultextension="."+ext)
        if not dest:
            return
        rows = self.db.execute("SELECT score,sha,entropy,reason FROM results WHERE scan=?", (int(self.sid),))
        report = {"date":datetime.now().isoformat(),"résumé":self.summary,"moteur":"1.0-règles",
                  "résultats":[dict(score=s,sha256=h,entropie=e,motif=r if s>=0 else "Ignoré") for s,h,e,r in rows]}
        if ext == "json":
            Path(dest).write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding="utf8")
        else:
            c = Canvas(dest)
            c.drawString(32,800,"CyberShield • "+report["date"]+" • Règles 1.0")
            c.drawString(32,775,self.summary)
            y = 745
            for item in report["résultats"]:
                if y < 50:
                    c.showPage()
                    y = 800
                c.setFont("Courier",8)
                c.drawString(32,y,f"{item['score']:3} {item['sha256'][:32]}  {item['motif']}")
                y -= 13
            c.save()

    def close(self):
        if self.busy:
            self.stop.set()
            self.win.after(300,self.close)
        else:
            self.store.db.close()
            self.win.destroy()


if __name__ == "__main__":
    root = tk.Tk()
    root.report_callback_exception = lambda t,v,b: msg.showerror("Opération impossible",str(v) or t.__name__)
    App(root,Path.home()/".cybershield")
    root.mainloop()

