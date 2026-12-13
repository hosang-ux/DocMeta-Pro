"""DocMeta Pro - forensic document examination workstation.
Keep next to docmeta.py.  pip install pandas matplotlib pypdf
Run: python docmeta_pro.py
"""
import hashlib, json, re, zipfile
import tkinter as tk
import xml.etree.ElementTree as ET
from datetime import datetime
from html import escape
from pathlib import Path
from tkinter import ttk, filedialog, messagebox

import matplotlib
matplotlib.use("TkAgg")
from matplotlib.figure import Figure
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
import pandas as pd
from pypdf import PdfReader
import docmeta as core

BG, PANEL, LINE, TEXT, MUTED, TAG = "#17212b", "#203040", "#34495e", "#e8eef3", "#93a7b8", "#f2b134"
RISK = {"HIGH": "#ff6b6b", "MEDIUM": "#f2b134", "LOW": "#5fd39a"}
POINTS = {"HIGH": 40, "MEDIUM": 15, "LOW": 5, "INFO": 0}


def stamp(ts=None):
    return (datetime.fromtimestamp(ts) if ts else datetime.now()).strftime("%Y-%m-%d %H:%M:%S")


def hashes(data):
    return {n.upper(): hashlib.new(n, data).hexdigest() for n in ("md5", "sha1", "sha256")}


# ---------- Deep examination (read-only) ----------
def deep_docx(path, meta, flag):
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        read = lambda n: z.read(n).decode("utf-8", "ignore") if n in names else ""
        for part, title in (("core", "Core properties"), ("app", "Application properties"),
                            ("custom", "Custom properties")):
            xml = read(f"docProps/{part}.xml")
            if xml:
                meta[title] = {n.get("name") or n.tag.split("}")[-1]: "".join(n.itertext())
                               for n in ET.fromstring(xml)}
        body, rels = read("word/document.xml"), "".join(read(n) for n in names if n.endswith(".rels"))
        inner = {
            "Package parts": len(names),
            "Macros": any(n.endswith("vbaProject.bin") for n in names),
            "Embedded objects": sum(n.startswith("word/embeddings/") for n in names),
            "Media files": sum(n.startswith("word/media/") for n in names),
            "External links": rels.count('TargetMode="External"'),
            "Remote template": "attachedTemplate" in rels and 'TargetMode="External"' in rels,
            "Tracked changes": len(re.findall(r"<w:(?:ins|del) ", body)),
            "Change authors": ", ".join(sorted(set(re.findall(
                r'<w:(?:ins|del) [^>]*w:author="([^"]*)"', body)))),
            "Comments": len(re.findall(r"<w:comment ", read("word/comments.xml"))),
            "Hidden text runs": len(re.findall(r"<w:vanish\s*/>", body)),
            "Editing sessions (RSIDs)": len(re.findall(r"<w:rsid ", read("word/settings.xml"))),
        }
    meta["Internal structure"] = inner
    for key, sev, why in (("Macros", "HIGH", "Contains VBA macros"),
                          ("Remote template", "HIGH", "Loads a remote template (template injection risk)"),
                          ("Embedded objects", "MEDIUM", "Embedded objects present"),
                          ("Tracked changes", "MEDIUM", "Unaccepted tracked changes"),
                          ("Hidden text runs", "MEDIUM", "Hidden text present"),
                          ("External links", "LOW", "External relationships present"),
                          ("Comments", "LOW", "Reviewer comments present")):
        if inner[key]:
            flag(sev, why)


def deep_pdf(path, data, meta, flag):
    reader = PdfReader(path)
    if reader.is_encrypted and not reader.decrypt(""):
        raise PermissionError("Password-protected PDF")
    meta["PDF information"] = {k.lstrip("/"): str(v) for k, v in (reader.metadata or {}).items()}
    revisions = max(data.count(b"%%EOF") - (b"/Linearized" in data), 1)
    inner = {"Version": reader.pdf_header, "Pages": len(reader.pages),
             "Encrypted": reader.is_encrypted, "Saved revisions": revisions,
             "JavaScript": bool(re.search(rb"/(JavaScript|JS)\b", data)),
             "Auto-run action": b"/OpenAction" in data, "Launch action": b"/Launch" in data,
             "Embedded files": b"/EmbeddedFile" in data, "Digital signature": b"/ByteRange" in data}
    meta["Internal structure"] = inner
    try:
        x = reader.xmp_metadata
        if x:
            meta["XMP metadata"] = {"Creator tool": str(x.xmp_creator_tool),
                                    "Created": str(x.xmp_create_date),
                                    "Modified": str(x.xmp_modify_date)}
            info = core.clean_date((reader.metadata or {}).get("/ModDate"))
            if info and x.xmp_modify_date and info[:16] != str(x.xmp_modify_date)[:16]:
                flag("MEDIUM", "XMP and Info dictionary modification dates disagree")
    except Exception:
        flag("LOW", "XMP metadata is malformed")
    if revisions > 1:
        flag("MEDIUM", f"Incremental updates: {revisions} saved revisions")
    for key, sev in (("JavaScript", "HIGH"), ("Launch action", "HIGH"),
                     ("Embedded files", "MEDIUM"), ("Auto-run action", "LOW")):
        if inner[key]:
            flag(sev, f"{key} detected")


def examine(path, number):
    path, findings = Path(path), []
    flag = lambda sev, text: findings.append((sev, text))
    data, st = path.read_bytes(), path.stat()
    ext = path.suffix.lower()
    magic = next((n for s, n in ((b"PK\x03\x04", "ZIP/OOXML"), (b"%PDF", "PDF"), (b"MZ", "Executable"),
                  (b"\xd0\xcf\x11\xe0", "OLE (legacy/encrypted)"), (b"\x89PNG", "PNG"),
                  (b"\xff\xd8", "JPEG")) if data.startswith(s)), "Unknown")
    meta = {"File system": {"Path": str(path.resolve()), "Size (bytes)": st.st_size,
                            "Signature": magic, "Modified": stamp(st.st_mtime),
                            "Accessed": stamp(st.st_atime),
                            "Created / changed (OS)": stamp(st.st_ctime)},
            "Hashes": hashes(data)}
    doc = None
    expected = {".docx": "ZIP/OOXML", ".pdf": "PDF"}.get(ext)
    if expected and magic != expected:
        flag("HIGH", f"Signature mismatch: {ext} file is {magic}")
    try:
        doc = core.examine(path)
        deep_docx(path, meta, flag) if ext == ".docx" else deep_pdf(path, data, meta, flag)
        for issue in filter(None, doc["issues"].split("; ")):
            flag("MEDIUM" if "Missing" in issue else "HIGH", issue)
        if doc["last_modified_by"] not in ("", doc["author"]):
            flag("LOW", f"Last editor ({doc['last_modified_by']}) differs from author")
        if str(meta.get("Application properties", {}).get("TotalTime")) == "0":
            flag("LOW", "Zero total editing time")
    except Exception as e:
        flag("MEDIUM", f"Not parsed: {type(e).__name__}: {e}")
    score = min(sum(POINTS[s] for s, _ in findings), 100)
    return {"id": f"E{number:03}", "file": path.name, "path": str(path), "doc": doc,
            "meta": meta, "findings": findings, "score": score,
            "risk": "HIGH" if score >= 40 else "MEDIUM" if score >= 15 else "LOW"}


# ---------- Interface ----------
class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("DocMeta Pro | Document forensics")
        self.geometry("1280x780")
        self.configure(bg=BG)
        self.items, self.log_lines = [], []
        self.style_up()

        side = tk.Frame(self, bg=PANEL, width=210)
        side.pack(side="left", fill="y")
        tk.Label(side, text="DocMeta Pro", bg=PANEL, fg=TAG, font=("Segoe UI", 18, "bold")).pack(padx=16, pady=(18, 16))
        self.case, self.examiner = tk.StringVar(value="CASE-2026-001"), tk.StringVar()
        for label, var in (("Case number", self.case), ("Examiner", self.examiner)):
            tk.Label(side, text=label, bg=PANEL, fg=MUTED).pack(anchor="w", padx=16)
            tk.Entry(side, textvariable=var, bg=BG, fg=TEXT, insertbackground=TEXT,
                     relief="flat").pack(fill="x", padx=16, pady=(2, 10), ipady=4)
        for text, command in (("Scan folder", self.scan_folder), ("Add file", self.add_file),
                              ("Load sample evidence", self.samples), ("Verify integrity", self.verify),
                              ("Export report", self.export), ("Clear case", self.clear)):
            ttk.Button(side, text=text, command=command).pack(fill="x", padx=16, pady=4)

        main = tk.Frame(self, bg=BG)
        main.pack(side="left", fill="both", expand=True, padx=14, pady=12)
        cards = tk.Frame(main, bg=BG)
        cards.pack(fill="x")
        self.stats = {}
        for name, color in (("Evidence items", TEXT), ("High risk", RISK["HIGH"]),
                            ("Medium risk", RISK["MEDIUM"]), ("Unique authors", TEXT)):
            card = tk.Frame(cards, bg=PANEL)
            card.pack(side="left", fill="x", expand=True, padx=4)
            self.stats[name] = tk.Label(card, text="0", bg=PANEL, fg=color, font=("Segoe UI", 24, "bold"))
            self.stats[name].pack(anchor="w", padx=12)
            tk.Label(card, text=name, bg=PANEL, fg=MUTED).pack(anchor="w", padx=12, pady=(0, 6))

        self.query = tk.StringVar()
        tk.Label(main, text="Search author, file, hash or finding", bg=BG, fg=MUTED).pack(anchor="w", pady=(10, 2))
        tk.Entry(main, textvariable=self.query, bg=PANEL, fg=TEXT, insertbackground=TEXT,
                 relief="flat").pack(fill="x", ipady=5)
        self.query.trace_add("write", lambda *_: self.fill_table())

        cols = ("ID", "File", "Author", "Last modified by", "Created (UTC)", "Modified (UTC)", "Risk", "Score")
        self.table = ttk.Treeview(main, columns=cols, show="headings", height=8)
        for col, width in zip(cols, (50, 190, 120, 120, 140, 140, 70, 50)):
            self.table.heading(col, text=col)
            self.table.column(col, width=width)
        for risk, color in RISK.items():
            self.table.tag_configure(risk, foreground=color)
        self.table.pack(fill="x", pady=8)
        self.table.bind("<<TreeviewSelect>>", self.show_item)

        tabs = ttk.Notebook(main)
        tabs.pack(fill="both", expand=True)
        self.findings, self.metadata, self.timeline, self.log_box = (self.text_box(tabs) for _ in range(4))
        self.charts = tk.Frame(tabs, bg=BG)
        for frame, name in ((self.findings.master, "Findings"), (self.metadata.master, "All metadata"),
                            (self.timeline.master, "Timeline"), (self.charts, "Charts"),
                            (self.log_box.master, "Custody log")):
            tabs.add(frame, text=name)
        self.log("Session opened. Evidence is only ever read, never modified.")

    def style_up(self):
        s = ttk.Style(self)
        s.theme_use("clam")
        s.configure(".", background=PANEL, foreground=TEXT, fieldbackground=PANEL,
                    bordercolor=LINE, font=("Segoe UI", 10))
        s.configure("TButton", padding=8, background=LINE)
        s.map("TButton", background=[("active", TAG)], foreground=[("active", BG)])
        s.configure("Treeview", rowheight=26)
        s.map("Treeview", background=[("selected", LINE)])
        s.configure("TNotebook", background=BG)
        s.configure("TNotebook.Tab", padding=(14, 6))
        s.map("TNotebook.Tab", background=[("selected", TAG)], foreground=[("selected", BG)])

    def text_box(self, parent):
        frame = tk.Frame(parent, bg=PANEL)
        box = tk.Text(frame, bg=PANEL, fg=TEXT, relief="flat", wrap="word", padx=12, pady=8,
                      font=("Consolas", 10), state="disabled")
        bar = ttk.Scrollbar(frame, command=box.yview)
        box.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        box.pack(fill="both", expand=True)
        for tag, color in {**RISK, "INFO": MUTED, "HEAD": TAG}.items():
            box.tag_configure(tag, foreground=color)
        return box

    def write(self, box, rows):
        box.configure(state="normal")
        box.delete("1.0", "end")
        for text, tag in rows:
            box.insert("end", text + "\n", tag)
        box.configure(state="disabled")

    def log(self, message):
        self.log_lines.append(f"{stamp()}  {self.examiner.get() or 'Unnamed examiner'}: {message}")
        self.write(self.log_box, [(line, "INFO") for line in self.log_lines])

    # ----- actions -----
    def load(self, paths):
        known = {i["path"] for i in self.items}
        for p in paths:
            if str(p) in known:
                continue
            try:
                item = examine(p, len(self.items) + 1)
            except OSError as e:
                self.log(f"Could not read {p}: {e}")
                continue
            self.items.append(item)
            self.log(f"Acquired {item['id']} {item['file']} SHA-256 {item['meta']['Hashes']['SHA256']}")
        self.refresh()

    def scan_folder(self):
        folder = filedialog.askdirectory()
        if folder:
            self.load(sorted(p for p in Path(folder).iterdir() if p.is_file()))

    def add_file(self):
        self.load(Path(p) for p in filedialog.askopenfilenames())

    def samples(self):
        try:
            core.make_samples()
            self.load(sorted(p for p in Path("samples").iterdir() if p.is_file()))
        except OSError as e:
            messagebox.showerror("Samples not created", str(e))

    def clear(self):
        if messagebox.askyesno("Clear case", "Remove all evidence from this session?"):
            self.items = []
            self.log("Case cleared")
            self.refresh()

    def verify(self):
        changed = []
        for i in self.items:
            try:
                if hashes(Path(i["path"]).read_bytes()) != i["meta"]["Hashes"]:
                    changed.append(i["file"])
            except OSError:
                changed.append(i["file"] + " (unreadable)")
        result = "Changed: " + ", ".join(changed) if changed else f"All {len(self.items)} hashes match"
        self.log("Integrity check. " + result)
        messagebox.showinfo("Integrity check", result)

    # ----- display -----
    def refresh(self):
        docs = [i["doc"] for i in self.items if i["doc"]]
        values = (len(self.items), sum(i["risk"] == "HIGH" for i in self.items),
                  sum(i["risk"] == "MEDIUM" for i in self.items),
                  len({d["author"] for d in docs} - {"Unknown"}))
        for label, value in zip(self.stats.values(), values):
            label.config(text=value)
        self.fill_table()
        events = sorted((d[k], k, d["file"], d["author"] if k == "created"
                         else d["last_modified_by"] or "Unknown")
                        for d in docs for k in ("created", "modified") if d[k])
        self.write(self.timeline, [(f"{a}  {b:9} {c:28} {d}", "INFO") for a, b, c, d in events])
        self.write(self.findings, [("Select an evidence item to see its findings.", "INFO")])
        self.write(self.metadata, [])
        self.draw_charts(docs)

    def fill_table(self):
        self.table.delete(*self.table.get_children())
        term = self.query.get().lower().strip()
        for n, i in enumerate(self.items):
            if term in json.dumps(i, default=str).lower():
                d = i["doc"] or {}
                self.table.insert("", "end", iid=str(n), tags=(i["risk"],), values=(
                    i["id"], i["file"], d.get("author", "-"), d.get("last_modified_by") or "-",
                    d.get("created") or "-", d.get("modified") or "-", i["risk"], i["score"]))

    def show_item(self, _=None):
        if not self.table.selection():
            return
        i = self.items[int(self.table.selection()[0])]
        self.write(self.findings, [(f"{i['id']}  {i['file']}  |  risk score {i['score']}/100", "HEAD")]
                   + ([(f"[{s}] {t}", s) for s, t in i["findings"]] or [("No anomalies detected.", "LOW")]))
        rows = []
        for section, values in i["meta"].items():
            rows.append((f"\n{section}", "HEAD"))
            rows += [(f"  {k:26} {v}", "") for k, v in values.items()]
        self.write(self.metadata, rows)

    def draw_charts(self, docs):
        for w in self.charts.winfo_children():
            w.destroy()
        if not docs:
            return
        df = pd.DataFrame(docs, columns=core.FIELDS)
        fig = Figure(figsize=(10, 3), facecolor=PANEL, layout="constrained")
        a, b, c = fig.subplots(1, 3)
        for ax, series, title in ((a, df["author"].value_counts(), "Documents per author"),
                                  (b, df.loc[df.modified != "", "modified"].str[:7].value_counts().sort_index(),
                                   "Last edits per month")):
            ax.bar(series.index, series.values, color=TAG)
            ax.set_title(title, color=TEXT)
            ax.set_facecolor(PANEL)
            ax.tick_params(colors=TEXT, labelrotation=30, labelsize=8)
        apps = df["application"].value_counts()
        c.pie(apps, labels=apps.index, autopct="%1.0f%%", textprops={"color": TEXT, "fontsize": 8},
              colors=["#4f9dd9", TAG, "#5fd39a", "#ff6b6b", "#b08cff"])
        c.set_title("Application share", color=TEXT)
        canvas = FigureCanvasTkAgg(fig, self.charts)
        canvas.draw()
        canvas.get_tk_widget().pack(fill="both", expand=True)

    def export(self):
        if not self.items:
            return messagebox.showinfo("Nothing to export", "Add evidence first.")
        try:
            core.OUT.mkdir(exist_ok=True)
            docs = [i["doc"] for i in self.items if i["doc"]]
            if docs:
                core.report(docs)          # text report and PNG charts
            case = {"case": self.case.get(), "examiner": self.examiner.get(), "generated": stamp()}
            self.log("Report exported")
            (core.OUT / "case.json").write_text(json.dumps(
                {**case, "evidence": self.items, "custody_log": self.log_lines},
                indent=2, default=str), encoding="utf-8")
            pd.DataFrame([{"id": i["id"], "file": i["file"], "risk": i["risk"], "score": i["score"],
                           **{f"{s}: {k}": v for s, m in i["meta"].items() for k, v in m.items()}}
                          for i in self.items]).to_csv(core.OUT / "all_parameters.csv", index=False)
            html = ["<meta charset='utf-8'><style>body{font:14px Segoe UI,sans-serif;max-width:900px;"
                    "margin:auto}td{border:1px solid #ccc;padding:3px 8px;word-break:break-all}</style>",
                    f"<h1>Forensic document examination report</h1><p>Case {escape(case['case'])}<br>"
                    f"Examiner: {escape(case['examiner'])}<br>Generated: {case['generated']}</p>"]
            for i in self.items:
                html.append(f"<h2>{i['id']} {escape(i['file'])} ({i['risk']}, {i['score']}/100)</h2><ul>")
                html += [f"<li>{s}: {escape(t)}</li>" for s, t in i["findings"]] + ["</ul><table>"]
                html += [f"<tr><td>{escape(s)}</td><td>{escape(str(k))}</td><td>{escape(str(v))}</td></tr>"
                         for s, m in i["meta"].items() for k, v in m.items()] + ["</table>"]
            html.append("<h2>Custody log</h2><pre>" + escape("\n".join(self.log_lines)) + "</pre>"
                        "<p>Limitations: metadata can be altered or forged. Risk scores are triage aids, "
                        "not proof. PDF markers inside compressed streams may be missed.</p>")
            (core.OUT / "report.html").write_text("".join(html), encoding="utf-8")
            messagebox.showinfo("Report exported", f"Saved in {core.OUT.resolve()}")
        except OSError as e:
            messagebox.showerror("Export failed", f"{e}\nClose any open report files and retry.")


if __name__ == "__main__":
    App().mainloop()
