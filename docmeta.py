"""DocMeta - Document Metadata Examiner (DOCX and PDF)
Install:  pip install pandas matplotlib pypdf
Run:      python docmeta.py
"""
import json
import re
import zipfile
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from pathlib import Path
from xml.sax.saxutils import escape

import matplotlib.pyplot as plt
import pandas as pd
from pypdf import PdfReader, PdfWriter

SUPPORTED = (".docx", ".pdf")                     # tuple: fixed file types
FIELDS = ("file", "type", "author", "last_modified_by",
          "created", "modified", "application", "issues")
OUT = Path("output")


# ---------- String helpers ----------
def clean_name(name):
    """'  hosang   AKHIL ' -> 'Hosang Akhil'"""
    return " ".join(str(name or "").split()).title() or "Unknown"


def clean_date(raw):
    """Convert a DOCX or PDF date to 'YYYY-MM-DD HH:MM:SS' (UTC)."""
    if not raw:
        return ""
    text = str(raw).strip().replace("D:", "").replace("'", "")
    m = re.match(r"(\d{4})-?(\d\d)-?(\d\d)(?:T?(\d\d):?(\d\d):?(\d\d)?)?"
                 r"(?:\.\d+)?(?:Z|([+-])(\d\d):?(\d\d)?)?", text)
    if not m:
        return ""
    *parts, sign, hours, mins = m.groups()
    try:
        date = datetime(*[int(p or 0) for p in parts])
    except ValueError:
        return ""
    if sign:
        offset = timedelta(hours=int(hours), minutes=int(mins or 0))
        date = date - offset if sign == "+" else date + offset
    return date.strftime("%Y-%m-%d %H:%M:%S")


# ---------- Core logic ----------
def read_docx(path):
    with open(path, "rb") as f:
        if f.read(4) == b"\xd0\xcf\x11\xe0":      # encrypted or legacy Office
            raise PermissionError("Password-protected or old .doc format")
    props = {}                                    # dictionary: tag -> value
    with zipfile.ZipFile(path) as z:
        for part in ("docProps/core.xml", "docProps/app.xml"):
            if part in z.namelist():
                for node in ET.fromstring(z.read(part)):
                    props[node.tag.split("}")[-1]] = node.text
        if "word/document.xml" not in z.namelist():
            raise ValueError("Not a valid Word document")
    return {"author": props.get("creator"),
            "last_modified_by": props.get("lastModifiedBy"),
            "created": props.get("created"),
            "modified": props.get("modified"),
            "application": props.get("Application")}


def read_pdf(path):
    reader = PdfReader(path)
    if reader.is_encrypted and not reader.decrypt(""):
        raise PermissionError("Password-protected PDF")
    info = reader.metadata or {}
    return {"author": info.get("/Author"),
            "last_modified_by": None,             # PDFs have no such field
            "created": info.get("/CreationDate"),
            "modified": info.get("/ModDate"),
            "application": info.get("/Creator") or info.get("/Producer")}


def check_dates(created, modified):
    """Return a tuple of problems found."""
    issues = []
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    if not created:
        issues.append("Missing created date")
    if not modified:
        issues.append("Missing modified date")
    if created and modified and modified < created:
        issues.append("Modified before created")
    if created > now or modified > now:
        issues.append("Date in the future")
    return tuple(issues)


def examine(path):
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"File not found: {path}")
    ext = path.suffix.lower()
    if ext not in SUPPORTED:
        raise ValueError(f"Unsupported file type: {ext or 'none'}")
    raw = read_docx(path) if ext == ".docx" else read_pdf(path)
    created, modified = clean_date(raw["created"]), clean_date(raw["modified"])
    editor = raw["last_modified_by"]
    values = (path.name, ext[1:].upper(), clean_name(raw["author"]),
              clean_name(editor) if editor else "", created, modified,
              str(raw["application"] or "Unknown").strip(),
              "; ".join(check_dates(created, modified)))
    return dict(zip(FIELDS, values))


# ---------- Files ----------
def scan_folder(folder):
    folder = Path(folder)
    if not folder.is_dir():
        print("Folder not found.")
        return []
    docs, errors = [], []
    for path in sorted(p for p in folder.iterdir() if p.is_file()):
        try:
            docs.append(examine(path))
        except PermissionError as e:
            errors.append({"file": path.name, "error": str(e)})
        except Exception as e:                    # corrupt or unsupported
            errors.append({"file": path.name,
                           "error": f"{type(e).__name__}: {e}"})
    for err in errors:
        print(f"  Skipped {err['file']} -> {err['error']}")
    try:
        OUT.mkdir(exist_ok=True)
        pd.DataFrame(docs, columns=FIELDS).to_csv(OUT / "results.csv", index=False)
        with open(OUT / "results.json", "w", encoding="utf-8") as f:
            json.dump({"documents": docs, "errors": errors}, f, indent=2)
        print(f"Scanned {len(docs)} documents. Saved CSV and JSON in '{OUT}'.")
    except OSError as e:
        print(f"Could not save results (is the CSV open in Excel?): {e}")
    return docs


def show(doc):
    print()
    for key, value in doc.items():
        print(f"  {key.replace('_', ' ').title():18}: {value or '-'}")


# ---------- Analysis, charts, report ----------
def analyse(docs):
    df = pd.DataFrame(docs, columns=FIELDS)
    per_author = df["author"].value_counts()
    months = df.loc[df["modified"] != "", "modified"].str[:7]
    per_month = months.value_counts().sort_index()
    suspicious = df[df["issues"] != ""]
    return df, per_author, per_month, suspicious


def report(docs):
    df, per_author, per_month, suspicious = analyse(docs)
    authors = {d["author"] for d in docs}         # set: unique authors
    OUT.mkdir(exist_ok=True)

    per_author.plot(kind="bar", title="Documents per author", figsize=(8, 5))
    plt.ylabel("Documents")
    plt.tight_layout()
    plt.savefig(OUT / "authors.png")
    plt.close()

    # (date, event, file, person) tuples, sorted by date
    events = sorted(
        (d[kind], kind, d["file"],
         d["author"] if kind == "created" else d["last_modified_by"] or "Unknown")
        for d in docs for kind in ("created", "modified") if d[kind])
    if events:
        plt.figure(figsize=(10, 6))
        for kind, marker in (("created", "o"), ("modified", "x")):
            points = [(pd.to_datetime(e[0]), e[2]) for e in events if e[1] == kind]
            if points:
                x, y = zip(*points)
                plt.scatter(x, y, marker=marker, label=kind)
        plt.title("Document timeline (UTC)")
        plt.legend()
        plt.gcf().autofmt_xdate()
        plt.tight_layout()
        plt.savefig(OUT / "timeline.png")
        plt.close()

    df["application"].value_counts().plot(
        kind="pie", autopct="%1.1f%%", title="Application share", figsize=(7, 7))
    plt.ylabel("")
    plt.tight_layout()
    plt.savefig(OUT / "applications.png")
    plt.close()

    lines = ["DOCMETA FORENSIC FINDINGS REPORT",
             f"Generated: {datetime.now():%Y-%m-%d %H:%M}",
             f"Documents examined: {len(docs)}",
             f"Unique authors: {', '.join(sorted(authors))}",
             "", "DOCUMENTS PER AUTHOR", per_author.to_string(),
             "", "EDITS PER MONTH (last modification)",
             per_month.to_string() if len(per_month) else "None",
             "", "SUSPICIOUS DOCUMENTS"]
    lines += [f"- {r.file}: {r.issues}" for r in suspicious.itertuples()] or ["None"]
    lines += ["", "AUTHORSHIP TIMELINE (UTC)"]
    lines += [f"{date} | {kind:8} | {name} | {who}"
              for date, kind, name, who in events]
    lines += ["", "NOTE: Metadata can be edited or lost. Treat findings as leads",
              "and corroborate them before attributing authorship."]
    text = "\n".join(lines)
    (OUT / "report.txt").write_text(text, encoding="utf-8")
    print("\n" + text + f"\n\nReport and charts saved in '{OUT}'.")


# ---------- Sample evidence ----------
def make_docx(path, author, editor, created, modified):
    w = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
    pkg = "http://schemas.openxmlformats.org/package/2006"
    office = "http://schemas.openxmlformats.org/officeDocument/2006"
    word_type = "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"
    parts = {
        "[Content_Types].xml":
            f'<Types xmlns="{pkg}/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            f'<Override PartName="/word/document.xml" ContentType="{word_type}"/></Types>',
        "_rels/.rels":
            f'<Relationships xmlns="{pkg}/relationships"><Relationship Id="r1" '
            f'Type="{office}/relationships/officeDocument" Target="word/document.xml"/></Relationships>',
        "word/document.xml":
            f'<w:document xmlns:w="{w}"><w:body><w:p><w:r><w:t>Sample evidence'
            '</w:t></w:r></w:p></w:body></w:document>',
        "docProps/core.xml":
            f'<c xmlns="urn:sample"><creator>{escape(author)}</creator>'
            f'<lastModifiedBy>{escape(editor)}</lastModifiedBy>'
            f'<created>{created}</created><modified>{modified}</modified></c>',
        "docProps/app.xml": '<p xmlns="urn:sample"><Application>Microsoft Office Word</Application></p>',
    }
    with zipfile.ZipFile(path, "w") as z:
        for name, content in parts.items():
            z.writestr(name, content)


def make_pdf(path, author, app, created, modified, password=None):
    writer = PdfWriter()
    writer.add_blank_page(595, 842)
    writer.add_metadata({"/Author": author, "/Creator": app,
                         "/CreationDate": created, "/ModDate": modified})
    if password:
        writer.encrypt(password)
    with open(path, "wb") as f:
        writer.write(f)


def make_samples():
    d = Path("samples")
    d.mkdir(exist_ok=True)
    make_docx(d / "contract.docx", "ravi kumar", "Priya Sharma",
              "2026-01-10T09:00:00Z", "2026-02-15T11:30:00Z")
    make_docx(d / "invoice.docx", "Priya  Sharma", "Priya Sharma",
              "2026-05-20T10:00:00Z", "2026-03-01T10:00:00Z")   # suspicious
    make_pdf(d / "memo.pdf", "RAVI KUMAR", "LibreOffice",
             "D:20260305120000+05'30'", "D:20260306090000+05'30'")
    make_pdf(d / "secret.pdf", "X", "X", "D:20260101", "D:20260101", "1234")
    (d / "corrupt.docx").write_text("this is not a zip file")
    (d / "notes.txt").write_text("unsupported file")
    print("Sample files created in 'samples'.")


# ---------- Menu ----------
def main():
    docs = []
    while True:
        print("\n=== DocMeta ===\n1. Scan a folder\n2. View one document\n"
              "3. Search by author\n4. Analysis, charts and report\n"
              "5. Create sample files\n0. Exit")
        choice = input("Choice: ").strip()
        if choice == "1":
            folder = input("Folder [samples]: ").strip().strip('"') or "samples"
            docs = scan_folder(folder)
        elif choice == "2":
            path = input("File path: ").strip().strip('"')
            try:
                show(examine(path))
            except Exception as e:
                print(f"Cannot read file: {type(e).__name__}: {e}")
        elif choice in ("3", "4") and not docs:
            print("Scan a folder with readable documents first (option 1).")
        elif choice == "3":
            term = " ".join(input("Author name: ").split()).lower()
            if not term:
                print("Name cannot be empty.")
                continue
            found = [d for d in docs
                     if term in d["author"].lower()
                     or term in d["last_modified_by"].lower()]
            for doc in found:
                show(doc)
            print(f"\n{len(found)} match(es).")
        elif choice == "4":
            try:
                report(docs)
            except OSError as e:
                print(f"Could not save report: {e}")
        elif choice == "5":
            try:
                make_samples()
            except OSError as e:
                print(f"Could not create samples: {e}")
        elif choice == "0":
            break
        else:
            print("Invalid choice. Enter 0-5.")


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print("\nExiting.")
