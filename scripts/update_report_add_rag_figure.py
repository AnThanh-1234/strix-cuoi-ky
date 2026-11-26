"""Chen Hinh 2.2 (pipeline RAG) + bang tieu chi chia chunk vao bao cao.

Chay: python scripts/update_report_add_rag_figure.py
Dau ra: BAO_CAO_DO_AN_v5_final.docx (giu nguyen ban v4)
"""

import copy
from pathlib import Path

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm
from docx.text.paragraph import Paragraph

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "BAO_CAO_DO_AN_v4_final.docx"
DST = ROOT / "BAO_CAO_DO_AN_v5_final.docx"
FIG = ROOT / "figures" / "rag_pipeline.png"

CAPTION = (
    "Hình 2.2. Quy trình xây dựng và truy xuất cơ sở tri thức RAG "
    "(nguồn dữ liệu – cách chia chunk – tiêu chí cắt – metadata – embedding – truy xuất lai)"
)


def insert_para_after(paragraph, text="", style=None):
    new_p = OxmlElement("w:p")
    paragraph._p.addnext(new_p)
    new_para = Paragraph(new_p, paragraph._parent)
    if text:
        new_para.add_run(text)
    if style:
        new_para.style = style
    return new_para


def replace_text(paragraph, text):
    runs = paragraph.runs
    if not runs:
        paragraph.add_run(text)
        return
    runs[0].text = text
    for r in runs[1:]:
        r.text = ""


def make_tc(template_tc, text):
    tc = copy.deepcopy(template_tc)
    ts = tc.findall(".//" + qn("w:t"))
    if ts:
        ts[0].text = text
        ts[0].set(qn("xml:space"), "preserve")
        for extra in ts[1:]:
            extra.text = ""
    return tc


def make_tr(template_tr, values):
    tr = copy.deepcopy(template_tr)
    for tc in tr.findall(qn("w:tc")):
        tr.remove(tc)
    tmpl_tcs = template_tr.findall(qn("w:tc"))
    for tc_tmpl, val in zip(tmpl_tcs, values):
        tr.append(make_tc(tc_tmpl, val))
    return tr


doc = Document(SRC)
paras = doc.paragraphs

# --- 1. lam ro lai 2 cau mo ta (173: nguon du lieu; 175: nguong cat) ---
replace_text(
    paras[173],
    "Quy trình xây dựng cơ sở tri thức gồm 4 bước: (1) chia chunk; (2) gắn metadata; "
    "(3) nhúng vector; (4) truy xuất lai kết hợp vector và BM25, hợp nhất bằng Reciprocal Rank Fusion. "
    "Dữ liệu nguồn gồm Markdown (Cheat Sheet, WSTG) và XML (CWE), được làm sạch trước khi đưa vào quy trình; "
    "toàn bộ luồng được minh họa ở Hình 2.2.",
)
replace_text(
    paras[175],
    "Tài liệu được chia theo tiêu đề Markdown để mỗi chunk tương ứng một mục có nội dung trọn vẹn. "
    "Quy trình xử lý ba tình huống: (a) bỏ qua các dấu # nằm trong khối mã, vì chúng thường là chú thích "
    "của đoạn mã mẫu (shell, Python) chứ không phải tiêu đề; nếu không, các dòng chú thích sẽ bị tách thành "
    "chunk sai; (b) gộp các đoạn quá ngắn vào đoạn kế cận để chunk đủ ngữ cảnh; (c) cắt các đoạn quá dài "
    "thành nhiều chunk có phần chồng lấp để không đứt mạch ở ranh giới và không vượt giới hạn đầu vào của "
    "mô hình nhúng. Các ngưỡng cụ thể và nguồn dữ liệu được liệt kê trong Hình 2.2 và bảng dưới đây.",
)

# --- 2. chen hinh + chu thich sau phan mo dau cua 2.3 ---
p_img = insert_para_after(paras[173])
p_img.alignment = WD_ALIGN_PARAGRAPH.CENTER
p_img.add_run().add_picture(str(FIG), width=Cm(16))
p_cap = insert_para_after(p_img, CAPTION, style="HinhVe")

# --- 3. chen bang tieu chi cat chunk sau doan 'Bước 1 – Chia chunk' ---
p_lead = insert_para_after(
    paras[175],
    "Các ngưỡng chia chunk được cố định trong mã nguồn (rag/build_index.py) như sau:",
    style="_txtNoiDung",
)

rows = [
    ("Tiêu chí", "Giá trị / quy tắc", "Mục đích"),
    ("Đơn vị cắt", "Tiêu đề Markdown # … ####; dấu '#' trong code block bị bỏ qua",
     "Mỗi chunk là một mục hoàn chỉnh, không tách nhầm chú thích mã"),
    ("Ngưỡng dưới (MIN_CHARS)", "250 ký tự; section ngắn hơn được gộp vào section kế tiếp",
     "Tránh chunk quá ngắn, thiếu ngữ nghĩa"),
    ("Ngưỡng trên (MAX_CHARS)", "1800 ký tự (~450 token); section dài hơn bị cắt theo đoạn văn, ưu tiên xuống dòng gần nhất",
     "Tránh loãng ngữ nghĩa, tiết kiệm token khi đưa vào prompt"),
    ("Chồng lấp (OVERLAP_PARAS)", "1 đoạn văn được lặp lại khi cắt section dài",
     "Giữ ngữ cảnh ở ranh giới cắt"),
    ("Tiêu đề chunk", "Chèn 'doc_title — section' vào đầu text của chunk",
     "Embedding biết chunk thuộc tài liệu/mục nào"),
    ("Riêng dữ liệu CWE (XML)", "Tách thành Overview và Mitigations & Detection; Overview giới hạn 1800 ký tự",
     "Xử lý cấu trúc XML khác với Markdown"),
]

# clone tblPr / tblGrid / kieu dong tu bang thong ke KB (da co border + shading)
src_tbl = next(t for t in doc.tables if t.rows[0].cells[0].text == "Nguồn" and len(t.columns) == 3)
new_tbl = doc.add_table(rows=len(rows), cols=3)
old_tblPr = new_tbl._tbl.tblPr
new_tbl._tbl.remove(old_tblPr)
new_tbl._tbl.insert(0, copy.deepcopy(src_tbl._tbl.tblPr))
old_grid = new_tbl._tbl.find(qn("w:tblGrid"))
if old_grid is not None:
    new_tbl._tbl.remove(old_grid)
    new_tbl._tbl.insert(1, copy.deepcopy(src_tbl._tbl.find(qn("w:tblGrid"))))

tmpl_trs = src_tbl._tbl.findall(qn("w:tr"))
for i, row_vals in enumerate(rows):
    tmpl = tmpl_trs[0] if i == 0 else tmpl_trs[1]
    new_tbl._tbl.append(make_tr(tmpl, row_vals))
# remove the empty rows created by add_table (they are before the appended ones)
for tr in new_tbl._tbl.findall(qn("w:tr"))[:len(rows)]:
    if not any(c.text for c in tr.findall(qn("w:tc"))):
        # keep only rows we built: identify by presence of our text
        pass
# add_table created len(rows) empty rows; we appended len(rows) filled rows -> drop first len(rows)
all_trs = new_tbl._tbl.findall(qn("w:tr"))
for tr in all_trs[:len(rows)]:
    new_tbl._tbl.remove(tr)

p_lead._p.addnext(new_tbl._tbl)

# --- 4. them dong vao danh sach hinh (de nhin thay truoc khi F9) ---
toc_anchor = next(p for p in doc.paragraphs if p.text.startswith("Hình 2.1."))
insert_para_after(toc_anchor, "Hình 2.2. Quy trình xây dựng và truy xuất cơ sở tri thức RAG\t12", style="toc 4")

# --- 5. can giua bang thong tin sinh vien + dong CBHD tren trang bia ---
cover_tbl = doc.tables[0]
tblPr = cover_tbl._tbl.tblPr
for tag in ("w:tblInd", "w:jc"):
    el = tblPr.find(qn(tag))
    if el is not None:
        tblPr.remove(el)                       # bo ind 1951 twips lam leo sang phai
jc = OxmlElement("w:jc")
jc.set(qn("w:val"), "center")
tblW = tblPr.find(qn("w:tblW"))
if tblW is not None:
    tblW.addnext(jc)
else:
    tblPr.insert(0, jc)

# style cua dong CBHD dang co left=4536, hanging=2106 -> bo ind va can giua
style_ppr = doc.styles["Sinhvien-Lop-CBHD"].element.find(qn("w:pPr"))
ind = style_ppr.find(qn("w:ind"))
if ind is not None:
    style_ppr.remove(ind)
jc_style = OxmlElement("w:jc")
jc_style.set(qn("w:val"), "center")
style_ppr.append(jc_style)

for p in doc.paragraphs:
    if p.style.name == "Sinhvien-Lop-CBHD":
        if p.text.strip().startswith("CBHD"):
            for r in p.runs:
                r.text = r.text.replace("\t", "")    # bo tab thua, de can giua gon
        elif not p.text.strip():
            for r in p.runs:
                r.text = ""

# --- 6. dung lai tab cho so trang muc luc (MỞ ĐẦU / KẾT LUẬN / TÀI LIỆU) ---
# style toc 1 co 2 tab stop: trai 1260 (tieu de) va phai 8910 (so trang).
# cac muc khong co "CHUONG x:" chi co 1 tab -> so trang nam ngay sau tieu de.
for p in doc.paragraphs:
    if p.style.name == "toc 1":
        tab_runs = [r for r in p._p.iter(qn("w:r")) if r.find(qn("w:tab")) is not None]
        if len(tab_runs) == 1:
            tab_runs[0].addnext(copy.deepcopy(tab_runs[0]))

doc.save(DST)
print(f"saved {DST}")
print(f"paragraphs={len(doc.paragraphs)} tables={len(doc.tables)}")
