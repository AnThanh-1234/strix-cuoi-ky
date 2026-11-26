"""Ve so do pipeline RAG de chen vao bao cao (Hinh 2.2).

Chay: python scripts/make_rag_figure.py
Dau ra: figures/rag_pipeline.png
"""

from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "figures" / "rag_pipeline.png"

S = 2                      # supersampling
W, H = 1600, 1340          # base canvas
FONT_REG = r"C:\Windows\Fonts\arial.ttf"
FONT_BOLD = r"C:\Windows\Fonts\arialbd.ttf"

NAVY = (31, 78, 121)
BORDER = (47, 85, 151)
TITLE = (31, 56, 100)
BODY = (38, 38, 38)
NOTE_FILL = (255, 248, 225)
NOTE_BORDER = (191, 144, 0)
NOTE_TEXT = (121, 88, 0)
PILL_FILL = (217, 226, 243)

img = Image.new("RGB", (W * S, H * S), "white")
d = ImageDraw.Draw(img)


def f(size: int, bold: bool = False) -> ImageFont.FreeTypeFont:
    return ImageFont.truetype(FONT_BOLD if bold else FONT_REG, size * S)


def box(x1, y1, x2, y2, fill=(255, 255, 255), outline=BORDER, radius=12, width=2):
    d.rounded_rectangle(
        (x1 * S, y1 * S, x2 * S, y2 * S),
        radius=radius * S, fill=fill, outline=outline, width=width * S,
    )


def txt(x, y, s, font, color=BODY):
    d.text((x * S, y * S), s, font=font, fill=color)


def lines(x, y, items, font, color=BODY, lh=30):
    for i, s in enumerate(items):
        txt(x, y + i * lh, s, font, color)


def down_arrow(cx, y1, y2):
    d.line((cx * S, y1 * S, cx * S, (y2 - 14) * S), fill=NAVY, width=4 * S)
    d.polygon(
        [(cx * S, y2 * S), ((cx - 10) * S, (y2 - 16) * S), ((cx + 10) * S, (y2 - 16) * S)],
        fill=NAVY,
    )


def pill(x1, y1, x2, y2, label):
    box(x1, y1, x2, y2, fill=PILL_FILL, outline=BORDER, radius=16)
    txt(x1 + 18, y1 + 6, label, f(22, True), TITLE)


def note(x1, y1, x2, y2, title, body, lh=25):
    box(x1, y1, x2, y2, fill=NOTE_FILL, outline=NOTE_BORDER, radius=10)
    txt(x1 + 18, y1 + 10, title, f(20, True), NOTE_TEXT)
    lines(x1 + 18, y1 + 40, body, f(18), NOTE_TEXT, lh)


# ---------------------------------------------------------------- header
box(40, 18, 1560, 96, fill=NAVY, outline=NAVY, radius=14)
txt(66, 38, "PIPELINE RAG: TỪ DỮ LIỆU NGUỒN ĐẾN TRUY XUẤT CHO STRIX", f(34, True), (255, 255, 255))

# ---------------------------------------------------------------- phase 1
pill(60, 110, 500, 148, "PHA 1 · OFFLINE – LẬP CHỈ MỤC")

box(60, 158, 960, 300)
txt(82, 170, "① NGUỒN DỮ LIỆU (data nguồn)", f(24, True), TITLE)
lines(82, 208, [
    "• OWASP Cheat Sheet Series — Markdown, CC BY-SA 4.0",
    "• OWASP WSTG — Markdown, CC BY-SA 4.0",
    "• MITRE CWE v5.x — XML, CWE Terms of Use",
], f(20), BODY, 30)
note(990, 158, 1560, 300, "GHI CHÚ NGUỒN", [
    "NVD CVE API: tra cứu trực tiếp",
    "khi cần, KHÔNG lập chỉ mục",
    "(dữ liệu CVE thay đổi liên tục)",
], 30)
down_arrow(510, 300, 325)

box(60, 325, 960, 410)
txt(82, 337, "② LÀM SẠCH VĂN BẢN", f(24, True), TITLE)
txt(82, 375, "Bỏ ảnh/comment HTML · link giữ lại chữ · gộp dòng trắng", f(20), BODY)
down_arrow(510, 410, 435)

box(60, 435, 960, 620)
txt(82, 447, "③ CHIA CHUNK THEO TIÊU ĐỀ MARKDOWN (cách làm)", f(24, True), TITLE)
lines(82, 485, [
    "• Cắt theo heading # … ####; dấu '#' trong code block không tính",
    "• Mỗi chunk = một mục trọn vẹn; path tiêu đề → metadata 'section'",
    "• text chunk = 'doc_title — section' + nội dung (giữ ngữ cảnh)",
    "• Riêng CWE/XML: tách Overview và Mitigations & Detection",
], f(20), BODY, 32)
note(990, 435, 1560, 620, "TIÊU CHÍ CẮT CHUNK", [
    "MIN_CHARS = 250: section ngắn hơn",
    "  → gộp vào section kế tiếp",
    "MAX_CHARS = 1800 (~450 token):",
    "  section dài → cắt theo đoạn văn",
    "OVERLAP_PARAS = 1: lặp lại 1 đoạn",
    "Ưu tiên vị trí xuống dòng gần nhất",
], 24)
down_arrow(510, 620, 645)

box(60, 645, 960, 735)
txt(82, 657, "④ GẮN METADATA", f(24, True), TITLE)
lines(82, 690, [
    "source · doc_title · doc_id · section · url · vuln_types ·",
    "cwe · top10 · license",
], f(20), BODY, 24)
note(990, 645, 1560, 735, "PHỤC VỤ LỌC & TRÍCH DẪN", [
    "vuln_types: 30 loại (trùng skill Strix)",
    "top10: ánh xạ taxonomy + IndexTopTen",
], 28)
down_arrow(510, 735, 760)

box(60, 760, 960, 845)
txt(82, 772, "⑤ NHÚNG VECTOR (EMBEDDING)", f(24, True), TITLE)
txt(82, 810, "BAAI/bge-small-en-v1.5 · 384 chiều · CPU · chuẩn hóa L2", f(20), BODY)
note(990, 760, 1560, 845, "CÁCH NHÚNG", [
    "fastembed · passage_embed(chunk)",
    "cosine = dot product (đã chuẩn L2)",
], 25)
down_arrow(510, 845, 870)

box(60, 870, 960, 955)
txt(82, 882, "⑥ LƯU CHỈ MỤC  kb/index/", f(24, True), TITLE)
txt(82, 920, "chunks.jsonl · embeddings.npy [N×384] · meta.json — 6.112 chunk", f(20), BODY)
note(990, 870, 1560, 955, "META.JSON", [
    "model, dim, n_chunks, by_source,",
    "commit nguồn, thời điểm build",
], 25)

# ---------------------------------------------------------------- phase 2
d.line((60 * S, 990 * S, 1560 * S, 990 * S), fill=BORDER, width=2 * S)
pill(60, 976, 780, 1014, "PHA 2 · ONLINE – TRUY XUẤT & DÙNG KẾT QUẢ")

box(60, 1025, 1560, 1105)
txt(82, 1037, "⑦ CÂU HỎI / Ý ĐỊNH TÁC TỬ → embedding + tokenize", f(24, True), TITLE)
txt(82, 1075, "'CWE-89' được giữ cả dạng 'cwe-89' lẫn 'cwe', '89' để khớp linh hoạt", f(20), BODY)
down_arrow(810, 1105, 1130)

box(60, 1130, 790, 1215)
txt(82, 1142, "⑧a DENSE (ngữ nghĩa)", f(23, True), TITLE)
txt(82, 1180, "cosine giữa query vector và vector chunk", f(20), BODY)
box(830, 1130, 1560, 1215)
txt(852, 1142, "⑧b BM25 (từ khóa)", f(23, True), TITLE)
txt(852, 1180, "doc_id + CWE + text — bắt mã định danh", f(20), BODY)
down_arrow(810, 1215, 1240)

box(60, 1240, 1560, 1320)
txt(82, 1252, "⑨ HỢP NHẤT BẰNG RRF (k = 60)", f(24, True), TITLE)
txt(82, 1290, "top-k · tối đa 2 chunk/tài liệu · định dạng [S#] kèm URL/Tags → prompt LLM / MCP → Strix", f(20), BODY)

# ---------------------------------------------------------------- save
OUT.parent.mkdir(parents=True, exist_ok=True)
final = img.resize((2400, int(2400 * H / W)), Image.Resampling.LANCZOS)
final.save(OUT, optimize=True)
print(f"saved {OUT} ({final.width}x{final.height})")
