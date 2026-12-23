#!/usr/bin/env bash
# Offline Markdown -> HTML -> PDF compiler for VexelOS System Design Document.
# Implements the A x B Fusion Monograph Layout (Classical Academic Booktabs Skeleton
# x Restrained Oxford Slate-Blue Modern Whitepaper Palette) with:
#   - Dedicated Academic Monograph Cover Page (Page 1)
#   - Dedicated 2-Level Dotted-Leader TOC Page with 2-Pass Real Page-Number Backfill
#   - 100% Open-Source Embedded Fonts (Noto Sans, Source Han Sans SC, DejaVu Sans Mono, Noto Sans Math)
#   - Auto-numbered <figure> captions, borderless 100%-width white-background SVGs, 2x2 HUD Grid
#   - Fail-closed dual-layer file:// URI audit (raw + all FlateDecode zlib streams) & pdffonts allowlist gate
# Note: Chromium/Skia PDF output contains renderer/timestamp metadata and is NOT
# guaranteed to be byte-identical across environments or repeated builds.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

INPUT_MD="${1:-${REPO_ROOT}/docs/DESIGN.md}"
OUTPUT_PDF="${2:-${REPO_ROOT}/docs/VexelOS-系统设计文档.pdf}"

if [[ ! -f "${INPUT_MD}" ]]; then
    echo "ERROR: Input Markdown not found: ${INPUT_MD}" >&2
    exit 1
fi

for tool in pandoc python3 pdffonts pdftotext pdfinfo; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        echo "ERROR: '${tool}' not found in PATH (required for 2-pass PDF build & fail-closed audits)" >&2
        exit 1
    fi
done

BROWSER_BIN=""
for cand in chromium google-chrome-stable google-chrome chromium-browser; do
    if command -v "${cand}" >/dev/null 2>&1; then
        BROWSER_BIN="$(command -v "${cand}")"
        break
    fi
done

if [[ -z "${BROWSER_BIN}" ]]; then
    echo "ERROR: Neither chromium nor google-chrome found in PATH" >&2
    exit 1
fi

DOCS_DIR="$(cd "$(dirname "${INPUT_MD}")" && pwd)"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/vexel-docs-pdf.XXXXXX")"
trap 'rm -rf "${TMP_DIR}"' EXIT

RAW_HTML="${TMP_DIR}/raw.html"
PASS1_HTML="${TMP_DIR}/pass1.html"
PASS2_HTML="${TMP_DIR}/pass2.html"
PASS1_PDF="${TMP_DIR}/pass1.pdf"
TMP_PDF="${TMP_DIR}/out.pdf"
CSS_FILE="${TMP_DIR}/print.css"
TOC_META_JSON="${TMP_DIR}/toc_meta.json"
CHROME_PROFILE="${TMP_DIR}/chrome-profile"

cat >"${CSS_FILE}" <<'CSS'
@page {
    size: A4 portrait;
    margin: 19mm 16mm 18mm 16mm;
    @top-left {
        content: "VexelOS 系统设计文档";
        font-family: "Noto Sans", "Source Han Sans SC";
        font-size: 7.6pt;
        font-weight: 600;
        color: #1e3a5f;
        border-bottom: 0.45pt solid #cbd5e1;
        padding-bottom: 3.5pt;
        margin-bottom: 6pt;
    }
    @top-center {
        content: "";
        border-bottom: 0.45pt solid #cbd5e1;
        padding-bottom: 3.5pt;
        margin-bottom: 6pt;
    }
    @top-right {
        content: "VexelOS v0.7.0 · 26OS_HDK · T2026102699913644";
        font-family: "Noto Sans", "Source Han Sans SC";
        font-size: 7.5pt;
        color: #64748b;
        border-bottom: 0.45pt solid #cbd5e1;
        padding-bottom: 3.5pt;
        margin-bottom: 6pt;
    }
    @bottom-center {
        content: "— 第 " counter(page) " 页 / 共 " counter(pages) " 页 —";
        font-family: "Noto Sans", "Source Han Sans SC";
        font-size: 7.8pt;
        color: #475569;
        padding-top: 4pt;
    }
}

@page :first {
    margin: 22mm 18mm 18mm 18mm;
    @top-left { content: none; border: none; }
    @top-center { content: none; border: none; }
    @top-right { content: none; border: none; }
    @bottom-center { content: none; }
}

* {
    box-sizing: border-box;
}

html, body {
    margin: 0;
    padding: 0;
    background: #ffffff;
    color: #1e293b;
    font-family: "Noto Sans", "Source Han Sans SC";
    font-size: 9.35pt;
    line-height: 1.64;
    -webkit-print-color-adjust: exact;
    print-color-adjust: exact;
}

em, i, cite {
    font-family: "Noto Sans", "Source Han Sans SC";
    font-style: italic;
}

math, math * {
    font-family: "Noto Sans Math", "Noto Sans", "Source Han Sans SC" !important;
}

svg, svg text, svg tspan {
    font-family: "Noto Sans", "Source Han Sans SC" !important;
}

/* ==================== PAGE 1: ACADEMIC MONOGRAPH COVER ==================== */
.cover-page {
    display: flex;
    flex-direction: column;
    min-height: 248mm;
    page-break-after: always;
    break-after: page;
}

.cover-top-rule {
    border-top: 1.6pt solid #1e3a5f;
    border-bottom: 0.45pt solid #64748b;
    height: 3.8pt;
    margin-bottom: 14pt;
}

.cover-kicker {
    text-align: center;
    font-size: 8.4pt;
    font-weight: 600;
    letter-spacing: 0.6pt;
    color: #475569;
    margin-bottom: 12pt;
}

.cover-title {
    text-align: center;
    font-size: 25.5pt;
    font-weight: 700;
    color: #1e3a5f;
    letter-spacing: 1pt;
    margin: 0 0 8pt 0;
    padding: 0;
    border: none;
    line-height: 1.2;
}

.cover-subtitle {
    text-align: center;
    font-size: 10.6pt;
    font-weight: 400;
    color: #334155;
    margin: 0 auto 12pt auto;
    max-width: 92%;
    line-height: 1.5;
}

.cover-accent-bar {
    width: 68pt;
    height: 2pt;
    background: #1e3a5f;
    margin: 0 auto 14pt auto;
}

.cover-summary-box {
    margin: 0 auto 14pt auto;
    padding: 9pt 12pt;
    background: #f8fafc;
    border-top: 0.8pt solid #cbd5e1;
    border-bottom: 0.8pt solid #cbd5e1;
    font-size: 8.6pt;
    line-height: 1.58;
    color: #334155;
    text-align: left;
}

.cover-summary-title {
    font-size: 8pt;
    font-weight: 700;
    letter-spacing: 0.9pt;
    color: #1e3a5f;
    margin-bottom: 3pt;
}

table.cover-meta-table {
    width: 100%;
    border-collapse: collapse;
    border-top: 1.2pt solid #1e3a5f;
    border-bottom: 1.2pt solid #1e3a5f;
    margin: 0 0 12pt 0;
    font-size: 8.3pt;
    line-height: 1.46;
}

table.cover-meta-table td {
    padding: 4.5pt 6pt;
    vertical-align: top;
    border: none;
    border-bottom: 0.45pt solid #e2e8f0;
    background: transparent;
}

table.cover-meta-table tr:last-child td {
    border-bottom: none;
}

table.cover-meta-table td.cm-k {
    width: 22%;
    font-weight: 700;
    color: #1e3a5f;
    white-space: nowrap;
}

table.cover-meta-table td.cm-v {
    color: #1e293b;
}

.cover-spacer {
    flex: 1;
}

.cover-foot {
    padding-top: 10pt;
    border-top: 0.5pt solid #cbd5e1;
    text-align: center;
    font-size: 8.2pt;
    color: #475569;
    line-height: 1.6;
}

/* ==================== PAGE 2: DOTTED-LEADER TOC ==================== */
.toc-page {
    page-break-after: always;
    break-after: page;
}

.toc-header {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    border-bottom: 1.2pt solid #1e3a5f;
    padding-bottom: 5pt;
    margin: 0 0 10pt 0;
}

.toc-header-title {
    font-size: 14.5pt;
    font-weight: 700;
    color: #1e3a5f;
    letter-spacing: 3pt;
}

.toc-header-sub {
    font-family: "DejaVu Sans Mono", "Noto Sans", "Source Han Sans SC";
    font-size: 7.6pt;
    color: #64748b;
    letter-spacing: 0.9pt;
}

.toc-list {
    padding: 0 2pt;
}

.toc-row {
    display: flex;
    align-items: baseline;
    text-decoration: none;
    font-variant-numeric: tabular-nums;
}

.toc-l1 {
    margin-top: 4.4pt;
    font-size: 8.95pt;
    font-weight: 700;
    color: #111827;
    line-height: 1.35;
}

.toc-l1 .toc-prefix {
    color: #1e3a5f;
    margin-right: 0.5em;
    flex-shrink: 0;
}

.toc-l2 {
    margin-top: 1pt;
    padding-left: 16pt;
    font-size: 8.15pt;
    font-weight: 400;
    color: #334155;
    line-height: 1.32;
}

.toc-l2 code {
    font-size: 7.75pt;
}

.toc-l2 .toc-prefix {
    color: #1e3a5f;
    font-weight: 600;
    width: 24pt;
    flex-shrink: 0;
}

.toc-label {
    flex-shrink: 1;
}

.toc-dots {
    flex: 1;
    min-width: 14pt;
    border-bottom: 0.6pt dotted #94a3b8;
    margin: 0 6pt 2.5pt 6pt;
}

.toc-p {
    flex-shrink: 0;
    font-family: "DejaVu Sans Mono", "Noto Sans", "Source Han Sans SC";
    font-size: 8.1pt;
    color: #334155;
    text-align: right;
    min-width: 16pt;
}

/* ==================== BODY HEADINGS & PROSE ==================== */
.chapter-wrap {
    margin-top: 16pt;
    break-after: avoid;
    page-break-after: avoid;
}

.chapter-wrap.first-chapter {
    margin-top: 0;
}

.chapter-kicker {
    font-family: "DejaVu Sans Mono", "Noto Sans", "Source Han Sans SC";
    font-size: 7.6pt;
    font-weight: 700;
    letter-spacing: 1.3pt;
    color: #1e3a5f;
    margin-bottom: 1.5pt;
    break-after: avoid;
    page-break-after: avoid;
}

h2 {
    font-size: 14.2pt;
    font-weight: 700;
    color: #111827;
    margin: 0 0 8.5pt 0;
    padding: 0 0 4.5pt 0;
    border: none;
    border-bottom: 1.1pt solid #1e3a5f;
    background: transparent;
    letter-spacing: 0.2pt;
    break-after: avoid;
    page-break-after: avoid;
}

h3 {
    font-size: 11pt;
    font-weight: 700;
    color: #111827;
    margin: 12pt 0 5pt 0;
    break-after: avoid;
    page-break-after: avoid;
}

h4 {
    font-size: 9.8pt;
    font-weight: 700;
    color: #1e3a5f;
    margin: 9pt 0 4pt 0;
    break-after: avoid;
    page-break-after: avoid;
}

.sec-no {
    display: inline-block;
    color: #1e3a5f;
    font-weight: 700;
    margin-right: 0.58em;
    font-variant-numeric: tabular-nums;
}

p {
    margin: 0 0 6pt 0;
    text-align: left;
    overflow-wrap: break-word;
    word-break: normal;
}

p.keep-with-next {
    break-after: avoid;
    page-break-after: avoid;
}

.keep-block {
    break-inside: avoid;
    page-break-inside: avoid;
}

.keep-block > p:first-child,
.keep-block > ol:first-child,
.keep-block > ul:first-child {
    margin-bottom: 4pt;
}

ul, ol {
    margin: 2.5pt 0 6.5pt 0;
    padding-left: 17pt;
}

li {
    margin-bottom: 2.5pt;
}

blockquote {
    margin: 6pt 0 9pt 0;
    padding: 7pt 11pt;
    background: #f8fafc;
    border-left: 2.4pt solid #1e3a5f;
    color: #334155;
    font-size: 8.9pt;
    break-inside: avoid;
}

blockquote p {
    margin: 0;
}

hr {
    border: none;
    border-top: 0.5pt solid #cbd5e1;
    margin: 10pt 0;
}

a {
    color: #0f4c81;
    text-decoration: none;
}

.doc-ref {
    color: #0f4c81;
    font-weight: 500;
}

/* ==================== INLINE CODE & CODE LISTINGS ==================== */
code {
    font-family: "DejaVu Sans Mono", "Noto Sans", "Source Han Sans SC";
    font-size: 8.45pt;
    background: none;
    color: #0f4c81;
    padding: 0;
    border-radius: 0;
    overflow-wrap: break-word;
    word-break: normal;
}

h1 code, h2 code, h3 code, h4 code {
    font-size: 0.92em;
    font-weight: inherit;
    color: inherit;
    background: none;
    padding: 0;
}

pre {
    margin: 5.5pt 0 8.5pt 0;
    padding: 6pt 9pt;
    background: #f8fafc;
    color: #0f172a;
    border-top: 0.9pt solid #1e3a5f;
    border-bottom: 0.9pt solid #1e3a5f;
    border-left: 0.5pt solid #cbd5e1;
    border-right: 0.5pt solid #cbd5e1;
    border-radius: 2pt;
    overflow-x: hidden;
    white-space: pre-wrap;
    word-break: break-word;
    break-inside: avoid;
    page-break-inside: avoid;
}

pre code {
    font-family: "DejaVu Sans Mono", "Noto Sans", "Source Han Sans SC";
    background: transparent;
    color: #0f172a;
    padding: 0;
    font-size: 7.75pt;
    line-height: 1.38;
    overflow-wrap: break-word;
}

pre code span.co { color: #64748b !important; font-style: italic; }
pre code span.kw, pre code span.cf, pre code span.ex, pre code span.bu { color: #1e3a5f !important; font-weight: 700; }
pre code span.dt, pre code span.fu { color: #0f766e !important; font-weight: 600; }
pre code span.st, pre code span.vs, pre code span.ch { color: #0f766e !important; }
pre code span.dv, pre code span.fl, pre code span.bn, pre code span.cn { color: #0f4c81 !important; font-weight: 600; }
pre code span.at, pre code span.pp { color: #475569 !important; }
pre code span.op { color: #334155 !important; }

/* ==================== BOOKTABS THREE-LINE TABLES ==================== */
table {
    width: 100%;
    border-collapse: collapse;
    border-top: 1.2pt solid #1e3a5f;
    border-bottom: 1.2pt solid #1e3a5f;
    margin: 6pt 0 9pt 0;
    font-family: "Noto Sans", "Source Han Sans SC";
    font-size: 8.15pt;
    line-height: 1.42;
    font-variant-numeric: tabular-nums;
    table-layout: auto;
    break-inside: auto;
}

thead {
    display: table-header-group;
}

tr {
    break-inside: avoid;
    page-break-inside: avoid;
}

th {
    background: #f8fafc;
    color: #1e3a5f;
    font-weight: 700;
    text-align: left;
    padding: 4.5pt 5pt;
    border: none;
    border-bottom: 0.75pt solid #475569;
    overflow-wrap: break-word;
    word-break: normal;
}

th code {
    color: #1e3a5f;
    font-size: 7.8pt;
}

td {
    padding: 4pt 5pt;
    border: none;
    border-bottom: 0.4pt solid #e2e8f0;
    vertical-align: top;
    color: #1e293b;
    overflow-wrap: break-word;
    word-break: normal;
}

tbody tr:last-child td {
    border-bottom: none;
}

td code {
    font-size: 7.7pt;
    color: #0f4c81;
    overflow-wrap: break-word;
    word-break: normal;
}

td[style*="text-align: right"],
th[style*="text-align: right"] {
    text-align: right;
    white-space: nowrap;
}

td[style*="text-align: center"],
th[style*="text-align: center"] {
    text-align: center;
}

th[style*="text-align: center"] {
    white-space: nowrap;
}

table.compact-table {
    break-inside: avoid;
    page-break-inside: avoid;
}

table.wide-table {
    font-size: 7.65pt;
}

table.wide-table th,
table.wide-table td {
    padding: 4.2pt 5.5pt;
}

table.wide-table th:first-child,
table.wide-table td:first-child {
    white-space: nowrap;
}

/* ==================== FIGURES, BORDERLESS SVGs & 2x2 HUD GRID ==================== */
figure.doc-fig {
    margin: 8pt 0 10pt 0;
    padding: 0;
    text-align: center;
    break-inside: avoid;
    page-break-inside: avoid;
}

figure.doc-fig img {
    display: block;
    margin: 0 auto;
    max-width: 100%;
    height: auto;
    border: 0.5pt solid #cbd5e1;
    border-radius: 2pt;
}

figure.doc-fig.is-svg img {
    width: 100%;
    max-width: 100%;
    max-height: 145mm;
    border: none;
    border-radius: 0;
}

figure.doc-fig figcaption,
figure.hud-figure figcaption {
    margin-top: 4.5pt;
    font-size: 8.2pt;
    color: #475569;
    text-align: center;
    line-height: 1.45;
}

figure.doc-fig figcaption .fig-no,
figure.hud-figure figcaption .fig-no {
    color: #1e3a5f;
    font-weight: 700;
    margin-right: 0.35em;
}

figure.hud-figure {
    margin: 7pt 0 10pt 0;
    padding: 0;
    break-inside: avoid;
    page-break-inside: avoid;
}

.hud-grid-2x2 {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 7pt 9pt;
}

.hud-cell {
    text-align: center;
    break-inside: avoid;
}

.hud-frame {
    border: 0.6pt solid #cbd5e1;
    border-radius: 2pt;
    background: #0f172a;
    overflow: hidden;
}

.hud-frame img {
    display: block;
    width: 100%;
    height: auto;
    margin: 0;
    border: none;
    border-radius: 0;
}

.hud-subcap {
    margin-top: 3pt;
    font-size: 7.7pt;
    color: #475569;
    line-height: 1.35;
}

.doc-colophon {
    margin-top: 12pt;
    padding-top: 6pt;
    border-top: 0.5pt solid #cbd5e1;
    text-align: center;
    font-size: 8pt;
    color: #64748b;
}
CSS

echo "==> [build-docs-pdf] Rendering raw HTML with pandoc from ${INPUT_MD}..."
pandoc "${INPUT_MD}" \
    --from=gfm+raw_html \
    --to=html5 \
    --standalone \
    --metadata pagetitle="VexelOS 系统设计文档" \
    --embed-resources=false \
    -o "${RAW_HTML}"

echo "==> [build-docs-pdf] Post-processing HTML (A x B monograph cover, 2-level TOC, figures, 2x2 HUD, short ASCII anchors, offline audit)..."
python3 - "${RAW_HTML}" "${CSS_FILE}" "${PASS1_HTML}" "${DOCS_DIR}" "${REPO_ROOT}" "${TOC_META_JSON}" <<'PYEOF'
import base64
import html
import json
import os
import re
import sys
import urllib.parse

raw_html_path, css_path, out_html_path, docs_dir, repo_root, toc_meta_path = sys.argv[1:7]
repo_root_real = os.path.realpath(repo_root)
docs_dir_real = os.path.realpath(docs_dir)

with open(raw_html_path, "r", encoding="utf-8") as f:
    doc = f.read()

with open(css_path, "r", encoding="utf-8") as f:
    css = f.read()

# 1. Fail-closed audit: forbid active/external tags & CSS @import
forbidden_tags = re.findall(
    r"<\s*(script|iframe|object|embed|link|base|audio|video|source|applet)\b",
    doc,
    flags=re.IGNORECASE,
)
if forbidden_tags:
    sys.exit(f"ERROR: Forbidden HTML tag(s) detected in input: {sorted(set(forbidden_tags))}")
if re.search(r"@import\b", doc, flags=re.IGNORECASE):
    sys.exit("ERROR: CSS @import detected in raw HTML")
if re.search(r"\bsrcset\s*=", doc, flags=re.IGNORECASE):
    sys.exit("ERROR: Responsive srcset attribute is forbidden in offline PDF HTML")

# 2. Audit external or file:// resource references
if re.search(r"url\s*\(\s*['\"]?\s*(https?:|file:|ftp:|//)", doc, flags=re.IGNORECASE):
    sys.exit("ERROR: External or file:// CSS url(...) detected in HTML")
if re.search(r"\bxlink:href\s*=\s*['\"]?\s*(https?:|file:|ftp:|//)", doc, flags=re.IGNORECASE):
    sys.exit("ERROR: External or file:// xlink:href detected in SVG/HTML")
for m in re.finditer(r"<\s*(?!a\b)([a-z][a-z0-9:-]*)\b([^>]*)>", doc, flags=re.IGNORECASE):
    tag_name, tag_attrs = m.group(1), m.group(2)
    if re.search(r"\bhref\s*=\s*['\"]?\s*(https?:|file:|ftp:|//)", tag_attrs, flags=re.IGNORECASE):
        sys.exit(f"ERROR: External or file:// href detected on <{tag_name}>")

# 3. Inline all local <img> tags as data:<mime>;base64,... and tag SVG / HUD metadata
mime_map = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".svg": "image/svg+xml",
}
images_inlined = 0

def inline_img(match: re.Match) -> str:
    global images_inlined
    tag = match.group(0)
    if not re.search(r"\bsrc\s*=", tag, flags=re.IGNORECASE):
        return tag
    src_m = re.search(r'\bsrc\s*=\s*(?:"([^"]*)"|\'([^\']*)\')', tag, flags=re.IGNORECASE)
    if not src_m:
        sys.exit(f"ERROR: Unquoted or malformed <img src=...> attribute: {tag[:120]}")
    val_group = 1 if src_m.group(1) is not None else 2
    src = html.unescape(src_m.group(val_group)).strip()
    if re.match(r"^(https?:|file:|ftp:|//|data:)", src, flags=re.IGNORECASE):
        if src.lower().startswith("data:"):
            return tag
        sys.exit(f"ERROR: Remote or file:// image src is forbidden: {src}")
    abs_path = os.path.realpath(os.path.join(docs_dir_real, src))
    if not (abs_path == repo_root_real or abs_path.startswith(repo_root_real + os.sep)):
        sys.exit(f"ERROR: Image path escapes repository root: {src} -> {abs_path}")
    if not os.path.isfile(abs_path):
        sys.exit(f"ERROR: Referenced image not found: {src} -> {abs_path}")
    ext = os.path.splitext(abs_path)[1].lower()
    mime = mime_map.get(ext)
    if not mime:
        sys.exit(f"ERROR: Unsupported image extension for PDF embedding: {abs_path}")
    with open(abs_path, "rb") as imgf:
        b64 = base64.b64encode(imgf.read()).decode("ascii")
    images_inlined += 1
    fname = os.path.basename(abs_path)
    kind_attr = f' data-img-ext="{ext.lstrip(".")}" data-img-name="{html.escape(fname)}"'
    replaced = tag[:src_m.start(val_group)] + f"data:{mime};base64,{b64}" + tag[src_m.end(val_group):]
    if replaced.endswith("/>"):
        return replaced[:-2] + kind_attr + " />"
    return replaced[:-1] + kind_attr + ">"

doc = re.sub(r"<img\b[^>]*>", inline_img, doc, flags=re.IGNORECASE)

# 4. Extract body interior so we can construct Cover Page + 2-Level TOC Page + Body
body_m = re.search(r"(<body\b[^>]*>)(.*?)(</body>)", doc, flags=re.IGNORECASE | re.DOTALL)
if not body_m:
    sys.exit("ERROR: Missing <body> in Pandoc HTML")
body_open, body_inner, body_close = body_m.group(1), body_m.group(2), body_m.group(3)

# Remove Pandoc's <header id="title-block-header"> if present
body_inner = re.sub(r"<header\b[^>]*id=\"title-block-header\"[^>]*>.*?</header>", "", body_inner, count=1, flags=re.DOTALL)

# Extract leading <h1> and metadata <blockquote> and markdown ## 目录 section
h1_m = re.search(r"<h1\b[^>]*>(.*?)</h1>", body_inner, flags=re.DOTALL)
doc_title_text = re.sub(r"<[^>]+>", "", h1_m.group(1)).strip() if h1_m else "VexelOS 系统设计文档"
if h1_m:
    body_inner = body_inner[:h1_m.start()] + body_inner[h1_m.end():]

# Extract metadata blockquote right at start (split strictly on <br>, NOT soft-wrapped \n)
meta_rows: list[tuple[str, str]] = []
bq_m = re.search(r"^\s*<blockquote>(.*?)</blockquote>", body_inner, flags=re.DOTALL)
if bq_m:
    bq_html = bq_m.group(1)
    for raw_line in re.split(r"<br\s*/?>", bq_html, flags=re.IGNORECASE):
        line = re.sub(r"</?p[^>]*>", "", raw_line)
        line = re.sub(r"\s+", " ", line).strip()
        if not line:
            continue
        kv_m = re.match(r"<strong>([^<]+)</strong>[：:]\s*(.+)", line)
        if kv_m:
            meta_rows.append((kv_m.group(1).strip(), kv_m.group(2).strip()))
    body_inner = body_inner[:bq_m.start()] + body_inner[bq_m.end():]

# Strip markdown "## 目录" + its following <ul> or <ol>
body_inner = re.sub(
    r"<h2\b[^>]*>\s*目录\s*</h2>\s*<(?:ul|ol)\b[^>]*>.*?</(?:ul|ol)>",
    "",
    body_inner,
    count=1,
    flags=re.DOTALL,
)

# 5. Rewrite heading IDs to short ASCII IDs (sec-01, sec-02, ...), add chapter kickers,
#    wrap h3/h4 leading section numbers in <span class="sec-no">, and collect TOC entries.
heading_id_map: dict[str, str] = {}
toc_entries: list[dict] = []
sec_counter = 0
chapter_counter = 0

def strip_tags(s: str) -> str:
    s = re.sub(r"<annotation\b[^>]*>.*?</annotation>", "", s, flags=re.IGNORECASE | re.DOTALL)
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", "", s))).strip()

def process_heading(match: re.Match) -> str:
    global sec_counter, chapter_counter
    tag = match.group(1).lower()
    attrs = match.group(2)
    inner = match.group(3)

    id_m = re.search(r'\bid\s*=\s*(?:"([^"]*)"|\'([^\']*)\')', attrs, flags=re.IGNORECASE)
    sec_counter += 1
    short_id = f"sec-{sec_counter:02d}"
    if id_m:
        val_group = 1 if id_m.group(1) is not None else 2
        orig_id = html.unescape(id_m.group(val_group))
        heading_id_map[orig_id] = short_id
        new_attrs = attrs[:id_m.start(val_group)] + short_id + attrs[id_m.end(val_group):]
    else:
        new_attrs = attrs + f' id="{short_id}"'

    plain = strip_tags(inner)

    if tag == "h2":
        chapter_counter += 1
        ch_m = re.match(r"^(第\s*\d+\s*章)\s+(.+)$", plain)
        if ch_m:
            ch_prefix, ch_title = ch_m.group(1), ch_m.group(2)
        else:
            ch_prefix, ch_title = f"第 {chapter_counter} 章", plain
        toc_entries.append({
            "level": 1,
            "chapter_num": chapter_counter,
            "id": short_id,
            "prefix": ch_prefix,
            "label": ch_title,
            "search_text": plain,
        })
        first_cls = " first-chapter" if chapter_counter == 1 else ""
        return (
            f'<div class="chapter-wrap{first_cls}">'
            f'<div class="chapter-kicker">CHAPTER {chapter_counter:02d}</div>'
            f'<h2{new_attrs}>{inner}</h2>'
            f'</div>'
        )

    if tag in ("h3", "h4"):
        num_m = re.match(r"^(\d+\.\d+(?:\.\d+)?)\s+(.+)$", inner.strip(), flags=re.DOTALL)
        if num_m:
            num_str, rest_html = num_m.group(1), num_m.group(2)
            inner_fmt = f'<span class="sec-no">{num_str}</span>{rest_html}'
            if tag == "h3":
                toc_entries.append({
                    "level": 2,
                    "id": short_id,
                    "prefix": num_str,
                    "label": strip_tags(rest_html),
                    "label_html": rest_html.strip(),
                    "search_text": plain,
                })
            return f"<{tag}{new_attrs}>{inner_fmt}</{tag}>"
        if tag == "h3":
            toc_entries.append({
                "level": 2,
                "id": short_id,
                "prefix": "",
                "label": plain,
                "label_html": inner.strip(),
                "search_text": plain,
            })
        return f"<{tag}{new_attrs}>{inner}</{tag}>"

    return f"<{tag}{new_attrs}>{inner}</{tag}>"

body_inner = re.sub(
    r"<(h[2-4])\b([^>]*)>(.*?)</\1>",
    process_heading,
    body_inner,
    flags=re.IGNORECASE | re.DOTALL,
)

# 6. Group 4 consecutive HUD screenshots into a single 2x2 figure grid, and convert
#    remaining standalone <p><img ...></p> into auto-numbered <figure> elements.
hud_pattern = re.compile(
    r'(?:<p>\s*<img\b[^>]*data-img-name="hud-f1-[^"]*"[^>]*>\s*</p>\s*)'
    r'(?:<p>\s*<img\b[^>]*data-img-name="hud-f2-[^"]*"[^>]*>\s*</p>\s*)'
    r'(?:<p>\s*<img\b[^>]*data-img-name="hud-f3-[^"]*"[^>]*>\s*</p>\s*)'
    r'(?:<p>\s*<img\b[^>]*data-img-name="hud-f4-[^"]*"[^>]*>\s*</p>)',
    flags=re.IGNORECASE | re.DOTALL,
)

def build_hud_2x2(m: re.Match) -> str:
    imgs = re.findall(r"<img\b[^>]*>", m.group(0), flags=re.IGNORECASE)
    sub_tags = ["(a)", "(b)", "(c)", "(d)"]
    cells = []
    for idx, img_tag in enumerate(imgs[:4]):
        alt_m = re.search(r'\balt\s*=\s*(?:"([^"]*)"|\'([^\']*)\')', img_tag, flags=re.IGNORECASE)
        alt_txt = html.unescape(alt_m.group(1) if alt_m and alt_m.group(1) is not None else (alt_m.group(2) if alt_m else ""))
        # Shorten subcaption nicely
        short_cap = alt_txt.replace("：", " — ")
        cells.append(
            f'<div class="hud-cell">'
            f'<div class="hud-frame">{img_tag}</div>'
            f'<div class="hud-subcap">{sub_tags[idx]} {html.escape(short_cap)}</div>'
            f'</div>'
        )
    return (
        '<figure class="hud-figure">'
        '<div class="hud-grid-2x2">' + "".join(cells) + '</div>'
        '<figcaption><span class="fig-no">图 7-1</span>开中断（IF=1）四面板 GOP 实时白盒教学 HUD 实机画面（1280×800，4 核 SMP + PCI AHCI SATA DMA + Intel e1000）</figcaption>'
        '</figure>'
    )

body_inner = hud_pattern.sub(build_hud_2x2, body_inner)

# Convert remaining standalone <p><img ...></p> to auto-numbered <figure> tracking chapter number
cur_ch = 0
fig_in_ch: dict[int, int] = {}

token_re = re.compile(
    r'(<div class="chapter-kicker">CHAPTER (\d+)</div>|<p>\s*(<img\b[^>]*>)\s*</p>)',
    flags=re.IGNORECASE | re.DOTALL,
)

def replace_figures(m: re.Match) -> str:
    global cur_ch
    if m.group(2) is not None:
        cur_ch = int(m.group(2))
        return m.group(0)
    img_tag = m.group(3)
    ch = cur_ch if cur_ch > 0 else 1
    fig_in_ch[ch] = fig_in_ch.get(ch, 0) + 1
    fnum = fig_in_ch[ch]
    alt_m = re.search(r'\balt\s*=\s*(?:"([^"]*)"|\'([^\']*)\')', img_tag, flags=re.IGNORECASE)
    alt_txt = html.unescape(alt_m.group(1) if alt_m and alt_m.group(1) is not None else (alt_m.group(2) if alt_m else ""))
    is_svg = 'data-img-ext="svg"' in img_tag
    cls = "doc-fig is-svg" if is_svg else "doc-fig"
    cap_html = f'<figcaption><span class="fig-no">图 {ch}-{fnum}</span>{html.escape(alt_txt)}</figcaption>' if alt_txt else ""
    return f'<figure class="{cls}">{img_tag}{cap_html}</figure>'

body_inner = token_re.sub(replace_figures, body_inner)

# 7. Prevent orphaned colon lead-in paragraphs (ending with ： or :)
def mark_keep_with_next(m: re.Match) -> str:
    attrs, inner = m.group(1), m.group(2)
    plain = strip_tags(inner)
    if plain.endswith("：") or plain.endswith(":"):
        if "class=" in attrs:
            attrs = re.sub(r'class="([^"]*)"', r'class="\1 keep-with-next"', attrs, count=1)
        else:
            attrs = attrs + ' class="keep-with-next"'
    return f"<p{attrs}>{inner}</p>"

body_inner = re.sub(r"<p(\b[^>]*)>(.*?)</p>", mark_keep_with_next, body_inner, flags=re.DOTALL)

# 7b. Tag compact tables (<= 5 tbody rows) with compact-table (keep together) and wide tables (>= 7 cols) with wide-table
def enhance_table(m: re.Match) -> str:
    attrs, inner = m.group(1), m.group(2)
    classes = []
    tbody_m = re.search(r"<tbody\b[^>]*>(.*?)</tbody>", inner, flags=re.IGNORECASE | re.DOTALL)
    row_cnt = len(re.findall(r"<tr\b", tbody_m.group(1), flags=re.IGNORECASE)) if tbody_m else 0
    thead_m = re.search(r"<thead\b[^>]*>(.*?)</thead>", inner, flags=re.IGNORECASE | re.DOTALL)
    col_cnt = len(re.findall(r"<th\b", thead_m.group(1), flags=re.IGNORECASE)) if thead_m else 0
    if 1 <= row_cnt <= 4:
        classes.append("compact-table")
    if col_cnt >= 7:
        classes.append("wide-table")
    if classes:
        cls_str = " ".join(classes)
        if "class=" in attrs:
            attrs = re.sub(r'class="([^"]*)"', rf'class="\1 {cls_str}"', attrs, count=1)
        else:
            attrs = attrs + f' class="{cls_str}"'
    return f"<table{attrs}>{inner}</table>"

body_inner = re.sub(r"<table([^>]*)>(.*?)</table>", enhance_table, body_inner, flags=re.IGNORECASE | re.DOTALL)

# 7c. Prevent orphaned colon lead-in paragraphs AND list items in Chromium print engine
#     (Chromium reliably honors `break-inside: avoid` on wrapper divs even when it ignores `break-after: avoid` on <p>/<li>).
# Case A: <p class="...keep-with-next...">...</p> followed directly by a compact-table, <div class="sourceCode">, or <pre>
body_inner = re.sub(
    r'(<p\b[^>]*class="[^"]*keep-with-next[^"]*"[^>]*>(?:(?!</p>).)*</p>\s*'
    r'(?:<table\b[^>]*class="[^"]*compact-table[^"]*"[^>]*>(?:(?!</table>).)*</table>'
    r'|<div\b[^>]*class="sourceCode"[^>]*>(?:(?!</div>).)*</div>'
    r'|<pre\b[^>]*>(?:(?!</pre>).)*</pre>))',
    r'<div class="keep-block">\1</div>',
    body_inner,
    flags=re.IGNORECASE | re.DOTALL,
)

# Case B: <ol ...>...</ol> or <ul ...>...</ul> whose final <li> ends with ： or : followed directly by <div class="sourceCode"> or <pre>
def keep_list_lead_with_code(m: re.Match) -> str:
    list_tag = m.group(1).lower()
    list_attrs = m.group(2)
    list_body = m.group(3)
    code_blk = m.group(4)
    items = re.findall(r"<li\b[^>]*>(?:(?!</li>).)*</li>", list_body, flags=re.IGNORECASE | re.DOTALL)
    if not items:
        return m.group(0)
    last_plain = strip_tags(items[-1])
    if not (last_plain.endswith("：") or last_plain.endswith(":")):
        return m.group(0)
    if len(items) == 1:
        return f'<div class="keep-block"><{list_tag}{list_attrs}>{list_body}</{list_tag}>\n{code_blk}</div>'
    head_items = "\n".join(items[:-1])
    tail_item = items[-1]
    if list_tag == "ol":
        start_m = re.search(r'\bstart\s*=\s*"(\d+)"', list_attrs)
        base_start = int(start_m.group(1)) if start_m else 1
        next_start = base_start + len(items) - 1
        tail_open = f'<ol start="{next_start}">'
    else:
        tail_open = f'<ul{list_attrs}>'
    return (
        f'<{list_tag}{list_attrs}>\n{head_items}\n</{list_tag}>\n'
        f'<div class="keep-block">{tail_open}\n{tail_item}\n</{list_tag}>\n{code_blk}</div>'
    )

body_inner = re.sub(
    r'<(ol|ul)([^>]*)>((?:(?!</\1>).)*)</\1>\s*(<div\b[^>]*class="sourceCode"[^>]*>(?:(?!</div>).)*</div>|<pre\b[^>]*>(?:(?!</pre>).)*</pre>)',
    keep_list_lead_with_code,
    body_inner,
    flags=re.IGNORECASE | re.DOTALL,
)

# Convert trailing <hr /><p><em>...</em></p> colophon into subtle .doc-colophon
body_inner = re.sub(
    r"<hr\s*/?>\s*<p><em>(.*?)</em></p>\s*$",
    r'<div class="doc-colophon">\1</div>',
    body_inner,
    flags=re.DOTALL,
)

# 8. Build Dedicated Academic Monograph Cover Page (Page 1)
cover_table_rows = []
for k, v in meta_rows:
    cover_table_rows.append(f'<tr><td class="cm-k">{html.escape(k)}</td><td class="cm-v">{v}</td></tr>')
# Add architecture & verification summary rows cleanly
cover_table_rows.extend([
    '<tr><td class="cm-k">双架构与硬件底座</td><td class="cm-v"><code>x86_64</code>（BIOS/UEFI、xAPIC/IOAPIC、4 级 PML4+PCID）&amp; <code>RISC-V 64</code>（UEFI、OpenSBI/PLIC、3 级 Sv39+ASID+软 A/D）· PCI/PCIe ECAM 跨双架构复用零 VirtIO 驱动（<code>ich9-ahci</code>、<code>e1000</code>、GOP/<code>ramfb</code>）</td></tr>',
    '<tr><td class="cm-k">执行域与核心子系统</td><td class="cm-v">真实 on-CPU 域记账（72B 回执 + 56B <code>DomainCpuStats</code>）· 外层 Stride + 内层 EEVDF + 跨域 PIP · 事务化域归属状态机与独占写租约 · 逻辑/物理双口径分账与 <code>mm::elf_cache</code> 只读共享 · <code>ext4</code> + JBD2 物理块 WAL</td></tr>',
    '<tr><td class="cm-k">工作空间与能力隔离</td><td class="cm-v">内存态工作空间引擎（<code>fs/workspace</code>：整文件 SHA-256 CAS、历史页数缓存零全扫、文件级三路冲突预检）· 单调纪元 OCC · 受 Capsicum 启发能力模式与 <code>CAP_NET</code> 单端点隔离</td></tr>',
    '<tr><td class="cm-k">透明代码规模与教学</td><td class="cm-v">全仓 161 文件 98,526 Raw / 84,682 SLOC（非验证内核 69,844 Raw / 59,650 SLOC；<code>verify/</code> 20,809 Raw；<code>user/src/</code> 7,841 Raw；9 个双架构静态 W^X ELF；单一直接依赖 <code>limine 0.5.0</code>）· 5 套 100 分双架构实验（500 分制）</td></tr>',
])

cover_html = (
    '<section class="cover-page">'
    '<div class="cover-top-rule"></div>'
    '<div class="cover-kicker">2026 全国大学生计算机系统能力大赛 · 操作系统设计赛 · 华东区域赛 · OS 原理赛道（26OS_HDK）</div>'
    f'<h1 class="cover-title">{html.escape(doc_title_text)}</h1>'
    '<p class="cover-subtitle">基于 <code>no_std</code> Rust 的 <code>x86_64</code> &amp; <code>RISC-V 64</code> 双架构多核白盒教学操作系统内核</p>'
    '<div class="cover-accent-bar"></div>'
    '<div class="cover-summary-box">'
    '<div class="cover-summary-title">摘要 · ABSTRACT</div>'
    '本文档系统阐述 VexelOS v0.7.0 的双架构内核设计、执行域统一资源管理机制、核心数据结构布局、多核并发协议、实证性能评测与零侵入教学体系。'
    'VexelOS 在同一份 <code>no_std</code> Rust 源树上正式支持 <code>x86_64</code> 与 <code>RISC-V 64</code>（Sv39）双架构 4 核 SMP，经 PCI/PCIe ECAM 跨双架构复用零 VirtIO 硬件驱动栈（<code>ich9-ahci</code> SATA DMA、Intel <code>e1000</code>、GOP/<code>ramfb</code>），'
    '以<strong>执行域（Execution Domain）</strong>统一治理真实 on-CPU 记账与两层公平调度（外层 Stride + 内层 EEVDF + 跨域 PIP）、事务化归属状态机与独占写租约、'
    '层次资源账本与 <code>mm::elf_cache</code> 不可变只读页共享、<code>ext4 + JBD2</code> 持久底座及内存态工作空间引擎（<code>fs/workspace</code>），'
    '并配套开中断四面板实时教学 HUD 与 5 套 100 分制（500 分）双架构自动判分实验。'
    '</div>'
    '<table class="cover-meta-table"><tbody>' + "".join(cover_table_rows) + '</tbody></table>'
    '<div class="cover-spacer"></div>'
    '<div class="cover-foot">'
    '参赛队伍：VexelOS Team（队伍 ID：T2026102699913644）· 华东区域赛 OS 原理赛道<br />'
    '源代码采用 MIT License · 本文档与原创插图采用 CC BY-SA 4.0 · 离线开源字体排版交付版'
    '</div>'
    '</section>'
)

# 9. Build Dedicated 2-Level Dotted-Leader TOC Page (Page 2) with placeholders for 2-pass real page backfill
toc_rows_html = []
for ent in toc_entries:
    cls = "toc-row toc-l1" if ent["level"] == 1 else "toc-row toc-l2"
    pref = f'<span class="toc-prefix">{html.escape(ent["prefix"])}</span>' if ent["prefix"] else ""
    label_render = ent.get("label_html") if ent["level"] == 2 else html.escape(ent["label"])
    toc_rows_html.append(
        f'<a class="{cls}" href="#{ent["id"]}">'
        f'{pref}<span class="toc-label">{label_render}</span>'
        f'<span class="toc-dots"></span>'
        f'<span class="toc-p" data-toc-id="{ent["id"]}">00</span>'
        f'</a>'
    )

toc_html = (
    '<section class="toc-page">'
    '<div class="toc-header">'
    '<span class="toc-header-title">目 录</span>'
    f'<span class="toc-header-sub">CONTENTS · {chapter_counter} CHAPTERS</span>'
    '</div>'
    '<div class="toc-list">' + "\n".join(toc_rows_html) + '</div>'
    '</section>'
)

full_body = cover_html + "\n" + toc_html + "\n" + body_inner
doc = doc[:body_m.start()] + body_open + full_body + body_close + doc[body_m.end():]

# 10. Rewrite internal #anchors & de-linkify relative repository links
rel_links_rewritten = 0
toc_links_remapped = 0
internal_targets: list[str] = []

def rewrite_anchor(match: re.Match) -> str:
    global rel_links_rewritten, toc_links_remapped
    attrs = match.group(1)
    inner = match.group(2)
    if not re.search(r"\bhref\s*=", attrs, flags=re.IGNORECASE):
        return match.group(0)
    href_m = re.search(r'\bhref\s*=\s*(?:"([^"]*)"|\'([^\']*)\')', attrs, flags=re.IGNORECASE)
    if not href_m:
        sys.exit(f"ERROR: Unquoted or malformed <a href=...> attribute: {attrs[:120]}")
    val_group = 1 if href_m.group(1) is not None else 2
    href = html.unescape(href_m.group(val_group)).strip()
    if href.startswith("#"):
        frag = href[1:]
        unquoted = urllib.parse.unquote(frag)
        mapped = heading_id_map.get(frag) or heading_id_map.get(unquoted)
        if mapped is not None:
            toc_links_remapped += 1
            internal_targets.append(mapped)
            new_attrs = attrs[:href_m.start(val_group)] + f"#{mapped}" + attrs[href_m.end(val_group):]
            return f"<a{new_attrs}>{inner}</a>"
        internal_targets.append(frag)
        return match.group(0)
    if href.startswith("https://"):
        return match.group(0)
    if re.match(r"^(file:|http:|ftp:|javascript:|data:)", href, flags=re.IGNORECASE):
        sys.exit(f"ERROR: Disallowed href scheme in document: {href}")
    rel_links_rewritten += 1
    return f'<span class="doc-ref">{inner}</span>'

doc = re.sub(r"<a\b([^>]*)>(.*?)</a>", rewrite_anchor, doc, flags=re.IGNORECASE | re.DOTALL)

# 11. Fail-closed audit of HTML IDs & internal #anchor targets & zero file://
all_ids = {
    html.unescape(m.group(1) if m.group(1) is not None else m.group(2))
    for m in re.finditer(r'\bid\s*=\s*(?:"([^"]*)"|\'([^\']*)\')', doc, flags=re.IGNORECASE)
}
bad_ids = [i for i in sorted(all_ids) if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", i)]
if bad_ids:
    sys.exit(f"ERROR: Non-ASCII or oversized HTML id(s) remain after rewrite: {bad_ids[:5]}")
broken_targets = [t for t in internal_targets if t not in all_ids]
if broken_targets:
    sys.exit(f"ERROR: Broken internal #anchor target(s) in PDF HTML: {broken_targets[:5]}")
if re.search(r"file://", doc, flags=re.IGNORECASE):
    sys.exit("ERROR: Residual file:// URI found in processed HTML")

# 12. Inject print CSS inline (stripping Pandoc default style)
doc = re.sub(
    r"<style>\s*/\*\s*Default styles provided by pandoc\..*?</style>",
    "",
    doc,
    count=1,
    flags=re.DOTALL,
)
style_block = f"<style>\n{css}\n</style>\n</head>"
if "</head>" not in doc:
    sys.exit("ERROR: Missing </head> in Pandoc HTML output")
doc = doc.replace("</head>", style_block, 1)

with open(out_html_path, "w", encoding="utf-8") as f:
    f.write(doc)
with open(toc_meta_path, "w", encoding="utf-8") as f:
    json.dump(toc_entries, f, ensure_ascii=False, indent=2)

print(
    f"==> [build-docs-pdf] Inlined {images_inlined} image(s), built cover + {len(toc_entries)}-item 2-level TOC, "
    f"rewrote {len(heading_id_map)} heading IDs & {rel_links_rewritten} relative links (0 file:// URIs)"
)
PYEOF

mkdir -p "${CHROME_PROFILE}" "$(dirname "${OUTPUT_PDF}")"

CHROME_ARGS=(
    --headless
    --disable-gpu
    --disable-dev-shm-usage
    --disable-extensions
    --disable-background-networking
    --host-resolver-rules="MAP * ~NOTFOUND"
    --user-data-dir="${CHROME_PROFILE}"
    --no-pdf-header-footer
)
if [[ "${VEXEL_PDF_NO_SANDBOX:-0}" == "1" ]]; then
    echo "==> [build-docs-pdf] Note: VEXEL_PDF_NO_SANDBOX=1 requested (container userns fallback)" >&2
    CHROME_ARGS+=(--no-sandbox)
fi

echo "==> [build-docs-pdf] Pass 1: rendering layout PDF to measure exact physical page numbers..."
"${BROWSER_BIN}" "${CHROME_ARGS[@]}" --print-to-pdf="${PASS1_PDF}" "file://${PASS1_HTML}"
if [[ ! -s "${PASS1_PDF}" ]]; then
    echo "ERROR: Pass 1 PDF generation produced an empty file" >&2
    exit 1
fi

echo "==> [build-docs-pdf] Backfilling exact 2-pass real TOC page numbers from Pass 1 text..."
python3 - "${PASS1_HTML}" "${PASS2_HTML}" "${PASS1_PDF}" "${TOC_META_JSON}" <<'PYEOF'
import json
import re
import subprocess
import sys

pass1_html_path, pass2_html_path, pass1_pdf_path, toc_meta_path = sys.argv[1:5]

with open(pass1_html_path, "r", encoding="utf-8") as f:
    html_text = f.read()
with open(toc_meta_path, "r", encoding="utf-8") as f:
    toc_entries = json.load(f)

raw_txt = subprocess.check_output(["pdftotext", pass1_pdf_path, "-"], text=True, errors="replace")
# pdftotext appends trailing form-feed after last page
pages = raw_txt.split("\x0c")
if pages and pages[-1].strip() == "":
    pages.pop()

def norm(s: str) -> str:
    return re.sub(r"[\s\u00a0]+", "", s).lower()

def heading_tokens(s: str) -> list[str]:
    cjk = re.findall(r"[\u4e00-\u9fff]{2,}", s)
    if cjk:
        return cjk
    return re.findall(r"[a-z0-9_]{3,}", s.lower())

norm_pages = [norm(p) for p in pages]
total_pages = len(norm_pages)

# Locate the first body page (the page containing CHAPTER 01)
body_start_page = 3
for idx, np in enumerate(norm_pages, 1):
    if idx >= 2 and "chapter01" in np:
        body_start_page = idx
        break

page_map: dict[str, int] = {}
search_cursor = body_start_page

def page_matches(ent: dict, pno: int) -> bool:
    np = norm_pages[pno - 1]
    if ent["level"] == 1 and "chapter_num" in ent:
        kicker = f"chapter{ent['chapter_num']:02d}"
        if kicker in np:
            return True
    cand_full = norm(ent["search_text"])
    cand_label = norm(ent["label"])
    if cand_full in np or (len(cand_label) >= 6 and cand_label in np):
        return True
    pref = norm(ent.get("prefix", ""))
    toks = heading_tokens(ent["label"])
    if pref and pref not in np:
        return False
    return bool(toks) and all(t in np for t in toks)

for ent in toc_entries:
    key = ent["id"]
    found = None
    for pno in range(search_cursor, total_pages + 1):
        if page_matches(ent, pno):
            found = pno
            break
    if found is None:
        for pno in range(body_start_page, total_pages + 1):
            if page_matches(ent, pno):
                found = pno
                break
    if found is None:
        sys.exit(f"ERROR: Could not locate TOC heading '{ent['search_text']}' in Pass 1 PDF pages {body_start_page}..{total_pages}")
    page_map[key] = found
    search_cursor = found

def replace_toc_p(m: re.Match) -> str:
    tid = m.group(1)
    pno = page_map[tid]
    return f'<span class="toc-p" data-toc-id="{tid}">{pno}</span>'

html_pass2 = re.sub(
    r'<span class="toc-p" data-toc-id="([^"]+)">00</span>',
    replace_toc_p,
    html_text,
)

with open(pass2_html_path, "w", encoding="utf-8") as f:
    f.write(html_pass2)

print(
    f"==> [build-docs-pdf] Mapped all {len(page_map)} TOC entries across pages "
    f"{body_start_page}..{total_pages} (cover=1, TOC=2..{body_start_page - 1})"
)
PYEOF

echo "==> [build-docs-pdf] Pass 2: printing final PDF with verified real TOC page numbers..."
"${BROWSER_BIN}" "${CHROME_ARGS[@]}" --print-to-pdf="${TMP_PDF}" "file://${PASS2_HTML}"
if [[ ! -s "${TMP_PDF}" ]]; then
    echo "ERROR: Pass 2 PDF generation produced an empty file" >&2
    exit 1
fi

PASS1_PAGES="$(pdfinfo "${PASS1_PDF}" | awk '/^Pages:/ {print $2}')"
PASS2_PAGES="$(pdfinfo "${TMP_PDF}" | awk '/^Pages:/ {print $2}')"
if [[ "${PASS1_PAGES}" != "${PASS2_PAGES}" ]]; then
    echo "ERROR: Pass 1 (${PASS1_PAGES} pages) and Pass 2 (${PASS2_PAGES} pages) page count diverged!" >&2
    exit 1
fi
echo "==> [build-docs-pdf] 2-pass page count parity verified: ${PASS2_PAGES} pages"

echo "==> [build-docs-pdf] Verifying zero file:// URIs (raw + zlib streams) and strict open-source font allowlist..."
python3 - "${TMP_PDF}" <<'PYEOF'
import re
import sys
import zlib

pdf_path = sys.argv[1]
data = open(pdf_path, "rb").read()
file_uri_re = re.compile(rb"file://[^\s\)\]>]*", flags=re.IGNORECASE)

# Layer 1: Raw PDF byte scan
raw_hits = file_uri_re.findall(data)
if raw_hits:
    sample = [h.decode("latin1", errors="replace") for h in raw_hits[:5]]
    sys.exit(f"ERROR: Found {len(raw_hits)} file:// URI(s) in raw PDF bytes: {sample}")

# Layer 2: Decompress all FlateDecode streams and scan all streams
obj_count = len(re.findall(rb"\b\d+\s+\d+\s+obj\b", data))
stream_count = 0
flate_decompressed = 0
raw_streams = 0
pos = 0

for m in re.finditer(rb"(?<![A-Za-z])stream(?:\r\n|\n)", data):
    if m.start() < pos:
        continue
    stream_count += 1
    body_start = m.end()
    last_obj = data.rfind(b" obj", 0, m.start())
    obj_dict = data[last_obj:m.start()] if last_obj != -1 else b""

    length_m = re.search(rb"/Length\s+(\d+)(?!\s+\d+\s+R\b)", obj_dict)
    if length_m:
        stream_len = int(length_m.group(1))
        body = data[body_start : body_start + stream_len]
        end_idx = data.find(b"endstream", body_start + stream_len)
        pos = (end_idx + len(b"endstream")) if end_idx != -1 else (body_start + stream_len)
    else:
        end_idx = data.find(b"endstream", body_start)
        if end_idx == -1:
            sys.exit(f"ERROR: Unterminated PDF stream at byte offset {m.start()}")
        raw_chunk = data[body_start:end_idx]
        if raw_chunk.endswith(b"\r\n"):
            body = raw_chunk[:-2]
        elif raw_chunk.endswith(b"\n"):
            body = raw_chunk[:-1]
        else:
            body = raw_chunk
        pos = end_idx + len(b"endstream")

    if b"/FlateDecode" in obj_dict:
        try:
            decoded = zlib.decompress(body)
        except zlib.error as exc:
            sys.exit(f"ERROR: Failed to zlib-decompress FlateDecode stream #{stream_count} at offset {m.start()}: {exc}")
        flate_decompressed += 1
        hits = file_uri_re.findall(decoded)
        if hits:
            sample = [h.decode("latin1", errors="replace") for h in hits[:5]]
            sys.exit(f"ERROR: Found {len(hits)} file:// URI(s) inside decompressed PDF stream #{stream_count}: {sample}")
    else:
        raw_streams += 1
        hits = file_uri_re.findall(body)
        if hits:
            sample = [h.decode("latin1", errors="replace") for h in hits[:5]]
            sys.exit(f"ERROR: Found {len(hits)} file:// URI(s) inside uncompressed PDF stream #{stream_count}: {sample}")

if obj_count == 0 or flate_decompressed == 0:
    sys.exit(f"ERROR: Unexpected PDF structure (objects={obj_count}, flate_decompressed={flate_decompressed})")

print(
    f"==> [build-docs-pdf] PDF dual-layer URI audit: 0 file:// URIs "
    f"(objects={obj_count}, streams={stream_count}, zlib_decoded={flate_decompressed}, raw_streams={raw_streams}, PASS)"
)
PYEOF

PDFFONTS_OUT="${TMP_DIR}/pdffonts.out"
PDFFONTS_ERR="${TMP_DIR}/pdffonts.err"
if ! pdffonts "${TMP_PDF}" >"${PDFFONTS_OUT}" 2>"${PDFFONTS_ERR}"; then
    echo "ERROR: pdffonts failed on generated PDF:" >&2
    cat "${PDFFONTS_ERR}" >&2
    exit 1
fi
if [[ -s "${PDFFONTS_ERR}" ]]; then
    echo "ERROR: Poppler warnings/errors reported by pdffonts:" >&2
    cat "${PDFFONTS_ERR}" >&2
    exit 1
fi

ALL_FONTS="$(awk 'NR>2 && NF>0 {print $1}' "${PDFFONTS_OUT}" | sed 's/^[A-Z]*+//' | sort -u)"
if [[ -z "${ALL_FONTS}" ]]; then
    echo "ERROR: pdffonts returned zero embedded fonts" >&2
    exit 1
fi
UNEXPECTED_FONTS="$(printf '%s\n' "${ALL_FONTS}" | grep -Ev '^(SourceHanSansSC|NotoSans|DejaVuSansMono)[A-Za-z0-9_-]*$' || true)"
if [[ -n "${UNEXPECTED_FONTS}" ]]; then
    echo "ERROR: Proprietary or non-allowlisted font(s) detected in PDF:" >&2
    printf '%s\n' "${UNEXPECTED_FONTS}" >&2
    exit 1
fi
UNIQUE_FONTS="$(printf '%s\n' "${ALL_FONTS}" | paste -sd ',' - | sed 's/,/, /g')"
echo "==> [build-docs-pdf] PDF font audit: 0 Poppler warnings, 0 non-allowlisted fonts (embedded: ${UNIQUE_FONTS})"

PDFINFO_OUT="${TMP_DIR}/pdfinfo.out"
PDFINFO_ERR="${TMP_DIR}/pdfinfo.err"
if ! pdfinfo "${TMP_PDF}" >"${PDFINFO_OUT}" 2>"${PDFINFO_ERR}"; then
    echo "ERROR: pdfinfo failed on generated PDF:" >&2
    cat "${PDFINFO_ERR}" >&2
    exit 1
fi
if [[ -s "${PDFINFO_ERR}" ]]; then
    echo "ERROR: Poppler warnings/errors reported by pdfinfo:" >&2
    cat "${PDFINFO_ERR}" >&2
    exit 1
fi
PDF_PAGES="$(awk '/^Pages:/ {print $2}' "${PDFINFO_OUT}")"

mv -f "${TMP_PDF}" "${OUTPUT_PDF}"

PDF_SIZE="$(stat -c '%s' "${OUTPUT_PDF}")"
PDF_SHA256="$(sha256sum "${OUTPUT_PDF}" | awk '{print $1}')"
echo "==> [build-docs-pdf] Generated: ${OUTPUT_PDF} (${PDF_SIZE} bytes, ${PDF_PAGES} pages)"
echo "==> [build-docs-pdf] Single-build reference SHA-256: ${PDF_SHA256} (non-deterministic across builds/hosts)"
