#!/usr/bin/env bash
# Offline deterministic Markdown -> HTML -> PDF compiler for VexelOS System Design Document.
# Uses pandoc + embedded print CSS + headless Chromium/Chrome (zero external network calls).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

INPUT_MD="${1:-${REPO_ROOT}/docs/DESIGN.md}"
OUTPUT_PDF="${2:-${REPO_ROOT}/docs/VexelOS-系统设计文档.pdf}"

if [[ ! -f "${INPUT_MD}" ]]; then
    echo "ERROR: Input Markdown not found: ${INPUT_MD}" >&2
    exit 1
fi

if ! command -v pandoc >/dev/null 2>&1; then
    echo "ERROR: 'pandoc' not found in PATH" >&2
    exit 1
fi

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
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/vexel-docs-pdf.XXXXXX")"
TMP_HTML="${DOCS_DIR}/.design-pdf-render.$$.html"
TMP_PDF="${WORK_DIR}/out.pdf"
CSS_FILE="${WORK_DIR}/print.css"
CHROME_PROFILE="${WORK_DIR}/chrome-profile"

cleanup() {
    rm -rf "${WORK_DIR}"
    rm -f "${TMP_HTML}"
}
trap cleanup EXIT

cat >"${CSS_FILE}" <<'CSS'
@page {
    size: A4 portrait;
    margin: 18mm 15mm 19mm 15mm;
    @top-left {
        content: "VexelOS 系统设计文档 (26OS_HDK · T2026102699913644)";
        font-family: "Source Han Sans SC", "Noto Sans CJK SC", "WenQuanYi Micro Hei", sans-serif;
        font-size: 7.8pt;
        color: #64748b;
    }
    @bottom-center {
        content: "第 " counter(page) " 页 / 共 " counter(pages) " 页";
        font-family: "Source Han Sans SC", "Noto Sans CJK SC", "WenQuanYi Micro Hei", sans-serif;
        font-size: 8pt;
        color: #475569;
    }
}

@page :first {
    @top-left { content: none; }
}

* {
    box-sizing: border-box;
}

html, body {
    margin: 0;
    padding: 0;
    background: #ffffff;
    color: #0f172a;
    font-family: "Source Han Sans SC", "Noto Sans CJK SC", "WenQuanYi Micro Hei", "DejaVu Sans", sans-serif;
    font-size: 9.8pt;
    line-height: 1.62;
    -webkit-print-color-adjust: exact;
    print-color-adjust: exact;
}

h1 {
    font-size: 21pt;
    font-weight: 700;
    color: #0f172a;
    margin: 0 0 12pt 0;
    padding-bottom: 8pt;
    border-bottom: 2.2pt solid #0284c7;
    letter-spacing: 0.4pt;
    break-after: avoid;
}

h2 {
    font-size: 13.8pt;
    font-weight: 700;
    color: #0c4a6e;
    margin: 18pt 0 8pt 0;
    padding: 4pt 0 4pt 8pt;
    border-left: 3.5pt solid #0284c7;
    border-bottom: 0.75pt solid #cbd5e1;
    background: #f8fafc;
    break-after: avoid;
    page-break-after: avoid;
}

h3 {
    font-size: 11.2pt;
    font-weight: 700;
    color: #1e293b;
    margin: 13pt 0 5pt 0;
    break-after: avoid;
    page-break-after: avoid;
}

h4 {
    font-size: 10.2pt;
    font-weight: 700;
    color: #0f172a;
    margin: 10pt 0 4pt 0;
    break-after: avoid;
    page-break-after: avoid;
}

p {
    margin: 0 0 6.5pt 0;
    text-align: justify;
    overflow-wrap: break-word;
}

ul, ol {
    margin: 3pt 0 7pt 0;
    padding-left: 18pt;
}

li {
    margin-bottom: 2.5pt;
}

blockquote {
    margin: 6pt 0 10pt 0;
    padding: 8pt 12pt;
    background: #f1f5f9;
    border-left: 3.5pt solid #0284c7;
    border-radius: 0 4pt 4pt 0;
    color: #1e293b;
    font-size: 9.2pt;
    break-inside: avoid;
}

blockquote p {
    margin: 0;
    text-align: left;
}

hr {
    border: none;
    border-top: 0.75pt solid #cbd5e1;
    margin: 12pt 0;
}

a {
    color: #0369a1;
    text-decoration: none;
}

code {
    font-family: "JetBrainsMono Nerd Font", "DejaVu Sans Mono", "WenQuanYi Micro Hei Mono", monospace;
    font-size: 8.4pt;
    background: #f1f5f9;
    color: #0f172a;
    padding: 0.8pt 3pt;
    border-radius: 2.5pt;
    overflow-wrap: anywhere;
}

pre {
    margin: 6pt 0 9pt 0;
    padding: 8pt 10pt;
    background: #0f172a;
    color: #e2e8f0;
    border: 0.75pt solid #334155;
    border-radius: 5pt;
    overflow-x: hidden;
    white-space: pre-wrap;
    word-break: break-word;
    break-inside: avoid;
    page-break-inside: avoid;
}

pre code {
    background: transparent;
    color: #e2e8f0;
    padding: 0;
    font-size: 7.9pt;
    line-height: 1.45;
}

pre code span.co { color: #94a3b8 !important; font-style: italic; }
pre code span.ex, pre code span.bu, pre code span.kw, pre code span.fu { color: #38bdf8 !important; font-weight: 600; }
pre code span.st, pre code span.vs { color: #34d399 !important; }
pre code span.va, pre code span.dt { color: #fbbf24 !important; }
pre code span.op { color: #cbd5e1 !important; }

table {
    width: 100%;
    border-collapse: collapse;
    margin: 7pt 0 10pt 0;
    font-size: 8.5pt;
    line-height: 1.42;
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
    background: #0f172a;
    color: #f8fafc;
    font-weight: 700;
    text-align: left;
    padding: 5pt 6pt;
    border: 0.6pt solid #334155;
    overflow-wrap: break-word;
    white-space: nowrap;
}

th code {
    background: #1e293b;
    color: #bae6fd;
    padding: 0.6pt 2.5pt;
}

td {
    padding: 4.5pt 6pt;
    border: 0.6pt solid #cbd5e1;
    vertical-align: top;
    overflow-wrap: break-word;
}

td[style*="text-align: right"],
th[style*="text-align: right"] {
    white-space: nowrap;
}

td:first-child code {
    white-space: nowrap;
}

tbody tr:nth-child(even) {
    background: #f8fafc;
}

.diagram-box {
    margin: 8pt 0 10pt 0;
    text-align: center;
    break-inside: avoid;
    page-break-inside: avoid;
}

.diagram-box svg {
    width: 100%;
    max-width: 100%;
    height: auto;
    display: block;
    margin: 0 auto;
}

figure {
    margin: 7pt 0 10pt 0;
    text-align: center;
    break-inside: avoid;
    page-break-inside: avoid;
}

figcaption {
    font-size: 8.4pt;
    color: #475569;
    margin-top: 4pt;
    text-align: center;
}

img {
    max-width: 96%;
    max-height: 112mm;
    width: auto;
    height: auto;
    display: block;
    margin: 5pt auto;
    border: 0.8pt solid #94a3b8;
    border-radius: 4pt;
    break-inside: avoid;
    page-break-inside: avoid;
}
CSS

echo "==> [build-docs-pdf] Rendering HTML with pandoc from ${INPUT_MD}..."
pandoc "${INPUT_MD}" \
    --from=gfm+raw_html \
    --to=html5 \
    --standalone \
    --metadata pagetitle="VexelOS 系统设计文档" \
    --css="${CSS_FILE}" \
    --embed-resources=false \
    -o "${TMP_HTML}"

echo "==> [build-docs-pdf] Printing PDF with ${BROWSER_BIN}..."
mkdir -p "${CHROME_PROFILE}" "$(dirname "${OUTPUT_PDF}")"
"${BROWSER_BIN}" \
    --headless \
    --no-sandbox \
    --disable-gpu \
    --disable-dev-shm-usage \
    --disable-extensions \
    --disable-background-networking \
    --allow-file-access-from-files \
    --user-data-dir="${CHROME_PROFILE}" \
    --no-pdf-header-footer \
    --print-to-pdf="${TMP_PDF}" \
    "file://${TMP_HTML}"

if [[ ! -s "${TMP_PDF}" ]]; then
    echo "ERROR: PDF generation produced an empty file" >&2
    exit 1
fi

mv -f "${TMP_PDF}" "${OUTPUT_PDF}"

PDF_SIZE="$(stat -c '%s' "${OUTPUT_PDF}")"
PDF_PAGES="unknown"
if command -v pdfinfo >/dev/null 2>&1; then
    PDF_PAGES="$(pdfinfo "${OUTPUT_PDF}" | awk '/^Pages:/ {print $2}')"
fi
echo "==> [build-docs-pdf] Generated: ${OUTPUT_PDF} (${PDF_SIZE} bytes, ${PDF_PAGES} pages)"
