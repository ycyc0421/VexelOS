#!/usr/bin/env bash
# Offline Markdown -> HTML -> PDF compiler for VexelOS System Design Document.
# Uses pandoc + Python self-contained HTML post-processor (pre-build HTML/SVG
# external-resource filtering, base64 inline images, short ASCII heading IDs for
# zero Poppler warnings, zero file:// links, open-source-only font stack) +
# sandboxed headless Chromium with DNS sinkhole (--host-resolver-rules="MAP * ~NOTFOUND")
# + mandatory fail-closed dual-layer file:// & pdffonts allowlist gates.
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

for tool in pandoc python3 pdffonts; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        echo "ERROR: '${tool}' not found in PATH (required for fail-closed PDF build & font audit)" >&2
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
FINAL_HTML="${TMP_DIR}/design.html"
TMP_PDF="${TMP_DIR}/out.pdf"
CSS_FILE="${TMP_DIR}/print.css"
CHROME_PROFILE="${TMP_DIR}/chrome-profile"

cat >"${CSS_FILE}" <<'CSS'
@page {
    size: A4 portrait;
    margin: 18mm 15mm 19mm 15mm;
    @top-left {
        content: "VexelOS 系统设计文档 (26OS_HDK · T2026102699913644)";
        font-family: "Source Han Sans SC", "Noto Sans", "DejaVu Sans";
        font-size: 7.8pt;
        color: #64748b;
    }
    @bottom-center {
        content: "第 " counter(page) " 页 / 共 " counter(pages) " 页";
        font-family: "Source Han Sans SC", "Noto Sans", "DejaVu Sans";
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
    font-family: "Source Han Sans SC", "Noto Sans", "DejaVu Sans";
    font-size: 9.8pt;
    line-height: 1.62;
    -webkit-print-color-adjust: exact;
    print-color-adjust: exact;
}

em, i, cite {
    font-family: "Noto Sans", "DejaVu Sans", "Source Han Sans SC";
    font-style: italic;
}

math, math * {
    font-family: "Noto Sans Math", "Noto Sans", "DejaVu Sans", "Source Han Sans SC" !important;
}

svg, svg text, svg tspan {
    font-family: "Source Han Sans SC", "Noto Sans", "DejaVu Sans" !important;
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

.doc-ref {
    color: #0369a1;
    font-weight: 500;
}

code {
    font-family: "DejaVu Sans Mono", "Source Han Sans SC", "DejaVu Sans";
    font-size: 8.3pt;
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
    font-family: "DejaVu Sans Mono", "Source Han Sans SC", "DejaVu Sans";
    background: transparent;
    color: #e2e8f0;
    padding: 0;
    font-size: 7.8pt;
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
    font-family: "Source Han Sans SC", "Noto Sans", "DejaVu Sans";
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

echo "==> [build-docs-pdf] Rendering raw HTML with pandoc from ${INPUT_MD}..."
pandoc "${INPUT_MD}" \
    --from=gfm+raw_html \
    --to=html5 \
    --standalone \
    --metadata pagetitle="VexelOS 系统设计文档" \
    --embed-resources=false \
    -o "${RAW_HTML}"

echo "==> [build-docs-pdf] Post-processing HTML (inline CSS/base64 PNGs, short ASCII anchors, strip relative links, audit HTML/SVG)..."
python3 - "${RAW_HTML}" "${CSS_FILE}" "${FINAL_HTML}" "${DOCS_DIR}" "${REPO_ROOT}" <<'PYEOF'
import base64
import html
import os
import re
import sys
import urllib.parse

raw_html_path, css_path, final_html_path, docs_dir, repo_root = sys.argv[1:6]
repo_root_real = os.path.realpath(repo_root)
docs_dir_real = os.path.realpath(docs_dir)

with open(raw_html_path, "r", encoding="utf-8") as f:
    doc = f.read()

with open(css_path, "r", encoding="utf-8") as f:
    css = f.read()

# 1. Fail-closed audit: forbid active/external tags & CSS @import in raw HTML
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

# 2. Audit SVG/CSS for external or file:// resource references (allow only standard XML xmlns)
if re.search(r"url\s*\(\s*['\"]?\s*(https?:|file:|ftp:|//)", doc, flags=re.IGNORECASE):
    sys.exit("ERROR: External or file:// CSS url(...) detected in HTML")

if re.search(r"\bxlink:href\s*=\s*['\"]?\s*(https?:|file:|ftp:|//)", doc, flags=re.IGNORECASE):
    sys.exit("ERROR: External or file:// xlink:href detected in SVG/HTML")

for m in re.finditer(r"<\s*(?!a\b)([a-z][a-z0-9:-]*)\b([^>]*)>", doc, flags=re.IGNORECASE):
    tag_name, tag_attrs = m.group(1), m.group(2)
    if re.search(r"\bhref\s*=\s*['\"]?\s*(https?:|file:|ftp:|//)", tag_attrs, flags=re.IGNORECASE):
        sys.exit(f"ERROR: External or file:// href detected on <{tag_name}>")

# 3. Inline all local <img> tags as data:<mime>;base64,... (reject any remote, file://, or unparseable src)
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
    return tag[:src_m.start(val_group)] + f"data:{mime};base64,{b64}" + tag[src_m.end(val_group):]

doc = re.sub(r"<img\b[^>]*>", inline_img, doc, flags=re.IGNORECASE)

# 4. Rewrite heading IDs to short ASCII IDs (sec-01, sec-02, ...) in temporary HTML
#    so Chromium/Skia emits short PDF named destinations with 0 Poppler length warnings,
#    while docs/DESIGN.md retains native GFM Chinese TOC anchors for GitLab rendering.
heading_id_map: dict[str, str] = {}
sec_counter = 0

def rewrite_heading_id(match: re.Match) -> str:
    global sec_counter
    prefix, attrs = match.group(1), match.group(2)
    id_m = re.search(r'\bid\s*=\s*(?:"([^"]*)"|\'([^\']*)\')', attrs, flags=re.IGNORECASE)
    if not id_m:
        return match.group(0)
    val_group = 1 if id_m.group(1) is not None else 2
    orig_id = html.unescape(id_m.group(val_group))
    sec_counter += 1
    short_id = f"sec-{sec_counter:02d}"
    heading_id_map[orig_id] = short_id
    new_attrs = attrs[:id_m.start(val_group)] + short_id + attrs[id_m.end(val_group):]
    return f"<{prefix}{new_attrs}>"

doc = re.sub(r"<(h[1-6]\b)([^>]*)>", rewrite_heading_id, doc, flags=re.IGNORECASE)

# 5. Rewrite internal #anchors to mapped short ASCII IDs & de-linkify relative repository links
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
    # Relative repo link (e.g., ./LICENSE-DOCS.md, ../LICENSE, ./VMWARE_CHECKLIST.md) -> plain styled span
    rel_links_rewritten += 1
    return f'<span class="doc-ref">{inner}</span>'

doc = re.sub(r"<a\b([^>]*)>(.*?)</a>", rewrite_anchor, doc, flags=re.IGNORECASE | re.DOTALL)

# 6. Fail-closed audit of all HTML IDs & internal #anchor targets (short ASCII only, zero broken links)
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

# 7. Final check: zero file:// strings anywhere in HTML
if re.search(r"file://", doc, flags=re.IGNORECASE):
    sys.exit("ERROR: Residual file:// URI found in processed HTML")

# 8. Strip Pandoc's default layout <style> (e.g. body { max-width: 36em; padding: 50px; }) and inject print CSS inline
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

with open(final_html_path, "w", encoding="utf-8") as f:
    f.write(doc)

print(
    f"==> [build-docs-pdf] Inlined {images_inlined} image(s), rewrote {len(heading_id_map)} heading IDs "
    f"({toc_links_remapped} TOC link(s) remapped) & {rel_links_rewritten} relative repo links (0 file:// URIs)"
)
PYEOF

echo "==> [build-docs-pdf] Printing PDF with sandboxed ${BROWSER_BIN}..."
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
    --print-to-pdf="${TMP_PDF}"
)

if [[ "${VEXEL_PDF_NO_SANDBOX:-0}" == "1" ]]; then
    echo "==> [build-docs-pdf] Note: VEXEL_PDF_NO_SANDBOX=1 requested (container userns fallback)" >&2
    CHROME_ARGS+=(--no-sandbox)
fi

"${BROWSER_BIN}" "${CHROME_ARGS[@]}" "file://${FINAL_HTML}"

if [[ ! -s "${TMP_PDF}" ]]; then
    echo "ERROR: PDF generation produced an empty file" >&2
    exit 1
fi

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

# Layer 2: Decompress all FlateDecode streams (including content/object streams) and scan all streams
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

PDF_PAGES="unknown"
if command -v pdfinfo >/dev/null 2>&1; then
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
fi

mv -f "${TMP_PDF}" "${OUTPUT_PDF}"

PDF_SIZE="$(stat -c '%s' "${OUTPUT_PDF}")"
PDF_SHA256="$(sha256sum "${OUTPUT_PDF}" | awk '{print $1}')"
echo "==> [build-docs-pdf] Generated: ${OUTPUT_PDF} (${PDF_SIZE} bytes, ${PDF_PAGES} pages)"
echo "==> [build-docs-pdf] Single-build reference SHA-256: ${PDF_SHA256} (non-deterministic across builds/hosts)"
