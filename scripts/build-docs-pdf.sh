#!/usr/bin/env bash
# Offline publication-grade XeLaTeX PDF builder for VexelOS System Design Document.
# Converts docs/DESIGN.md + 13 vector SVGs + 4 HUD PNGs -> docs/VexelOS-系统设计文档.pdf
# using 100% pure open-source fonts (0 proprietary fonts, 0 Type 3 objects, 0 file:// URIs).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INPUT_MD="${REPO_ROOT}/docs/DESIGN.md"
TEMPLATE_TEX="${REPO_ROOT}/scripts/pdf-template.tex"
OUTPUT_PDF="${REPO_ROOT}/docs/VexelOS-系统设计文档.pdf"

for tool in xelatex pandoc rsvg-convert python3 pdffonts pdfinfo pdftotext; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        echo "ERROR: required tool '${tool}' not found in PATH." >&2
        exit 1
    fi
done

if [[ ! -f "${INPUT_MD}" ]]; then
    echo "ERROR: input markdown not found: ${INPUT_MD}" >&2
    exit 1
fi
if [[ ! -f "${TEMPLATE_TEX}" ]]; then
    echo "ERROR: LaTeX template not found: ${TEMPLATE_TEX}" >&2
    exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

mkdir -p "${TMP_DIR}/images"

echo "[1/5] Pre-converting vector SVGs to pure vector PDFs (desubroutinized fontTools + rsvg-convert)..."
SVG_FONTCONFIG=""
if python3 -c "import fontTools" >/dev/null 2>&1 && [[ -f /usr/share/fonts/adobe-source-han-sans/SourceHanSans.ttc ]]; then
    mkdir -p "${TMP_DIR}/svg_fonts"
    python3 - "${REPO_ROOT}/docs/images" "${TMP_DIR}/svg_fonts" "${TMP_DIR}/svg_fonts.conf" <<'PYEOF'
import os
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from fontTools.ttLib import TTCollection
from fontTools.subset import Subsetter, Options

svg_dir = Path(sys.argv[1])
font_dir = Path(sys.argv[2])
conf_path = Path(sys.argv[3])

# Collect every unique Unicode codepoint present in text nodes across all SVGs
unicodes = set(range(0x20, 0x7F))
for svg_file in sorted(svg_dir.glob("*.svg")):
    try:
        root = ET.parse(svg_file).getroot()
        for elem in root.iter():
            if elem.text:
                unicodes.update(ord(c) for c in elem.text)
            if elem.tail:
                unicodes.update(ord(c) for c in elem.tail)
    except Exception:
        txt = svg_file.read_text(encoding="utf-8", errors="ignore")
        unicodes.update(ord(c) for c in txt)

ttc_path = "/usr/share/fonts/adobe-source-han-sans/SourceHanSans.ttc"
ttc = TTCollection(ttc_path, lazy=True)
targets = {
    "SourceHanSansSC-Regular": "SourceHanSansSC-Regular.otf",
    "SourceHanSansSC-Bold": "SourceHanSansSC-Bold.otf",
}
found = {}
for idx, f in enumerate(ttc.fonts):
    ps = f["name"].getDebugName(6)
    if ps in targets:
        found[ps] = idx

if len(found) != len(targets):
    raise SystemExit(f"ERROR: Could not locate {list(targets)} in {ttc_path}, found={found}")

for ps, out_name in targets.items():
    font = ttc.fonts[found[ps]]
    opts = Options()
    opts.desubroutinize = True
    opts.notdef_outline = True
    opts.hinting = False
    subsetter = Subsetter(options=opts)
    subsetter.populate(unicodes=unicodes)
    subsetter.subset(font)
    font.save(str(font_dir / out_name))

# Link compact Latin sans and monospace TrueType fonts into isolated SVG font directory
for src in (
    "/usr/share/fonts/TTF/DejaVuSansMono.ttf",
    "/usr/share/fonts/TTF/DejaVuSansMono-Bold.ttf",
    "/usr/share/fonts/TTF/DejaVuSansMono-Oblique.ttf",
    "/usr/share/fonts/TTF/DejaVuSansMono-BoldOblique.ttf",
    "/usr/share/fonts/noto/NotoSans-Regular.ttf",
    "/usr/share/fonts/noto/NotoSans-Bold.ttf",
):
    if os.path.exists(src):
        os.symlink(src, font_dir / os.path.basename(src))

conf_xml = f"""<?xml version="1.0"?>
<!DOCTYPE fontconfig SYSTEM "urn:fontconfig:fonts.dtd">
<fontconfig>
  <dir>{font_dir}</dir>
  <cachedir>{font_dir}/fc-cache</cachedir>
  <alias>
    <family>sans-serif</family>
    <prefer>
      <family>Source Han Sans SC</family>
      <family>Noto Sans</family>
    </prefer>
  </alias>
  <alias>
    <family>monospace</family>
    <prefer>
      <family>DejaVu Sans Mono</family>
      <family>Source Han Sans SC</family>
    </prefer>
  </alias>
</fontconfig>
"""
conf_path.write_text(conf_xml, encoding="utf-8")
print(f"      Pre-subsetted Source Han Sans SC (Regular+Bold, desubroutinized, {len(unicodes)} unique codepoints).")
PYEOF
    SVG_FONTCONFIG="${TMP_DIR}/svg_fonts.conf"
else
    echo "WARNING: fontTools or SourceHanSans.ttc not found; falling back to system fontconfig for rsvg-convert." >&2
fi

SVG_COUNT=0
for svg in "${REPO_ROOT}"/docs/images/*.svg; do
    [[ -f "${svg}" ]] || continue
    base="$(basename "${svg}" .svg)"
    if [[ -n "${SVG_FONTCONFIG}" ]]; then
        FONTCONFIG_FILE="${SVG_FONTCONFIG}" rsvg-convert -f pdf "${svg}" -o "${TMP_DIR}/images/${base}.pdf"
    else
        rsvg-convert -f pdf "${svg}" -o "${TMP_DIR}/images/${base}.pdf"
    fi
    SVG_COUNT=$((SVG_COUNT + 1))
done
for png in "${REPO_ROOT}"/docs/images/*.png; do
    [[ -f "${png}" ]] || continue
    cp "${png}" "${TMP_DIR}/images/"
done
echo "      Converted ${SVG_COUNT} SVGs to vector PDFs."

echo "[2/5] Preprocessing Markdown -> Pandoc LaTeX -> Monograph LaTeX..."
python3 - "${INPUT_MD}" "${TEMPLATE_TEX}" "${TMP_DIR}" <<'PYEOF'
import re
import subprocess
import sys
from pathlib import Path

input_md = Path(sys.argv[1])
template_tex = Path(sys.argv[2])
tmp_dir = Path(sys.argv[3])

md_text = input_md.read_text(encoding="utf-8")

# 1. Strip title, top metadata blockquote, and manual ## 目录 list (handled by cover + \tableofcontents)
lines = md_text.splitlines()
start_idx = 0
for idx, line in enumerate(lines):
    if re.match(r"^## 第\s*1\s*章", line):
        start_idx = idx
        break
body_md = "\n".join(lines[start_idx:])

# 2. Strip trailing CC BY-SA footer line from body (we add a styled colophon at end)
body_md = re.sub(r"\n---\s*\n\*本文档依据.*$", "\n", body_md, flags=re.S)

# 3. Replace relative .md links like [docs/BENCHMARKS.md](./BENCHMARKS.md) with clean monospace text
#    so PDF has ZERO file:// or broken local-file links.
def replace_md_link(m):
    label = m.group(1)
    target = m.group(2)
    if target.startswith(("http://", "https://")):
        return m.group(0)
    if target.endswith((".svg", ".png", ".pdf")):
        return m.group(0)
    # Strip surrounding backticks if any
    clean_lbl = label.strip("`")
    return f"`{clean_lbl}`"

body_md = re.sub(r"(?<!!)\[([^\]]+)\]\(([^)]+)\)", replace_md_link, body_md)

# 4. Replace the 4 consecutive HUD PNGs with a clean 2x2 publication showcase grid
hud_block_re = re.compile(
    r"!\[([^\]]*)\]\(\./images/hud-f1-memory\.png\)\s+"
    r"!\[([^\]]*)\]\(\./images/hud-f2-vmm\.png\)\s+"
    r"!\[([^\]]*)\]\(\./images/hud-f3-sched-pip\.png\)\s+"
    r"!\[([^\]]*)\]\(\./images/hud-f4-fs-audit\.png\)",
    flags=re.M,
)

HUD_GRID_TEX = r"""
```{=latex}
\par\vspace{6pt}\noindent
\begin{minipage}{\linewidth}
  \begin{singlespace}
  \centering
  \begin{minipage}[t]{0.488\linewidth}
    \centering
    {\setlength{\fboxsep}{0pt}\setlength{\fboxrule}{0.45pt}\fcolorbox{VexelBorder}{VexelInk}{\includegraphics[width=\dimexpr\linewidth-0.9pt\relax]{images/hud-f1-memory.png}}}\\[4pt]
    {\bfseries\fontsize{8.2pt}{11pt}\selectfont\color{VexelTitle}F1 · Memory}\\[1pt]
    {\fontsize{7.5pt}{10.5pt}\selectfont\color{VexelMuted}Buddy 阶分布、SLUB、双口径分账与 ELF-ROCache}
  \end{minipage}\hfill
  \begin{minipage}[t]{0.488\linewidth}
    \centering
    {\setlength{\fboxsep}{0pt}\setlength{\fboxrule}{0.45pt}\fcolorbox{VexelBorder}{VexelInk}{\includegraphics[width=\dimexpr\linewidth-0.9pt\relax]{images/hud-f2-vmm.png}}}\\[4pt]
    {\bfseries\fontsize{8.2pt}{11pt}\selectfont\color{VexelTitle}F2 · VMM/PT}\\[1pt]
    {\fontsize{7.5pt}{10.5pt}\selectfont\color{VexelMuted}4K/2M 混合页表遍历与内核 VMA 全览}
  \end{minipage}
  \par\vspace{9pt}
  \begin{minipage}[t]{0.488\linewidth}
    \centering
    {\setlength{\fboxsep}{0pt}\setlength{\fboxrule}{0.45pt}\fcolorbox{VexelBorder}{VexelInk}{\includegraphics[width=\dimexpr\linewidth-0.9pt\relax]{images/hud-f3-sched-pip.png}}}\\[4pt]
    {\bfseries\fontsize{8.2pt}{11pt}\selectfont\color{VexelTitle}F3 · Sched/PIP}\\[1pt]
    {\fontsize{7.5pt}{10.5pt}\selectfont\color{VexelMuted}4 核负载、执行域 CPU 份额表与 11.0× PIP 甘特图}
  \end{minipage}\hfill
  \begin{minipage}[t]{0.488\linewidth}
    \centering
    {\setlength{\fboxsep}{0pt}\setlength{\fboxrule}{0.45pt}\fcolorbox{VexelBorder}{VexelInk}{\includegraphics[width=\dimexpr\linewidth-0.9pt\relax]{images/hud-f4-fs-audit.png}}}\\[4pt]
    {\bfseries\fontsize{8.2pt}{11pt}\selectfont\color{VexelTitle}F4 · FS/Audit}\\[1pt]
    {\fontsize{7.5pt}{10.5pt}\selectfont\color{VexelMuted}PageCache、四大挂载点、CAS 去重与安全审计环}
  \end{minipage}
  \par\vspace{6pt}
  {\fontsize{8.4pt}{12pt}\selectfont{\bfseries\color{VexelNavy}图 7-1}\hspace{0.45em}{\color{VexelKicker}4 核 SMP UEFI/KVM 实机采集的 F1–F4 开中断（IF=1）四面板白盒教学 HUD}}
  \end{singlespace}
\end{minipage}\par\vspace{7pt}
```
"""

if hud_block_re.search(body_md):
    body_md = hud_block_re.sub(lambda _: HUD_GRID_TEX, body_md, count=1)

# 5. Shift Markdown heading levels up by 1 (## -> #, ### -> ##, #### -> ###) so Pandoc emits
#    true \section (Level 1 chapter with \clearpage + header mark), \subsection (Level 2 ToC),
#    and \subsubsection; insert blank lines before bullet lists after prose; convert SVG embeds.
fig_chap = 0
fig_sub = 0
out_lines = []
in_fence = False
for line in body_md.splitlines():
    if line.strip().startswith("```"):
        in_fence = not in_fence
        out_lines.append(line)
        continue
    if in_fence:
        out_lines.append(line)
        continue
    m_ch = re.match(r"^## (第\s*(\d+)\s*章)\s+(.+)$", line)
    if m_ch:
        fig_chap = int(m_ch.group(2))
        fig_sub = 0
        out_lines.append("# " + m_ch.group(1) + r"\enspace{}" + m_ch.group(3))
        continue
    if line.startswith("#### "):
        out_lines.append("### " + line[5:])
        continue
    if line.startswith("### "):
        out_lines.append("## " + line[4:])
        continue
    # Ensure blank line before bullet list item when preceded by normal paragraph prose
    if re.match(r"^- ", line) and out_lines and out_lines[-1].strip() and not re.match(r"^(\s*-\s|\s*\d+\.\s|#|\||>)", out_lines[-1]):
        out_lines.append("")
    m_img = re.match(r"^!\[([^\]]+)\]\(\./images/([^)]+)\.svg\)\s*$", line)
    if m_img:
        fig_sub += 1
        alt = m_img.group(1)
        base = m_img.group(2)
        esc = alt.replace("\\", r"\textbackslash{}").replace("&", r"\&").replace("%", r"\%").replace("#", r"\#").replace("_", r"\_").replace("^", r"\^{}")
        out_lines.append("")
        out_lines.append("```{=latex}")
        out_lines.append(f"\\vexelfigure{{images/{base}.pdf}}{{图 {fig_chap}-{fig_sub}}}{{{esc}}}")
        out_lines.append("```")
        out_lines.append("")
        continue
    out_lines.append(line)

body_md = "\n".join(out_lines)

# 6. Convert fenced code blocks into clean raw_tex tcolorbox + fvextra Verbatim blocks
#    so every code block wraps cleanly with ZERO Overfull hbox and consistent styling!
def replace_fenced_code(m):
    lang = (m.group(1) or "").strip()
    code = m.group(2)
    if lang == "{=latex}":
        return m.group(0)
    # Replace unicode arrows/symbols inside Verbatim only if needed; DejaVu Sans Mono covers → ← ↔ ≥ ≤ ≈ × · — – ∈ ∅ ⌊ ⌋ ± µ ² ³
    # Replace any rare CJK punctuation or box chars? CJK inside Verbatim uses fallback?
    # Note: Verbatim with xeCJK renders CJK comments using \CJKmonofont (Source Han Sans SC)!
    return (
        "\n```{=latex}\n"
        "\\begin{vexelcode}\n"
        "\\begin{Verbatim}[fontsize=\\fontsize{7.8pt}{10.8pt}\\selectfont,breaklines=true,breakanywhere=true,breaksymbolleft={},breaksymbolright={}]\n"
        + code.rstrip("\n")
        + "\n\\end{Verbatim}\n"
        "\\end{vexelcode}\n"
        "```\n"
    )

body_md = re.sub(r"```([^\n]*)\n(.*?)\n```", replace_fenced_code, body_md, flags=re.S)

# Write preprocessed markdown and run Pandoc
prep_md = tmp_dir / "design_prep.md"
prep_md.write_text(body_md, encoding="utf-8")

raw_tex = subprocess.check_output(
    [
        "pandoc",
        str(prep_md),
        "--from=markdown+tex_math_dollars+pipe_tables+fenced_code_blocks+backtick_code_blocks+strikeout+raw_tex-auto_identifiers",
        "--to=latex",
        "--top-level-division=section",
        "--wrap=none",
    ],
    text=True,
)

# 7. Post-process Pandoc LaTeX:
# (a) Convert Pandoc \begin{quote}...\end{quote} into \begin{vexelquote}...\end{vexelquote}
raw_tex = raw_tex.replace(r"\begin{quote}", r"\begin{vexelquote}")
raw_tex = raw_tex.replace(r"\end{quote}", r"\end{vexelquote}")

# (b) Upgrade Pandoc longtables:
#     - Add subtle Oxford-blue header tint (\rowcolor{VexelHeaderBg})
#     - Use compact 8.2pt sans-serif inside tables for zero overflow and high legibility
#     - Re-balance column widths proportionally so wide multi-column tables fit 100% inside \linewidth
#     - Wrap short tables (<= 7 body rows) with \needspace to avoid awkward 1+4 page splits!
lt_pattern = re.compile(r"\\begin\{longtable\}\[\]\{@\{\}(.*?)@\{\}\}(.*?)\\end\{longtable\}", flags=re.S)

def strip_tex_for_len(s: str) -> str:
    s = re.sub(r"\\[a-zA-Z]+\*?(?:\[[^\]]*\])?\{([^{}]*)\}", r"\1", s)
    s = re.sub(r"\\[a-zA-Z]+", "", s)
    s = re.sub(r"[{}$\\]", "", s)
    return s.strip()

def visual_len(s: str) -> float:
    plain = strip_tex_for_len(s)
    w = 0.0
    for ch in plain:
        w += 1.8 if ord(ch) > 127 else 1.0
    return max(w, 3.0)

def process_longtable(m):
    colspec_raw = m.group(1)
    body = m.group(2)

    # Extract alignments from Pandoc colspec
    aligns = re.findall(r">\{\\(raggedright|raggedleft|centering)\\arraybackslash\}", colspec_raw)
    ncols = len(aligns)
    if ncols == 0:
        return m.group(0)

    # Extract header and body rows to compute smart proportional column weights
    head_m = re.search(r"\\toprule\\noalign\{\}\s*(.*?)\\midrule\\noalign\{\}", body, flags=re.S)
    body_part_m = re.search(r"\\endlastfoot\s*(.*)$", body, flags=re.S)
    if not body_part_m:
        body_part_m = re.search(r"\\endhead\s*(.*)$", body, flags=re.S)

    col_weights = [4.0] * ncols
    head_max_tok = [4.0] * ncols
    row_count = 0

    if head_m:
        hrow = re.sub(r"(\\tabularnewline|\\\\)\s*$", "", head_m.group(1).strip()).strip()
        hcells = [c.strip() for c in re.split(r"(?<!\\)&", hrow)]
        for i, c in enumerate(hcells[:ncols]):
            col_weights[i] = max(col_weights[i], min(visual_len(c) * 0.85, 22.0))
            plain_h = strip_tex_for_len(c)
            toks = re.split(r"[\s/（()）+·]+", plain_h)
            if toks:
                head_max_tok[i] = max(head_max_tok[i], max(len(t) for t in toks) * 1.35)

    if body_part_m:
        rows = [r.strip() for r in re.split(r"\\tabularnewline|\\\\", body_part_m.group(1)) if r.strip()]
        row_count = len(rows)
        col_lens = [[] for _ in range(ncols)]
        for r in rows:
            cells = [c.strip() for c in re.split(r"(?<!\\)&", r)]
            for i, c in enumerate(cells[:ncols]):
                col_lens[i].append(visual_len(c))
        for i in range(ncols):
            if col_lens[i]:
                col_lens[i].sort()
                p80 = col_lens[i][int(0.8 * (len(col_lens[i]) - 1))]
                # Keep narrow numeric/status columns compact without clipping header tokens
                if p80 <= 8.0 and col_weights[i] > 11.0:
                    col_weights[i] = min(col_weights[i], max(14.5, head_max_tok[i]))
                else:
                    col_weights[i] = max(col_weights[i], min(p80 * 1.25, 56.0))

    # Normalize weights with reasonable min floor per column
    min_frac = 0.062 if ncols >= 7 else 0.08
    total_w = sum(col_weights)
    fracs = [max(min_frac, w / total_w) for w in col_weights]
    s_frac = sum(fracs)
    fracs = [f / s_frac for f in fracs]

    tabcolsep_pt = 3.0 if ncols >= 8 else (3.8 if ncols >= 6 else 4.8)
    font_size_cmd = (
        r"\fontsize{7.3pt}{9.6pt}\selectfont"
        if ncols >= 8
        else (r"\fontsize{7.8pt}{10.2pt}\selectfont" if ncols >= 6 else r"\fontsize{8.2pt}{10.8pt}\selectfont")
    )

    deduct_pt = 2.0 * (ncols - 1) * tabcolsep_pt
    new_cols = []
    for al, fr in zip(aligns, fracs):
        new_cols.append(
            f">{{\\{al}\\arraybackslash\\hspace{{0pt}}\\rule{{0pt}}{{1.08\\baselineskip}}}}p{{\\dimexpr {fr:.4f}\\linewidth - {deduct_pt * fr:.2f}pt\\relax}}<{{\\rule[-0.42\\baselineskip]{{0pt}}{{0pt}}}}"
        )
    new_colspec = "@{}" + "".join(new_cols) + "@{}"

    # Minimalist Style-A table styling:
    # - 0.9pt #1e3a5f top & bottom rules
    # - #f8fafc ultra-light header tint with bold #0f294a header text
    # - 0.6pt #94a3b8 header midrule
    # - pure white body rows separated by 0.35pt #e2e8f0 hairlines
    def style_head(hm):
        hcontent = hm.group(1).strip()
        hcontent = re.sub(r"\\begin\{minipage\}\[[bt]\]\{\\linewidth\}\\(?:raggedright|raggedleft|centering)\s*", "", hcontent)
        hcontent = hcontent.replace("\\end{minipage}", "").strip()
        row_end = ""
        m_end = re.search(r"(\\tabularnewline|\\\\)\s*$", hcontent)
        if m_end:
            row_end = m_end.group(1)
            hcontent = hcontent[: m_end.start()].strip()
        cells = [c.strip() for c in re.split(r"(?<!\\)&", hcontent)]
        styled_cells = [f"{{\\bfseries\\color{{VexelTitle}}{c.replace('+', '+\\allowbreak{}')}}}" for c in cells]
        return (
            r"\arrayrulecolor{VexelNavy}\specialrule{0.9pt}{0pt}{0pt}\arrayrulecolor{VexelRowRule}\noalign{}"
            + "\n\\rowcolor{VexelHeadLight}\n"
            + " & ".join(styled_cells)
            + f" {row_end}\n"
            + r"\arrayrulecolor{VexelMidRule}\specialrule{0.6pt}{0pt}{0pt}\arrayrulecolor{VexelRowRule}\noalign{}"
        )

    new_body = re.sub(r"\\toprule\\noalign\{\}(.*?)\\midrule\\noalign\{\}", style_head, body, flags=re.S)
    new_body = new_body.replace(
        r"\bottomrule\noalign{}",
        r"\arrayrulecolor{VexelNavy}\specialrule{0.9pt}{0pt}{0pt}\arrayrulecolor{VexelRowRule}\noalign{}",
    )
    new_body = re.sub(r"\\begin\{minipage\}\[[bt]\]\{\\linewidth\}\\(?:raggedright|raggedleft|centering)\s*", "", new_body)
    new_body = new_body.replace("\\end{minipage}", "")

    # Insert subtle 0.35pt #e2e8f0 horizontal hairline between consecutive body rows (never after last row)
    m_split = re.search(r"(\\endlastfoot\s*)(.*)$", new_body, flags=re.S)
    if m_split:
        prefix = new_body[: m_split.start()] + m_split.group(1)
        data_sec = m_split.group(2)
        data_rows = [r.strip() for r in re.split(r"\\tabularnewline|\\\\", data_sec) if r.strip()]
        if data_rows:
            joined_rows = " \\\\\n\\arrayrulecolor{VexelRowRule}\\hline\n".join(data_rows) + " \\\\\n"
            new_body = prefix + joined_rows

    # Only keep truly compact tables (<= 5 short rows) together using deterministic \Needspace*
    # (NEVER use glue-based lowercase \needspace before longtable, which triggers \LT@start ghost headers!)
    need_guard = ""
    if 1 <= row_count <= 5 and body_part_m:
        # Estimate visual lines across all rows
        est_body_lines = 0
        for r in rows:
            cells = [c.strip() for c in re.split(r"(?<!\\)&", r)]
            row_lines = 1
            for i, c in enumerate(cells[:ncols]):
                col_chars = max(12.0, fracs[i] * 86.0)
                row_lines = max(row_lines, int(visual_len(c) / col_chars) + 1)
            est_body_lines += row_lines
        if est_body_lines <= 12:
            need_guard = f"\\par\\Needspace*{{{min(est_body_lines + 4, 15)}\\baselineskip}}\n"

    return (
        f"\n{need_guard}{{\\sffamily{font_size_cmd}\\renewcommand{{\\arraystretch}}{{1.35}}\\setlength{{\\tabcolsep}}{{{tabcolsep_pt}pt}}\\setlength{{\\arrayrulewidth}}{{0.35pt}}\n"
        f"\\begin{{longtable}}[]{{{new_colspec}}}{new_body}\\end{{longtable}}}}\n"
    )

raw_tex = lt_pattern.sub(process_longtable, raw_tex)

# Flush any pending near-full page deterministically before every Pandoc longtable enters \LT@start
raw_tex = raw_tex.replace(
    r"{\def\LTcaptype{none}",
    "\\par\\Needspace*{7\\baselineskip}\n{\\def\\LTcaptype{none}",
)

# Guard against LaTeX \@afterheading + longtable ghost header if any \subsection directly precedes a longtable
raw_tex = re.sub(
    r"(\\subsection\{[^\n]+\})\s*\n(\s*\{\\def\\LTcaptype\{none\}|\s*\\needspace\{[^\n]+\}\n\{\\sffamily)",
    r"\1\n\n\\leavevmode\\par\\vspace{-\\baselineskip}\n\2",
    raw_tex,
)

# (c) Replace Unicode symbols that TeX Gyre Termes text font lacks with clean math-mode equivalents
#     (outside of Verbatim environments!)
parts = re.split(r"(\\begin\{Verbatim\}.*?\\end\{Verbatim\})", raw_tex, flags=re.S)
sym_map = {
    "→": r"\ensuremath{\rightarrow}",
    "←": r"\ensuremath{\leftarrow}",
    "↔": r"\ensuremath{\leftrightarrow}",
    "≥": r"\ensuremath{\ge}",
    "≤": r"\ensuremath{\le}",
    "≈": r"\ensuremath{\approx}",
    "≠": r"\ensuremath{\neq}",
    "×": r"\ensuremath{\times}",
    "±": r"\ensuremath{\pm}",
    "∈": r"\ensuremath{\in}",
    "∅": r"\ensuremath{\varnothing}",
    "µ": r"\ensuremath{\mu}",
    "²": r"\ensuremath{^2}",
    "³": r"\ensuremath{^3}",
    "₀": r"\ensuremath{_0}",
    "₁": r"\ensuremath{_1}",
    "₂": r"\ensuremath{_2}",
}
def make_breakable_tt(m):
    inner = m.group(1)
    # Break long hex hashes (>=32 hex chars) every 16 chars so SHA-256 never overflows margins
    if re.fullmatch(r"[0-9a-fA-F]{32,}", inner):
        inner = r"\allowbreak{}".join(inner[j:j+16] for j in range(0, len(inner), 16))
        return r"\texttt{" + inner + "}"
    # Insert \allowbreak{} after common identifier separators so narrow table columns never overflow
    inner = inner.replace(r"\_", r"\_\allowbreak{}")
    inner = inner.replace("/", r"/\allowbreak{}")
    inner = inner.replace(",", r",\allowbreak{}")
    inner = inner.replace("::", r"::\allowbreak{}")
    inner = inner.replace(r"\{", r"\{\allowbreak{}")
    inner = inner.replace("{[}", r"{[}\allowbreak{}")
    return r"\texttt{" + inner + "}"

for i in range(0, len(parts), 2):
    seg = parts[i]
    seg = re.sub(r"\\texttt\{((?:[^{}]|\\[{}]|\{[^{}]*\})*)\}", make_breakable_tt, seg)
    # Restore natural breakable CJK-to-\texttt glue (xeCJK suppresses CJKecglue before \color whatsits)
    seg = re.sub(r"([\u4e00-\u9fff])\s*(\\texttt\{)", r"\1\\vexelttsep{}\2", seg)
    seg = re.sub(r"(\\texttt\{(?:[^{}]|\\[{}]|\{[^{}]*\}|\\allowbreak\{\})*\})\s*([\u4e00-\u9fff])", r"\1\\vexelttsep{}\2", seg)
    for ch, rep in sym_map.items():
        seg = seg.replace(ch, rep)
    parts[i] = seg
raw_tex = "".join(parts)

# Add tasteful colophon right after final reference (no trailing blank page)
colophon = r"""
\vspace{8pt}
{\color{VexelRowRule}\rule{\linewidth}{0.5pt}}
\vspace{4pt}
{\fontsize{8.2pt}{12pt}\selectfont\color{VexelMuted}
本文档依据 \textbf{CC BY-SA 4.0} 协议发布 · 源代码与构建脚本依据 \textbf{MIT License} 开源 · Copyright © 2026 VexelOS Team（T2026102699913644）。}
"""

full_tex = template_tex.read_text(encoding="utf-8").replace("__VEXEL_BODY__", raw_tex + "\n" + colophon)
(tmp_dir / "design.tex").write_text(full_tex, encoding="utf-8")
PYEOF

echo "[3/5] Running two-pass XeLaTeX compilation..."
(
    cd "${TMP_DIR}"
    xelatex -interaction=nonstopmode -halt-on-error design.tex > xelatex-pass1.log 2>&1 || {
        echo "ERROR: XeLaTeX pass 1 failed! Tail of log:" >&2
        tail -n 60 xelatex-pass1.log >&2
        exit 1
    }
    xelatex -interaction=nonstopmode -halt-on-error design.tex > xelatex-pass2.log 2>&1 || {
        echo "ERROR: XeLaTeX pass 2 failed! Tail of log:" >&2
        tail -n 60 xelatex-pass2.log >&2
        exit 1
    }
)

STAGED_PDF="${TMP_DIR}/design.pdf"
MAX_PDF_BYTES=8388608

echo "[4/5] Running fail-closed typography, font, size, URI and full 56-item ToC audit gates..."
# Gate 1: Zero missing characters AND zero Overfull hbox (> 12pt) in XeLaTeX log
if grep -q "Missing character:" "${TMP_DIR}/xelatex-pass2.log"; then
    echo "ERROR: Missing character glyphs detected in XeLaTeX log:" >&2
    grep "Missing character:" "${TMP_DIR}/xelatex-pass2.log" | head -n 30 >&2
    exit 1
fi

OVERFULL_BIG="$(grep -E 'Overfull \\hbox \([0-9]+\.[0-9]+pt too wide\)' "${TMP_DIR}/xelatex-pass2.log" | awk -F'[()]' '{gsub(/pt too wide/,"",$2); if ($2+0 > 12.0) print $0}' || true)"
if [[ -n "${OVERFULL_BIG}" ]]; then
    echo "ERROR: Overfull hbox (>12pt) detected:" >&2
    echo "${OVERFULL_BIG}" >&2
    exit 1
fi

# Gate 2: pdffonts zero Poppler warnings, 100% embedded, 0 Type 3, strict pure open-source allowlist
PDFFONTS_OUT="${TMP_DIR}/pdffonts.txt"
PDFFONTS_ERR="${TMP_DIR}/pdffonts.err"
pdffonts "${STAGED_PDF}" > "${PDFFONTS_OUT}" 2> "${PDFFONTS_ERR}"
if [[ -s "${PDFFONTS_ERR}" ]]; then
    echo "ERROR: pdffonts emitted warnings/errors:" >&2
    cat "${PDFFONTS_ERR}" >&2
    exit 1
fi

python3 - "${PDFFONTS_OUT}" "${STAGED_PDF}" "${MAX_PDF_BYTES}" <<'PYEOF'
import re
import sys
import zlib
from pathlib import Path

pf_lines = Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()
pdf_bytes = Path(sys.argv[2]).read_bytes()
max_bytes = int(sys.argv[3])

if len(pdf_bytes) > max_bytes:
    raise SystemExit(
        f"ERROR: PDF size {len(pdf_bytes)} bytes exceeds fail-closed limit {max_bytes} bytes (< 8 MiB)!"
    )

allow_re = re.compile(
    r"^(SourceHanSerif|SourceHanSans|TeXGyreTermes|LatinModernMath|NotoSans|NotoSerif|DejaVuSansMono|DejaVuMathTeXGyre)[A-Za-z0-9_.-]*$"
)
banned_re = re.compile(r"(Cambria|Calibri|TimesNewRoman|Arial|SimSun|SimHei|Microsoft|WPS|FangSong|KaiTi)", re.I)

fonts = []
type3_cnt = 0
for line in pf_lines[2:]:
    if not line.strip():
        continue
    parts = line.split()
    raw_name = parts[0]
    clean_name = raw_name.split("+", 1)[-1]
    if "Type 3" in line:
        type3_cnt += 1
    if banned_re.search(clean_name):
        raise SystemExit(f"ERROR: Proprietary/banned font embedded: {raw_name}")
    if not allow_re.match(clean_name):
        raise SystemExit(f"ERROR: Non-allowlisted font embedded: {raw_name} (clean={clean_name})")
    m_emb = re.search(r"\s+(yes|no)\s+(yes|no)\s+(yes|no)\s+\d+\s+\d+\s*$", line)
    if not m_emb or m_emb.group(1) != "yes":
        raise SystemExit(f"ERROR: Non-embedded font found: {line}")
    fonts.append((clean_name, line))

if type3_cnt != 0:
    raise SystemExit(f"ERROR: Expected 0 Type 3 font objects, found {type3_cnt}")

print(f"      Font & size gate PASS: {len(pdf_bytes):,} B (< 8 MiB), {len(fonts)} embedded open-source font objects, 0 Type 3, 0 warnings.")

# Gate 3: Zero file:// URIs and zero host absolute paths in raw & decompressed PDF streams
forbidden_patterns = [b"file://", b"/home/", b"/tmp/", b"/Users/"]
for pat in forbidden_patterns:
    if pat in pdf_bytes:
        raise SystemExit(f"ERROR: Forbidden raw byte sequence {pat!r} found in PDF!")

for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", pdf_bytes, flags=re.S):
    raw_stream = m.group(1)
    try:
        dec = zlib.decompress(raw_stream)
    except Exception:
        continue
    for pat in forbidden_patterns:
        if pat in dec:
            raise SystemExit(f"ERROR: Forbidden sequence {pat!r} found in decompressed PDF stream!")

print("      URI & host-path gate PASS: 0 file:// URIs, 0 host absolute paths.")
PYEOF

# Gate 4: Verify all 10 chapters AND all 46 subsections in ToC match actual body pages
PAGES="$(pdfinfo "${STAGED_PDF}" | awk '/^Pages:/{print $2}')"
BYTES="$(stat -c '%s' "${STAGED_PDF}")"
SHA256="$(sha256sum "${STAGED_PDF}" | awk '{print $1}')"

python3 - "${TMP_DIR}/design.toc" "${STAGED_PDF}" <<'PYEOF'
import re, subprocess, sys
from pathlib import Path

toc_text = Path(sys.argv[1]).read_text(encoding="utf-8")
pdf_path = sys.argv[2]

chap_pages = {}
for m in re.finditer(r"\\contentsline\s*\{section\}\{(第\s*(\d+)\s*章.*?)\}\{(\d+)\}\{", toc_text):
    ch = int(m.group(2))
    pg = int(m.group(3))
    chap_pages[ch] = pg

sub_pages = []
for m in re.finditer(r"\\contentsline\s*\{subsection\}\{((\d+\.\d+)\s+.*?)\}\{(\d+)\}\{", toc_text):
    sec_id = m.group(2)
    pg = int(m.group(3))
    sub_pages.append((sec_id, pg))

if len(chap_pages) != 10:
    raise SystemExit(f"ERROR: Expected 10 chapters in ToC, found {len(chap_pages)}: {sorted(chap_pages)}")
if len(sub_pages) < 40:
    raise SystemExit(f"ERROR: Unexpectedly few subsections in ToC: {len(sub_pages)}")

prev = 0
for ch in range(1, 11):
    pg = chap_pages[ch]
    if pg <= prev:
        raise SystemExit(f"ERROR: Non-monotonic ToC chapter pages: ch {ch} -> {pg} (prev {prev})")
    prev = pg

# Locate body page 1 in the staged PDF
body_start_pdf_page = None
total_pages = int(re.search(r"Pages:\s*(\d+)", subprocess.check_output(["pdfinfo", pdf_path], text=True)).group(1))
for p in range(2, min(8, total_pages + 1)):
    txt = subprocess.check_output(["pdftotext", "-f", str(p), "-l", str(p), pdf_path, "-"], text=True)
    if re.search(r"第\s*1\s*页\s*/\s*共", txt):
        body_start_pdf_page = p
        break
if body_start_pdf_page is None:
    raise SystemExit("ERROR: Could not locate body page 1 in PDF!")

page_cache = {}
def get_page_txt(pdf_p: int) -> str:
    if pdf_p not in page_cache:
        page_cache[pdf_p] = subprocess.check_output(["pdftotext", "-f", str(pdf_p), "-l", str(pdf_p), pdf_path, "-"], text=True)
    return page_cache[pdf_p]

for ch in range(1, 11):
    expected_pdf_p = body_start_pdf_page + chap_pages[ch] - 1
    if not re.search(rf"第\s*{ch}\s*章", get_page_txt(expected_pdf_p)):
        raise SystemExit(f"ERROR: ToC says Chapter {ch} is on body page {chap_pages[ch]} (PDF p.{expected_pdf_p}), not found!")

for sec_id, pg in sub_pages:
    expected_pdf_p = body_start_pdf_page + pg - 1
    if not re.search(rf"(?m)^\s*{re.escape(sec_id)}\s+", get_page_txt(expected_pdf_p)):
        raise SystemExit(f"ERROR: ToC says Subsection {sec_id} is on body page {pg} (PDF p.{expected_pdf_p}), not found!")

total_toc = len(chap_pages) + len(sub_pages)
print(f"      ToC gate PASS: {total_toc}/{total_toc} entries verified exact (10 chapters + {len(sub_pages)} subsections; body starts PDF p.{body_start_pdf_page}).")

# Gate 5: Full-book per-page duplicate table-header fail-closed regression guard
# Check both (a) any repeated multi-column line within 8 lines (exact ghost longtable header signature)
# and (b) any identical table header row appearing twice on the same page.
for pdf_p in range(body_start_pdf_page, total_pages + 1):
    layout_txt = subprocess.check_output(["pdftotext", "-layout", "-f", str(pdf_p), "-l", str(pdf_p), pdf_path, "-"], text=True)
    raw_lines = [x for x in layout_txt.splitlines() if x.strip()]
    norm_lines = [" ".join(x.split()) for x in raw_lines]
    for i, (raw_l, norm_l) in enumerate(zip(raw_lines, norm_lines)):
        is_multi_col = bool(re.search(r"\S\s{2,}\S", raw_l.strip()))
        if is_multi_col and len(norm_l) >= 12 and not norm_l.startswith(("#[", "if ", "return ", "(root,")):
            if norm_l in norm_lines[i + 1 : i + 8]:
                raise SystemExit(f"ERROR: Duplicate table header/row on PDF p.{pdf_p}: {norm_l}")

print(f"      Duplicate-header gate PASS: 0 duplicate table headers across all {total_pages - body_start_pdf_page + 1} body pages.")
PYEOF

# Atomic publish only after all fail-closed gates succeed
cp "${STAGED_PDF}" "${OUTPUT_PDF}.tmp.$$"
mv -f "${OUTPUT_PDF}.tmp.$$" "${OUTPUT_PDF}"

echo "[5/5] Build succeeded!"
echo "      Output : ${OUTPUT_PDF}"
echo "      Pages  : ${PAGES}"
echo "      Bytes  : ${BYTES}"
echo "      SHA256 : ${SHA256}"
