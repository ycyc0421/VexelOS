#!/usr/bin/env bash
# Offline XeLaTeX PDF builder for VexelOS System Design Document.
# Converts docs/DESIGN.md + 13 vector SVGs + 4 HUD PNGs (with zoomed cutouts)
# -> docs/VexelOS-系统设计文档.pdf using pure open-source fonts (Source Han Sans SC,
# Noto Sans, Hack, TeX Gyre Termes Math) and Pandoc native syntax highlighting.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INPUT_MD="${REPO_ROOT}/docs/DESIGN.md"
TEMPLATE_TEX="${REPO_ROOT}/scripts/pdf-template.tex"
THEME_JSON="${REPO_ROOT}/scripts/vexel-editorial.theme"
OUTPUT_PDF="${REPO_ROOT}/docs/VexelOS-系统设计文档.pdf"

for tool in xelatex pandoc rsvg-convert python3 pdffonts pdfinfo pdftotext; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        echo "ERROR: required tool '${tool}' not found in PATH." >&2
        exit 1
    fi
done

for req in "${INPUT_MD}" "${TEMPLATE_TEX}" "${THEME_JSON}"; do
    if [[ ! -f "${req}" ]]; then
        echo "ERROR: required file not found: ${req}" >&2
        exit 1
    fi
done

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

mkdir -p "${TMP_DIR}/images"

echo "[1/5] Pre-converting vector SVGs and preparing dual-layer HUD zoom cutouts..."
SVG_FONTCONFIG=""
if python3 -c "import fontTools" >/dev/null 2>&1 && [[ -f /usr/share/fonts/adobe-source-han-sans/SourceHanSans.ttc ]]; then
    mkdir -p "${TMP_DIR}/svg_fonts"
    python3 - "${REPO_ROOT}/docs/images" "${TMP_DIR}/svg_fonts" "${TMP_DIR}/svg_fonts.conf" <<'PYEOF'
import os
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from fontTools.ttLib import TTCollection
from fontTools.subset import Subsetter, Options

svg_dir = Path(sys.argv[1])
font_dir = Path(sys.argv[2])
conf_path = Path(sys.argv[3])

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

for src in (
    "/usr/share/fonts/TTF/Hack-Regular.ttf",
    "/usr/share/fonts/TTF/Hack-Bold.ttf",
    "/usr/share/fonts/TTF/Hack-Italic.ttf",
    "/usr/share/fonts/TTF/Hack-BoldItalic.ttf",
    "/usr/share/fonts/TTF/DejaVuSansMono.ttf",
    "/usr/share/fonts/TTF/DejaVuSansMono-Bold.ttf",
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
      <family>Hack</family>
      <family>DejaVu Sans Mono</family>
      <family>Source Han Sans SC</family>
    </prefer>
  </alias>
</fontconfig>
"""
conf_path.write_text(conf_xml, encoding="utf-8")
print(f"      Pre-subsetted Source Han Sans SC (Regular+Bold, {len(unicodes)} unique codepoints) + Hack.")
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

# Generate high-legibility HUD zoom cutouts from the 1280x800 512p screenshots
python3 - "${TMP_DIR}/images" <<'PYEOF'
import sys
from pathlib import Path
from PIL import Image

img_dir = Path(sys.argv[1])
f1_path = img_dir / "hud-f1-memory.png"
f3_path = img_dir / "hud-f3-sched-pip.png"
f4_path = img_dir / "hud-f4-fs-audit.png"
if f1_path.exists() and f3_path.exists() and f4_path.exists():
    f1 = Image.open(f1_path)
    # F1 dual accounting + ELF-ROCache band (verified pixel-exact on 1280x800 512p capture)
    f1.crop((14, 390, 920, 438)).save(img_dir / "hud-f1-acct-zoom.png", optimize=True)
    f3 = Image.open(f3_path)
    # F3 4-CPU SMP load + Domain CPU Share bands
    f3.crop((10, 126, 1270, 228)).save(img_dir / "hud-f3-domain-zoom.png", optimize=True)
    # F3 top-right Mars Pathfinder PIP compare card (572x78, symmetrical twin with ZOOM D)
    f3.crop((698, 44, 1270, 122)).save(img_dir / "hud-f3-pip-zoom.png", optimize=True)
    f4 = Image.open(f4_path)
    # F4 512-page cache Hit/Miss + Occupancy: 9/512 pages (36 KiB) | Dirty: 0 (576x80)
    f4.crop((12, 102, 588, 182)).save(img_dir / "hud-f4-cache-zoom.png", optimize=True)
    print("      Generated 4 lossless HUD zoom cutouts (F1 acct, F3 domain share, F3 PIP, F4 512p cache).")
PYEOF
echo "      Converted ${SVG_COUNT} SVGs to vector PDFs."

echo "[2/5] Preprocessing Markdown -> Pandoc Highlighted LaTeX -> Editorial LaTeX..."
python3 - "${INPUT_MD}" "${TEMPLATE_TEX}" "${THEME_JSON}" "${TMP_DIR}" <<'PYEOF'
import re
import subprocess
import sys
from pathlib import Path

input_md = Path(sys.argv[1])
template_tex = Path(sys.argv[2])
theme_json = Path(sys.argv[3])
tmp_dir = Path(sys.argv[4])

# Detect Pandoc highlight flag (--syntax-highlighting in Pandoc 3.8+, fallback --highlight-style)
pandoc_help = subprocess.check_output(["pandoc", "--help"], text=True)
if "--syntax-highlighting" in pandoc_help:
    hl_flag = f"--syntax-highlighting={theme_json}"
else:
    hl_flag = f"--highlight-style={theme_json}"

# Auto-extract 31 Skylighting *Tok macros directly from scripts/vexel-editorial.theme (single source of truth)
sample_tex = subprocess.check_output(
    ["pandoc", "-f", "markdown", "-t", "latex", "-s", hl_flag],
    input="```rust\nfn main() { let x: u32 = 1; }\n```\n",
    text=True,
)
tok_lines = []
for ln in sample_tex.splitlines():
    if re.match(r"^\\newcommand\{\\[A-Za-z]+Tok\}", ln) or re.match(r"^\\newcommand\{\\NormalTok\}", ln):
        tok_lines.append(ln)
if len(tok_lines) < 20:
    raise SystemExit(f"ERROR: Failed to extract Pandoc *Tok macros from {theme_json} (got {len(tok_lines)})")
highlight_defs = "\n".join(tok_lines)

md_text = input_md.read_text(encoding="utf-8")

# 1. Strip top title, metadata blockquote, and manual ## 目录 list (handled by cover + \tableofcontents)
lines = md_text.splitlines()
start_idx = 0
for idx, line in enumerate(lines):
    if re.match(r"^## 第\s*1\s*章", line):
        start_idx = idx
        break
body_md = "\n".join(lines[start_idx:])

# 2. Strip trailing CC BY-SA footer line from body (replaced by styled colophon at end)
body_md = re.sub(r"\n---\s*\n\*本文档依据.*$", "\n", body_md, flags=re.S)

# 3. Replace relative .md links like [docs/BENCHMARKS.md](./BENCHMARKS.md) with clean monospace text
def replace_md_link(m):
    label = m.group(1)
    target = m.group(2)
    if target.startswith(("http://", "https://")):
        return m.group(0)
    if target.endswith((".svg", ".png", ".pdf")):
        return m.group(0)
    clean_lbl = label.strip("`")
    return f"`{clean_lbl}`"

body_md = re.sub(r"(?<!!)\[([^\]]+)\]\(([^)]+)\)", replace_md_link, body_md)

# 4. Replace the 4 consecutive HUD PNGs with a two-tier showcase (2x2 overview + full-width zoomed bands)
hud_block_re = re.compile(
    r"!\[([^\]]*)\]\(\./images/hud-f1-memory\.png\)\s+"
    r"!\[([^\]]*)\]\(\./images/hud-f2-vmm\.png\)\s+"
    r"!\[([^\]]*)\]\(\./images/hud-f3-sched-pip\.png\)\s+"
    r"!\[([^\]]*)\]\(\./images/hud-f4-fs-audit\.png\)",
    flags=re.M,
)

HUD_GRID_TEX = r"""
```{=latex}
\par\vspace{4pt}\noindent
\begin{minipage}{\linewidth}
  \begin{singlespace}
  \centering
  \begin{minipage}[t]{0.488\linewidth}
    \centering
    {\setlength{\fboxsep}{0pt}\setlength{\fboxrule}{0.45pt}\fcolorbox{VexelBorder}{VexelInk}{\includegraphics[width=\dimexpr\linewidth-0.9pt\relax]{images/hud-f1-memory.png}}}\\[3pt]
    {\bfseries\fontsize{8.0pt}{10.5pt}\selectfont\color{VexelTitle}F1 · Memory}\hspace{0.4em}{\fontsize{7.2pt}{10pt}\selectfont\color{VexelMuted}Buddy、SLUB、逻辑与物理分账与 ELF-ROCache}
  \end{minipage}\hfill
  \begin{minipage}[t]{0.488\linewidth}
    \centering
    {\setlength{\fboxsep}{0pt}\setlength{\fboxrule}{0.45pt}\fcolorbox{VexelBorder}{VexelInk}{\includegraphics[width=\dimexpr\linewidth-0.9pt\relax]{images/hud-f2-vmm.png}}}\\[3pt]
    {\bfseries\fontsize{8.0pt}{10.5pt}\selectfont\color{VexelTitle}F2 · VMM/PT}\hspace{0.4em}{\fontsize{7.2pt}{10pt}\selectfont\color{VexelMuted}4K/2M 混合页表遍历与内核 VMA 全览}
  \end{minipage}
  \par\vspace{6pt}
  \begin{minipage}[t]{0.488\linewidth}
    \centering
    {\setlength{\fboxsep}{0pt}\setlength{\fboxrule}{0.45pt}\fcolorbox{VexelBorder}{VexelInk}{\includegraphics[width=\dimexpr\linewidth-0.9pt\relax]{images/hud-f3-sched-pip.png}}}\\[3pt]
    {\bfseries\fontsize{8.0pt}{10.5pt}\selectfont\color{VexelTitle}F3 · Sched/PIP}\hspace{0.4em}{\fontsize{7.2pt}{10pt}\selectfont\color{VexelMuted}4 核负载、执行域份额与 PIP 甘特图}
  \end{minipage}\hfill
  \begin{minipage}[t]{0.488\linewidth}
    \centering
    {\setlength{\fboxsep}{0pt}\setlength{\fboxrule}{0.45pt}\fcolorbox{VexelBorder}{VexelInk}{\includegraphics[width=\dimexpr\linewidth-0.9pt\relax]{images/hud-f4-fs-audit.png}}}\\[3pt]
    {\bfseries\fontsize{8.0pt}{10.5pt}\selectfont\color{VexelTitle}F4 · FS/Audit}\hspace{0.4em}{\fontsize{7.2pt}{10pt}\selectfont\color{VexelMuted}512 页缓存（9/512）、CAS 去重与审计环}
  \end{minipage}

  \par\vspace{5pt}
  {\color{VexelRule}\rule{\linewidth}{0.45pt}}\par\vspace{4.5pt}

  % Lower Tier: High-Legibility Quad Zoom Cutouts (full-width + symmetrical twin bottom cards)
  \raggedright
  {\bfseries\fontsize{7.3pt}{9.5pt}\selectfont\color{VexelTeal}ZOOM A · F1 逻辑与物理分账、ELF-ROCache 状态条（原图 y=390–438）}\\[2pt]
  {\setlength{\fboxsep}{0pt}\setlength{\fboxrule}{0.55pt}\fcolorbox{VexelTeal}{VexelInk}{\includegraphics[width=\dimexpr\linewidth-1.1pt\relax]{images/hud-f1-acct-zoom.png}}}\\[4.5pt]

  {\bfseries\fontsize{7.3pt}{9.5pt}\selectfont\color{VexelBrandMid}ZOOM B · F3 四核 SMP 负载与执行域 CPU 份额（原图 y=126–228）}\\[2pt]
  {\setlength{\fboxsep}{0pt}\setlength{\fboxrule}{0.55pt}\fcolorbox{VexelBrandMid}{VexelInk}{\includegraphics[width=\dimexpr\linewidth-1.1pt\relax]{images/hud-f3-domain-zoom.png}}}\\[4.5pt]

  \begin{minipage}[t]{0.488\linewidth}
    {\bfseries\fontsize{7.2pt}{9.4pt}\selectfont\color{VexelAmber}ZOOM C · F3 优先级反转 PIP（22t → 2t）}\\[2pt]
    {\setlength{\fboxsep}{0pt}\setlength{\fboxrule}{0.55pt}\fcolorbox{VexelAmber}{VexelInk}{\includegraphics[width=\dimexpr\linewidth-1.1pt\relax]{images/hud-f3-pip-zoom.png}}}
  \end{minipage}\hfill
  \begin{minipage}[t]{0.488\linewidth}
    {\bfseries\fontsize{7.2pt}{9.4pt}\selectfont\color{VexelTealDeep}ZOOM D · F4 512 页缓存（9/512 pages）}\\[2pt]
    {\setlength{\fboxsep}{0pt}\setlength{\fboxrule}{0.55pt}\fcolorbox{VexelTealDeep}{VexelInk}{\includegraphics[width=\dimexpr\linewidth-1.1pt\relax]{images/hud-f4-cache-zoom.png}}}
  \end{minipage}

  \par\vspace{4pt}
  {\fontsize{7.3pt}{10.2pt}\selectfont\color{VexelSlate}%
  \textbf{\color{VexelTitle}采集环境：}x86\_64 4 核 SMP · UEFI/OVMF + KVM · 256 MiB · AHCI DMA + e1000 · 1280×800（提交边界 \texttt{IF=1}）；F4 同时展示 512 页缓存（\texttt{9/512}）与 64 槽安全审计环（\texttt{Tot=41}）。}

  \par\vspace{5pt}
  \centering
  {\fontsize{8.3pt}{11.8pt}\selectfont{\bfseries\color{VexelBrand}图 7-1}\hspace{0.45em}{\color{VexelKicker}4 核 SMP UEFI/KVM 实机采集的 F1–F4 实时观测面板总览与四项关键判据局部放大}}
  \end{singlespace}
\end{minipage}\par\vspace{6pt}
```
"""

if hud_block_re.search(body_md):
    body_md = hud_block_re.sub(lambda _: HUD_GRID_TEX, body_md, count=1)

# 5. Shift Markdown headings up by 1, inject chapter/appendix kickers, normalize fenced code blocks
#    with explicit language markers while letting Pandoc highlight real source languages natively!
LANG_BADGE_MAP = {
    "rust": ("code", "Rust"),
    "rs": ("code", "Rust"),
    "bash": ("code", "Shell"),
    "sh": ("code", "Shell"),
    "shell": ("code", "Shell"),
    "c": ("code", "C"),
    "make": ("code", "Makefile"),
    "makefile": ("code", "Makefile"),
    "python": ("code", "Python"),
    "py": ("code", "Python"),
    "json": ("code", "JSON"),
}

fig_chap = 0
fig_sub = 0
out_lines = []
in_fence = False
fence_lang = ""
fence_buf = []

def flush_fence(lang: str, buf: list[str], target: list[str]):
    low = lang.lower().strip()
    if low == "{=latex}":
        target.append("```{=latex}")
        target.extend(buf)
        target.append("```")
        return
    keep_together = len(buf) <= 30
    if low in LANG_BADGE_MAP:
        kind, badge = LANG_BADGE_MAP[low]
        env = "vexelcodekeep" if keep_together else "vexelcode"
        target.append("")
        target.append("```{=latex}")
        if not keep_together:
            target.append(r"\par\Needspace*{8\baselineskip}")
        target.append(f"\\begin{{{env}}}[{badge}]")
        target.append("```")
        target.append(f"```{low}")
        target.extend(buf)
        target.append("```")
        target.append("```{=latex}")
        target.append(f"\\end{{{env}}}")
        target.append("```")
        target.append("")
    else:
        # Plain text / walkthrough / console output -> fvextra Verbatim inside vexelplain/vexelplainkeep
        code_joined = "\n".join(buf)
        badge = "Console" if any(k in code_joined for k in ("vexel-sh>", "vexel>", "[EXP-E4]", "Scoreboard", "[ FAIL", "[ PASS", "TOTAL:")) else "Walkthrough"
        env = "vexelplainkeep" if keep_together else "vexelplain"
        target.append("")
        target.append("```{=latex}")
        if not keep_together:
            target.append(r"\par\Needspace*{8\baselineskip}")
        target.append(f"\\begin{{{env}}}[{badge}]")
        target.append(r"\begin{Verbatim}[fontsize=\fontsize{7.5pt}{10.2pt}\selectfont,breaklines=true,breakanywhere=true,breaksymbolleft={\color{VexelMuted}\tiny$\hookrightarrow$\,},breaksymbolright={},breakindent=1.5em,tabsize=4]")
        target.extend(buf)
        target.append(r"\end{Verbatim}")
        target.append(f"\\end{{{env}}}")
        target.append("```")
        target.append("")

for line in body_md.splitlines():
    m_fence = re.match(r"^```(.*)$", line.strip())
    if m_fence:
        if not in_fence:
            in_fence = True
            fence_lang = m_fence.group(1).strip()
            fence_buf = []
        else:
            in_fence = False
            flush_fence(fence_lang, fence_buf, out_lines)
            fence_lang = ""
            fence_buf = []
        continue
    if in_fence:
        fence_buf.append(line)
        continue

    m_ch = re.match(r"^## (第\s*(\d+)\s*章)\s+(.+)$", line)
    if m_ch:
        fig_chap = int(m_ch.group(2))
        fig_sub = 0
        out_lines.append("")
        out_lines.append("```{=latex}")
        if fig_chap == 6:
            out_lines.append(r"\addtocontents{toc}{\protect\clearpage}")
        out_lines.append(f"\\setvexelkicker{{CHAPTER {fig_chap:02d}}}")
        out_lines.append("```")
        out_lines.append("# " + m_ch.group(1) + " " + m_ch.group(3))
        continue

    m_app = re.match(r"^## (附录\s*([A-Z]))\s+(.+)$", line)
    if m_app:
        fig_sub = 0
        out_lines.append("")
        out_lines.append("```{=latex}")
        out_lines.append(f"\\setvexelkicker{{APPENDIX {m_app.group(2)}}}")
        out_lines.append("```")
        out_lines.append("# " + m_app.group(1) + " " + m_app.group(3))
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
        esc = (
            alt.replace("\\", r"\textbackslash{}")
            .replace("&", r"\&")
            .replace("%", r"\%")
            .replace("#", r"\#")
            .replace("_", r"\_")
            .replace("^", r"\^{}")
        )
        fig_width_opt = ""
        if base == "vexelos-arch":
            fig_width_opt = r"[0.78\linewidth]"
        elif base == "labs-teaching-closed-loop":
            fig_width_opt = r"[0.86\linewidth]"
        out_lines.append("")
        out_lines.append("```{=latex}")
        out_lines.append(f"\\vexelfigure{fig_width_opt}{{images/{base}.pdf}}{{图 {fig_chap}-{fig_sub}}}{{{esc}}}")
        out_lines.append("```")
        out_lines.append("")
        continue
    out_lines.append(line)

body_md = "\n".join(out_lines)

# Write preprocessed markdown and run Pandoc WITH native syntax highlighting
prep_md = tmp_dir / "design_prep.md"
prep_md.write_text(body_md, encoding="utf-8")

raw_tex = subprocess.check_output(
    [
        "pandoc",
        str(prep_md),
        "--from=markdown+tex_math_dollars+pipe_tables+fenced_code_blocks+backtick_code_blocks+strikeout+raw_tex-auto_identifiers",
        "--to=latex",
        "--top-level-division=section",
        hl_flag,
        "--wrap=none",
    ],
    text=True,
)

# 6. Post-process Pandoc LaTeX
raw_tex = raw_tex.replace(r"\begin{quote}", r"\begin{vexelquote}")
raw_tex = raw_tex.replace(r"\end{quote}", r"\end{vexelquote}")

# Inject \texorpdfstring{\enspace{}}{ } AFTER Pandoc so PDF bookmarks keep a real ASCII space
# (Pandoc strips raw TeX when creating its own outer \texorpdfstring if placed in Markdown headings)
raw_tex = re.sub(
    r"\\section\{(第\s*\d+\s*章)\s+",
    r"\\section{\1\\texorpdfstring{\\enspace{}}{ }",
    raw_tex,
)
raw_tex = re.sub(
    r"\\section\{(附录\s*[A-Z])\s+",
    r"\\section{\1\\texorpdfstring{\\enspace{}}{ }",
    raw_tex,
)

# Upgrade Pandoc longtables: singlespace + Editorial header tint + subtle zebra striping + right-aligned numbers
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
        w += 1.75 if ord(ch) > 127 else 1.0
    return max(w, 3.0)

def looks_numeric(s: str) -> bool:
    plain = strip_tex_for_len(s)
    if not plain or plain in ("—", "-", "N/A"):
        return True
    # Match numbers, signed percentages, cycles, multipliers, counts like 12,345 / -43.5% / 4.79x / 30/30
    return bool(re.fullmatch(r"[+\-−~≈<>]*[\d,.\s/]+(?:[%×xBMKkG]|pp|cyc|B|KiB|MiB|s|ms|ticks|p|f)?(?:\s*\([+\-−\d.,%×x\s]+\))?", plain))

def process_longtable(m):
    colspec_raw = m.group(1)
    body = m.group(2)

    aligns = re.findall(r">\{\\(raggedright|raggedleft|centering)\\arraybackslash\}", colspec_raw)
    ncols = len(aligns)
    if ncols == 0:
        return m.group(0)

    head_m = re.search(r"\\toprule\\noalign\{\}\s*(.*?)\\midrule\\noalign\{\}", body, flags=re.S)
    body_part_m = re.search(r"\\endlastfoot\s*(.*)$", body, flags=re.S)
    if not body_part_m:
        body_part_m = re.search(r"\\endhead\s*(.*)$", body, flags=re.S)

    col_weights = [4.0] * ncols
    head_max_tok = [4.0] * ncols
    row_count = 0
    rows = []

    if head_m:
        hrow = re.sub(r"(\\tabularnewline|\\\\)\s*$", "", head_m.group(1).strip()).strip()
        hcells = [c.strip() for c in re.split(r"(?<!\\)&", hrow)]
        for i, c in enumerate(hcells[:ncols]):
            col_weights[i] = max(col_weights[i], min(visual_len(c) * 0.90, 22.0))
            plain_h = strip_tex_for_len(c)
            toks = re.split(r"[\s/（()）+·]+", plain_h)
            if toks:
                head_max_tok[i] = max(head_max_tok[i], max(len(t) for t in toks) * 1.35)

    if body_part_m:
        rows = [r.strip() for r in re.split(r"\\tabularnewline|\\\\", body_part_m.group(1)) if r.strip()]
        row_count = len(rows)
        col_lens = [[] for _ in range(ncols)]
        col_num_hits = [0] * ncols
        for r in rows:
            cells = [c.strip() for c in re.split(r"(?<!\\)&", r)]
            for i, c in enumerate(cells[:ncols]):
                col_lens[i].append(visual_len(c))
                if looks_numeric(c):
                    col_num_hits[i] += 1
        for i in range(ncols):
            if col_lens[i]:
                col_lens[i].sort()
                # For compact tables (<=4 rows, e.g. Appendix A.1 ISO fingerprints), use max length so no filename wraps
                p80 = col_lens[i][-1] if (row_count <= 4 and ncols <= 4) else col_lens[i][int(0.8 * (len(col_lens[i]) - 1))]
                if p80 <= 8.5 and col_weights[i] > 11.0:
                    col_weights[i] = min(col_weights[i], max(13.5, head_max_tok[i]))
                else:
                    # Allow wide SHA-256 hex columns enough width for single-line hashes alongside single-line filenames
                    max_cap = 82.0 if p80 >= 60.0 else 54.0
                    # Give compact "190.43M (4.90M)" value(P95) columns a uniform boost so all 10 Exp E2 rows stay single-line
                    if head_m and i < len(hcells) and "中位 (P95)" in strip_tex_for_len(hcells[i]):
                        col_weights[i] = max(col_weights[i], max(p80, 14.5) * 1.78)
                    else:
                        col_weights[i] = max(col_weights[i], min(p80 * 1.22, max_cap))
            # Auto right-align numeric columns (except first column and explicitly centered columns)
            if i > 0 and row_count >= 2 and aligns[i] == "raggedright" and col_num_hits[i] >= row_count * 0.8:
                aligns[i] = "raggedleft"

    min_frac = 0.064 if ncols >= 7 else 0.085
    total_w = sum(col_weights)
    fracs = [max(min_frac, w / total_w) for w in col_weights]
    s_frac = sum(fracs)
    fracs = [f / s_frac for f in fracs]

    tabcolsep_pt = 3.0 if ncols >= 8 else (3.8 if ncols >= 6 else 4.5)
    font_size_cmd = (
        r"\fontsize{7.3pt}{9.5pt}\selectfont"
        if ncols >= 8
        else (r"\fontsize{7.8pt}{10.2pt}\selectfont" if ncols >= 6 else r"\fontsize{8.2pt}{10.8pt}\selectfont")
    )

    deduct_pt = 2.0 * (ncols - 1) * tabcolsep_pt
    new_cols = []
    for al, fr in zip(aligns, fracs):
        new_cols.append(
            f">{{\\{al}\\arraybackslash\\hspace{{0pt}}\\rule{{0pt}}{{0.96\\baselineskip}}}}p{{\\dimexpr {fr:.4f}\\linewidth - {deduct_pt * fr:.2f}pt\\relax}}<{{\\rule[-0.32\\baselineskip]{{0pt}}{{0pt}}}}"
        )
    new_colspec = "@{}" + "".join(new_cols) + "@{}"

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
            r"\arrayrulecolor{VexelTableEdge}\specialrule{0.8pt}{0pt}{0pt}\arrayrulecolor{VexelBorder}\noalign{}"
            + "\n\\rowcolor{VexelHeadBg}\n"
            + " & ".join(styled_cells)
            + f" {row_end}\n"
            + r"\arrayrulecolor{VexelTableEdge}\specialrule{0.5pt}{0pt}{0pt}\arrayrulecolor{VexelBorder}\noalign{}"
        )

    new_body = re.sub(r"\\toprule\\noalign\{\}(.*?)\\midrule\\noalign\{\}", style_head, body, flags=re.S)
    new_body = new_body.replace(
        r"\bottomrule\noalign{}",
        r"\arrayrulecolor{VexelTableEdge}\specialrule{0.8pt}{0pt}{0pt}\arrayrulecolor{VexelBorder}\noalign{}",
    )
    new_body = re.sub(r"\\begin\{minipage\}\[[bt]\]\{\\linewidth\}\\(?:raggedright|raggedleft|centering)\s*", "", new_body)
    new_body = new_body.replace("\\end{minipage}", "")

    # Pure white Swiss table data rows + 0.35pt #D1D1D6 hairline between rows
    m_split = re.search(r"(\\endlastfoot\s*)(.*)$", new_body, flags=re.S)
    if m_split:
        prefix = new_body[: m_split.start()] + m_split.group(1)
        data_sec = m_split.group(2)
        data_rows = [r.strip() for r in re.split(r"\\tabularnewline|\\\\", data_sec) if r.strip()]
        if data_rows:
            styled_rows = [r"\rowcolor{white}" + "\n" + dr for dr in data_rows]
            joined_rows = " \\\\\n\\arrayrulecolor{VexelBorder}\\hline\n".join(styled_rows) + " \\\\\n"
            new_body = prefix + joined_rows

    need_guard = ""
    if 1 <= row_count <= 5 and body_part_m:
        est_body_lines = 0
        for r in rows:
            cells = [c.strip() for c in re.split(r"(?<!\\)&", r)]
            row_lines = 1
            for i, c in enumerate(cells[:ncols]):
                col_chars = max(12.0, fracs[i] * 88.0)
                row_lines = max(row_lines, int(visual_len(c) / col_chars) + 1)
            est_body_lines += row_lines
        if est_body_lines <= 12:
            need_guard = f"\\par\\Needspace*{{{min(est_body_lines + 4, 15)}\\baselineskip}}\n"

    return (
        f"\n{need_guard}\\begin{{singlespace}}\n{{\\sffamily{font_size_cmd}\\renewcommand{{\\arraystretch}}{{1.22}}\\setlength{{\\tabcolsep}}{{{tabcolsep_pt}pt}}\\setlength{{\\arrayrulewidth}}{{0.35pt}}\n"
        f"\\begin{{longtable}}[]{{{new_colspec}}}{new_body}\\end{{longtable}}}}\n\\end{{singlespace}}\n"
    )

raw_tex = lt_pattern.sub(process_longtable, raw_tex)

# Flush any pending near-full page deterministically before every Pandoc longtable enters \LT@start
raw_tex = raw_tex.replace(
    r"{\def\LTcaptype{none}",
    "\\par\\Needspace*{7\\baselineskip}\n{\\def\\LTcaptype{none}",
)

# Keep Chapter 9 crisp on 2 balanced pages (pulling the 2-line §9.3 tail onto p.2 of Chapter 9)
def compact_chapter_9(m):
    blk = m.group(1)
    blk = blk.replace(r"\begin{vexelplainkeep}[Console]", r"\vspace{-4pt}\begin{vexelplainkeep}[Console]")
    blk = blk.replace(r"\end{vexelplainkeep}", r"\end{vexelplainkeep}\vspace{-4pt}")
    return (
        "{\\setstretch{1.29}\\setlength{\\parskip}{3.0pt plus 0.6pt minus 0.4pt}"
        "\\setlength{\\LTpre}{3.0pt}\\setlength{\\LTpost}{3.5pt}"
        "\\titlespacing*{\\subsection}{0pt}{7.0pt plus 1.2pt minus 1pt}{2.8pt}\n"
        + blk
        + "\n}\n"
    )

raw_tex = re.sub(
    r"(\\section\{第\s*9\s*章.*?)(?=\\setvexelkicker\{CHAPTER 10\})",
    compact_chapter_9,
    raw_tex,
    count=1,
    flags=re.S,
)

# Slightly tighten §10.3 + compact §10.4 bibliography so all 20 references fit cleanly on one page
raw_tex = re.sub(
    r"(\\subsection\{10\.3 许可、第三方组件与 AI 使用说明\}.*?)(?=\\subsection\{10\.4 参考文献\})",
    lambda m: "{\\setstretch{1.34}\\setlength{\\parskip}{3.6pt}\\def\\tightlist{\\setlength{\\itemsep}{1.0pt}\\setlength{\\parskip}{0pt}}\n" + m.group(1) + "\n}\n",
    raw_tex,
    count=1,
    flags=re.S,
)
raw_tex = re.sub(
    r"(\\subsection\{10\.4 参考文献\}\s*)(\\begin\{enumerate\}.*?\\end\{enumerate\})",
    r"\\vspace{-3pt}\1\\begin{singlespace}{\\fontsize{7.85pt}{10.2pt}\\selectfont\\def\\tightlist{\\setlength{\\itemsep}{0.6pt}\\setlength{\\parskip}{0pt}}\\setlist[enumerate]{leftmargin=1.8em,itemsep=0.6pt,topsep=1.2pt,parsep=0pt}\n\2\n}\\end{singlespace}",
    raw_tex,
    count=1,
    flags=re.S,
)

# Keep Appendix A (A.1 + A.2 + external-c-cmp note) crisp on one single page without a 2-3 row widow tail
def compact_appendix_a(m):
    blk = m.group(1)
    blk = blk.replace(r"\renewcommand{\arraystretch}{1.22}", r"\renewcommand{\arraystretch}{1.04}")
    blk = blk.replace(r"\fontsize{8.2pt}{10.8pt}\selectfont", r"\fontsize{7.5pt}{9.6pt}\selectfont")
    return (
        "{\\setstretch{1.28}\\setlength{\\parskip}{3.2pt plus 0.8pt minus 0.5pt}"
        "\\setlength{\\LTpre}{3.0pt}\\setlength{\\LTpost}{4.0pt}"
        "\\def\\tightlist{\\setlength{\\itemsep}{0.8pt}\\setlength{\\parskip}{0pt}}"
        "\\titlespacing*{\\subsection}{0pt}{7.5pt plus 1.5pt minus 1pt}{3.0pt}\n"
        + blk
        + "\n}\n"
    )

raw_tex = re.sub(
    r"(\\section\{附录\s*A.*?)(?=\\setvexelkicker\{APPENDIX B\})",
    compact_appendix_a,
    raw_tex,
    count=1,
    flags=re.S,
)

# Guard against LaTeX \@afterheading + longtable ghost header
raw_tex = re.sub(
    r"(\\subsection\{[^\n]+\})\s*\n(\s*\\par\\Needspace\*\{[^\n]+\}\n\{\\def\\LTcaptype\{none\}|\s*\{\\def\\LTcaptype\{none\})",
    r"\1\n\n\\leavevmode\\par\\vspace{-\\baselineskip}\n\2",
    raw_tex,
)

# 7. Inline code dual-mode (\vexelpill for short prose tokens, breakable \texttt elsewhere) + Unicode math symbols
# Protect Highlighting and Verbatim environments from prose post-processing!
protected_re = re.compile(r"(\\begin\{(?:Highlighting|Verbatim)\}.*?\\end\{(?:Highlighting|Verbatim)\})", flags=re.S)
parts = protected_re.split(raw_tex)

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

def transform_texttt_in_segment(seg: str) -> str:
    # Split further so headings and longtable environments never receive \vexelpill (keep breakable \texttt)
    sub_re = re.compile(
        r"(\\begin\{longtable\}.*?\\end\{longtable\}|\\(?:section|subsection|subsubsection|vexelfigure)\{[^\n]*\})",
        flags=re.S,
    )
    subparts = sub_re.split(seg)

    def make_breakable_tt(m):
        inner = m.group(1)
        plain = re.sub(r"\\([_#%&$^{} ])", r"\1", inner)
        plain = plain.replace(r"\/", "")
        if re.fullmatch(r"[0-9a-fA-F]{32,}", inner):
            inner = r"\allowbreak{}".join(inner[j : j + 16] for j in range(0, len(inner), 16))
            return r"\texttt{" + inner + "}"
        # Keep compact numeric ratios (e.g. 30/0/0, 29/1/0, 17/11/2, 9/512) unbroken inside \mbox
        if re.fullmatch(r"\d+(?:/\d+)+", plain):
            return r"\mbox{\texttt{" + inner + "}}"
        # Convert Pandoc's escaped spaces inside \texttt into breakable spaces
        inner = inner.replace(r"\ ", " ")
        # Only allow underscore breaks on longer identifiers (>12 chars) so short tokens like ELF_CACHE stay intact
        if len(plain) > 12:
            inner = inner.replace(r"\_", r"\_\allowbreak{}")
        # Never split italic correction \/ or digit/digit ratios like 29/1/0
        inner = re.sub(r"(?<!\\)(?<!\d)/(?!\d)", r"/\\allowbreak{}", inner)
        # Never split thousands separators inside numbers like 6,825 or 1,108.7k
        inner = re.sub(r",(?!\d)", r",\\allowbreak{}", inner)
        inner = inner.replace("::", r"::\allowbreak{}")
        inner = inner.replace(r"\{", r"\{\allowbreak{}")
        inner = inner.replace("{[}", r"{[}\allowbreak{}")
        return r"\texttt{" + inner + "}"

    def inject_cjk_code_sep(s: str) -> str:
        # Balanced-brace scanner for \texttt{...} and \vexelpill{...} adjacent to CJK characters
        out = []
        pos = 0
        n = len(s)
        cjk_re = re.compile(r"[\u4e00-\u9fff]")
        while pos < n:
            m_cmd = re.search(r"\\(texttt|vexelpill)\{", s[pos:])
            if not m_cmd:
                out.append(s[pos:])
                break
            cmd_start = pos + m_cmd.start()
            cmd_name = m_cmd.group(1)
            sep_macro = r"\vexelpillsep{}" if cmd_name == "vexelpill" else r"\vexelttsep{}"
            # Find matching closing brace
            brace_start = pos + m_cmd.end() - 1
            depth = 1
            j = brace_start + 1
            while j < n and depth > 0:
                if s[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if s[j] == "{":
                    depth += 1
                elif s[j] == "}":
                    depth -= 1
                j += 1
            cmd_end = j  # one past closing '}'

            # Prefix before command: check if ends with CJK (+ optional spaces)
            prefix = s[pos:cmd_start]
            m_pre = re.search(r"([\u4e00-\u9fff])[ \t]*$", prefix)
            if m_pre:
                prefix = prefix[: m_pre.start() + 1] + sep_macro
            out.append(prefix)
            out.append(s[cmd_start:cmd_end])

            # Suffix after command: check if starts with optional spaces + CJK
            m_post = re.match(r"[ \t]*([\u4e00-\u9fff])", s[cmd_end:])
            if m_post:
                out.append(sep_macro)
                pos = cmd_end + m_post.start(1)
            else:
                pos = cmd_end
        return "".join(out)

    def make_dual_tt(m):
        inner = m.group(1)
        plain = re.sub(r"\\([_#%&$^{} ])", r"\1", inner)
        plain = re.sub(r"\{\[\}", "[", plain).replace("{]}", "]").replace(r"\textbackslash{}", "\\")
        # Upgrade short prose code tokens (<=16 visible chars, no newline/math/hash) to crisp \vexelpill
        if (
            1 <= len(plain) <= 16
            and "\n" not in inner
            and r"\allowbreak" not in inner
            and r"\ensuremath" not in inner
            and not re.fullmatch(r"[0-9a-fA-F]{32,}", plain)
            and "http" not in plain
        ):
            return r"\vexelpill{" + inner + "}"
        return make_breakable_tt(m)

    tt_re = re.compile(r"\\texttt\{((?:[^{}]|\\[{}]|\{[^{}]*\})*)\}")
    for idx in range(len(subparts)):
        chunk = subparts[idx]
        if idx % 2 == 1:
            # Inside heading or longtable: breakable \texttt only
            chunk = tt_re.sub(make_breakable_tt, chunk)
        else:
            # Normal prose: short tokens -> \vexelpill, long identifiers -> breakable \texttt
            chunk = tt_re.sub(make_dual_tt, chunk)
        # Wrap bare http(s) URLs in \url{...}, leaving trailing sentence punctuation (. : ;) outside \url
        chunk = re.sub(
            r"(?<!\{)(https?://[^\s\)\],;。，）]+?)([.:;]*)(?=\s|$|[\)\],;。，）])",
            r"\\url{\1}\2",
            chunk,
        )
        # Restore crisp CJK-to-code spacing for both \texttt and \vexelpill
        chunk = inject_cjk_code_sep(chunk)
        for ch, rep in sym_map.items():
            chunk = chunk.replace(ch, rep)
        subparts[idx] = chunk
    return "".join(subparts)

for i in range(0, len(parts), 2):
    parts[i] = transform_texttt_in_segment(parts[i])
raw_tex = "".join(parts)

colophon = r"""
\vspace{8pt}
{\color{VexelRule}\rule{\linewidth}{0.5pt}}
\vspace{4pt}
{\fontsize{8.2pt}{12pt}\selectfont\color{VexelMuted}
本文档依据 \textbf{CC BY-SA 4.0} 协议发布 · 源代码与构建脚本依据 \textbf{MIT License} 开源 · Copyright © 2026 VexelOS Team（T2026102699913644）。}
"""

# Style subsection numbers in muted Swiss gray (#86868B) while keeping ToC & bookmarks clean
def style_subsection_nums(tex_str: str) -> str:
    pat = re.compile(r"\\subsection\{((?:[0-9]+|[A-Z])\.[0-9]+)\s+")
    out = []
    pos = 0
    while True:
        m = pat.search(tex_str, pos)
        if not m:
            out.append(tex_str[pos:])
            break
        out.append(tex_str[pos:m.start()])
        num = m.group(1)
        idx = m.end()
        depth = 1
        while idx < len(tex_str) and depth > 0:
            if tex_str[idx] == "\\" and idx + 1 < len(tex_str):
                idx += 2
                continue
            if tex_str[idx] == "{":
                depth += 1
            elif tex_str[idx] == "}":
                depth -= 1
            idx += 1
        rest = tex_str[m.end():idx - 1]
        out.append(f"\\subsection[{num} {rest}]{{\\vexelsubsecnum{{{num}}}\\hspace{{0.48em}}{rest}}}")
        pos = idx
    return "".join(out)

raw_tex = style_subsection_nums(raw_tex)

full_tex = (
    template_tex.read_text(encoding="utf-8")
    .replace("__VEXEL_HIGHLIGHT_DEFS__", highlight_defs)
    .replace("__VEXEL_BODY__", raw_tex + "\n" + colophon)
)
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
MAX_PDF_BYTES=2097152

echo "[4/5] Running fail-closed typography, font, size (< 2 MiB), URI and full ToC audit gates..."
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
        f"ERROR: PDF size {len(pdf_bytes)} bytes exceeds fail-closed limit {max_bytes} bytes (< 2 MiB)!"
    )

allow_re = re.compile(
    r"^(SourceHanSerif|SourceHanSans|TeXGyreTermes|LatinModernMath|NotoSans|NotoSerif|DejaVuSansMono|DejaVuMathTeXGyre|Hack)[A-Za-z0-9_.-]*$"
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

print(f"      Font & size gate PASS: {len(pdf_bytes):,} B (< 2 MiB), {len(fonts)} embedded open-source font objects, 0 Type 3, 0 warnings.")

forbidden_patterns = [b"file://", b"/home/", b"/tmp/", b"/Users/"]
for pat in forbidden_patterns:
    if pat in pdf_bytes:
        raise SystemExit(f"ERROR: Forbidden raw byte sequence {pat!r} found in PDF!")

uri_set = set()
for m_uri in re.finditer(rb"/URI\s*\(([^)]+)\)", pdf_bytes):
    uri_set.add(m_uri.group(1).decode("latin1", errors="replace"))

for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", pdf_bytes, flags=re.S):
    raw_stream = m.group(1)
    try:
        dec = zlib.decompress(raw_stream)
    except Exception:
        continue
    for pat in forbidden_patterns:
        if pat in dec:
            raise SystemExit(f"ERROR: Forbidden sequence {pat!r} found in decompressed PDF stream!")
    for m_uri in re.finditer(rb"/URI\s*\(([^)]+)\)", dec):
        uri_set.add(m_uri.group(1).decode("latin1", errors="replace"))

bad_uris = sorted(u for u in uri_set if u.endswith((".", ";", ":")))
if bad_uris:
    raise SystemExit(f"ERROR: /URI link(s) end with trailing punctuation: {bad_uris}")

print(f"      URI & host-path gate PASS: 0 file:// URIs, 0 host absolute paths, {len(uri_set)} clean /URI links (0 trailing punctuation).")
PYEOF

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
    chap_pages[int(m.group(2))] = int(m.group(3))

app_pages = []
for m in re.finditer(r"\\contentsline\s*\{section\}\{(附录\s*([A-Z]).*?)\}\{(\d+)\}\{", toc_text):
    app_pages.append((m.group(2), int(m.group(3))))

sub_pages = []
for m in re.finditer(r"\\contentsline\s*\{subsection\}\{(([0-9A-Z]+\.\d+)\s+.*?)\}\{(\d+)\}\{", toc_text):
    sub_pages.append((m.group(2), int(m.group(3))))

if len(chap_pages) != 10:
    raise SystemExit(f"ERROR: Expected 10 chapters in ToC, found {len(chap_pages)}: {sorted(chap_pages)}")
if len(sub_pages) < 35:
    raise SystemExit(f"ERROR: Unexpectedly few subsections in ToC: {len(sub_pages)}")

prev = 0
for ch in range(1, 11):
    pg = chap_pages[ch]
    if pg <= prev:
        raise SystemExit(f"ERROR: Non-monotonic ToC chapter pages: ch {ch} -> {pg} (prev {prev})")
    prev = pg
for app_id, pg in app_pages:
    if pg <= prev:
        raise SystemExit(f"ERROR: Non-monotonic ToC appendix page: {app_id} -> {pg} (prev {prev})")
    prev = pg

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

for app_id, pg in app_pages:
    expected_pdf_p = body_start_pdf_page + pg - 1
    if not re.search(rf"附录\s*{re.escape(app_id)}", get_page_txt(expected_pdf_p)):
        raise SystemExit(f"ERROR: ToC says Appendix {app_id} is on body page {pg} (PDF p.{expected_pdf_p}), not found!")

for sec_id, pg in sub_pages:
    expected_pdf_p = body_start_pdf_page + pg - 1
    if not re.search(rf"(?m)^\s*{re.escape(sec_id)}\s+", get_page_txt(expected_pdf_p)):
        raise SystemExit(f"ERROR: ToC says Subsection {sec_id} is on body page {pg} (PDF p.{expected_pdf_p}), not found!")

total_toc = len(chap_pages) + len(app_pages) + len(sub_pages)
print(f"      ToC gate PASS: {total_toc}/{total_toc} entries verified exact (10 chapters + {len(app_pages)} appendices + {len(sub_pages)} subsections; body starts PDF p.{body_start_pdf_page}).")

# Gate 5: Full-book per-page duplicate table-header fail-closed regression guard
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

cp "${STAGED_PDF}" "${OUTPUT_PDF}.tmp.$$"
mv -f "${OUTPUT_PDF}.tmp.$$" "${OUTPUT_PDF}"

echo "[5/5] Build succeeded!"
echo "      Output : ${OUTPUT_PDF}"
echo "      Pages  : ${PAGES}"
echo "      Bytes  : ${BYTES}"
echo "      SHA256 : ${SHA256}"
