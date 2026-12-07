"""Render the single Markdown paper source with installed Mistune and XeLaTeX."""

from pathlib import Path
import shutil
import subprocess
import tempfile

import mistune

ROOT = Path(__file__).resolve().parent


def escape(text):
    replacements = {"\\": r"\textbackslash{}", "&": r"\&", "%": r"\%", "$": r"\$", "#": r"\#", "_": r"\_",
                    "{": r"\{", "}": r"\}", "~": r"\textasciitilde{}", "^": r"\textasciicircum{}"}
    return "".join(replacements.get(character, character) for character in text)


def render(tokens):
    output = []
    for token in tokens:
        kind = token["type"]
        children = lambda: render(token.get("children", []))
        if kind == "text":
            output.append(escape(token["raw"]))
        elif kind in ("blank_line",):
            output.append("\n")
        elif kind == "softbreak":
            output.append("\n")
        elif kind == "linebreak":
            output.append("\\\\\n")
        elif kind == "strong":
            output.append(r"\textbf{" + children() + "}")
        elif kind == "emphasis":
            output.append(r"\emph{" + children() + "}")
        elif kind == "codespan":
            output.append(r"\texttt{" + escape(token["raw"]).replace("/", r"/\allowbreak ") + "}")
        elif kind == "inline_math":
            output.append("$" + token["raw"] + "$")
        elif kind == "block_math":
            output.append("\n\\[\n" + token["raw"] + "\n\\]\n")
        elif kind == "link":
            url = token["attrs"]["url"]
            output.append(r"\href{" + url + "}{" + children() + "}" if url.startswith("https://") else children() + " (" + escape(url) + ")")
        elif kind == "image":
            output.append("\n\\begin{figure}[!htbp]\n\\centering\n\\includegraphics[width=\\linewidth]{" + token["attrs"]["url"] + "}\n\\caption{" + children() + "}\n\\end{figure}\n")
        elif kind == "paragraph":
            output.append("\n" + children() + "\n\n")
        elif kind == "heading":
            text = children()
            level = token["attrs"]["level"]
            if level == 1:
                output.append("\\begin{center}{\\LARGE\\bfseries " + text + "}\\end{center}\n")
            else:
                command = "section" if level == 2 else "subsection"
                star = "*" if text in ("Abstract", "References") else ""
                output.append("\n\\" + command + star + "{" + text + "}\n")
        elif kind == "table":
            head, body = token["children"]
            rows = [head["children"]] + [row["children"] for row in body["children"]]
            columns = len(rows[0])
            lines = [" & ".join(render(cell["children"]) for cell in row) + r" \\" for row in rows]
            output.append("\n\\begin{center}\n\\small\n\\renewcommand{\\arraystretch}{1.18}\n\\begin{tabularx}{\\linewidth}{@{}*{" + str(columns) + r"}{>{\raggedright\arraybackslash}X}@{}}" + "\n\\toprule\n" + lines[0] + "\n\\midrule\n" + "\n".join(lines[1:]) + "\n\\bottomrule\n\\end{tabularx}\n\\end{center}\n")
        else:
            raise ValueError(f"unsupported Markdown node: {kind}")
    return "".join(output)


def main():
    parser = mistune.create_markdown(renderer="ast", plugins=["table", "math"])
    tokens = parser((ROOT / "report.md").read_text())
    preamble = r"""\documentclass[11pt,letterpaper]{article}
\usepackage[margin=0.8in]{geometry}
\usepackage{fontspec,amsmath,amssymb,graphicx,booktabs,tabularx,xcolor,hyperref}
\setmainfont{Times New Roman.ttf}[Path={/System/Library/Fonts/Supplemental/},BoldFont={Times New Roman Bold.ttf},ItalicFont={Times New Roman Italic.ttf},BoldItalicFont={Times New Roman Bold Italic.ttf}]
\setsansfont{Arial.ttf}[Path={/System/Library/Fonts/Supplemental/}]
\setmonofont{Courier New.ttf}[Path={/System/Library/Fonts/Supplemental/},Scale=0.86]
\hypersetup{colorlinks=true,urlcolor=blue!55!black,linkcolor=black,pdftitle={Stable Patterns or Changing Documentation?},pdfauthor={Akhil Nishad}}
\setlength{\parindent}{0pt}
\setlength{\parskip}{0.35em}
\setlength{\emergencystretch}{4em}\tolerance=2000
\linespread{1.0}
\graphicspath{{""" + str(ROOT) + r"""/}}
\begin{document}
"""
    compiler = shutil.which("xelatex") or str(Path.home() / "Library/TinyTeX/bin/universal-darwin/xelatex")
    with tempfile.TemporaryDirectory(prefix="si671-report-") as temporary:
        build = Path(temporary)
        tex = build / "report.tex"
        tex.write_text(preamble + render(tokens) + "\n\\end{document}\n")
        for _ in range(2):
            result = subprocess.run([compiler, "-interaction=nonstopmode", "-halt-on-error", "-output-directory", str(build), str(tex)],
                                    cwd=ROOT, capture_output=True, text=True)
            if result.returncode:
                raise RuntimeError(result.stdout[-5000:])
        warnings = [line for line in (build / "report.log").read_text().splitlines() if "Overfull" in line or "Missing character" in line]
        if warnings:
            raise RuntimeError("layout/glyph warning: " + "; ".join(warnings))
        shutil.copyfile(build / "report.pdf", ROOT / "SI671-final-report.pdf")
    print(ROOT / "SI671-final-report.pdf")


if __name__ == "__main__":
    main()
