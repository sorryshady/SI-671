# ACM conference-format version of the report

Two-column ACM `sigconf` layout (the published conference format). This is the submitted report: it extends the shorter text in `../report.md` to meet the 10 to 15 page requirement.

- `main.tex`: title block, abstract, CCS concepts, keywords
- `body.tex`: all sections
- `appendix.tex`: the 20 reviewed rule changes
- `refs.bib`: references in BibTeX, rendered with `ACM-Reference-Format`

Build (needs TeX Live with the `acmart` class):

```sh
cd report/acm
python3 ../../scripts/report_figures.py RAW_DIRECTORY   # figures, run once
latexmk -pdf main.tex   # or: tectonic main.tex
cp main.pdf ../SI671-final-report-acm.pdf
```

If the course names a different template (IEEE, NeurIPS, a page limit), the body text carries over; only `main.tex` changes.
