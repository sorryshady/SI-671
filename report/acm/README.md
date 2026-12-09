# ACM conference-format version of the report

Two-column ACM `sigconf` layout (the format KDD and most data-mining venues use), built from the same text as `../report.md`.

- `main.tex`: title block, abstract, CCS concepts, keywords
- `body.tex`: sections 1 to 6 (converted from `../report.md`)
- `refs.bib`: references in BibTeX, rendered with `ACM-Reference-Format`

Build (needs TeX Live with the `acmart` class):

```sh
cd report/acm
latexmk -pdf main.tex
cp main.pdf ../SI671-final-report-acm.pdf
```

If the course names a different template (IEEE, NeurIPS, a page limit), the body text carries over; only `main.tex` changes.
