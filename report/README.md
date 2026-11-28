# Report

- `CSE400C_Report_ContAUTH.pdf` / `.docx` — final CSE400C report (EWU template)
- `figures/` — all figures and equation images
- `build_report.js` — the docx-js generator used to build the report (two-pass: `pages.py` reads page numbers from the rendered PDF for the contents and lists; `fix_footer.py` writes standard page-number fields). Paths inside it point to the original build workspace and need adjusting to rebuild.
