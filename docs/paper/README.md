# Technical report

**Receipts Aren't Proof: Small local models, cited reverse-engineering claims, and how often
they turn out to be true** (December 2026, second revision)

- [maid-paper.pdf](maid-paper.pdf): the report (13 pages).
- [maid-paper.tex](maid-paper.tex): its LaTeX source. Build with `pdflatex maid-paper.tex`, twice.
- [figures.py](figures.py): draws the figures in [fig/](fig/) from the numbers in the report's tables
  (`python docs/paper/figures.py`; needs matplotlib). The chart of accuracy by version comes from
  [data/accuracy-history.csv](data/accuracy-history.csv), as the one in the main README does.
- [data/](data/): run logs, graded sheets and notes the report cites that are not elsewhere
  in the repository. Appendix A of the report maps every number to its source file.

The report is a preprint-style write-up of maid's accuracy measurements. It has not been
peer reviewed. Its findings rest on one small test binary, four small held-out programs and
fifteen real command-line tools, graded mostly by language models, as its limitations section explains.
Section 7, the real tools, was added on 25 December 2026 with the changes that led to it; the sections
before it describe the system as it was on 9 and 10 December.
