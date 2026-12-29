# Antivenom 4.6.0: before/after and one final exam (23 December 2026)

*Up to 4.7.x Antivenom was called CYBER-DEP.*

**In short.** 4.6.0 flags about an eighth as many ordinary source packages as 4.5.0 and finds slightly more
malware overall. On the newest files of the exam it finds **less**: 60.2% against 70.9%.

Both versions were measured with the same offline rig and the same harness. The code was frozen at
`cad9c5e` (tag `freeze-4.6.0`, see `freeze.txt`) and the exam was scored once. Nothing was changed afterwards.
SUSPICIOUS is the only verdict counted as a detection or a false alarm. INCOMPLETE ("could not check
everything") is listed separately. Intervals are 95% Wilson intervals.

## Final exam (unseen until scored)

| Set | 4.5.0 flagged | 4.6.0 flagged | INCOMPLETE 4.5.0 | 4.6.0 |
|---|---|---|---|---|
| Malware, per sample (3,000) | 91.4% (90.3-92.3) | **91.9%** (90.8-92.8) | 0.2% | 0.4% |
| Malware, each code family once (1,197) | 80.2% | **80.8%** | | |
| Malware, per project (2,760) | 92.1% | 92.7% | | |
| Malware, files dated 2022-2025 (2,675) | 93.6% (92.7-94.5) | **95.0%** (94.1-95.7) | | |
| of those, dated 2025 (138) | 54.3% (46.0-62.4) | 53.6% (45.3-61.7) | | |
| Malware, files dated 2026 (206) | **70.9%** (64.3-76.7) | 60.2% (53.4-66.6) | 0.5% | 0.5% |
| Ordinary sdists, seed 1111 (549) | 11.5% (9.1-14.4) | **1.5%** (0.7-2.8) | 2.0% | 3.5% |
| of those, project not in any earlier set (496) | 10.1% (7.7-13.0) | **1.0%** (0.4-2.3) | 2.2% | 3.6% |
| Ordinary wheels, seed 1212 (295) | 2.4% (1.2-4.8) | **1.4%** (0.5-3.4) | 1.7% | 1.7% |

### What the exam is made of

- `pypi_malregistry` has 12,601 archives. Left out: 1,799 with a project name that DataDog also has, 15 whose
  code is all in DataDog, 3 without Python code and 3 unreadable. Of the 10,781 left, 3,000 were drawn with a
  fixed seed. 217 of the 10,781 share some file with DataDog and were kept.
- **It is repetitive.** The three largest code families are 1,575 of the 3,000 samples, and both versions catch
  all of them. Without these three families the rates are 81.8% and 82.9%.
- **It is mostly old.** 1,914 samples have 2023 as the newest file date. The registry gives no publication
  dates; the year is the newest date stored inside the archive, which an author or a repackaging can change.

### The drop on files dated 2026

4.6.0 no longer flags 61 exam samples that 4.5.0 flagged (30 dated 2026) and newly flags 76 (8 dated 2026).
43 of the 61 were flagged by 4.5.0 only through `INSTALL_TIME_*` labels: it treated every function in an
`__init__.py` as code that runs on installation. That rule was wrong about when the code runs, and it caused
most of the false alarms on wheels, so it was replaced by following what an import really executes. The price
is that code which acts only when somebody calls it is no longer flagged by accident. The tuning data did
not show this: 2026 rose there from 77.1% to 84.6%. Whether each of the 61 holds a working payload was not
checked.

This is the main thing to improve next. It needs new rules for what callable code does, and a new exam: the
7,781 eligible registry samples that were not drawn are still unseen.

### False alarms in the exam

Sdists: awslambdaric, cisco_ai_skill_scanner, paddleocr, pypdfium2, rule_engine, sudachidict_small,
torchmetrics, urllib3_future. Wheels: dspy, kfp, mcp_for_blender, streamlit. sudachidict_small, kfp and
mcp_for_blender are new in 4.6.0.

### Corrections made around the exam

- Before scoring: the exam builder chose the archive reader by file name and skipped 476 registry files that
  are zips named `.tar.gz`. This was found from error types only. The list was rebuilt with the same seed.
- After scoring: the sdists were meant to come from projects never used before. That holds against the earlier
  sdist sets, but 53 of the 549 projects had a *wheel* in an earlier set (one, cisco_ai_skill_scanner, is a known
  false alarm). The table therefore also gives the 496 others. The exam wheels overlap with no earlier set.

## Tuning sets (the rules were developed on these; not evidence for new data)

| Set | 4.5.0 flagged | 4.6.0 flagged | INCOMPLETE 4.5.0 | 4.6.0 | Goal |
|---|---|---|---|---|---|
| DataDog malware 2022-2025 (2,264) | 92.0% | 92.8% | 0.4% | 0.4% | lose at most 0.5 points |
| of those, 2025 (327) | 83.5% | 82.3% | 0% | 0% | |
| DataDog malware 2026 (240) | 77.1% | 84.6% | 2.1% | 0% | at least 88%: **missed** |
| DataDog 2026, per project (98) | 86 | 97 | | | |
| Hijacked releases (29) | 22 | 29 | 5 | 0 | at least 21 of 23 |
| Sdists seed 404 and 606 (1,105) | 10.5% | 0.6% | 3.3% | 2.7% | at most 4% |
| Wheels seed 707 (291) | 5.8% | 0.3% | 3.4% | 2.7% | at most 2% |

Per sample, 88% on 2026 looks out of reach on this set. 32 of the 37 unflagged samples are versions of seven
small packages (such as `example-package-sthnck` and `just4testlm`) in which a check of the calls they make
showed nothing harmful; their contents were not read. Two are versions of aiolrucache, which looks like an
ordinary cache library, and three are kube-health-tools releases whose payload is a compiled library.

### `--baseline` (a release compared with the one before it)

Measured with the frozen code. 4 of the 29 hijacked samples have no earlier release to compare with.

| Pairs | SUSPICIOUS | of these, reported by the comparison | only by the comparison | INCOMPLETE |
|---|---|---|---|---|
| Hijacked releases (25) | 25 | 21 | 0 | 0 |
| Ordinary wheel updates (199) | 1 | 1 (PasteDeploy 3.1.0) | 1 | 7 |
| Ordinary sdist updates (118) | 0 | 0 | 0 | 5 |

On these samples the comparison adds an explanation, not a detection: the normal rules, which were tuned on
the same samples, already flag all 25.

### The published 77.9% of 4.5.0

The saved 4.5.0 verdicts give 186 of 240 (77.5%). Both litellm samples had run out of time in that run. The
4.5.0 summary says litellm 1.82.8 was then measured alone; counting it gives 187 (77.9%). This is an inference,
the file itself does not record it. The rerun here gives 185 (77.1%): both litellm samples and nhmpy 2.4.7 hit
the time limit of 4.5.0.

## Files

The scripts, the list of samples and the verdict for each one are in the private repository, and so are the files
named above. The samples are nowhere in it: they belong to the public malware collections.
