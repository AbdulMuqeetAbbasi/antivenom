# Antivenom 4.7.0: a second exam (24 December 2026)

*Up to 4.7.x Antivenom was called CYBER-DEP.*

**In short.** 4.7.0 finds clearly more malware than 4.6.1 on files neither had seen: 74.6% against 60.2% of the
files dated 2026, and 89.9% against 83.4% of those dated 2022 to 2025. It also flags slightly more ordinary
packages: 2.9% of source packages (4.6.1: 2.2%) and 1.0% of wheels (0.3%). Two goals set before the exam were
missed: 75% on 2026 (by two samples) and at most 2% of ordinary source packages.

The code was frozen at `59e1d5c` (tag `freeze-4.7.0`, see `freeze.txt`) and each version was scored once, with the
same harness. Nothing was changed afterwards. SUSPICIOUS is the only verdict counted as a detection or a false
alarm. INCOMPLETE ("could not check everything") is listed separately. Intervals are 95% Wilson intervals.

## Exam (unseen until scored)

| Set | 4.6.1 flagged | 4.7.0 flagged | INCOMPLETE 4.6.1 | 4.7.0 | Goal for 4.7.0 |
|---|---|---|---|---|---|
| Malware, files dated 2026 (382) | 60.2% (55.2-65.0) | **74.6%** (70.0-78.7) | 0.8% | 0.8% | at least 75%: **missed** |
| of those, each code family once (349) | 59.9% | **73.9%** | | | |
| Malware, files dated 2022-2025 (1,353) | 83.4% (81.4-85.3) | **89.9%** (88.2-91.4) | 0.8% | 0.8% | at most 0.5 points lower: met |
| of those, dated 2025 (254) | 59.4% (53.3-65.3) | **77.6%** (72.0-82.3) | 0.4% | 0.4% | |
| All malware, per sample (1,882) | 78.1% (76.2-79.9) | **86.0%** (84.3-87.5) | 0.8% | 0.8% | |
| All malware, per project (1,724) | 79.7% | **87.4%** | | | |
| Ordinary sdists, seed 1313 (550) | 2.2% (1.3-3.8) | 2.9% (1.8-4.7) | 3.5% | 3.8% | at most 2%: **missed** |
| Ordinary wheels, seed 1414 (290) | 0.3% (0.1-1.9) | 1.0% (0.4-3.0) | 1.0% | 1.4% | at most 2%: met |

4.7.0 newly flags 148 malware samples and loses none. It newly flags 4 ordinary sdists and 2 ordinary wheels.
The overall rate is not comparable with the 91.9% of the first exam: that one was full of near-copies of a few
campaigns, which this one leaves out.

### What the exam is made of

- Malware: `pypi_malregistry` has 12,601 archives. Left out: 1,799 with a project name that DataDog also has, 3,866
  with one of the first exam, 185 whose code is all in tuning data or in the first exam, 4,464 with the same code
  family as something there, 3 without Python code and 3 unreadable. Of the 2,281 left, all 382 dated 2026 and 1,500
  older ones were taken with a fixed seed (`exam_build.py`). 238 of the 2,281 share some file with DataDog and were
  kept. The first exam had become tuning data for 4.7.0, which is why nothing related to it may count.
- The year is the newest date stored inside the archive, which an author or a repackaging can change.
- Ordinary packages: the latest versions of random projects of the top 8,000 that were in no earlier set. That they
  are harmless is an assumption.
- The harness unpacks archives itself. Refusals to open an archive at all do not show in these numbers; see below.

### False alarms in the exam

Sdists already flagged by 4.6.1: Arpeggio, django_split_settings, dspy, gcsfs, gpytorch, hermes_agent, iso4217,
mcp_for_blender, pmdarima, reportlab, shyaml, zstd. New in 4.7.0: code_review_graph, correctionlib, xmlsec,
zi_api_auth_client. Wheels: tensorflow_serving_api in both; adbutils and Flask-WTF new in 4.7.0.

**Flask-WTF is the one that matters most**, because so many projects use it. The new rule for stolen wallet keys
takes the `private_key` of its reCAPTCHA check, which is sent to a fixed Google address, for a wallet key. The same
rule flags zi_api_auth_client, which signs a login token with a `private_key`. This was found by the exam and
therefore not changed in 4.7.0. With 4.7.0 a gate needs an entry in the accept list for Flask-WTF; 4.7.1 does not.

*Corrected the same day:* this section first named Flask's `secret_key` as the cause. That was a guess and wrong.
The numbers are unchanged and belong to 4.7.0 only.

### The estimate from known packages was too good

On 3,921 ordinary packages seen during development 4.7.0 flags 0.9% of the source packages and 0.4% of the wheels.
On unseen ones it is about three and two times that. Only the exam numbers should be quoted.

### Time

Measured on a laptop, both versions in turn: a folder scan of `rich` takes 27% less time than with 4.6.1,
`setuptools` 36% less; a gate with 12 wheels 24 to 30% less, and 3 to 4 seconds in all when nothing changed and
`--cache` is on. The goal of 4.5 seconds for 12 wheels without a cache was not reached (16.8 seconds, on a computer
that was also doing other work). **Very large packages take longer**, because of the new analysis: scikit-learn 13%,
ccxt 8%, onnxsim 40%. In the exam, three sdists and one wheel ran into the 60 second limit with 4.7.0 only. Repeated
on an idle computer, three of the four finished; pyscf did not.

## Sets used for development (not evidence for new data)

| Set | 4.6 flagged | 4.7.0 flagged |
|---|---|---|
| DataDog malware (2,532) | 2,303 (4.6.1 build `6423679`) | 2,318, none lost |
| of those, dated 2026 (240) | 203 | 203 |
| First exam (3,000) | 2,756 (4.6.0) | 2,857, none lost |
| of those, dated 2026 (206) | 124 | 165 |
| Ordinary sdists, five sets (2,754) | | 24 (0.9%) |
| Ordinary wheels, four sets (1,167) | | 5 (0.4%) |

The malware rows were scanned with `da5ff31`. The frozen commit differs only in how archives are opened. The ordinary
sets were scanned with `5179000`; after three rules were narrowed, only the packages flagged there were scanned
again with `da5ff31`. The 37 DataDog samples dated 2026 that are still missed are almost all inert: copies of the
packaging tutorial and test packages that do nothing.

### Archives that cannot be opened

Scanning 2,754 ordinary source archives directly showed that 37 of them (1.3%), Django and beautifulsoup4 among them,
were refused because of links or too many files. That was so in 4.6.1 as well, and the harness did not show it. Links
to a file of the same archive are now copied and scanned, and the limit is 20,000 files. Of 30 of these archives
scanned again, 24 open; the other 6 stay INCOMPLETE and say why. Django opens, and is INCOMPLETE because a test
file it ships is broken on purpose.

## Files

The scripts, the list of samples and the verdict for each one are in the private repository, and so are the files
named above. The samples are nowhere in it: they belong to the public malware collections.
