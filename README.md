# Detecting malicious PyPI packages from upload metadata

[![Open the study in Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/KhaledSaeed18/pypi-malicious-package-detection/blob/main/notebooks/02_detection_study.ipynb)
[![Code: MIT](https://img.shields.io/badge/code-MIT-blue.svg)](LICENSE)
[![Data: CC BY 4.0 and Apache-2.0](https://img.shields.io/badge/data-CC%20BY%204.0%20%7C%20Apache--2.0-lightgrey.svg)](data/LICENSE.md)
![Python 3.13](https://img.shields.io/badge/python-3.13-blue.svg)

**How much of a malware detector's score comes from the detector, and how much from the way it was tested?**

This repository holds a labelled dataset of 332,642 PyPI releases (2023 to 2026) and a reproducible study on it. The study trains standard classifiers on the metadata of an upload and measures how far three common evaluation shortcuts raise the reported score.

## Contents

- [Key results](#key-results)
- [What is in the repository](#what-is-in-the-repository)
- [Run the study](#run-the-study)
- [The study in short](#the-study-in-short)
- [The dataset](#the-dataset)
- [Limitations](#limitations)
- [Responsible use](#responsible-use)
- [Sources and licences](#sources-and-licences)
- [Changes after v1.0](#changes-after-v10)
- [How to cite](#how-to-cite)
- [Questions and contributions](#questions-and-contributions)

## Key results

A detector that sees only upload metadata was trained on 2023 and 2024 and tested once on the 21 months that followed (January 2025 to September 2026). With this careful design, gradient-boosted trees reach a ROC-AUC of **0.904** (95% interval 0.892 to 0.915). Each shortcut was then applied on its own:

| Evaluation shortcut | Score with the shortcut | Careful design | Difference (95% interval) | Finding |
|---|---|---|---|---|
| Random split in place of a split by time | 0.985 | 0.904 | +0.082 (0.070 to 0.094) | The score is inflated |
| Popular packages as the safe class | 0.944 | 0.904 | +0.040 (0.024 to 0.055) | The score is inflated, but by less than the 0.05 we expected |
| Tuning with shuffled folds | 0.895 | 0.904 | -0.009 (-0.013 to -0.005) | No meaningful change in the test score, but the validation score promised 0.993 |

![Difference in ROC-AUC between each shortcut and the careful design](figures/research_questions.png)

The first two results hold with and without the mass upload of February 2023, which is more than half of all malicious packages in the data.

The random split is also tested on different months: its test rows include the training years, which are easier. Scored only on its test rows of 2025 and 2026, against the careful model on exactly the same rows, the random split still scores higher by 0.055 (0.043 to 0.067), and by 0.052 to 0.063 over ten different splits. So about two thirds of the 0.082 remain on the same months. This check is exploratory and is in section 5.2 of [the follow-up notebook](notebooks/03_follow_up.ipynb).

For the third shortcut, the expectation fixed in advance was about the gap between the validation score and the test score. That gap is reported as a description, without an interval, so this part was judged descriptively.

What the careful result means in use:

| Operating point | Malware caught | False alarms per week | Alerts that are real |
|---|---|---|---|
| 1% of ordinary packages flagged | 33% | 37 | about 1 in 5 |
| 0.1% of ordinary packages flagged | 16% | 4 | about 1 in 2 |
| 20 alerts a week in total | 23% | 14 | about 1 in 3 |

These thresholds were set on the test period itself, so the figures are best case. A threshold fixed in advance does worse (see [Limitations](#limitations)).

The three classifiers on the test period:

| Model | ROC-AUC | Malware caught at 1% false alarms |
|---|---|---|
| Gradient-boosted trees | 0.904 | 33% |
| Logistic regression | 0.884 | 20% |
| Decision tree | 0.803 | 13% |
| Best single rule (baseline) | 0.588 | 0% |

![ROC curves of the three models on the test period](figures/roc_curves.png)

*How to read the dotted line.* The one rule gives only two scores: it flags every first release that is uploaded as a source archive only. That flags 6.4% of the ordinary test packages and catches about a quarter of the malicious ones. A logarithmic axis cannot show zero, so the line from zero to that single point is drawn flat. With a strict threshold the rule flags nothing below 6.4%, which is why the table shows 0% caught at 1% and 0.1% false alarms.

In short: upload metadata gives a useful order for human review and is far from a gate. When a paper reports a near-perfect detector, the split and the choice of safe packages deserve a close look. Here they moved the score more than the choice between the two best models did (0.02). The simple decision tree is 0.10 below the boosted trees, so the algorithm still matters.

All numbers come from the dataset snapshot of 13 December 2026 (tag `v1.0`) and are produced by `notebooks/02_detection_study.ipynb`. The notebook text was edited after that tag, without any change to a result. See [Changes after v1.0](#changes-after-v10).

Uploads of December 2026 were not in that snapshot. They are checked separately, by a rule registered before the data was added: [registration/december-2026-check.md](registration/december-2026-check.md).

A second registered check asked whether two small open language models, OLMo 3 7B Instruct and OLMo 2 7B Instruct, recognise reported malicious packages from their names alone ([registration/llm-probe.md](registration/llm-probe.md)). The result, read as the protocol fixed in advance: we found no evidence that either model recognises reported malicious packages by their names. This does not show that they do not.

- Across 3,056 calls, neither model gave a single correct report ID.
- OLMo 2 answered almost every name with a placeholder ID such as `MAL-2021-123`. It did so also for the 400 decoys, which are real ordinary PyPI packages that were never reported. None of its IDs is a real report ID.
- OLMo 3 never gave a report ID, even when asked for a best guess, so the test could not find a hit for it.
- The positive control, names from the widely reported mass upload of 2023, also gave no hit. So the probe never showed that it can detect memory at all.
- None of the report IDs appears in the public training data index of either model. The probe therefore cannot tell forgetting apart from the IDs never having been in the training data.
- The probe asks for exact report IDs only. A model could still have learned that a name is bad from text that never gives the ID.
- A repeat of 200 calls gave identical answers.

The raw answers and counts are in `data/llm_probe/`, and the full analysis is in section 5.4 of [the follow-up notebook](notebooks/03_follow_up.ipynb). One step of the protocol was not done as written. The 50-call format pilot passed unchanged, and the protocol asked for that to be noted in its log and committed before the full run. That commit was not made. The pilot and the full run used the same prompt template and the same model versions (the answer files record the same hashes), and `registration/llm_probe.py` has a single commit, made before the pilot.

**The probe answers are not anonymous.** The answer files hold no package names, but `row_key_sha256`, `prompt_sha256` and `cache_key` are plain, unsalted hashes of public inputs. Anyone with the dataset can hash the names and versions and link each answer, decoys included, back to its package. OLMo 2 answered "reported as malicious" for 119 of the 400 decoys. Such an answer about an ordinary package is a wrong guess by a small model. It says nothing about that package or its author and must not be read as an accusation.

## What is in the repository

| Path | Content |
|---|---|
| `notebooks/02_detection_study.ipynb` | The study, from the problem to the conclusions, with all outputs |
| `notebooks/03_follow_up.ipynb` | Follow-up with all outputs: it reproduces the study's models, adds exploratory checks of the design and the language model check, and will hold the December 2026 check |
| `notebooks/01_build_dataset.ipynb` | Builds the dataset from the public sources |
| `data/pypi_malware_dataset.parquet` | The dataset: 332,642 releases, 55 columns, 17 MB |
| `data/labels.parquet` | The 12,155 OpenSSF reports for PyPI that the labels come from |
| `data/build_info.json` | Build date, source versions, query size and row counts |
| `DATASET.md` | Every column explained, plus the known limits of the data |
| `DATASHEET.md` | Datasheet for the dataset: motivation, collection, labels, privacy, intended uses and maintenance |
| `figures/` | The two result figures shown above |
| `registration/` | Checks registered in advance, before their data exists |
| `data/llm_probe/` | Answers, repeat answers, training data counts, report dates and model versions of the language model check |
| `requirements.txt` | Package versions the study was last run with |
| `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md` | How to take part and how to report a problem |

The study notebook has seven parts and the references: introduction, dataset, preprocessing, algorithms, evaluation and comparison, ethical considerations, and conclusions.

## Run the study

**In the browser.** Open the notebook with the Colab badge at the top and choose "Run all". It downloads the dataset from this repository and needs no account or key beyond a Google login for Colab.

**On your own machine.**

```bash
git clone https://github.com/KhaledSaeed18/pypi-malicious-package-detection.git
cd pypi-malicious-package-detection
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
jupyter notebook notebooks/02_detection_study.ipynb
```

Notes:

- A full run takes about 15 minutes on a recent laptop and about one hour on the free Colab machine. The slowest part is the repeated tuning in section 5.5, which alone takes about 40 minutes on Colab.
- The notebook reads the dataset from the raw GitHub link, pinned to tag `v1.0`, so later versions of the data do not change its results. To work offline, point `DATA_URL` in section 2.3 to `data/pypi_malware_dataset.parquet` as it is at tag `v1.0`.
- The first cell of section 2.3 stops if the file is not the snapshot the notebook was written for.
- The numbers in this README and in the notebook's outputs come from Python 3.13 and the versions in `requirements.txt`. The notebook also runs on the older versions that Colab provides. There the gradient-boosted trees come out slightly different (test ROC-AUC 0.901 in place of 0.904), the other two models agree to the third decimal, and all three findings stay the same.
- The registered December check (`registration/december_check.py`) is different. It first reproduces the main test result exactly (ROC-AUC 0.9038) and stops if it does not, so it must run with the versions in `requirements.txt`. With Colab's default versions it stops at that step.
- Use the copy of the notebook on `main` or at tag `v1.0.1`. The copy at tag `v1.0` loads the dataset from `main`, not from `v1.0`, and will stop at its first check once `v2.0` replaces the file. See [Changes after v1.0](#changes-after-v10).

**The follow-up notebook.** `notebooks/03_follow_up.ipynb` ([open in Colab](https://colab.research.google.com/github/KhaledSaeed18/pypi-malicious-package-detection/blob/main/notebooks/03_follow_up.ipynb)) is run the same way, with `jupyter notebook notebooks/03_follow_up.ipynb`. A full run takes about 10 minutes on a recent laptop, because it fits the models with the study's settings and does not tune them again. It first reproduces the study's test result. With the versions in `requirements.txt` the match must be exact (0.9038). With other versions, such as Colab's, it prints a warning and continues if the result is within 0.01. Its section 5.3, the December 2026 check, is still empty: it is filled after the data is rebuilt, on or after 8 January 2027.

## The study in short

**The question.** Attackers publish fake packages on PyPI, the site that `pip install` downloads from. Published detectors often report near-perfect scores. Part of that can come from the test and not from the detector.

**The design.**

| Choice | Shortcut | Careful version |
|---|---|---|
| Train and test split | Random | By upload time: train on older uploads, test on newer ones |
| Safe class | Popular packages | A random sample of ordinary packages from the same period |
| Validation used for tuning | Shuffled folds | Time-ordered validation |

- **Unit.** The first release of each project, because a detector has to judge a new name the first time it appears.
- **Features.** 34 features from the upload metadata: sizes and counts, which fields are filled in, the package type and upload tool, declared dependencies and classifiers, and simple properties of the name and version.
- **Models.** A decision tree, logistic regression and gradient-boosted trees, with two baselines. All preparation steps sit inside scikit-learn pipelines and are fitted on training rows only.
- **Tuning.** Grid search on three time-ordered validation steps inside the training years.
- **Decision rule, fixed before the final run.** A difference counts when the whole 95% interval lies above 0.02 in ROC-AUC.
- **Intervals.** A bootstrap that draws whole attack campaigns together, so that near-identical uploads are not treated as independent.
- **The test period was scored once.** The evaluation code was finished on a mock test inside the training years and then run on the real test period. The outputs of that mock test are not in this repository.

## The dataset

Each row is one package release. The features are what PyPI records when a release is uploaded: name, version, summary, licence, links, dependencies, upload tool and similar fields. The label says whether the release was reported as malicious in the [OpenSSF malicious-packages](https://github.com/ossf/malicious-packages) repository. The dataset holds metadata only: no package code, no archives and no malware samples.

### Quick start

```python
import pandas as pd

# Tag v1.0: the snapshot of 13 December 2026 that the study uses
url = "https://raw.githubusercontent.com/KhaledSaeed18/pypi-malicious-package-detection/v1.0/data/pypi_malware_dataset.parquet"
df = pd.read_parquet(url)

# First release of each project, uploaded inside the study period
first = df[(df["n_prior_releases"] == 0) & df["in_window"]]
malicious = first[first["is_malicious"]]
ordinary = first[first["in_random_sample"]]
print(len(malicious), len(ordinary))  # 11389 23932
```

Reading the file needs `pandas` and `pyarrow`. The printed counts belong to `v1.0`. To load the newest version, replace `v1.0` in the link with `main`; its counts will differ.

Snapshot: built on 13 December 2026 from OpenSSF commit `0cdbe5cf`.

### The four groups of rows

The flag columns tell the groups apart. A row belongs to one group, except for 120 releases that are in both the random sample and the popular set.

| Group | Flag | Releases | Projects |
|---|---|---|---|
| Malicious releases | `is_malicious` | 18,154 | 12,077 |
| Random ordinary releases | `in_random_sample` | 292,820 | 27,733 |
| Popular projects, latest release only | `in_popular_set` | 4,994 | 4,994 |
| Other releases of reported projects | `flagged_other_release` | 16,794 | 462 |

These counts cover the whole file, which also holds a few rows uploaded from 1 to 13 December 2026, outside the study period. [DATASHEET.md](DATASHEET.md) counts only rows uploaded before 1 December 2026, so its numbers are slightly lower (for example 18,109 malicious releases).

- **Malicious.** The report lists this version, or the report flags every version of the project.
- **Random ordinary.** A random 4% of all PyPI projects that were never reported, with every release they uploaded from 1 January 2023 to 30 November 2026. The sample is chosen by a hash of the project name, so it is repeatable and does not depend on any feature.
- **Popular.** The latest release of the most downloaded projects. Many earlier studies used popular packages as the safe class. This group is here so that choice can be reproduced and compared.
- **Other releases of reported projects.** Releases of a reported project that the report does not cover, for example the clean versions of a project that was taken over later. They are neither malicious nor safe and should be left out of both classes.

### Label coverage

12,077 of the 12,155 packages reported for PyPI were found in the metadata table (99.4%). PyPI removes malicious packages, but the BigQuery table keeps the upload record, so the metadata of removed packages is still available.

### Recommended use

These points come from measurements on this dataset. Details are in [DATASET.md](DATASET.md). Before using the data, read [DATASHEET.md](DATASHEET.md) for how it was collected, what the labels mean and the uses it should not serve.

1. **Compare first releases with first releases.** About two thirds of malicious releases are the first release of their project, against 8% of ordinary releases. If all releases are mixed, a model can score well just by counting earlier releases. Filter on `n_prior_releases == 0`.
2. **Split by upload time, not at random.** A random split raised the score by 0.08 in our study, and by 0.055 when both designs were scored on the same months. Train on older uploads and test on newer ones, using `release_time`.
3. **Use the random sample as the safe class.** Popular packages are much easier to tell apart from malware than ordinary new packages are.
4. **Weight the ordinary class.** The random sample is 4% of projects, so each ordinary release stands for 25 when rates such as precision are computed.
5. **Mind February 2023.** One mass upload in that month holds 55% of all malicious first releases.
6. **Leave recent uploads time to be reported.** Most reports arrive within two weeks of the upload, but some take months. Labels for the last weeks before the snapshot are incomplete.
7. **Report results with and without security tests.** Packages uploaded for penetration tests and dependency confusion research are counted as malicious by the label source. The column `pentest_wording` marks them.

### What the label means

`is_malicious` means "reported to the OpenSSF malicious-packages repository by the snapshot date". It does not mean the package was proven malicious, and an ordinary package is not proven safe. See the limits listed in [DATASET.md](DATASET.md).

### Privacy

Author names, maintainer names and email addresses are not in the dataset. Only the domain of the author email is kept, for example `gmail.com`. Email addresses inside free text are masked, licence texts are cut before the copyright line, and project links are reduced to their label and host.

The dataset is not anonymous. Package names are kept, a rare email domain can point to its owner, and a few free-text fields may still contain a name. The hashes in the language model answers in `data/llm_probe/` can also be linked back to package names (see [Key results](#key-results)). If you find personal data that should not be there, please report it privately as described in [SECURITY.md](SECURITY.md), and it will be removed.

### Rebuilding the dataset

[![Open the build notebook in Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/KhaledSaeed18/pypi-malicious-package-detection/blob/main/notebooks/01_build_dataset.ipynb)

Open `notebooks/01_build_dataset.ipynb` in Google Colab, set `PROJECT_ID` to your own Google Cloud project and run all cells. One build reads about 192 GB from BigQuery, which is inside the free allowance of 1 TB per month. The notebook prints the size before it runs the query and stops if the size is above a limit you set.

A rebuild at a later date gives more reports and therefore slightly different labels.

The build of `v1.0` read the OpenSSF reports at commit `0cdbe5cf74763f3ccf2cfaa391be3fedc2cd083a`, which is saved as `label_source_version` in `data/build_info.json`. The `v1.0` build notebook clones the newest reports, but it skips the clone when a folder named `malicious-packages` already exists, and it records the commit of that folder. To build with the same reports as `v1.0`, run this in the notebook's working folder before the label cell:

```bash
git clone --quiet --filter=blob:none --sparse https://github.com/ossf/malicious-packages.git
git -C malicious-packages sparse-checkout set osv/malicious/pypi
git -C malicious-packages checkout --quiet 0cdbe5cf74763f3ccf2cfaa391be3fedc2cd083a
```

The clone has no `--depth 1`, because the old commit needs the history. It downloads about 400 MB and can take much longer than the normal clone. Check that the printed label source version starts with `0cdbe5cf`. The build notebook of `v2.0` has a setting for this (`OSSF_REF`).

Two inputs of `v1.0` cannot be fetched again exactly. The popular list is downloaded live and changes every month, and `v1.0` saved only its link, not its date or its rows. The `v2.0` build saves both. The BigQuery table also grows with every upload, although the rows inside the study period should stay the same.

## Limitations

The study notebook discusses these in its sections 6 and 7. Section 5.2 of [the follow-up notebook](notebooks/03_follow_up.ipynb) tests some of them. Those checks were planned after the main result was known and reuse the test period, so they are exploratory.

- **Labels are reports.** A package is malicious when someone reported it. A few reporters write most reports, and they differ between the training years and the test period. Unreported malware counts as ordinary.
- **Metadata only.** The detector never sees the code. It misses two of three malicious packages at 1% false alarms.
- **Easy to evade.** When the metadata fields of a caught package are filled in like those of a typical ordinary package, the detector no longer catches it.
- **Time.** The two newest months (October and November 2026) score lower (0.830), and the false alarm rate at a fixed threshold moves over time. Their labels were still arriving, but a check made before the December registration found that about half of the gap comes from one campaign of 99 packages that the model ranks low. Those packages are already labelled, so that half is not caused by young labels ([registration/december-2026-check.md](registration/december-2026-check.md), section 3). Without that campaign the late period scores 0.868 (0.828 to 0.903), which closes about half of the gap to 0.904; the rest cannot be split into label delay and a real change ([follow-up](notebooks/03_follow_up.ipynb), check (f)). The other monthly analyses behind the registration are not yet in this repository.
- **Upload tool drift.** Among ordinary first releases, the share uploaded with `uv` grew from 0% in 2023 and 1.1% in 2024 to 12.7% in 2025 and 15.9% in 2026. Malicious first releases are still mostly uploaded with `twine`. The upload tool is among the more important features on the test period, so part of the test score may come from this change in ordinary uploads, which an attacker could copy. Fitted again without the upload tool, the boosted trees score 0.898 (0.886 to 0.910), a drop of 0.006 (0.002 to 0.009). That is well inside the 0.02 band of the decision rule (follow-up, check (c)).
- **How the popular class is chosen.** The popular rows are the latest release, as of the build date, of the projects most downloaded in December 2026. The comparison splits them by the date of that latest release. So the popular rows in the training years are popular projects that had no release since 2024, and the 2,479 popular projects with a release after September 2026 drop out of the comparison. This selection may change the size of the second shortcut, and it can only be tested in part (follow-up, check (e)). On the test side, adding the 1,310 popular projects whose latest release came in October or November 2026 changes little: the popular-class model scores 0.944 against the original popular set, 0.939 against these projects and 0.942 against both, and its gain over the careful model is about 0.08 on all three. Releases of December 2026 stay closed until the December check. The training side cannot be tested with this data, because only the latest release of each popular project is stored. That needs a rebuild with every release of a fixed earlier list.
- **Labels known later.** Labels come from the snapshot of December 2026. 91 of the 8,769 malicious training rows have a report dated 2025 or later, so a detector built at the end of 2024 would not have had those labels. Fitted again without these 91 rows, the boosted trees score 0.899 (0.887 to 0.910), a drop of 0.005 (0.002 to 0.008) (follow-up, check (d)). The check uses the date written in each report. Dating labels by the first commit of each report file would mark more of them as late, so the effect may be understated.
- **Operating points are best case.** The thresholds in [Key results](#key-results) were set on the test period itself. A 1% threshold fixed in advance on July to December 2024 and carried over to the careful model flags 0.49% of the ordinary test packages, about 18 false alarms a week, and catches 25% (21 to 29) of the test malware, against 33% with the threshold set on the test period. Month by month it still flags from 0.00% to 1.88%. The 0.1% point cannot be fixed this way, because it rests on about 2 ordinary packages in that half year (follow-up, check (b)).
- **Pilot runs.** Five early runs with rough features used the test years before the design was fixed. The study states which results and which design choices they informed. The outputs of these runs are not in this repository.
- **One cut date.** The study trains on one period and tests on one later period, so the size of each shortcut is measured once. Repeated one year earlier (fitted on 2023, scored on the same rows of 2024), the random split still beats the split by time, by 0.035 (0.020 to 0.061), but the settings were chosen with 2024 data ([follow-up](notebooks/03_follow_up.ipynb), check (g)).
- **Reliance on one feature.** Fitted again without the dependency names, the most important feature, the boosted trees score 0.879 (0.866 to 0.892), a drop of 0.025 (0.020 to 0.030) ([follow-up](notebooks/03_follow_up.ipynb), check (h)).
- **Scope.** One registry, one source of labels, first releases only. Attacks that arrive as an update of an existing project are not covered.

## Responsible use

- The project is meant for defensive research and teaching.
- A score from this detector is a reason for a person to look, and nothing more. Most alerts point at ordinary packages, so it must not be used to block or accuse anyone automatically.
- Package names in the malicious group come from public reports. Do not install any package named in this dataset.
- To report a suspicious package, use the report function on its PyPI project page. PyPI administrators review the reports.

## Sources and licences

| Part | Source | Licence |
|---|---|---|
| Upload metadata | BigQuery table `bigquery-public-data.pypi.distribution_metadata`, published by PyPI | CC BY 4.0, as stated in [PyPI's documentation](https://docs.pypi.org/api/bigquery/) |
| Labels | [OpenSSF malicious-packages](https://github.com/ossf/malicious-packages), folder `osv/malicious/pypi` | Apache-2.0 |
| Popular project list | [hugovk/top-pypi-packages](https://hugovk.github.io/top-pypi-packages/) | No licence stated in the source. Only the project names are used, to select rows |

What is under which licence in this repository:

- **Code** (the notebooks and the scripts in `registration/`): MIT licence (`LICENSE`).
- **`data/labels.parquet` and `data/llm_probe/report_dates.csv`:** taken from the OpenSSF reports, so they stay under Apache-2.0.
- **`data/pypi_malware_dataset.parquet`:** CC BY 4.0, except the report columns taken from the OpenSSF reports (`report_id`, `report_published`, `campaign`, `pentest_wording`, `label_sources`), which stay under Apache-2.0.
- **The other files in `data/`**, including the language model answers: CC BY 4.0.

Details are in [data/LICENSE.md](data/LICENSE.md). The references of the study are listed at the end of the study notebook.

## Changes after v1.0

Tag `v1.0` (commit `d794fed`, 15 December 2026) marks the dataset and the study as first published. On 20 December 2026, commit `7b72d23` changed the text of `notebooks/02_detection_study.ipynb` and re-ran it:

- The dataset link now points to tag `v1.0`. The copy of the notebook at tag `v1.0` loads the dataset from `main`, so it will stop at its first check once `v2.0` replaces the file. Use the notebook on `main` or at tag `v1.0.1`.
- Section 1.4 was reworded. It is headed "Fixed before any final result exists", but it was edited after the results. The decision rule itself (0.02) did not change, but its reason was rewritten. At `v1.0` the text said: "That is about three times the run-to-run noise we measured inside the training years." The new text measures that noise in a different way: the standard deviation of the mean validation ROC-AUC when the validation rows are drawn again with replacement (about 0.006). The list of the five pilot runs and the four design choices they influenced was also added then.
- The line of the one-rule baseline in the ROC figure is explained, the decision tree thresholds are given in real units, and the December check is linked.

An outside reviewer compared every code output of the two versions. No result changed. Only the timing table and one added printout differ.

On 22 and 23 December 2026, after two reviews of the project, the text of `notebooks/02_detection_study.ipynb` was edited again. The notebook was not run again:

- **Caveats.** Q1 compares the two designs on different test rows and rests on one random split, so the statement that much of the gain comes from time is now marked as a reading, not a measured result. The operating points of section 5.4 use thresholds set on the test period and are marked as best case. The verdict on Q2 now reads "the direction is supported, the size is smaller than expected": the rise of 0.040 passes the 0.02 rule but misses the 0.05 we expected.
- **New statements.** 91 of the 8,769 malicious training rows were reported in 2025 or later. The popular filter keeps 2,515 of the 4,994 popular rows and drops the 2,479 with a release after September 2026. Some free-text fields of `v1.0` still hold names. The share of ordinary first releases uploaded with `uv` grew from 0% in 2023 to 15.9% in 2026.
- **Algorithm comparison.** The design choices moved the score more than the 0.02 between the two best models, but less than the 0.10 between the decision tree and the boosted trees. The old text said they moved it more than the choice of algorithm did.
- **References.** References [1], [22] and [24] and the description of the AUT measure were corrected after the sources were read again. The minute per alert is now stated as our own assumption.
- **Data collection.** Section 2.2 now shows the BigQuery query that built `v1.0` (with the column list shortened), the rule that matches reports to releases, and a link to the build notebook.
- **Wording.** Templated phrasing was rewritten in plain sentences, with the same content.

A comparison with the previous commit found all 64 code cells identical, with their outputs and execution counts. Only the text of 26 markdown cells changed.

At the same time, `notebooks/03_follow_up.ipynb` was added. It reproduces the study's models and tests some of its limitations with eight exploratory checks, including the late period without its largest campaign, a second cut date and the model without its most important feature (see [Limitations](#limitations)). The README, `DATASHEET.md` and `data/LICENSE.md` were corrected too, and a dated clarification was added to [registration/december-2026-check.md](registration/december-2026-check.md).

Tag `v1.0.1` marks this corrected state. Use `v1.0` for the data and `v1.0.1` for the notebooks.

## How to cite

Authors: Khaled Said ([@KhaledSaeed18](https://github.com/KhaledSaeed18)) and Jad Said ([@jadsaidd](https://github.com/jadsaidd)).

If you use the dataset or the code, please credit this repository and the two data sources above.

```bibtex
@misc{pypi_malicious_package_detection,
  title        = {Detecting malicious PyPI packages from upload metadata: dataset and evaluation study},
  author       = {Said, Khaled and Said, Jad},
  year         = {2026},
  howpublished = {\url{https://github.com/KhaledSaeed18/pypi-malicious-package-detection}},
  note         = {Dataset snapshot of 13 December 2026}
}
```

## Questions and contributions

Questions, corrections and reports of errors in the data are welcome as [issues](https://github.com/KhaledSaeed18/pypi-malicious-package-detection/issues/new/choose).

- [CONTRIBUTING.md](CONTRIBUTING.md): what fits, how to report it, and the rules for content.
- [SECURITY.md](SECURITY.md): how to report personal data privately, and where to report a suspicious package.
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md): how we expect everyone to behave.
