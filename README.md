# Detecting malicious PyPI packages from upload metadata

[![Open the study in Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/KhaledSaeed18/pypi-malicious-package-detection/blob/main/notebooks/02_detection_study.ipynb)
[![Code: MIT](https://img.shields.io/badge/code-MIT-blue.svg)](LICENSE)
[![Data: CC BY 4.0](https://img.shields.io/badge/data-CC%20BY%204.0-lightgrey.svg)](data/LICENSE.md)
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
- [How to cite](#how-to-cite)
- [Questions and contributions](#questions-and-contributions)

## Key results

A detector that sees only upload metadata was trained on 2023 and 2024 and tested once on the 21 months that followed (January 2025 to September 2026). With this careful design, gradient-boosted trees reach a ROC-AUC of **0.904** (95% interval 0.892 to 0.915). Each shortcut was then applied on its own:

| Evaluation shortcut | Score with the shortcut | Careful design | Difference (95% interval) | Finding |
|---|---|---|---|---|
| Random split in place of a split by time | 0.985 | 0.904 | +0.082 (0.070 to 0.094) | The score is inflated |
| Popular packages as the safe class | 0.944 | 0.904 | +0.040 (0.024 to 0.055) | The score is inflated |
| Tuning with shuffled folds | 0.895 | 0.904 | -0.009 (-0.013 to -0.005) | No meaningful change in the test score, but the validation score promised 0.993 |

![Difference in ROC-AUC between each shortcut and the careful design](figures/research_questions.png)

The first two results hold with and without the mass upload of February 2023, which is more than half of all malicious packages in the data.

What the careful result means in use:

| Operating point | Malware caught | False alarms per week | Alerts that are real |
|---|---|---|---|
| 1% of ordinary packages flagged | 33% | 37 | about 1 in 5 |
| 0.1% of ordinary packages flagged | 16% | 4 | about 1 in 2 |
| 20 alerts a week in total | 23% | 14 | about 1 in 3 |

The three classifiers on the test period:

| Model | ROC-AUC | Malware caught at 1% false alarms |
|---|---|---|
| Gradient-boosted trees | 0.904 | 33% |
| Logistic regression | 0.884 | 20% |
| Decision tree | 0.803 | 13% |
| Best single rule (baseline) | 0.588 | 0% |

![ROC curves of the three models on the test period](figures/roc_curves.png)

*How to read the dotted line.* The one rule gives only two scores: it flags every first release that is uploaded as a source archive only. That flags 6.4% of the ordinary test packages and catches about a quarter of the malicious ones. A logarithmic axis cannot show zero, so the line from zero to that single point is drawn flat. With a strict threshold the rule flags nothing below 6.4%, which is why the table shows 0% caught at 1% and 0.1% false alarms.

In short: upload metadata gives a useful order for human review and is far from a gate. When a paper reports a near-perfect detector, the split and the choice of safe packages deserve a close look. They moved the score more than the choice of algorithm did here.

All numbers come from the dataset snapshot of 13 December 2026 (tag `v1.0`) and are produced by `notebooks/02_detection_study.ipynb`.

Uploads of December 2026 were not in that snapshot. They are checked separately, by a rule registered before the data was added: [registration/december-2026-check.md](registration/december-2026-check.md).

A second registered check asked whether two small open language models, OLMo 3 7B Instruct and OLMo 2 7B Instruct, recognise reported malicious packages from their names alone ([registration/llm-probe.md](registration/llm-probe.md)). They did not. Across 3,056 calls, neither model gave a single correct report ID. OLMo 2 answered almost every name, including 400 made-up names, with placeholder IDs such as `MAL-2021-123`. OLMo 3 declined every time. None of the report IDs appears in the public training data of either model, so this null cannot separate forgetting from never having seen the reports. A repeat of 200 calls gave identical answers. The raw answers and counts are in `data/llm_probe/`.

## What is in the repository

| Path | Content |
|---|---|
| `notebooks/02_detection_study.ipynb` | The study, from the problem to the conclusions, with all outputs |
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
- **The test period was scored once.** The evaluation code was finished on a mock test inside the training years and then run on the real test period.

## The dataset

Each row is one package release. The features are what PyPI records when a release is uploaded: name, version, summary, licence, links, dependencies, upload tool and similar fields. The label says whether the release was reported as malicious in the [OpenSSF malicious-packages](https://github.com/ossf/malicious-packages) repository. The dataset holds metadata only: no package code, no archives and no malware samples.

### Quick start

```python
import pandas as pd

url = "https://raw.githubusercontent.com/KhaledSaeed18/pypi-malicious-package-detection/main/data/pypi_malware_dataset.parquet"
df = pd.read_parquet(url)

# First release of each project, uploaded inside the study period
first = df[(df["n_prior_releases"] == 0) & df["in_window"]]
malicious = first[first["is_malicious"]]
ordinary = first[first["in_random_sample"]]
print(len(malicious), len(ordinary))  # 11389 23932
```

Reading the file needs `pandas` and `pyarrow`.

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
2. **Split by upload time, not at random.** A random split raised the score by 0.08 in our study. Train on older uploads and test on newer ones, using `release_time`.
3. **Use the random sample as the safe class.** Popular packages are much easier to tell apart from malware than ordinary new packages are.
4. **Weight the ordinary class.** The random sample is 4% of projects, so each ordinary release stands for 25 when rates such as precision are computed.
5. **Mind February 2023.** One mass upload in that month holds 55% of all malicious first releases.
6. **Leave recent uploads time to be reported.** Most reports arrive within two weeks of the upload, but some take months. Labels for the last weeks before the snapshot are incomplete.
7. **Report results with and without security tests.** Packages uploaded for penetration tests and dependency confusion research are counted as malicious by the label source. The column `pentest_wording` marks them.

### What the label means

`is_malicious` means "reported to the OpenSSF malicious-packages repository by the snapshot date". It does not mean the package was proven malicious, and an ordinary package is not proven safe. See the limits listed in [DATASET.md](DATASET.md).

### Privacy

Author names, maintainer names and email addresses are not in the dataset. Only the domain of the author email is kept, for example `gmail.com`. Email addresses inside free text are masked, licence texts are cut before the copyright line, and project links are reduced to their label and host.

The dataset is not anonymous. Package names are kept, a rare email domain can point to its owner, and a few free-text fields may still contain a name. If you find personal data that should not be there, please report it privately as described in [SECURITY.md](SECURITY.md), and it will be removed.

### Rebuilding the dataset

[![Open the build notebook in Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/KhaledSaeed18/pypi-malicious-package-detection/blob/main/notebooks/01_build_dataset.ipynb)

Open `notebooks/01_build_dataset.ipynb` in Google Colab, set `PROJECT_ID` to your own Google Cloud project and run all cells. One build reads about 192 GB from BigQuery, which is inside the free allowance of 1 TB per month. The notebook prints the size before it runs the query and stops if the size is above a limit you set.

A rebuild at a later date gives more reports and therefore slightly different labels.

## Limitations

The study notebook discusses these in its sections 6 and 7.

- **Labels are reports.** A package is malicious when someone reported it. A few reporters write most reports, and they differ between the training years and the test period. Unreported malware counts as ordinary.
- **Metadata only.** The detector never sees the code. It misses two of three malicious packages at 1% false alarms.
- **Easy to evade.** When the metadata fields of a caught package are filled in like those of a typical ordinary package, the detector no longer catches it.
- **Time.** The two newest months score lower (0.830) while their labels are still incomplete, and the false alarm rate at a fixed threshold moves over time.
- **Pilot runs.** Five early runs with rough features used the test years before the design was fixed. The study states which results and which design choices they informed.
- **One cut date.** The study trains on one period and tests on one later period, so the size of each shortcut is measured once.
- **Scope.** One registry, one source of labels, first releases only. Attacks that arrive as an update of an existing project are not covered.

## Responsible use

- The project is meant for defensive research and teaching.
- A score from this detector is a reason for a person to look, and nothing more. Most alerts point at ordinary packages, so it must not be used to block or accuse anyone automatically.
- Package names in the malicious group come from public reports. Do not install any package named in this dataset.
- To report a suspicious package, use the report function on its PyPI project page. PyPI administrators review the reports.

## Sources and licences

| Part | Source | Licence |
|---|---|---|
| Upload metadata | BigQuery table `bigquery-public-data.pypi.distribution_metadata`, published by PyPI | CC BY 4.0 |
| Labels | [OpenSSF malicious-packages](https://github.com/ossf/malicious-packages), folder `osv/malicious/pypi` | Apache-2.0 |
| Popular project list | [hugovk/top-pypi-packages](https://hugovk.github.io/top-pypi-packages/) | See the source |

The code in this repository is under the MIT licence (`LICENSE`). The dataset files in `data/` are under CC BY 4.0 (`data/LICENSE.md`). The references of the study are listed at the end of the study notebook.

## How to cite

If you use the dataset or the code, please credit this repository and the two data sources above.

```bibtex
@misc{pypi_malicious_package_detection,
  title        = {Detecting malicious PyPI packages from upload metadata: dataset and evaluation study},
  author       = {KhaledSaeed18},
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
