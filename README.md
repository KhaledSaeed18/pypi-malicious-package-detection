# Detecting malicious PyPI packages from upload metadata

A data mining project on one question: can a new Python package be recognised as malicious at the moment it is uploaded to PyPI, using only the metadata of the upload?

The repository holds the whole project: the dataset, the notebook that builds it, and the notebooks and code of the detection study.

## The study

Attackers publish fake packages on PyPI, the site that `pip install` downloads from. Published detectors often report near-perfect scores. Part of that comes from how they are tested, not from the detector. This project trains standard classifiers on upload metadata and measures how much three common testing shortcuts raise the score:

| Choice | Shortcut | Careful version |
|---|---|---|
| Train and test split | Random | By upload time: train on older uploads, test on newer ones |
| Safe class | Popular packages | A random sample of ordinary packages from the same period |
| Validation used for tuning | Shuffled folds | Time-ordered validation |

The classifiers are a decision tree, logistic regression and gradient-boosted trees. The unit of analysis is the first release of each project.

## Project status

| Part | Where | State |
|---|---|---|
| Dataset | `data/` | Available |
| Dataset build | `notebooks/01_build_dataset.ipynb` | Available |
| Detection study: introduction, dataset, preprocessing and models | `notebooks/02_detection_study.ipynb` | Available |
| Detection study: evaluation and comparison | `notebooks/02_detection_study.ipynb` | Available |
| Detection study: ethical considerations and conclusions | `notebooks/02_detection_study.ipynb` | Available |

The dataset holds metadata only. It contains no package code, no archives and no malware samples.

## The dataset

Each row is one package release. The features are what PyPI records when a release is uploaded: name, version, summary, license, links, dependencies, upload tool and similar fields. The label says whether the release was reported as malicious in the [OpenSSF malicious-packages](https://github.com/ossf/malicious-packages) repository.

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

### Files

| File | Content |
|---|---|
| `data/pypi_malware_dataset.parquet` | The dataset: 332,642 releases, 55 columns, 17 MB |
| `data/labels.parquet` | The 12,155 OpenSSF reports for PyPI that the labels come from |
| `data/build_info.json` | Build date, source versions, query size and row counts |
| `notebooks/01_build_dataset.ipynb` | The notebook that builds the dataset from the public sources |
| `notebooks/02_detection_study.ipynb` | The study notebook. It loads the dataset from this repository and runs without any account |
| `DATASET.md` | Every column explained, plus known limits of the data |

Snapshot: built on 13 December 2026 from OpenSSF commit `0cdbe5cf`.

### The four groups of rows

The flag columns tell the groups apart. A row belongs to one group, except for 120 releases that are in both the random sample and the popular set.

| Group | Flag | Releases | Projects |
|---|---|---|---|
| Malicious releases | `is_malicious` | 18,154 | 12,077 |
| Random ordinary releases | `in_random_sample` | 292,820 | 27,733 |
| Popular projects, latest release only | `in_popular_set` | 4,994 | 4,994 |
| Other releases of reported projects | `flagged_other_release` | 16,794 | 462 |

- **Malicious.** The report lists this version, or the report flags every version of the project.
- **Random ordinary.** A random 4% of all PyPI projects that were never reported, with every release they uploaded from 1 January 2023 to 30 November 2026. The sample is chosen by a hash of the project name, so it is repeatable and does not depend on any feature.
- **Popular.** The latest release of the most downloaded projects. Many earlier studies used popular packages as the safe class. This group is here so that choice can be reproduced and compared.
- **Other releases of reported projects.** Releases of a reported project that the report does not cover, for example the clean versions of a project that was taken over later. They are neither malicious nor safe and should be left out of both classes.

### Label coverage

12,077 of the 12,155 packages reported for PyPI were found in the metadata table (99.4%). PyPI removes malicious packages, but the BigQuery table keeps the upload record, so the metadata of removed packages is still available.

### Recommended use

These points come from measurements on this dataset. Details are in [DATASET.md](DATASET.md).

1. **Compare first releases with first releases.** About two thirds of malicious releases are the first release of their project, against 8% of ordinary releases. If all releases are mixed, a model can score well just by counting earlier releases. Filter on `n_prior_releases == 0`.
2. **Split by upload time, not at random.** Attacks come in waves of near-identical uploads. A random split puts copies of one wave on both sides. Train on older uploads and test on newer ones, using `release_time`.
3. **Use the random sample as the safe class.** Popular packages are much easier to tell apart from malware than ordinary new packages are.
4. **Weight the ordinary class.** The random sample is 4% of projects, so each ordinary release stands for 25 when rates such as precision are computed.
5. **Mind February 2023.** One mass upload in that month holds 55% of all malicious first releases.
6. **Leave recent uploads time to be reported.** Most reports arrive within two weeks of the upload, but some take months. Labels for the last weeks before the snapshot are incomplete.
7. **Report results with and without security tests.** Packages uploaded for penetration tests and dependency confusion research are counted as malicious by the label source. The column `pentest_wording` marks them.

### What the label means

`is_malicious` means "reported to the OpenSSF malicious-packages repository by the snapshot date". It does not mean the package was proven malicious, and an ordinary package is not proven safe. See the limits listed in [DATASET.md](DATASET.md).

### Privacy

Author names, maintainer names and email addresses are not in the dataset. Only the domain of the author email is kept, for example `gmail.com`. Email addresses inside free text are masked, license texts are cut before the copyright line, and project links are reduced to their label and host.

### Rebuilding the dataset

[![Open In Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/KhaledSaeed18/pypi-malicious-package-detection/blob/main/notebooks/01_build_dataset.ipynb)

Open `notebooks/01_build_dataset.ipynb` in Google Colab, set `PROJECT_ID` to your own Google Cloud project and run all cells. One build reads about 192 GB from BigQuery, which is inside the free allowance of 1 TB per month. The notebook prints the size before it runs the query and stops if the size is above a limit you set.

A rebuild at a later date gives more reports and therefore slightly different labels.

## Sources and licences

| Part | Source | Licence |
|---|---|---|
| Upload metadata | BigQuery table `bigquery-public-data.pypi.distribution_metadata`, published by PyPI | CC BY 4.0 |
| Labels | [OpenSSF malicious-packages](https://github.com/ossf/malicious-packages), folder `osv/malicious/pypi` | Apache-2.0 |
| Popular project list | [hugovk/top-pypi-packages](https://hugovk.github.io/top-pypi-packages/) | See the source |

The code in this repository is under the MIT licence (`LICENSE`). The dataset files in `data/` are under CC BY 4.0 (`data/LICENSE.md`). If you use the dataset or the code, please credit this repository and the two sources above.

## Responsible use

The project is meant for defensive research and teaching. Package names in the malicious group are public reports, and most of those packages were removed from PyPI long ago. Do not install any package named in this dataset.
