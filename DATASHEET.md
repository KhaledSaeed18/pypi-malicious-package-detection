# Datasheet: PyPI malicious package metadata dataset

This datasheet follows the questions of Gebru et al., "Datasheets for Datasets" (Communications of the ACM, December 2021; [arXiv 1803.09010](https://arxiv.org/abs/1803.09010)). Its seven parts are Motivation, Composition, Collection process, Preprocessing, cleaning and labelling, Uses, Distribution, and Maintenance. Questions that do not apply are answered with a short reason.

[DATASET.md](DATASET.md) explains every column. This file explains where the data comes from, what it can and cannot support, and how it is looked after.

## Which version this describes

- **Version:** tag `v1.0` of this repository. The file is `data/pypi_malware_dataset.parquet` at that tag.
- **Built:** 13 December 2026 (UTC), with `notebooks/01_build_dataset.ipynb` as it is at that tag.
- **Label source version:** OpenSSF malicious-packages, commit `0cdbe5cf74763f3ccf2cfaa391be3fedc2cd083a` of 13 December 2026.
- **Study period:** uploads from 1 January 2023 up to and including 30 November 2026.
- **Size of the file:** 332,642 rows and 55 columns (from `data/build_info.json`).

**Every number below counts only rows uploaded before 1 December 2026.** The file also holds a small share of rows uploaded from 1 to 13 December 2026. They are outside the study period. They come in through two rules of the build: every release of a reported project is kept, and the popular set holds the latest release of each popular project on the build date. This datasheet does not describe or analyse those rows. Uploads of December 2026 are checked separately, by a rule registered before the data was added ([registration/december-2026-check.md](registration/december-2026-check.md)).

A second version (`v2.0`) is planned. What changes is listed under [Maintenance](#7-maintenance).

## 1. Motivation

**For what purpose was the dataset created?**
To study the detection of malicious packages on the Python Package Index (PyPI) from the metadata of an upload alone, before anyone reads the code. A second aim was to measure how much common evaluation shortcuts raise a detector's score: a random split in place of a split by time, popular packages as the safe class, and tuning with shuffled folds. To measure the second shortcut, the safe class had to be a random sample of ordinary uploads from the same period, not a list of famous packages. The dataset holds both, so the two choices can be compared.

**Who created the dataset, and on behalf of which entity?**
The maintainers of this repository, under the GitHub accounts [KhaledSaeed18](https://github.com/KhaledSaeed18) and [jadsaidd](https://github.com/jadsaidd). It was not made on behalf of a company or another organisation. Author names will be added in a later version.

**Who funded the creation of the dataset?**
Nobody. There was no grant. The BigQuery query ran inside the free monthly allowance of Google Cloud.

**Any other comments?**
The dataset is derived from two public sources. All credit for the raw facts goes to them (see [Distribution](#6-distribution)).

## 2. Composition

**What do the instances represent?**
One row is one release, which means one version of one PyPI project. A release is described by its first uploaded file. The rows fall into four groups, told apart by flag columns:

| Group | Flag | Releases | Projects |
|---|---|---|---|
| Malicious releases | `is_malicious` | 18,109 | 12,054 |
| Random ordinary releases | `in_random_sample` | 292,820 | 27,733 |
| Popular projects, latest release only | `in_popular_set` | 3,825 | 3,825 |
| Other releases of reported projects | `flagged_other_release` | 16,721 | 461 |

120 rows are in both the random sample and the popular set. Every other row is in exactly one group. No row is in none.

**How many instances are there in total?**
The file holds 332,642 rows. Rows uploaded before 1 December 2026 are the sum of the table above minus the 120 overlapping rows.

The study uses the first release of each project inside the study period. These are the counts per upload year:

| Upload year | Malicious first releases | Ordinary first releases (4% sample) | Ordinary new projects on PyPI, estimated (sample × 25) |
|---|---|---|---|
| 2023 | 7,553 | 4,183 | about 105,000 |
| 2024 | 1,216 | 4,202 | about 105,000 |
| 2025 | 1,084 | 5,555 | about 139,000 |
| 2026, to 30 November | 1,536 | 9,992 | about 250,000 |
| Total | 11,389 | 23,932 | |

All releases inside the study period, not only first releases:

| Upload year | Malicious releases | Random ordinary releases |
|---|---|---|
| 2023 | 8,961 | 56,343 |
| 2024 | 2,158 | 54,475 |
| 2025 | 2,793 | 65,285 |
| 2026, to 30 November | 3,422 | 116,717 |

**Does the dataset contain all possible instances, or is it a sample?**
It is a selection from all releases on PyPI.

- **Malicious:** all reported PyPI packages that the metadata table holds. 12,077 of the 12,155 reported packages were found (99.4%). The 78 that are missing come mostly from one reporting source and were reported in 2024.
- **Ordinary:** a random 4% of all projects that uploaded inside the study period and were never reported, with every release they uploaded inside the period. A project is in the sample when a hash of its normalised name, taken modulo 100, is below 4 (column `sample_bucket`, values 0 to 3). The rule does not look at any feature, so the sample is representative of new PyPI projects in the period. The four buckets are evenly filled: 7,003, 6,942, 7,001 and 6,787 projects. Because the sample is 4%, **each ordinary release stands for 25** when rates such as precision or alerts per week are computed.
- **Popular:** the latest release of the most downloaded projects (a public list of the top 5,000; reported projects removed). This group is not a sample of anything. It exists only to repeat the choice of earlier studies that used famous packages as the safe class. 30 of its rows are first releases.
- **Other releases of reported projects:** releases that a report does not cover, for example the clean versions of a project that was taken over later.

The estimated counts of new projects in the table above (sample × 25) agree with an independent count from the same BigQuery table for 2025 (142,498). The sample holds about 300 to 450 new projects a month in 2023 and 2024, about 450 to 580 in 2025, and about 850 to 1,090 from March 2026 on. February 2023 stands out with 683.

**What data does each instance consist of?**
Metadata only. There is no package file, no source code, no archive and no malware sample. Each row has:

- identity and time: normalised and raw project name, version, upload time, number of files;
- upload metadata as PyPI records it: summary (first 300 characters), lengths of the description, licence and keywords, which fields are filled in, the domain of the author email, the start of the licence text, classifiers, project link labels and hosts, dependencies, the Python requirement, the upload tool, the package type, the metadata format version, the file name and size;
- project history at upload time: first upload of the project, number of earlier releases, time of the previous release;
- labels and report details: the label, the rule that set it, the report ID, the report date, the reporting source, the campaign name and a flag for security-test wording;
- group flags.

The long description text, author names, maintainer names and email addresses are not in the dataset.

Column types: 23 text, 17 yes or no, 12 whole numbers (including the hash bucket), 3 timestamps.

**Is there a label or target associated with each instance?**
Yes. `is_malicious` is true when a report in the OpenSSF malicious-packages repository covers the release. A release is covered in one of two ways (column `label_rule`):

| Rule | Malicious releases | Share | Malicious first releases in the period | Share |
|---|---|---|---|---|
| `version_listed`: the report lists this version | 11,158 | 61.6% | 5,044 | 44.3% |
| `all_versions`: the report flags every version | 6,951 | 38.4% | 6,345 | 55.7% |

A file hash in a report matched a file of the release for 652 malicious releases (`file_hash_confirmed`). The hash only confirms a label. It adds no label that the two rules above do not already give.

The label means "reported by the snapshot date". It does not mean proven malicious, and an ordinary row is not proven safe.

**Is any information missing from individual instances?**
Yes, and the missing values carry meaning. Many fields are optional on PyPI, and malicious uploads leave them empty much more often. Share of empty values among first releases inside the study period:

| Field | Malicious | Ordinary |
|---|---|---|
| Licence text | 87.5% | 58.6% |
| Home page | 91.9% | 76.0% |
| Project links | 93.7% | 52.4% |
| Dependencies | 87.3% | 29.0% |
| Keywords | 91.0% | 61.7% |
| Description | 26.9% | 17.0% |
| Summary | 13.4% | 6.6% |
| Python version requirement | 32.9% | 15.8% |
| Classifiers | 27.0% | 27.7% |
| Author email domain | 27.9% | 37.2% |
| Author name (filled or not) | 21.2% | 44.6% |

Among all releases inside the period, the shares are close to those in [DATASET.md](DATASET.md) (for example licence text 82.2% against 46.3%).

Other gaps:

- Report columns (`report_id`, `label_rule`, `campaign` and the others) are empty for rows that are not malicious, by design.
- The upload tool is empty for 2,018 rows and the metadata format version for 16,160 rows, mostly older uploads.
- A campaign name is given for few malicious first releases in 2023 (under 1%) and for most of them later (52% in 2024, 64% in 2025, 72% in 2026, not counting the `GENERIC-` names). The rest have no campaign name in their report.

**Are relationships between individual instances made explicit?**
Yes. Rows of the same project share `pkg`. `n_prior_releases`, `prev_release_time` and `project_first_upload` place each release in the history of its project. Malicious rows of one report share `report_id`, and rows of one attack share `campaign` where the report names one.

**Are there recommended data splits?**
Yes, by upload time, never at random. The split used in the study, for first releases inside the period:

| Part | Upload dates | Malicious | Ordinary |
|---|---|---|---|
| Training and tuning | 1 January 2023 to 31 December 2024 | 8,769 | 8,385 |
| Main test | 1 January 2025 to 30 September 2026 | 2,296 | 13,380 |
| Late period, labels still arriving | 1 October to 30 November 2026 | 324 | 2,167 |

Reason: a detector is trained on the past and used on the future. In the study, a random split raised ROC-AUC from 0.904 to 0.985. Tuning inside the training years should also run in time order (forward chaining). The late period is kept apart because its reports were still arriving when the data was built.

**Are there any errors, sources of noise, or redundancies?**
Yes.

- **Label noise.** A small check read the public reports of 60 malicious packages drawn at random from the training years. 41 reports describe the malicious behaviour. 19 give no reason. Two readers then judged those 19 from the metadata, each alone. They agreed on 9 of 19 (Cohen's kappa 0.30), and only 3 looked clearly malicious to both. So for about a third of that sample, the label rests on trust in the reporter. The check sheet and the two readers' judgments are not in this repository.
- **Unreported malware.** Malware that nobody reported is in the ordinary class.
- **Security tests.** The label source also reports packages uploaded for penetration tests and dependency confusion research. `pentest_wording` marks reports whose text says so. Share among malicious first releases: 0.4% in 2023, 30.7% in 2024, 30.3% in 2025 and 26.5% in 2026 (4.6% in the training years against 29.1% in the main test period). The campaign names `GENERIC-standard-pypi-install-pentest`, `GENERIC-simple-tests` and `GENERIC-questionable-pentest` name a kind of package, not one attack, and all their rows carry the security-test flag.
- **The February 2023 mass upload.** February 2023 holds 6,297 of the 11,389 malicious first releases (55.3%). 5,263 of them share one summary text and one email domain, so they come from one attacker. The busiest day, 25 February 2023, alone holds 2,844. These rows are real uploads and are kept. Results should be shown with and without them.
- **Near copies.** Many malicious rows of one attack are almost identical. In the study notebook, six groups of exact metadata copies contain both labels, which is another small sign of label noise.
- **Report dates.** The report date is not a discovery date. 1,643 malicious releases inside the period were uploaded more than a year before their report date, mostly because one source added older findings in bulk during 2024. 229 malicious first releases of 2025 and 2026 have a report date before their upload, because a report is extended when the same package name is used again.
- **Fields measured on the build date, not at upload time.** `n_files` (files can be added to a release later) and `is_latest_release`. Do not use them as features of an upload.
- **Fields that follow the calendar.** The upload tool version and the metadata format version change with tool releases. In the study, the upload tool version alone told 2025 and 2026 from 2023 and 2024 with ROC-AUC 0.991 among ordinary packages.
- **Truncated text.** Long text values are cut (for example the summary at 300 characters). The lengths are measured on the full text.

**Is the dataset self-contained?**
Yes. The parquet file needs nothing else to be used. The two sources can change: OpenSSF adds and withdraws reports, and PyPI adds uploads. A rebuild at a later date therefore gives somewhat different labels. PyPI removes malicious packages, but the BigQuery table keeps their upload record, so the metadata of removed packages stays available. Earlier versions of the file stay available through the git tags of this repository.

**Does the dataset contain data that might be considered confidential?**
No. Every value comes from public sources: the public PyPI metadata table and public malware reports.

**Does the dataset contain data that might be offensive, insulting, threatening, or might otherwise cause anxiety?**
Possibly, in a small way. Summaries of malicious and spam packages can hold misleading, rude or scam text, and package names can imitate brands. The dataset holds no images and no code.

**Does the dataset relate to people? Does it identify subpopulations?**
It describes software, not people. It does not identify groups of people by age, gender or any similar trait. It relates to people only through the authors of packages, as described next.

**Is it possible to identify individuals, directly or indirectly?**
Indirectly, in some cases. Author names, maintainer names and email addresses are not exported. But:

- package names are kept, and a package name can contain a personal name or point to its author through PyPI;
- the domain of the author email is kept. 5,840 of the 7,178 email domains are used by a single project, so a rare domain can point to its owner;
- host names are kept in `home_page_host` and `project_urls`. Personal hosting domains such as `<user>.github.io` hold an account name: 752 rows in `home_page_host` and 13,760 rows in `project_urls`. These counts use the host rule of the `v2.0` cleaning step, which covers `github.io`, `gitlab.io`, `bitbucket.io`, `codeberg.page`, `netlify.app`, `vercel.app`, `herokuapp.com`, `pages.dev`, `workers.dev`, `onrender.com` and `web.app`;
- a few free-text values in `v1.0` still hold a name. Applying the cleaning rules of `v2.0` to the `v1.0` rows changes 1,617 summaries (39 of them malicious) and 44 licence texts.

The dataset is therefore not anonymous. See [Collection process](#3-collection-process) for consent and [Maintenance](#7-maintenance) for removal requests.

**Does the dataset contain data that might be considered sensitive in any way?**
No data of the special kinds (racial or ethnic origin, religion, health, political opinion, government ID, financial data, criminal history) is collected or derived. A row that is labelled malicious links a package name to a malware report. If the report is wrong, that link can harm the reputation of the package's author. This is why the label is described as "reported", not "proven".

**Any other comments?**
The ordinary class holds every release of the sampled projects, but only about 8% of ordinary releases are first releases, against 66% of malicious releases. The median ordinary release has 23 earlier releases, the median malicious release none. Comparing all releases mixed together lets a model score well by counting earlier releases. Compare first releases with first releases (`n_prior_releases == 0`).

## 3. Collection process

**How was the data associated with each instance acquired?**
The metadata was recorded by PyPI when each file was uploaded, from what the uploader declared. It was not reported by package authors to us, and nothing was inferred except the derived columns (lengths, counts, flags, the email domain, the link hosts). The labels were taken from public reports written by security companies and independent researchers and collected by the OpenSSF malicious-packages project. We did not check each report. The small hand check under [Composition](#2-composition) is the only validation of labels.

**What mechanisms or procedures were used to collect the data?**
One build notebook, `notebooks/01_build_dataset.ipynb`:

1. A sparse clone of the OpenSSF repository reads every report in `osv/malicious/pypi` at the newest commit. The commit is saved as `label_source_version` in `data/build_info.json`. Withdrawn reports are dropped.
2. The public list of the 5,000 most downloaded PyPI projects is downloaded. Reported projects are removed from it. The `v1.0` build saved only the link to this list, not its date or its rows, so the popular set of `v1.0` cannot be rebuilt exactly.
3. One BigQuery query reads the table `bigquery-public-data.pypi.distribution_metadata` (one row per uploaded file, 27,117,739 rows on the build date). It keeps the first file of each release and counts the files. It returns every release of a reported project, the latest release of each popular project, and every release of the 4% sample inside the study period. The query read 191.8 GB.
4. Each release is labelled with the two rules above. Version strings are compared in their standard form, so `1.0` and `1.0.0` match.
5. Personal details left in free text are removed (see [Preprocessing](#4-preprocessing-cleaning-and-labelling)).

The procedure was checked by a separate test script (not part of this repository) that runs the labelling and cleaning steps on synthetic rows, and by comparing the counts with the reports: every reported package found in BigQuery matched at least one release.

**If the dataset is a sample from a larger set, what was the sampling strategy?**
Deterministic sampling by hash: `MOD(ABS(MOD(FARM_FINGERPRINT(pkg), 100)), 100) < 4` in BigQuery, where `pkg` is the normalised project name. The same projects are chosen in every build, and the choice is unrelated to any feature. Reported projects are always kept, whatever their bucket.

**Who was involved in the data collection process, and how were they compensated?**
Only the maintainers of this repository, unpaid. No crowd workers were involved. The reports were written by third parties for their own purposes.

**Over what timeframe was the data collected?**
The build ran on 13 December 2026. The label source is the OpenSSF commit of the same day. The rows cover uploads from 1 January 2023 to 30 November 2026 for the sample, with older releases kept for reported projects (the earliest malicious release in the file dates from 2012) and for the popular set. The upload times are when each release was published, not when it was collected.

**Were any ethical review processes conducted?**
No formal review. The project uses only public data, contacts nobody, and does not download or run any package. The ethical points are discussed in section 6 of the study notebook.

**Was the data collected from the individuals in question directly, or obtained via third parties?**
Via third parties: PyPI's public metadata table and the public OpenSSF reports.

**Were the individuals in question notified about the data collection?**
No. Package authors publish this metadata openly on PyPI, and PyPI publishes the table under CC BY 4.0. PyPI's documentation (https://docs.pypi.org/api/bigquery/) says: "The tables and its pertaining data are licensed under the Creative Commons License", with a link to CC BY 4.0. Contacting tens of thousands of authors was not practical.

**Did the individuals in question consent to the collection and use of their data?**
Not individually. Uploading to PyPI makes the metadata public. We reduced what we take to what the study needs.

**If consent was obtained, is there a mechanism to revoke it?**
There was no individual consent. Anyone can ask for a value to be removed through a private report (see [Maintenance](#7-maintenance)). Confirmed cases are removed in the next build, and the build notebook is changed so they do not come back.

**Has an analysis of the potential impact on data subjects been conducted?**
No formal data protection impact analysis. The build includes a privacy step, and the study notebook scans the final file. On the rows described here, no email address is left in any text column, and no licence text holds the word "copyright".

## 4. Preprocessing, cleaning and labelling

**Was any preprocessing, cleaning or labelling of the data done?**
Yes.

- **Selection.** One row per release, described by its first file. Only the four groups above are exported.
- **Reduction.** Text columns are cut to a maximum length. The description text is replaced by its length. Author and maintainer fields are replaced by yes or no flags, and the author email by its domain. The home page is reduced to its host.
- **Labelling.** The two rules under [Composition](#2-composition), and the derived report columns. `pentest_wording` is set when the report text matches "pentest", "penetration test" or "dependency confusion". `campaign` is read from the report text or the origin ID of the report.
- **Personal details in free text (step 5 of the build).** Every email address is replaced by `[email]`. The licence text is cut before the copyright line. Each project link is reduced to its label and host. Before this step, a few hundred text values held an email address and several thousand licence texts held a copyright line with a name.
- **No row was removed for quality reasons,** and no missing value was filled. The study notebook does its own preprocessing on the training rows only.

**Was the raw data saved in addition to the processed data?**
The raw output of the query, before step 5, is not distributed, because it still holds personal details in free text. It is not needed: the build notebook recreates it from the public sources. `data/labels.parquet` holds the 12,155 OpenSSF reports used for the labels, in table form.

**Is the software that was used to preprocess, clean and label the data available?**
Yes. `notebooks/01_build_dataset.ipynb` in this repository does every step, from the clone of the reports to the saved file. It runs in Google Colab with a Google Cloud project of your own.

**Any other comments?**
Package type, upload tool and the other file fields describe the first file of a release, because the query orders the files by upload time. They are therefore known at upload time.

## 5. Uses

**Has the dataset been used for any tasks already?**
Yes, for the study in `notebooks/02_detection_study.ipynb`: a classifier on upload metadata, trained on 2023 and 2024 and tested on January 2025 to September 2026, and the measurement of three evaluation shortcuts. The best model reached ROC-AUC 0.904 and caught 33% of malicious first releases at 1% false alarms, with the threshold set on the test period. `notebooks/03_follow_up.ipynb` uses the same data for exploratory checks of that study and for a check of two language models. The [README](README.md) summarises the results. The `registration/` folder holds checks that were fixed in writing before their data existed.

**Is there a repository that links to any or all papers or systems that use the dataset?**
This repository. Work that uses the dataset is welcome as an issue, and will be listed here.

**What (other) tasks could the dataset be used for?**

- Other detectors on upload metadata, compared on the same time split.
- Studies of label delay: how long reports take, per source and per year.
- Studies of drift: how ordinary and malicious metadata change over time.
- Teaching sound evaluation: time splits, sampled negatives with weights, near-copies, label noise.
- Studies of attack campaigns, using the `campaign` names that reports give.

**Is there anything about the composition, collection or preprocessing that might affect future uses?**
Yes.

- **Labels are reports.** A few reporters write most of them, and they differ between periods. 72.5% of the malicious first releases of 2023 and 2024 name one company as a source. 91.2% of those of 2025 and 2026 name one independent researcher. A model can learn a reporter's habits as much as the attackers'.
- **Weighting.** The ordinary class is 4% of projects. Without the weight of 25, precision and alerts per day are wrong by a large factor.
- **The February 2023 mass upload** dominates the training years. Report results with and without it.
- **Security tests** are a large part of the later years. Report results with and without `pentest_wording`.
- **Label delay.** Among malicious first releases of 2025 and 2026 whose report came after the upload (2,388 of 2,620), 88.7% were reported within 14 days, 93.8% within 30 days and 99.2% within 90 days. These shares are a little too favourable, because packages that are still unreported cannot be counted. Leave recent uploads time to be reported, or score them apart.
- **Possible unfair treatment.** In the study, false alarms at a fixed threshold were much more common for some kinds of ordinary package: no dependencies (3.5% against 0.1%), an empty description (4.7% against 0.4%), a source-only upload (5.0% against 0.7%), and a summary in a non-Latin script (1.5%, interval 0.7% to 2.8%, against 1% for all ordinary packages). Beginners and authors who write in other scripts may be flagged more often. A score must lead to a human review, never to an automatic block.

**Are there tasks for which the dataset should not be used?**

- **Blocking or accusing automatically.** At 1% false alarms, most alerts in the study pointed at ordinary packages.
- **As proof that a package or its author is malicious,** or that an ordinary package is safe.
- **As a guide to evasion.** The study shows that a malicious upload whose metadata looks like a typical ordinary upload is no longer caught. The dataset makes such patterns easy to measure. Do not use it to tune uploads so that they escape review. The study keeps this analysis to one short check and does not publish more evasion work.
- **Profiling people.** Do not use email domains, host names or package names to track or contact individual authors.
- **Installing packages.** Package names in the malicious group come from public reports. Do not install any package named in the dataset.

**Any other comments?**
To report a suspicious package, use the report function on its PyPI project page. PyPI administrators review the reports.

## 6. Distribution

**Will the dataset be distributed to third parties?**
Yes. It is public.

**How will the dataset be distributed?**
Through this GitHub repository: [github.com/KhaledSaeed18/pypi-malicious-package-detection](https://github.com/KhaledSaeed18/pypi-malicious-package-detection). A fixed version is reached through its git tag, for example:

```
https://raw.githubusercontent.com/KhaledSaeed18/pypi-malicious-package-detection/v1.0/data/pypi_malware_dataset.parquet
```

There is no DOI yet. A Zenodo record with a DOI is planned for a later version, once the remaining personal names are cleaned and the author names are decided, because a Zenodo record can be deleted only within 30 days of publication.

**When will the dataset be distributed?**
`v1.0` has been public since December 2026. `v2.0` follows after its rebuild (see [Maintenance](#7-maintenance)).

**Under what licence is the dataset distributed?**
The dataset file `data/pypi_malware_dataset.parquet` is under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), except its report columns (`report_id`, `report_published`, `campaign`, `pentest_wording`, `label_sources`), which come from the OpenSSF reports and stay under the Apache License 2.0. `data/labels.parquet` is under the Apache License 2.0 for the same reason. The other data files are under CC BY 4.0. The full list is in [data/LICENSE.md](data/LICENSE.md). The code is under the MIT licence ([LICENSE](LICENSE)). There are no fees. Please credit this repository and the sources below.

**Have any third parties imposed restrictions on the data?**
The data is derived from three sources, each with its own terms:

| Part | Source | Licence |
|---|---|---|
| Upload metadata | PyPI, BigQuery table `bigquery-public-data.pypi.distribution_metadata` ([PyPI documentation](https://docs.pypi.org/api/bigquery/)) | CC BY 4.0, as stated in that documentation |
| Labels | [OpenSSF malicious-packages](https://github.com/ossf/malicious-packages), folder `osv/malicious/pypi` | Apache-2.0 |
| Popular project list | [top-pypi-packages](https://hugovk.github.io/top-pypi-packages/) | No licence stated in the source. Only the project names are used, to select rows |

`data/labels.parquet` holds facts taken from the OpenSSF reports, which are under the Apache License 2.0.

**Do any export controls or other regulatory restrictions apply?**
None that we know of. The dataset holds no code and no malware samples, only metadata.

**Any other comments?**
No.

## 7. Maintenance

**Who will support, host and maintain the dataset?**
The maintainers of this repository (GitHub accounts [KhaledSaeed18](https://github.com/KhaledSaeed18) and [jadsaidd](https://github.com/jadsaidd)). GitHub hosts it.

**How can the maintainers be contacted?**

- Questions, errors and wrong labels: [issues](https://github.com/KhaledSaeed18/pypi-malicious-package-detection/issues/new/choose) of this repository.
- Personal data: privately, through "Report a vulnerability" on the Security tab, as described in [SECURITY.md](SECURITY.md). Please do not put personal data in a public issue.
- A label that comes from a wrong report: the [OpenSSF malicious-packages](https://github.com/ossf/malicious-packages) project, which is the place for a correction. The label follows the source in the next build.

**Is there an erratum?**
No separate erratum file. Known problems of `v1.0` are listed in this datasheet: the personal names left in free text, and the fields measured on the build date. Corrections are recorded in the commit history and in the notes of each tagged version. Changes to the study notebook after `v1.0` are listed in the README under "Changes after v1.0".

**Will the dataset be updated?**
Yes. A rebuild (`v2.0`) is planned on or after 8 January 2027, so that the uploads of December 2026 have had at least a week to be reported. It runs the build notebook again with these changes:

- **December 2026 added.** The study period ends on 31 December 2026.
- **Newer labels.** A newer commit of the OpenSSF repository. Labels of older uploads can change too, mostly for recent months.
- **Counts of all new projects per day and per month** (`new_projects_per_day.csv`, `new_projects_per_month.csv`), so the weight of the sample can be computed per month in place of the flat 25. The build also checks, month by month, that the sampled first releases in the dataset match the count.
- **Personal names cleaned in the summary and the licence text.** If the author or maintainer name appears in either field, it is replaced by `[name]` inside the query, so the name itself never leaves BigQuery. Four text rules replace names after a copyright mark, after labels such as `Author:`, after words such as "created by", and after a plain "by" at the end of a phrase. Web links in the summary are reduced to their host. The account part of personal host names in these two fields becomes `[user]`. The licence cut also catches misspelled copyright words and labels such as `Licensor:`. Lengths are still measured on the original text, so no feature of the study changes. On the `v1.0` rows described here, these rules change 1,617 summaries and 44 licence texts.
- **Not changed in `v2.0`:** the 4% sample rule, the label rules, the columns `home_page_host` and `project_urls` (host names are kept), and package names.

Users learn about updates from the tags and release notes of this repository, and from the version line at the top of this datasheet, which is updated for each version.

**If the dataset relates to people, are there limits on the retention of their data?**
No fixed limit. Values reported as personal data are removed in the next build, and that build becomes the current version. Older tags remain in the git history. A personal value found in an older tag can be removed from the files of the current version, but not from the history of copies that others have already made.

**Will older versions continue to be supported?**
`v1.0` stays available under its tag and is not changed. The study notebook on `main` and at tag `v1.0.1` loads the data of `v1.0` on purpose, so its published numbers can always be reproduced. The copy of the notebook at tag `v1.0` loads the data from `main` and will stop at its first check once `v2.0` replaces the file (see the README, "Changes after v1.0"). New work should use the newest version, unless it needs to reproduce an older result.

**If others want to extend or contribute to the dataset, is there a way to do so?**
Yes. [CONTRIBUTING.md](CONTRIBUTING.md) explains what fits and how to propose it. Changes to the data go through the build notebook, so that every version can be rebuilt from the public sources. Contributions are reviewed by the maintainers before they are merged.

**Any other comments?**
To rebuild the dataset yourself, open the build notebook in Google Colab, set `PROJECT_ID` to your own Google Cloud project and run all cells. One build reads about 192 GB from BigQuery, inside the free allowance of 1 TB a month. To read the same reports as `v1.0`, check out OpenSSF commit `0cdbe5cf74763f3ccf2cfaa391be3fedc2cd083a` after the clone, as the README explains under "Rebuilding the dataset". The `v2.0` build notebook has a setting for this (`OSSF_REF`), and it also saves the date and rows of the popular list.
