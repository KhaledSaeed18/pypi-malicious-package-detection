# Dataset description

File: `data/pypi_malware_dataset.parquet`. One row is one release, which means one version of one PyPI project. 332,642 rows and 55 columns.

Snapshot: built on 13 December 2026. Label source: OpenSSF malicious-packages, commit `0cdbe5cf74763f3ccf2cfaa391be3fedc2cd083a`.

How the data was collected, its known limits, privacy and intended uses are described in [DATASHEET.md](DATASHEET.md).

## How the dataset is built

1. All reports in the folder `osv/malicious/pypi` of the OpenSSF repository are read. Each report names one package and either lists the bad versions or flags every version.
2. One BigQuery query reads the PyPI table `bigquery-public-data.pypi.distribution_metadata`. That table has one row per uploaded file. The query keeps the first file of each release and counts the files of the release.
3. The query returns every release of a reported project, the latest release of each popular project, and every release that a random 4% of projects uploaded inside the study period.
4. Each release is marked as malicious when its report lists the version or flags every version.
5. Personal details that remain in free text are removed.

The study period runs from 1 January 2023 up to and including 30 November 2026. The two weeks before the build date are left out because reports arrive late.

## Columns

Text columns are cut to a maximum length, given in brackets. List fields are joined with the `|` sign.

### Identity and time

| Column | Meaning |
|---|---|
| `pkg` | Project name in normalized form (lower case, runs of `-`, `_` and `.` replaced by `-`) |
| `name_raw` | Project name as written in the metadata |
| `version` | Version string of the release |
| `release_time` | Upload time of the first file of the release, UTC |
| `n_files` | Number of files uploaded for the release |

### Upload metadata

| Column | Meaning |
|---|---|
| `summary` | One-line summary (300). Email addresses are masked as `[email]` |
| `summary_len` | Length of the summary in characters |
| `description_len` | Length of the long description. The description text itself is not exported |
| `description_type` | Content type of the description, for example `text/markdown` (40) |
| `has_author`, `has_author_email` | Whether the author name and the author email are filled |
| `email_domain` | Domain of the author email, for example `gmail.com` |
| `has_maintainer`, `has_maintainer_email` | Whether the maintainer name and email are filled |
| `license_text` | Start of the license field (80), cut before any copyright line |
| `license_len` | Length of the full license field |
| `license_expression` | SPDX license expression, where given (80) |
| `n_license_files` | Number of license files declared |
| `keywords_len` | Length of the keywords field |
| `n_classifiers`, `classifiers` | Number of trove classifiers, and their text (600) |
| `has_home_page`, `home_page_host` | Whether a home page is given, and its host name |
| `has_download_url` | Whether a download link is given |
| `n_project_urls`, `project_urls` | Number of project links, and each link as `label, host` (400) |
| `requires_python` | Python version requirement (60) |
| `n_requires_dist`, `requires_dist` | Number of declared dependencies, and their text (600) |
| `uploaded_via` | Upload tool and its version, for example `twine/6.1.0 CPython/3.13.7` (60) |
| `filename` | Name of the first uploaded file (200) |
| `packagetype` | `bdist_wheel`, `sdist` or an older type |
| `python_version` | Python tag of the file, for example `py3` or `source` |
| `metadata_version` | Version of the core metadata format, for example `2.1` or `2.4` |
| `has_signature` | Whether a PGP signature was uploaded |
| `file_size` | Size of the first file in bytes |

### Project history at upload time

| Column | Meaning |
|---|---|
| `project_first_upload` | Upload time of the first release of the project |
| `n_prior_releases` | Number of releases the project had before this one. 0 means first release |
| `prev_release_time` | Upload time of the previous release, empty for a first release |
| `is_latest_release` | Whether this was the latest release of the project on the build date. Not known at upload time, so do not use it as a feature |

### Labels and report details

| Column | Meaning |
|---|---|
| `is_malicious` | The label. True when a report covers this release |
| `label_rule` | Why it is labelled: `version_listed` (11,203 releases) or `all_versions` (6,951 releases) |
| `report_id` | OpenSSF report ID, for example `MAL-2024-5682` |
| `report_published` | Publication time of the report |
| `label_sources` | Who contributed the report, for example `kam193` or `checkmarx`, joined with a vertical bar |
| `campaign` | Name of the attack campaign, where the report gives one |
| `pentest_wording` | True when the report text mentions a penetration test or dependency confusion |
| `file_hash_confirmed` | True when a file hash in the report matches a file of the release (664 releases). A hash match only confirms a label. In this snapshot it adds no labels: every malicious release is covered by one of the two values of `label_rule` |

The counts in this section cover the whole file, which also holds a few rows uploaded from 1 to 13 December 2026, outside the study period. [DATASHEET.md](DATASHEET.md) counts only rows uploaded before 1 December 2026, so its numbers are slightly lower (for example 11,158 releases with `version_listed`).

### Group flags

| Column | Meaning |
|---|---|
| `in_window` | Uploaded inside the study period |
| `in_random_sample` | Member of the random ordinary class |
| `in_popular_set` | Latest release of a popular project that was never reported |
| `flagged_other_release` | Release of a reported project that the report does not cover. Leave out of both classes |
| `is_flagged_project` | The project has at least one report |
| `is_popular_project` | The project is on the popular list |
| `sample_bucket` | Hash of the project name, from 0 to 99. The random sample is every project with a bucket below 4 |

## Figures worth knowing

First releases inside the study period, by upload year:

| Year | Malicious | Ordinary (4% sample) |
|---|---|---|
| 2023 | 7,553 | 4,183 |
| 2024 | 1,216 | 4,202 |
| 2025 | 1,084 | 5,555 |
| 2026 (to 30 November) | 1,536 | 9,992 |

- 17,334 malicious releases fall inside the study period. The other 820 are older or newer and are kept for reference.
- February 2023 holds 6,297 of the 11,389 malicious first releases. Most of them share one summary text and one email domain.
- Share of malicious releases with a campaign name: 2% in 2023, 60% in 2024, 82% in 2025, 92% in 2026.
- Share of malicious releases with penetration test wording: under 1% in 2023, 30% in 2024, 30% in 2025, 19% in 2026.
- Report delay for uploads of 2025 and 2026: 89% are reported within 14 days, 94% within 30 days and 99% within 90 days. These figures are slightly too favourable, because packages that are still unreported cannot be counted.

Empty fields are informative. Share of empty values among releases inside the study period:

| Field | Malicious | Ordinary |
|---|---|---|
| License text | 82% | 46% |
| Home page | 87% | 63% |
| Project links | 90% | 46% |
| Dependencies | 78% | 14% |
| Description | 32% | 11% |
| Summary | 14% | 4% |
| Python version requirement | 35% | 19% |

## Known limits

- **The label means reported, not proven.** A report can be wrong, and the OpenSSF repository keeps reports unless they are withdrawn.
- **Ordinary does not mean safe.** Malware that nobody reported is in the ordinary class.
- **Security tests count as malicious.** This follows the policy of the label source. Use `pentest_wording` to report results both ways.
- **The report date is not a discovery date.** Some sources added older findings in bulk, and a report can be extended when a package name is used again. Use `release_time` for every time-based step.
- **Labels of recent uploads are incomplete.** Uploads from the last weeks before the snapshot had little time to be reported.
- **Some fields follow the calendar.** `uploaded_via` and `metadata_version` change with tool releases, so a model can use them to guess the upload year. Check what they add before trusting them.
- **The ordinary class is a sample.** It is 4% of projects. Rates such as precision need a weight of 25 for each ordinary release.
- **Popular projects have one release each.** The popular set holds only the latest release, which is rarely a first release.
- **78 reported packages are missing.** They were not found in the metadata table. Most come from one source and were reported in 2024.
- **Text fields are cut.** Long values stop at the length given in the column tables.
