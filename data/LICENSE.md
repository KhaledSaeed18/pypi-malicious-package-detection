# Licence for the dataset files

The files in this folder are under two licences. Which one applies depends on where the content comes from.

| File | Content | Licence |
|---|---|---|
| `pypi_malware_dataset.parquet` | Upload metadata from PyPI, reduced and cleaned, joined with labels and report details | CC BY 4.0, see the note on report details below |
| `build_info.json` | How the dataset was built | CC BY 4.0 |
| `labels.parquet` | The OpenSSF malicious-packages reports for PyPI, in table form | Apache License 2.0 |
| `llm_probe/report_dates.csv` | Report IDs and the date each report first appeared in the OpenSSF repository | Apache License 2.0 |
| `llm_probe/answers.jsonl`, `repeat_answers.jsonl`, `pilot_answers.jsonl`, `exposure.jsonl`, `models.json` | Our records of the language model check: model answers, training data counts and model versions | CC BY 4.0 |

- CC BY 4.0 (Creative Commons Attribution 4.0 International): https://creativecommons.org/licenses/by/4.0/
- Apache License 2.0: https://www.apache.org/licenses/LICENSE-2.0

**Report details.** The columns `report_id`, `report_published`, `campaign`, `pentest_wording` and `label_sources` in `pypi_malware_dataset.parquet` are taken from the OpenSSF reports. They remain under the Apache License 2.0 of their source. The rest of that file is under CC BY 4.0.

You may share and adapt the data for any purpose, as long as you give credit and keep the terms of each licence.

## Credit

Please credit this repository and its two sources:

- Upload metadata: the Python Package Index (PyPI), BigQuery table `bigquery-public-data.pypi.distribution_metadata`. PyPI's documentation (https://docs.pypi.org/api/bigquery/, checked on 22 December 2026) says: "The tables and its pertaining data are licensed under the Creative Commons License", and the link in that sentence points to CC BY 4.0.
- Labels: the OpenSSF malicious-packages repository, Apache License 2.0. https://github.com/ossf/malicious-packages

The dataset is a derived work. Rows were selected, fields were shortened or reduced, personal details were removed, and labels were joined to releases.

The data is provided as is, without warranty of any kind.
