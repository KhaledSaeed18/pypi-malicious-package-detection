# Security and privacy policy

This repository holds a dataset and notebooks. It is not a service or a library, so there are no supported versions. Three kinds of report matter here.

## 1. Personal data in the dataset

The dataset has no author name, maintainer name or email address columns, and email addresses inside free text are masked. A few free-text values in `v1.0` still contain a person's name, as the [datasheet](DATASHEET.md) explains. If you find personal data in it, yours or someone else's, please report it privately:

1. Open the [Security tab](https://github.com/KhaledSaeed18/pypi-malicious-package-detection/security) of this repository.
2. Choose "Report a vulnerability".
3. Give the package name, the column and the value.

Please do not put the personal data itself in a public issue. Confirmed cases are removed in the next build of the dataset, and the build notebook is corrected so that they do not come back.

## 2. A wrong label that affects you

If your package is marked as malicious and you believe that is wrong, the label comes from a report in the [OpenSSF malicious-packages](https://github.com/ossf/malicious-packages) repository. That project is the place to ask for a correction. You are also welcome to open an issue here, and the label will follow the source in the next build.

## 3. A suspicious package on PyPI

This repository cannot act on packages. If you believe a package on PyPI is malicious, use the "Report project as malware" function on its PyPI project page. PyPI administrators review these reports.

## A problem in the code of the notebooks

A security problem in the notebooks themselves, for example a way they could run untrusted content, can be reported through the same private route as in point 1.

## What to expect

Reports are read and answered as soon as possible, usually within two weeks.
