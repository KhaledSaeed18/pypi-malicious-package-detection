# Contributing

Thank you for taking the time to look at this project. Corrections and questions are welcome.

## What kind of contribution fits

- **An error in the data.** A wrong label, a column that does not match its description in `DATASET.md`, a row that should not be there.
- **A problem with a result.** A number in the study notebook that you cannot reproduce, or a step that fails when you run it.
- **A correction to the text.** An unclear explanation, a wrong reference, a broken link.
- **A question about the method.** How something was measured and why.

The study itself is a finished piece of work on a fixed snapshot of the data. Requests for new models or new features are better placed in your own fork, and you are welcome to build on the dataset.

## How to report something

Open an [issue](https://github.com/KhaledSaeed18/pypi-malicious-package-detection/issues/new/choose) and pick the form that fits. Please include:

- the snapshot date from `data/build_info.json`;
- for a data problem: the package name (`pkg`), the version and the column;
- for a result: the section of the notebook and the output you got;
- for a failed run: the versions of Python and scikit-learn, and the full error text.

Two kinds of report do not belong in a public issue. See [SECURITY.md](SECURITY.md) for both:

- personal data that you found in the dataset;
- a package that you believe is malicious and that is still on PyPI.

## How to propose a change

1. Fork the repository and create a branch.
2. Make the change. Keep it small and about one thing.
3. If you changed a notebook, run it from top to bottom so that the outputs match the code.
4. Open a pull request and say what changed and why.

## Rules for content

- **No malware.** Do not add package code, archives or samples. The repository holds metadata only.
- **No personal data.** Do not add names, email addresses or other details of package authors.
- **Do not edit the dataset files by hand.** The files in `data/` are produced by `notebooks/01_build_dataset.ipynb`. A fix to the data is a fix to that notebook, followed by a rebuild.
- **Keep the test period untouched.** A change to the study must not use uploads from 2025 or later to choose features, settings or thresholds.

## Style

- Plain sentences in text cells, and a comment on every code cell.
- Figures use the one style defined in the first code cell of the study notebook.

## Conduct

Everyone taking part is expected to follow the [code of conduct](CODE_OF_CONDUCT.md).

## Licence

By contributing you agree that your contribution is released under the licences of this repository: MIT for code, and for data the licence of the file you change, as listed in [data/LICENSE.md](data/LICENSE.md) (CC BY 4.0, or Apache-2.0 for content taken from the OpenSSF reports).
