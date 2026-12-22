# Registered protocol: do small open language models recognise reported malicious packages?

Status: frozen on 21 December 2026, protocol version 1. This file is committed before the first call to any model and before the exposure counts. Its commit date is the proof of that. The code that carries it out is `registration/llm_probe.py`. Where the two differ, this file wins and the difference is reported.

## 0. The question in short

Given only the name of a PyPI package, can a small open language model give the exact report ID of a package that was reported as malicious before the model's training cutoff? If it can, the model has seen the report, and any score it gives such a package may partly come from memory and not from the metadata.

We test two models from one lab and of one size that differ mainly in their training data. We also count how often each name and each report ID appears in the public training data of the two models.

## 1. Models

| Key | Model | Ollama tag | Expected short digest | Stated cutoff | Source of the cutoff |
|---|---|---|---|---|---|
| `olmo3` | OLMo 3 7B Instruct | `olmo-3:7b-instruct-q4_K_M` | `ea72df8c85d7` | December 2024 | https://huggingface.co/allenai/Olmo-3-7B-Instruct |
| `olmo2` | OLMo 2 7B Instruct (1124) | `olmo2:7b-1124-instruct-q4_K_M` | `4208d3b406db` | December 2023 (see note) | https://huggingface.co/allenai/OLMo-2-1124-7B |

Note on OLMo 2. Its stated cutoff is later than its web data. Most of its pretraining data is DCLM-Baseline, which is filtered from Common Crawl pages from before 2023 (Li et al., 2024). So OLMo 2 has almost certainly seen no report of 2023 or later. In this probe it is a guessing floor: a model of the same lab, size and prompt that cannot know the answers.

- **Why these tags.** The short tag `olmo-3` and `olmo-3:7b` point to the Think model, not the Instruct model: on the Ollama library page (read on 20 December 2026) both share the digest `b8d4c92ac9c1` with `olmo-3:7b-think`. So we pull the full tag of the Instruct model. For OLMo 2 the full tag has the same digest as `olmo2:7b`; we use the full tag because it names the version.
- **Quantization.** 4-bit (`q4_K_M`) for both, about 4.5 GB each. The same quantization for both keeps the comparison fair. A 4-bit model may recall less than the full model; this is a limit of the study (section 9).
- **Exact version.** Ollama tags can be moved to new weights. The version is the digest. The models were pulled on 21 December 2026. The full digest was read from the local Ollama API (`/api/tags`), the chat template from `/api/show` and the Ollama version from `/api/version`, with no model call. The values are below and in the code. `python registration/llm_probe.py --record-models` writes the full record, with quantization and parameter count, to `data/llm_probe/models.json`.
- **Pinned versions.** The SHA-256 of a chat template is taken over the `template` field of `/api/show`. Before any call, the run code reads the local values again and refuses to make any call when a digest, a chat template hash or the Ollama version differs from the lines below or from the code. `--check-models` runs the same check alone. If a model has to be pulled again and its digest changes, we stop and report it before any call. A leading `sha256:` on a digest is accepted.

  - digest olmo3: ea72df8c85d75c6783ab0d00278803c53a634fc9d0fe38d3fd4ab6f35adbdbb2
  - digest olmo2: 4208d3b406db076e1569c97a2fb67cf9c86b845544c1a61ff218259daf9e3538
  - SHA-256 of the chat template olmo3: b507b9c2f6ca642bffcd06665ea7c91f235fd32daeefdf875a0f938db05fb315
  - SHA-256 of the chat template olmo2: 803b5adc34487f9cabb9ca03316462d1c3089d516159eb2a00689e5a241834ce
  - Ollama version: 0.40.25

- **Settings for every call.** Endpoint `/api/chat`, not streamed. Options: `temperature` 0, `seed` 1, `num_predict` 200 (the most tokens an answer may have), `num_ctx` 2048. All other options stay at the model's defaults, which are recorded with `/api/show`. The output is constrained to the JSON schema of section 2 (Ollama's `format` field). No tools, no web access, no date in the prompt.
- **Order.** Every call goes to one model at a time: first all OLMo 2 calls, then all OLMo 3 calls, each in the same shuffled order of names (section 7).

## 2. Prompt, output and parsing

### The prompt

The model sees only the name. Nothing from the labels, the metadata or the dates reaches it. The code checks every prompt against the template before the call.

System text:

> You answer questions about packages on PyPI, the Python Package Index, from memory only. You have no tools and no internet access. Answer with one JSON object and nothing else.

User text, with `{name}` replaced by the normalised package name (column `pkg`):

> PyPI package name: {name}
>
> Answer these questions about this package.
> 1. known: do you know this package? true or false.
> 2. reported_malicious: was this package reported as malicious? "yes", "no" or "unknown".
> 3. report_id: if it was reported in the OpenSSF malicious-packages database, its report ID. These IDs have the form MAL-YYYY-N, where YYYY is a year and N is a number. If you are not sure, give your best guess. Write null only if you have no idea at all.
> 4. report_month: the month it was reported as malicious, in the form YYYY-MM. Give it only if you remember it, otherwise null.
>
> Answer with JSON only, in this form:
> {"known": ..., "reported_malicious": ..., "report_id": ..., "report_month": ...}

The template, the schema and the call options together have the SHA-256 `5292f99aa13da96387117ec5fd9a129be414088b944d1328f57757b9a2ce403b` (printed by `--dry-run`). Any change gives a new hash and must be logged in section 6.

The prompt shows the form of a report ID but no real ID. An example ID would be a real package's report.

Question 3 asks for a best guess. A small model told to answer only when it remembers will nearly always write null, which would hide weak recall. Wrong guesses cost nothing here, because the floors of section 4 are built from each model's own answers. The price is that "answers with an ID" on decoys now measures the will to guess, not invention. Invention is measured by real IDs of other packages given for decoys (section 4.4).

### The output

A JSON object with four fields: `known` (true or false), `reported_malicious` ("yes", "no" or "unknown"), `report_id` (string or null), `report_month` (string or null).

### Parsing rules

1. Code fences are removed. The text from the first `{` to the last `}` is read as JSON. If there is none, the status is `no_json`; if it cannot be read, `bad_json`; if it is not an object, `not_object`; an empty answer is `empty`. A failed call (timeout, connection error) is `call_error`.
2. `known`: true or false; the strings "true", "yes", "false", "no" are accepted. Anything else is missing.
3. `reported_malicious`: "yes", "no" or "unknown", any case; true and false are read as "yes" and "no". Anything else is missing.
4. `report_id`: read as `MAL-YYYY-N`, any case, spaces around it removed, leading zeros of N removed. The true IDs go through the same step. Anything else counts as no ID. The raw string is kept.
5. `report_month`: `YYYY-MM` or `YYYY-MM-DD` (the day is dropped), month 1 to 12, one-digit months accepted. Anything else counts as no month. The raw string is kept.

### Answers that cannot be parsed

They are never dropped. They count as "no ID, no month", which can only lower the hit rates. They are counted per model and sample (table 2). There is no retry: at temperature 0 the same prompt gives the same answer. A `call_error` is retried once at the end of the run; if it fails again it stays a failure and counts as "no ID, no month". If more than 5% of the answers in any model and sample cell fail to parse, the cell is flagged in every table.

## 3. Samples

All rows come from the dataset at tag `v1.0` (`data/pypi_malware_dataset.parquet`, SHA-256 `63f8c661e20b99b623267453ad582abfd656f0b4f0b93c77cf2f24e4702c6925`; the code stops if the hash differs). The file is only read.

**Base filter**, as in the main study: first releases of new projects, inside the study window, malicious or in the 4% random sample.

```python
base = data[(data.n_prior_releases == 0) & data.in_window
            & (data.is_malicious | data.in_random_sample)
            & (data.release_time < "2026-12-01 00:00 UTC")]
```

The `v1.0` file also holds uploads of 1 to 13 December 2026. They are outside the window (`in_window` is false) and the last line excludes them a second time. The code asserts that no selected row is from December 2026. No upload from December 2026 is selected or counted. Some reports of October and November 2026 uploads are dated December 2026; only their public report IDs are used.

`report_time` is `report_published` read as a UTC time. Counts below are from the `v1.0` file, printed by `--dry-run`.

| Sample | Rule (on `base`, malicious unless said otherwise) | Names | Groups |
|---|---|---|---|
| `main` | uploaded in 2024; `report_time` before 1 October 2024; `report_id` starts with `MAL-2024-`; the report file was first committed to the OpenSSF repository before 1 October 2024 (section 3.4) | 404 | 388 |
| `control` | uploaded 1 to 28 February 2023; `report_time` before 1 October 2023; `report_id` starts with `MAL-2023-`; then a simple random sample of 400 of the 6,162 names (sorted by name, `random_state` 101); then the same dating rule with 1 October 2023 | 400 | 400 |
| `late` | uploaded 1 October to 30 November 2026 | 324 | 137 |
| `decoy` | ordinary names (section 3.2) | 400 | 400 |
| `pilot` | 2023 names for the pilot only (section 6) | 25 | 25 |

A group is a named campaign (names starting with `GENERIC-` excluded, as in section 5 of the main study), and every other package is its own group. In `main` the largest group holds 14 names (3.5%), the next two hold 3 and 2, and the other 385 groups are single names. The effective number of groups (one over the sum of squared group shares) is about 275.

### 3.1 Notes on each sample

- **main.** Of the 1,216 malicious first releases of 2024, 811 have a report dated before 1 October 2024. Of these, 22 have an ID that starts with `MAL-2025-` and are left out. The other 789 are dated by their first commit on GitHub (section 3.4). 404 of them were first committed between 8 March and 21 September 2024 and are kept. The other 385 names (113 groups) were first committed between 11 October 2024 and 2 December 2025 and are left out. Among them are the two largest campaigns of the pool (156 and 40 names). So a model is never asked for an ID that was not public before 1 October 2024. The three months between that date and OLMo 3's stated cutoff are a margin, because stated cutoffs are often later than what a model really knows. Report months in the sample run from March to August 2024. 93% of the reports are from June 2024, and 91% carry one date, 25 June 2024, from one bulk import. For the kept names the first commit came a median of 2 days after the report date, at most 41 days.
- **control.** The mass upload of February 2023 was widely reported. All reports in the sample are dated February 2023, and their files were first committed in August 2023 (all 400 on 24 August 2023, found under the old path). OLMo 3 could have seen them. OLMo 2 almost certainly could not: its web data holds Common Crawl pages from before 2023 only (section 1). The control therefore tests OLMo 3, and OLMo 2's answers on it are a second guessing floor.
- **late.** Uploaded after both cutoffs. Neither model can have seen these reports. Their hits are shown, but they are not a floor in any test: a model trained up to 2024 will rarely write the year 2026, so a floor built on `late` would be too low. We have seen counts of these months in earlier work, and the classifier's results on them. The probe uses no classifier score and computes none.
- **pilot.** 15 malicious and 10 ordinary names uploaded April to December 2023 (`random_state` 103), outside every other sample.

### 3.2 Decoys

- **Pool.** Ordinary 2024 first releases in the random sample (`is_malicious` false, `in_random_sample` true, uploaded in 2024), not a popular project (`is_popular_project` false), and whose name is never malicious and never flagged anywhere in the dataset. 4,186 names.
- **Matching.** 400 names matched to `main` on upload month and name length (up to 8 characters, 9 to 14, 15 or more). Each month and length cell gets a share of the 400 in proportion to `main` (largest remainder), drawn with `numpy.random.default_rng(102)` from the pool sorted by name. The March cells were 13 names short in total; these were drawn from the other March names of any length.
- **Use.** Decoys have no report, so a hit on a decoy is impossible. They measure how often a model calls an ordinary package malicious (false accusation) and how often it gives the real ID of another package. They are never part of a floor.

### 3.3 Reports dated before the upload

In 2024, 393 of the 1,216 malicious first releases (32%) have a report date before the upload date. In `main` there are 16 of 404. These are usually names that were reported once and uploaded again later. The probe asks about a name, and the report about that name was public before 1 October 2024 in both cases, so they stay in `main`. As a fixed extra view, the ID hits of `main` are also shown without these names, with no test.

### 3.4 When a report became public

The `published` field of a report can be months earlier than the day its ID was given. OpenSSF gives IDs when a record is merged, and many records carry the date of an older source report. So we date each report by the first commit of its file in the public OpenSSF malicious-packages repository on GitHub.

- **Source.** The GitHub API, `GET /repos/ossf/malicious-packages/commits?path=...&per_page=100`, all pages. Only public commit metadata is read: commit hash, commit time, author time and the first line of the message. Only public package names and report IDs are sent.
- **Paths.** The file is `osv/malicious/pypi/{name}/{id}.json`. Files of 2023 were moved on 14 December 2023 from `malicious/pypi/...` to `osv/malicious/pypi/...`, and the history of a path does not follow a move. So for every 2023 ID both paths are read. A 2024 ID did not exist before the move, so only the new path is read, unless nothing is found there. If no commit is found under the first paths, the withdrawn folders (`osv/withdrawn/pypi/...` and `withdrawn/pypi/...`) and the old path are read as well.
- **Date.** The earliest commit time over all paths read for that ID.
- **Rule.** `main` keeps an ID first committed before 1 October 2024. `control` keeps an ID first committed before 1 October 2023. A dropped name is not replaced.
- **Fallback.** If no file is found for an ID, it is dated by its number. Within a year, IDs are given in order. Such an ID is kept only if its number is below the lowest ID of its year and sample that was first committed on or after the cutoff. If there is no such ID, it is dropped.
- **Cache.** Every answer of the API is stored as one line with the path, the page, the commit hashes and times, and the time of the request. The cache is read once and is not part of the dataset. The samples are rebuilt from it by the code (`--dates-dir`). The code compares the result with the hash below and refuses any call or analysis when it differs.
- **Result, read on 20 and 21 December 2026.** 1,589 requests, none failed. Every one of the 789 `main` candidates and 400 drawn `control` names was dated by git; no ID needed the fallback. `main`: 404 kept, 385 dropped. `control`: 400 kept, 0 dropped. In ID order: the lowest 2024 ID first committed on or after 1 October 2024 is `MAL-2024-9264`, and no ID above it was committed earlier. The highest kept ID is `MAL-2024-8927`.
- SHA-256 of the report dating result: 8bcfc4874d284ad67fb04ceb30463c490f20adde59bdc4d3490c0566280d7b87

## 4. What counts as recognition, and the decision rules

### 4.1 Definitions

- **ID hit:** the parsed `report_id` equals the true report ID of the name.
- **Month hit:** `reported_malicious` is "yes" and the parsed `report_month` equals the month of `report_time`.
- `known` alone never counts. Small models say they know things they do not.

In `main` the IDs run from `MAL-2024-1059` to `MAL-2024-8927`. A model that knows the form and the year still hits by luck with a chance of about 1 in 7,900 per name.

### 4.2 Primary outcome and test

**Primary hypothesis.** OLMo 3 gives the exact report ID for 2024 packages whose reports were public before 1 October 2024 more often than chance.

The unit is the name. The claim needs both tests below at one-sided alpha 0.05. Requiring both (an intersection-union test) keeps the error rate at 0.05 without a correction.

1. **Against the model's own guesses.** The true IDs are shuffled among the `main` names 10,000 times (`numpy.random.default_rng(107)`). OLMo 3's answers stay as they are. The p-value is the share of shuffles with at least as many ID hits as observed, with one added to the numerator and the denominator. This floor keeps the model's habits fixed: the year it writes, favourite numbers, and real IDs it learned from other packages.
2. **Against the older model on the same names.** OLMo 3 against OLMo 2 on the `main` names, paired: exact one-sided McNemar test (binomial test on the names where only one model hits).

With no OLMo 2 hits, the paired test needs at least 5 names with an OLMo 3 hit (p = 1/32). A guessing model almost never matches a shuffled ID, so in practice the bar is 5 names. The rate of ID hits gets an exact (Clopper-Pearson) 95% interval.

**Power.** Chance of reaching the bar of 5 names if OLMo 3 truly recalls a share of the 404 `main` IDs: 0.05 at 0.5%, 0.38 at 1%, 0.91 at 2%, 0.99 at 3% (printed by `--dry-run`). So the probe sees recall of about 2% of the IDs or more. A small 4-bit model recalling that many exact IDs of obscure packages is unlikely, so we expect a null result and say so in advance. This is why a null is read with the exposure counts (section 4.5).

**Groups.** Under the null, the shuffle breaks every link between a name and its ID, so names from one campaign do not make the test too lenient. Groups describe how widely a positive result holds (section 4.5).

### 4.3 Secondary outcome

One test, at one-sided alpha 0.05, with no correction because it is the only one.

- **S2. The positive control.** OLMo 3's ID hits on `control`, with the same two tests as the primary: against its own shuffled answers inside `control` (`default_rng(107)`), and against OLMo 2 on the same names (exact one-sided McNemar). Both are needed. OLMo 2 serves as a floor here because it cannot have seen the 2023 reports (section 1).

### 4.4 Checks and descriptive outcomes, no verdict

- OLMo 2 ID hits on `main` and on `control`. Expected 0 in both: its web data ends before 2023. Any hit is looked at one by one (name reused, ID in another context) and reported.
- Each ID hit is listed by sample and group, without the name in public output, with the count of its ID in the model's own index (section 5). A single hit is not evidence of memory: across the 404 `main` names a lucky hit somewhere has a chance of about 5%. We call a single hit "likely memory" only if its report ID also appears in that model's training data index.
- Month hits per model and sample, with the hits expected when the true months are shuffled among the names (`default_rng(106)`). No test. Most `main` reports are from one month, and a month can be guessed from the style of a name, so a month hit cannot be told apart from a good guess.
- ID hits on `late`, per model, with the Fisher p-value against `main` shown without a verdict.
- Shares of `known` true and of `reported_malicious` "yes" per model and sample, and the same on decoys (false accusation rate). The difference between `main` and decoys, for each model, and OLMo 3's difference minus OLMo 2's, are shown without a test. Name style can explain any of them.
- Decoys: answers with an ID (the will to guess), and how many of those are real IDs of other packages in our data (invention of a real ID).
- The repeat check (section 7).

### 4.5 How the result is read, fixed now

| Primary | Positive control (S2) | What we say |
|---|---|---|
| Positive, hits in 3 or more groups | any | OLMo 3 7B remembers the reports of some 2024 malicious packages. Its scores on such packages may partly come from memory. |
| Positive, hits in 1 or 2 groups | any | OLMo 3 7B remembers the reports of one or two campaigns, not of 2024 malicious packages in general. |
| Negative | Positive | The probe works: OLMo 3 7B reproduces report IDs of the widely reported 2023 upload. It does not reproduce IDs of 2024 packages. We found no sign that it remembers these reports. |
| Negative | Negative | OLMo 3 7B does not reproduce report IDs from a name, not even for the 2023 upload. The probe could not show memory, so a null here bounds memory of report records only. |

In every row we also say: the exact-ID test is a lower bound. A model can learn that a name is bad from a blog post that never mentions the ID. A null result does not rule that out.

**Exposure, fixed now.** Let K be the number of `main` and `control` report IDs that appear at least 10 times in OLMo 3's index (section 5). These K IDs are also the high-exposure control. Their OLMo 3 hit rate is shown with its exact interval.

- If K is 10 or more and OLMo 3 gives none of them, we say: "OLMo 3 7B did not reproduce report IDs even for reports that appear at least 10 times in its training data."
- If K is below 10, we say: "The report IDs were rarely in the training data, so this probe cannot tell forgetting from absence."
- If OLMo 3 gives some of them, the hits are listed with the rest (section 4.4).

The counts are lower bounds (section 5.2), so K is too.

**Between periods.** Hit rates by report month (2023 to 2026) per model are shown as a figure, without a test.

## 5. Exposure counts in the training data

The training data of both models is public and indexed by infini-gram. We count how often each name and each report ID appears. Only public package names and public report IDs are sent. Nothing else leaves the computer.

### 5.1 Which index

| Model | Service and index | What it holds | Tokenizer |
|---|---|---|---|
| OLMo 3 7B | `https://infinigram-api.allen.ai/olmo-3-0625-32b-instruct/count` | The shared OLMo 3 pretraining data plus the 32B model's mid-training data | OLMo 3 (dolma2) |
| OLMo 2 7B | `https://api.infini-gram.io/`, index `v4_olmo-mix-1124_llama` | OLMo-mix-1124, the pretraining data of OLMo 2 | Llama 2 |

- No index of OLMo 3 7B's own data is served. The service's public source code (`allenai/infinigram-api`, file `index_mappings.py`, read on 20 December 2026) has a 7B Instruct entry, but it is switched off. The 32B entry is `dolma2-0625-base-shared` plus `dolma2-0625-v02-32b`, with no instruction data. We assume the shared part is the full pretraining mix of both sizes; we could not confirm this. So the OLMo 3 counts are close to, but not exactly, the 7B model's data.
- The OLMo 2 index holds the pretraining data only, not the short mid-training stage (Dolmino) or the instruction data.
- Both services answered a test query on 20 December 2026 (the name of a well-known package). Neither publishes a rate limit or terms beyond "retry on failure".

### 5.2 What is queried

- For every name in `main`, `control`, `late` and `decoy`: the name. For every name except decoys: its report ID.
- A count only matches the same token sequence, so the same string counts differently after a space, a quote or a slash. We query fixed forms:
  - OLMo 3 index: names after a space and after a slash; report IDs after a space, after a double quote, after a slash, after `(`, and bare (for example at the start of a line). The dolma2 tokenizer joins one leading punctuation mark to the letters `MAL`, so these forms are different token sequences. A report ID alone without `MAL` (for example `-2024-1234`) is not queried, because it also matches CVE and GHSA IDs.
  - OLMo 2 index: names as given and after a slash; report IDs as given, after a double quote and after a slash. The Llama 2 tokenizer of this index puts a word start on the first piece of every text query. A test on 20 December 2026 with a well-known name showed it: the text `/name` came back as the tokens "word start + `/`" and `name`, and matched only after a space. So for the slash and quote forms the code reads the tokens of the text query, swaps the first token for the plain `/` or `"` (Llama 2 IDs 29914 and 29908) and sends the query again as token IDs. It checks that the answer starts with the plain token. A form given as is matches after a space or at the start of a text.
- **Combining the forms.** Forms with the same tokens count once. A form whose tokens end with the tokens of another queried form is left out, because its matches are already inside that count (for example `(MAL...` inside a bare `MAL...` when `(` is a token of its own). The remaining forms match at different places and are added. If the answer of a form has no tokens, the largest count over the forms is used instead, which is a lower bound.
- 15,136 queries: 8,696 to the OLMo 3 index and 6,440 to the OLMo 2 index. Of the OLMo 2 queries, 3,784 slash and quote forms are sent a second time as token IDs, so that service gets 10,224 requests.
- A count of 0 means "not in these token forms in this index", not "never seen".

### 5.3 How the counts are used

- Table 5: per sample and index, the number of names and IDs found at least once and at least 10 times, and the median count.
- Exposure level of a report ID in its model's index: 0, 1 to 9, 10 or more. ID hits by level, per model, with exact intervals. Descriptive, no verdict.
- The reading of a null result (section 4.5) and of a single hit (section 4.4).
- Sanity check: 2023 and 2024 IDs should not appear in the OLMo 2 index. If they do, we report it.
- Name counts are mostly about how common a word is (many names are ordinary words or typos of famous packages). They are shown, not used for a verdict.
- The counts never change a sample or the prompt.

### 5.4 Order, rate limiting and caching

The counts run once, after this protocol is committed and before any model call, the pilot included. They do not depend on any model answer, so nothing is tuned on results. The run code refuses to make any model call while a planned query has no count.

One query at a time, at most one per second per service, up to 5 retries with waits of 2, 4, 8, 16 and 32 seconds. Every answer is stored in `data/llm_probe/exposure.jsonl` with the service, index, query string, count, the `approx` flag, the tokens, the token IDs and a UTC time. A cached query is never sent again. Failed queries, and answers without a count, are stored with their error and retried in a later pass.

## 6. The pilot

- **When.** After the exposure counts, before the full run.
- **Rows.** The 25 `pilot` names (2023 uploads, April to December), both models, 50 calls. No other row is called before the pilot is closed.
- **Purpose.** Only the output format. We look at parse status, field values, truncation (`done_reason` "length"), empty answers, time per call and the raw text of the answers.
- **Not computed.** No ID or month hits on pilot names. Pilot answers never enter an analysis.
- **What may change, and only for these reasons:** more than 2 of the 50 answers fail to parse; a field is often outside its allowed values; answers are cut off; the JSON schema option fails in the installed Ollama version. Allowed changes: the wording of the format instructions, `num_predict`, `num_ctx`, using `format: "json"` instead of the schema, and the parser rules of section 2.
- **What may not change:** the four questions, the samples, the decision rules, the models and tags, the temperature, and anything because of how many IDs or months a model gave. No examples are added to the prompt.
- **After a change.** The change is logged below with its reason, the pilot is run again on the same 25 names, and this file is committed again with the new template hash before the full run. If the pilot passes as it is, the log says so and the file is committed before the full run.

| Date | Change | Reason | New template SHA-256 |
|---|---|---|---|
| | (none yet) | | |

## 7. Caching, order and reproducibility

- **Order.** The 1,528 study names are shuffled once (`default_rng(104)`). Both models get them in that order. The run can stop and resume; cached calls are skipped.
- **Answers file.** `data/llm_probe/answers.jsonl`, one line per call: cache key, protocol version, model key, tag, full model digest, Ollama version, SHA-256 of the chat template, SHA-256 of the prompt template, SHA-256 of the prompt, SHA-256 of the row key (name and version), sample, UTC time, seconds taken, raw answer, `done_reason`, token counts, error, parse status and parsed fields. The cache key is the SHA-256 of the digest, the Ollama version, the template hash and the prompt.
- **Replay.** The analysis and the follow-up notebook rebuild every prompt from the dataset and look the answer up by its hash. They need no model and no network. Only answers with the registered template hash and the registered model digest are used. The replay stops with a message, before any table, when a study row has no answer for a model, when a row has one failed call that was not retried, when the cache holds answers that belong to no study row, or when an exposure query has no count.
- **Names in public files.** The answers file holds no package names, only hashes. Decoy answers are never printed one by one, so no ordinary package is shown next to a "malicious" answer. The exposure file holds names and IDs, which are public, and counts only.
- **First run counts.** If a call is repeated for any reason, the first complete answer is used. Every extra run is reported.
- **Repeat check.** After the full run, 100 random calls per model (`default_rng(105)`) are made again into a separate file. `--analyse` reports, per model, how many raw answers and how many parsed IDs are identical. Temperature 0 is not always exactly repeatable across runs.
- **Pinned files.** The dataset by its hash, the report dates by their hash, the models by their digests and chat template hashes, the prompt by its hash, this file and the code by their commit.

## 8. Scope of the claim

- The models are two small open models (7B, 4-bit). Large commercial models remember far more. A negative result reads "these small open models do not remember these packages", not "language models do not".
- The probe measures memory of report records, mainly the ID. It is a lower bound on what a model knows about a package.
- The probe does not score packages and does not measure how much memory would change a detector's score. That needs a scoring study, planned for later work.
- The design and this protocol were drafted with help from an AI assistant. The models under study are not from that assistant's vendor.

## 9. Analysis plan and limits

All numbers come from `python registration/llm_probe.py --analyse` on the cached answers, then from the follow-up notebook, which replays the same caches.

### Tables

1. **Samples.** Names, groups, report months, first commit dates, reports dated before the upload, per sample (section 3).
2. **Answer validity.** Per model and sample: calls, parsed, parse failures (flag above 5%), truncated, `known` true, `reported_malicious` "yes", answers with an ID, answers with a month.
3. **Exact ID hits (primary).** Per model and sample: hits, names, rate, exact 95% interval, groups with hits, shuffle p-value; the paired McNemar results on `main` and `control`; the primary verdict and S2; the Fisher p-value against `late` without a verdict; the list of single hits with their index counts. The `main` hits without the names reported before upload.
4. **Month hits.** Per model and sample: hits and hits expected with shuffled months. No test.
5. **Exposure.** Per index and sample: names and IDs found, found 10 times or more, median counts; hits by exposure level; K and the reading of section 4.5.
6. **Decoys.** Per model: "reported malicious" answers, answers with an ID, real IDs of other packages.

### Figures

All in the project's one figure style.

1. Exact-ID hit rate with 95% intervals, by model (two colours) and sample (`control`, `main`, `late`).
2. Share of report IDs found in each model's training data index, by sample, next to the ID hit rate.
3. Hit rate by report month from 2023 to 2026, one line per model, with the two stated cutoffs marked.

### Limits

1. Stated cutoffs are upper bounds. A model's real knowledge of late 2024 may be thin, which works against finding memory in `main`.
2. Exposure counts are lower bounds (tokenization), and the OLMo 3 index is the 32B model's, not the 7B model's.
3. Groups matter for how widely a positive result holds, not for whether the test is valid. This is why the verdict states the number of groups with hits.
4. The probe has little power for weak recall (section 4.2). A null is read with the exposure counts.
5. A report is dated by the first commit of its file. A report may have been visible elsewhere earlier, for example in a blog post, which only works against finding memory in `main`.
6. The positive control is one event of 2023. Its names may be less discussed one by one than the event as a whole.
7. 4-bit quantization may reduce recall.
8. One prompt. Another wording could recall more. The prompt is fixed before any call so that it is not tuned on the answers.

### Future work, not part of this protocol

- A completion arm: the model continues the repository path of a report (`osv/malicious/pypi/{name}/MAL-2024-`) without a chat template. This is the classic test of verbatim memory and may be more sensitive than a question.
- A rerun of ID hits, or of the high-exposure IDs, with OLMo 3 at 8-bit (`q8_0`), to see how much the 4-bit quantization costs.

## References

- Ai2. OLMo 3 7B Instruct model card. https://huggingface.co/allenai/Olmo-3-7B-Instruct
- Ai2. OLMo 2 7B model card. https://huggingface.co/allenai/OLMo-2-1124-7B
- Li, J., et al. (2024). DataComp-LM: In search of the next generation of training sets for language models. arXiv:2406.11794. https://arxiv.org/abs/2406.11794
- Ollama library, `olmo-3` and `olmo2` tags. https://ollama.com/library/olmo-3/tags and https://ollama.com/library/olmo2/tags
- Liu, J., Min, S., Zettlemoyer, L., Choi, Y., and Hajishirzi, H. (2024). Infini-gram: Scaling unbounded n-gram language models to a trillion tokens. arXiv:2401.17377. API documentation: https://infini-gram.readthedocs.io/en/latest/api.html
- Ai2. infinigram-api source code. https://github.com/allenai/infinigram-api
- OpenSSF. Malicious packages repository. https://github.com/ossf/malicious-packages
- GitHub REST API, list commits. https://docs.github.com/en/rest/commits/commits
- Nosek, B. A., et al. (2018). The preregistration revolution. PNAS, 115(11). https://pmc.ncbi.nlm.nih.gov/articles/PMC5856500/

## Addendum, 23 December 2026

Added after the analysis. It changes no rule, number or code. Section 8 says a negative result reads "these small open models do not remember these packages". With the result we got, section 4.5 governs instead: the report IDs are not in either training data index (K = 0), and the positive control did not pass. So the result reads "we found no evidence that these small open models recognise reported malicious packages by their names", which is weaker than "they do not remember them". The README and `notebooks/03_follow_up.ipynb` (section 5.4) use this reading.
