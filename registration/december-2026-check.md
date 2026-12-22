# Registered check on uploads of December 2026

This file is committed before the December 2026 uploads are added to the dataset. Its commit date is the proof of that. It fixes what will be measured, what we expect, and how the result will be read, so that the result cannot be explained away afterwards.

## 1. The question

Does the detector, frozen as it was on 14 December 2026, keep the performance it showed on the main test period when it scores uploads that no run has ever seen?

## 2. What is scored

- **Models.** The three models of the study with the settings chosen in section 4, fitted on uploads of 2023 and 2024 from the dataset at tag `v1.0`. Nothing is refitted on the rebuilt dataset and nothing is tuned again. Before December is scored, the code must reproduce the main test result from the `v1.0` rows (ROC-AUC 0.9038 for the boosted trees); if it does not, December is not scored until the difference is found and reported.
- **Rows.** First releases of new projects (`n_prior_releases == 0` at the rebuild) uploaded from 1 to 31 December 2026, UTC: the malicious ones and the 4% sample of ordinary ones, chosen by the same rule as the rest of the dataset (the bucket of the name's fingerprint is below 4). The late period of the study stays 1 October to 30 November 2026; December is scored on its own.
- **Labels.** The OpenSSF malicious-packages reports at the rebuild. The rebuild reads the reports and the PyPI table on or after 8 January 2027, so every December upload has had at least 7 days to be reported. The commit of the reports, the date of the rebuild and the resulting label age are reported with the result.
- **Threshold.** The alarm threshold of section 5.4 as a fixed number: 0.34135975613306496. It is not computed again.
- **Code.** The code that scores December is committed to this repository before the rebuild, and its SHA-256 is added to this file in the same commit. Group bootstrap as in section 5: whole campaigns and exact copies drawn together, 2,000 draws, seed 0.
- **Used once.** December is scored once. If the rebuild or the scoring has to be repeated because of a technical error, every run is reported.

## 3. What we have already seen

We have seen the main test period (January 2025 to September 2026) and the late period (October and November 2026), including their monthly results. We also ran the decision rule below on each of those 23 months, to check that it can give an answer (section 6). We have not seen any upload of December 2026.

## 4. What we expect, and why

In the past months the score moved mainly with the campaign mix, not with the age of the labels:

- The late period scored 0.830, below the main test result of 0.904. Most of that gap is one campaign of 99 packages that the model ranks low. Without it the late period scores 0.868.
- Young labels do not pull the score down in this design. Only about 1 in 25 unreported malware packages lands in the ordinary sample, and malware that is reported late is the harder kind, so young labels remove hard cases. Giving every test malware package a label age like December's moved the score from 0.904 to 0.907.

So December can land anywhere a single month has landed before, depending on whether a large campaign that the model misses falls in it.

**Main expectation:** December is consistent with the main test result (outcome "inside" below). Of the 23 past months, 20 were inside, 2 below and 1 above.

## 5. How the result is read

**Main rule** (a prediction interval, as in Patil, Peng and Leek, 2016). With the ROC-AUC of the boosted trees:

- reference: 0.904, the main test result, with s_ref = 0.0057, the standard deviation of its bootstrap draws;
- December: its ROC-AUC, with s_dec = the standard deviation of its own bootstrap draws;
- band: 0.904 ± 1.96 × √(s_ref² + s_dec²). With s_dec = 0.03 the band is about 0.844 to 0.964.

Outcomes: **below** the band (worse than the main test, beyond chance), **inside** (consistent with it), **above** (better). The rule always gives one of the three. "Inside" with a wide band is weak evidence of no change, and we will say so.

**Floor claim:** the detector still works on fresh uploads if the lower end of December's 95% interval is at least 0.70. It held in all 23 past months.

**Size.** If December has fewer than 50 malicious packages or fewer than 30 groups of malicious packages (campaigns and exact copies count as one group), the result is reported without a verdict. Between 50 and 100 malicious packages it is read with care: about 100 events is the usual minimum for checking how well a model ranks (Riley et al., 2024).

**One large campaign.** If one campaign holds 20% or more of December's malware, the verdict stays on all rows, and the result without that campaign is reported next to it.

**Secondary expectations** (reported next to the result, no verdict):

1. The boosted trees score a higher ROC-AUC than logistic regression. This held in 21 of the 23 past months.
2. At most 1.5% of the sampled ordinary December packages are above the threshold, that is at most about 15 of about 1,000. Past months ranged from 0.11% to 3.44%; this guards against a return to the levels of early 2025.
3. The share of December malware above the threshold is reported with its interval, without an expected range.

## 6. Label checks made at the same rebuild

- **Counts first.** Since `v1.0`: how many packages of the main test and late periods are newly reported, how many sampled ordinary packages became malicious, and how many labels were withdrawn. We expect about 10 new labels in the late period. That many can move its ROC-AUC by about 0.005 at most, up or down, so no score change is claimed from it.
- **Newly reported packages.** Their scores are compared with those of packages reported earlier in the same months. Late reports are expected to score lower.
- **Withdrawn labels.** A withdrawn package counts as not reported: it joins the ordinary sample only if its name falls in the 4% sample. The counts are reported.
- **Completeness of December.** Before scoring, the daily number of new projects in December is compared with November. Days with fewer than half of November's median are listed with the result.

## 7. Registered now, scored in spring 2027

- **The same December rows later.** The list of December rows (name and version) is fixed at the rebuild. On or after 1 April 2027 the same rows are scored again with the reports of that day, to show how much the result changes when the labels are mature.
- **A pooled check.** First releases of December 2026 to February 2027 together, scored once on or after 1 May 2027, so that every upload has had at least 60 days to be reported. The same models, threshold, rule and bootstrap.

## 8. What would change our conclusions

A result below the band, or a failed floor claim, would mean that the detector does not keep its performance on the newest uploads. It would be reported in the study's limitations as it is, and no model, setting or threshold would be changed because of it.

## References

- Patil, P., Peng, R. D., and Leek, J. T. (2016). What should researchers expect when they replicate studies? A statistical view of replicability in psychological science. Perspectives on Psychological Science, 11(4). https://pmc.ncbi.nlm.nih.gov/articles/PMC4968573
- Riley, R. D., et al. (2024). Evaluation of clinical prediction models (part 3): calculating the sample size required for an external validation study. BMJ. https://ora.ox.ac.uk/objects/uuid:f9e50af0-9290-42b1-97f3-fe430a911ac0/files/snz806186n
- Hofman, J. M., et al. (2023). Pre-registration for predictive modeling. arXiv:2311.18807. https://arxiv.org/abs/2311.18807
- Nosek, B. A., et al. (2018). The preregistration revolution. PNAS, 115(11). https://pmc.ncbi.nlm.nih.gov/articles/PMC5856500/

## Scoring code

`registration/december_check.py`, SHA-256 `d3bf8a7cc19019346a28326b3dee7b04b5aceb764576b9f561846e55f37b9fee`.

## Clarifications added before the rebuild

Added on 20 December 2026, together with the scoring code and before any December row was opened. They fix how three points above are read in the code. None of them changes a rule.

- "One campaign" in the dominance rule means the largest bootstrap group in December: a named campaign or a set of exact metadata copies. This rule only adds a reported view and never changes the outcome.
- If December is below the minimum size, no outcome is given and the floor claim is not judged either.
- The completeness check uses the count of all new projects per day, because it compares December days with the median day of November.
- The script also reports ROC-AUC with the new labels for the main test period and the late period. This is a description only. No change is claimed from it, and it decides nothing.

Added on 22 December 2026, still before any December row was opened. Neither point changes a rule, a number or the scoring code.

- The reproduction step of section 2 (ROC-AUC 0.9038 for the boosted trees) is run with Python 3.13 and the pinned versions in `requirements.txt`. The older library versions that Google Colab provides by default give 0.901, so the script stops there by design. The tolerance is not loosened. The December check is run in the pinned environment only.
- The monthly analyses behind sections 3 and 4 (the 23 past months, the late period without the campaign of 99 packages, and the label age adjustment) were run before this file was committed, but their code and outputs are not yet in this repository.

Added on 23 December 2026, still before any December row was opened. It changes no rule, number or scoring code.

- Section 3 says that most of the late period's gap is one campaign of 99 packages. The numbers in the same sentence give about half: the gap from 0.904 is 0.074, and removing the campaign closes 0.038 of it. "About half" is the accurate reading. The late period with and without the campaign is now reproduced in `notebooks/03_follow_up.ipynb`, section 5.2, check (f): 0.830 and 0.868.
