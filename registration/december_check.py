"""Score the uploads of December 2026 once, as registered in december-2026-check.md.

The script fits the three models of the study on the rows of the dataset at tag v1.0,
checks that the boosted trees reproduce the main test result (ROC-AUC 0.9038) and stops
if they do not. Only then does it read the rebuilt dataset, check that December is
complete, score December 1 to 31, 2026 on its own and read the result by the registered
rules. It also makes the label checks of section 6 of the registration.

Every line of the report is printed and written to a results file that is never
overwritten. Each run is also added to a run log in the same folder.

The real run, after the rebuild (tag v2.0):

    python registration/december_check.py \\
        --rebuilt <rebuilt pypi_malware_dataset.parquet, path or URL> \\
        --build-info <its build_info.json, path or URL> \\
        --new-projects-per-day <its new_projects_per_day.csv, path or URL> \\
        --out <folder for the results>

A test run on a month that has already been seen, in place of December:

    python registration/december_check.py --stand-in-month 2026-11 \\
        --v1 data/pypi_malware_dataset.parquet --rebuilt data/pypi_malware_dataset.parquet

In a test run every output line starts with TEST RUN, and no upload from 1 December 2026
on enters any computation.
"""
import argparse
import datetime as dt
import hashlib
import io
import json
import platform
import re
import sys
import urllib.request
from pathlib import Path

import numpy as np
import pandas as pd
import sklearn
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.feature_extraction.text import CountVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score
from sklearn.pipeline import Pipeline, make_pipeline
from sklearn.preprocessing import FunctionTransformer, OneHotEncoder, StandardScaler
from sklearn.tree import DecisionTreeClassifier

# The dataset of the study, pinned to tag v1.0, with its size and checksum.
V1_URL = ("https://raw.githubusercontent.com/KhaledSaeed18/pypi-malicious-package-detection/"
          "v1.0/data/pypi_malware_dataset.parquet")
V1_SIZE = 17_683_092
V1_SHA256 = "63f8c661e20b99b623267453ad582abfd656f0b4f0b93c77cf2f24e4702c6925"
V1_SHAPE = (332642, 55)

# The 5,000 most downloaded PyPI packages of December 2022, used by one feature.
KNOWN_NAMES_URL = "https://raw.githubusercontent.com/hugovk/top-pypi-packages/2022.12/top-pypi-packages-30-days.min.json"
KNOWN_NAMES_SHA256 = "8f5ff044dbde0f6cf3df3a688af1887561035031f26c911363b1466d06043f2b"

# Fixed numbers of the registration.
REPRODUCED_AUC = 0.9038
REFERENCE_AUC = 0.904
S_REF = 0.0057
THRESHOLD = 0.34135975613306496
FLOOR = 0.70
MIN_MALICIOUS = 50
MIN_GROUPS = 30
CAREFUL_BELOW = 100
DOMINANT_SHARE = 0.20
FALSE_ALARM_CAP = 0.015
DRAWS = 2000
SEED = 0
Z = 1.96

# Periods of the study, in UTC.
UTC = "UTC"
TRAIN_END = pd.Timestamp("2025-01-01", tz=UTC)
TEST_END = pd.Timestamp("2026-10-01", tz=UTC)
LATE_END = pd.Timestamp("2026-12-01", tz=UTC)
DECEMBER = pd.Period("2026-12", freq="M")
EARLIEST_REBUILD = pd.Timestamp("2027-01-08", tz=UTC)
REBUILD_END = "2027-01-01"

BOOSTED = "gradient-boosted trees"
LOGISTIC = "logistic regression"
TREE = "decision tree"

NEEDED_COLUMNS = [
    "pkg", "version", "release_time", "name_raw", "summary", "summary_len", "description_len",
    "description_type", "has_author", "has_author_email", "email_domain", "has_maintainer",
    "has_maintainer_email", "license_text", "license_len", "keywords_len", "n_classifiers",
    "classifiers", "has_home_page", "home_page_host", "has_download_url", "n_project_urls",
    "requires_python", "n_requires_dist", "requires_dist", "uploaded_via", "packagetype", "file_size",
    "n_prior_releases", "is_malicious", "campaign", "in_window", "in_random_sample"]


class Report:
    """Collects the report lines. In a test run every line starts with TEST RUN."""

    def __init__(self, test_run):
        self.prefix = "TEST RUN | " if test_run else ""
        self.lines = []

    def __call__(self, text=""):
        for line in str(text).split("\n"):
            line = self.prefix + line
            print(line, flush=True)
            self.lines.append(line)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def read_bytes(source):
    """Read a local file or a URL into memory."""
    if re.match(r"https?://", str(source)):
        with urllib.request.urlopen(str(source)) as response:
            return response.read()
    path = Path(source)
    if not path.is_file():
        raise SystemExit(f"Stopped: the file {source} does not exist.")
    return path.read_bytes()


# The rows, features and models below are the same as in the study and the follow-up notebook.

KNOWN_FORMATS = ["text/markdown", "text/x-rst", "text/plain"]
COUNT_COLUMNS = ["summary_len", "description_len", "license_len", "keywords_len",
                 "n_classifiers", "n_project_urls", "n_requires_dist", "file_size"]
METADATA_COLUMNS = COUNT_COLUMNS + ["summary", "description_format", "license_text", "classifiers",
                                    "requires_dist", "requires_python", "email_domain", "home_page_host",
                                    "packagetype", "upload_tool"]
FREE_MAIL = {"gmail.com", "outlook.com", "hotmail.com", "yahoo.com", "proton.me", "protonmail.com",
             "qq.com", "163.com", "icloud.com", "gmx.de", "gmx.com", "mail.ru", "yandex.ru"}
CODE_HOSTS = {"github.com", "www.github.com", "gitlab.com", "bitbucket.org", "gitee.com",
              "codeberg.org", "sourceforge.net"}
SIZES = COUNT_COLUMNS
SMALL_NUMBERS = ["name_length", "name_digits", "name_separators", "name_randomness",
                 "version_first_number", "version_parts", "version_length"]
FLAGS = ["has_author", "has_author_email", "has_maintainer", "has_maintainer_email", "has_home_page",
         "has_download_url", "has_requires_python", "has_summary", "has_description", "has_license",
         "has_keywords", "name_near_known"]
CATEGORIES = ["packagetype", "description_format", "upload_tool", "mail_group", "host_group"]
MIN_ROWS = 20


def study_rows(data):
    """First releases inside the build window that are malicious or in the 4% sample."""
    keep = ((data["n_prior_releases"] == 0).fillna(False)
            & data["in_window"].fillna(False).astype(bool)
            & (data["is_malicious"].fillna(False).astype(bool) | data["in_random_sample"].fillna(False).astype(bool)))
    rows = data[keep].copy()
    rows["is_malicious"] = rows["is_malicious"].fillna(False).astype(bool)
    return rows.sort_values("release_time", kind="mergesort").reset_index(drop=True)


def clean(rows):
    # The fixed cleaning rules of section 3.3 of the study.
    rows = rows.copy()
    main_part = rows["description_type"].str.split(";").str[0].str.strip().str.lower()
    rows["description_format"] = main_part.where(main_part.isin(KNOWN_FORMATS), "other")
    rows.loc[rows["description_type"].isna(), "description_format"] = "empty"
    rows["upload_tool"] = rows["uploaded_via"].str.split("/").str[0].fillna("empty")
    rows[COUNT_COLUMNS] = rows[COUNT_COLUMNS].fillna(0).astype(float)
    return rows


def normalize_name(name):
    # PyPI treats "-", "_" and "." in names as the same sign and ignores case.
    return re.sub(r"[-_.]+", "-", str(name).lower())


def one_letter_removed(name):
    return {name[:i] + name[i + 1:] for i in range(len(name))}


class NameFeatures:
    """The two name features that need the list of known names."""

    def __init__(self, top_packages):
        known = {normalize_name(row["project"]) for row in top_packages}
        self.known = {name for name in known if len(name) >= 6}
        self.variants = set(self.known)
        for name in self.known:
            self.variants |= one_letter_removed(name)

    def near_known_name(self, name):
        # 1 when the name is one typing error away from a known name.
        name = normalize_name(name)
        if name in self.known:
            return 0
        return int(name in self.variants or bool(one_letter_removed(name) & self.variants))


def name_randomness(name):
    # Entropy of the letters of the name.
    name = normalize_name(name)
    counts = pd.Series(list(name)).value_counts()
    shares = counts / len(name)
    return float(-(shares * np.log2(shares)).sum()) if len(name) else 0.0


def three_groups(values, special, special_label):
    result = pd.Series("other", index=values.index)
    result[values.isin(special)] = special_label
    result[values.isna()] = "empty"
    return result


def classifier_list(text):
    # Entries that name a Python version are removed, because they follow the calendar.
    entries = [entry.strip() for entry in str(text or "").split("|") if entry.strip()]
    return "|".join(entry for entry in entries if not re.match(r"Programming Language :: Python :: \d", entry))


def dependency_list(text):
    names = [re.match(r"\s*([A-Za-z0-9._-]+)", item) for item in str(text or "").split("|")]
    return "|".join(match.group(1).lower() for match in names if match)


def build_features(rows, names):
    # The 34 features of section 3.4 of the study.
    rows = clean(rows)
    features = pd.DataFrame(index=rows.index)
    for column in COUNT_COLUMNS:
        features[column] = rows[column]
    for column in ["has_author", "has_author_email", "has_maintainer", "has_maintainer_email",
                   "has_home_page", "has_download_url"]:
        features[column] = rows[column].fillna(False).astype(int)
    features["has_requires_python"] = rows["requires_python"].notna().astype(int)
    for column in ["summary_len", "description_len", "license_len", "keywords_len"]:
        features["has_" + column.replace("_len", "")] = (rows[column] > 0).astype(int)
    name = rows["name_raw"].fillna("").astype(str)
    features["name_length"] = name.str.len()
    features["name_digits"] = name.str.count(r"\d")
    features["name_separators"] = name.str.count(r"[-_.]")
    features["name_randomness"] = name.map(name_randomness)
    features["name_near_known"] = name.map(names.near_known_name)
    version = rows["version"].fillna("").astype(str)
    features["version_first_number"] = version.str.extract(r"(\d+)")[0].astype(float).clip(upper=100).fillna(-1)
    features["version_parts"] = version.str.split(".").str.len()
    features["version_length"] = version.str.len()
    features["packagetype"] = rows["packagetype"].fillna("empty")
    features["description_format"] = rows["description_format"]
    features["upload_tool"] = rows["upload_tool"]
    features["mail_group"] = three_groups(rows["email_domain"], FREE_MAIL, "free mail provider")
    features["host_group"] = three_groups(rows["home_page_host"], CODE_HOSTS, "code hosting site")
    features["classifier_list"] = rows["classifiers"].map(classifier_list)
    features["dependency_list"] = rows["requires_dist"].map(dependency_list)
    return features


def split_list(text):
    return [entry for entry in text.split("|") if entry]


def one_column_per_value():
    return CountVectorizer(tokenizer=split_list, token_pattern=None, lowercase=False, binary=True, min_df=MIN_ROWS)


def make_preprocessor():
    # The preparation step of section 3.5, fitted on the rows the pipeline is fitted on.
    return ColumnTransformer([
        ("sizes", make_pipeline(FunctionTransformer(np.log1p, feature_names_out="one-to-one"), StandardScaler()), SIZES),
        ("small_numbers", StandardScaler(), SMALL_NUMBERS),
        ("flags", "passthrough", FLAGS),
        ("categories", OneHotEncoder(min_frequency=MIN_ROWS, handle_unknown="infrequent_if_exist",
                                     sparse_output=False), CATEGORIES),
        ("classifiers", one_column_per_value(), "classifier_list"),
        ("dependencies", one_column_per_value(), "dependency_list"),
    ], sparse_threshold=0)


def chosen_models():
    # The settings chosen in section 4.5 of the study, as fixed numbers. No tuning is rerun.
    uses_alpha = tuple(int(part) for part in sklearn.__version__.split(".")[:2]) >= (1, 10)
    penalty = {"alpha": 1 / 4.0} if uses_alpha else {"C": 4.0}
    return {
        TREE: DecisionTreeClassifier(max_depth=10, min_samples_leaf=50, class_weight="balanced", random_state=SEED),
        LOGISTIC: LogisticRegression(class_weight="balanced", max_iter=2000).set_params(**penalty),
        BOOSTED: HistGradientBoostingClassifier(learning_rate=0.05, max_iter=300, max_leaf_nodes=31,
                                                class_weight="balanced", early_stopping=False, random_state=SEED),
    }


def group_names(rows):
    # The bootstrap groups of section 5.1 of the study. A malicious package is drawn with its
    # campaign, or with its exact metadata copies. Each ordinary package is its own group.
    campaign = rows["campaign"].fillna("").astype(str)
    has_campaign = ((campaign != "") & ~campaign.str.startswith("GENERIC-")).to_numpy()
    same_metadata = "copy " + clean(rows)[METADATA_COLUMNS].astype(object).fillna("").astype(str).agg("|".join, axis=1)
    malicious_group = np.where(has_campaign, "campaign " + campaign, same_metadata)
    own_group = np.array(["row " + str(number) for number in range(len(rows))])
    return np.where(rows["is_malicious"].astype(bool), malicious_group, own_group)


def bootstrap(y, score, groups):
    """2,000 draws of whole groups with seed 0. Returns the ROC-AUC and the share of malware caught per draw."""
    members = pd.Series(np.arange(len(y))).groupby(groups).apply(np.array).tolist()
    random_state = np.random.RandomState(SEED)
    aucs, caught = [], []
    for _ in range(DRAWS):
        rows = np.concatenate([members[i] for i in random_state.randint(0, len(members), len(members))])
        positives = y[rows].sum()
        # A draw with only one class has no ROC-AUC. It is skipped and counted.
        if 0 < positives < len(rows):
            aucs.append(roc_auc_score(y[rows], score[rows]))
            caught.append(float((score[rows][y[rows] == 1] > THRESHOLD).mean()))
    return np.array(aucs), np.array(caught)


def read_rule(auc, draws):
    """The registered prediction-interval rule and the floor claim."""
    s_month = float(draws.std())
    half = Z * np.sqrt(S_REF ** 2 + s_month ** 2)
    low_band, high_band = REFERENCE_AUC - half, REFERENCE_AUC + half
    outcome = "below" if auc < low_band else ("above" if auc > high_band else "inside")
    low, high = np.quantile(draws, [0.025, 0.975])
    return {"auc": auc, "s": s_month, "band": (low_band, high_band), "outcome": outcome,
            "interval": (float(low), float(high)), "floor met": bool(low >= FLOOR)}


def parse_arguments():
    parser = argparse.ArgumentParser(description="The registered December 2026 check.")
    parser.add_argument("--v1", default=V1_URL, help="the v1.0 dataset, path or URL (default: the pinned link)")
    parser.add_argument("--rebuilt", required=True, help="the rebuilt dataset, path or URL")
    parser.add_argument("--build-info", help="build_info.json of the rebuilt dataset, path or URL")
    parser.add_argument("--new-projects-per-day", help="new_projects_per_day.csv of the rebuild, path or URL")
    parser.add_argument("--known-names", default=KNOWN_NAMES_URL, help="the known names list, path or URL")
    parser.add_argument("--out", default="december_check_output", help="folder for the results")
    parser.add_argument("--stand-in-month", help="TEST ONLY: score this month (YYYY-MM, before 2026-12) in place of December")
    return parser.parse_args()


def main():
    args = parse_arguments()
    test_run = args.stand_in_month is not None
    say = Report(test_run)
    started = dt.datetime.now(dt.timezone.utc)
    script_hash = sha256(Path(__file__).read_bytes())

    # Every frame that can hold rows from 1 December 2026 on passes this guard in a test run.
    def guard(frame, what):
        if test_run and len(frame):
            assert frame["release_time"].max() < LATE_END, f"An upload from December 2026 entered {what}."
        return frame

    if test_run:
        month = pd.Period(args.stand_in_month, freq="M")
        assert month.end_time.tz_localize(UTC) < LATE_END, "The stand-in month must end before 1 December 2026."
        name = f"stand-in month {month} (in place of December 2026)"
    else:
        month = DECEMBER
        name = "December 2026"
    month_start = month.start_time.tz_localize(UTC)
    month_end = (month + 1).start_time.tz_localize(UTC)
    previous = month - 1

    say("Registered check on uploads of December 2026 (registration/december-2026-check.md)")
    if test_run:
        say(f"This is a TEST RUN. It scores the {name}. It is not the registered result.")
    say(f"Started: {started.isoformat(timespec='seconds')}")
    say(f"Script: {Path(__file__).name}, SHA-256 {script_hash}")
    say(f"Python {platform.python_version()}, numpy {np.__version__}, pandas {pd.__version__}, scikit-learn {sklearn.__version__}")
    say(f"Arguments: v1 = {args.v1}; rebuilt = {args.rebuilt}; build info = {args.build_info}; "
        f"new projects per day = {args.new_projects_per_day}; known names = {args.known_names}")
    say()

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = started.strftime("%Y%m%dT%H%M%SZ")
    base = f"TEST_{month}_december_check_{stamp}" if test_run else f"december_check_{stamp}"
    results_path = out_dir / f"{base}.txt"
    assert not results_path.exists(), f"{results_path} exists already. Results are never overwritten."

    def finish(outcome, code):
        say()
        say(f"Finished: {dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds')}")
        say(f"Results file: {results_path.name}")
        results_path.write_text("\n".join(say.lines) + "\n")
        with open(out_dir / "runs.log", "a") as log:
            log.write(f"{started.isoformat(timespec='seconds')}\t{'TEST RUN ' + str(month) if test_run else 'REAL RUN'}"
                      f"\t{script_hash}\t{outcome}\t{results_path.name}\n")
        sys.exit(code)

    # 1. The study rows of v1.0, checked against the pinned size and checksum.
    say("1. Models fitted on the v1.0 rows")
    v1_bytes = read_bytes(args.v1)
    v1_hash = sha256(v1_bytes)
    say(f"v1.0 file: {len(v1_bytes):,} bytes, SHA-256 {v1_hash}")
    if len(v1_bytes) != V1_SIZE or v1_hash != V1_SHA256:
        say("Stopped: this file is not the dataset at tag v1.0.")
        finish("stopped: wrong v1.0 file", 1)
    v1 = pd.read_parquet(io.BytesIO(v1_bytes))
    assert v1.shape == V1_SHAPE
    # The v1.0 file also holds uploads of early December 2026. They are dropped here, unread.
    v1 = v1[v1["release_time"] < LATE_END]
    first = guard(study_rows(v1), "the v1.0 study rows")
    train = first[first["release_time"] < TRAIN_END].reset_index(drop=True)
    test = first[(first["release_time"] >= TRAIN_END) & (first["release_time"] < TEST_END)].reset_index(drop=True)
    late = first[first["release_time"] >= TEST_END].reset_index(drop=True)
    say(f"Training rows {len(train):,} (malicious {int(train['is_malicious'].sum()):,}), "
        f"main test rows {len(test):,} (malicious {int(test['is_malicious'].sum()):,}), "
        f"late rows {len(late):,} (malicious {int(late['is_malicious'].sum()):,})")

    known_bytes = read_bytes(args.known_names)
    if sha256(known_bytes) != KNOWN_NAMES_SHA256:
        say("Stopped: the list of known names is not the pinned version.")
        finish("stopped: wrong known names list", 1)
    names = NameFeatures(json.loads(known_bytes)["rows"])

    X_train = build_features(train, names)
    assert X_train.shape[1] == 34
    y_train = train["is_malicious"].astype(int).to_numpy()
    models = {name_: Pipeline([("prepare", make_preprocessor()), ("model", model)]).fit(X_train, y_train)
              for name_, model in chosen_models().items()}

    def score(rows):
        features = build_features(rows, names)
        return {name_: model.predict_proba(features)[:, 1] for name_, model in models.items()}

    # 2. The reproduction check comes before anything else is read.
    say()
    say("2. Reproduction check on the main test period")
    y_test = test["is_malicious"].astype(int).to_numpy()
    test_scores = score(test)
    test_auc = {name_: roc_auc_score(y_test, s) for name_, s in test_scores.items()}
    say(f"Test ROC-AUC: boosted trees {test_auc[BOOSTED]:.4f}, logistic regression {test_auc[LOGISTIC]:.4f}, "
        f"decision tree {test_auc[TREE]:.4f}")
    if round(test_auc[BOOSTED], 4) != REPRODUCED_AUC:
        say(f"Stopped: the boosted trees give {test_auc[BOOSTED]:.4f}, not {REPRODUCED_AUC}. "
            f"{name} is not scored until the difference is found and reported.")
        finish("stopped: reproduction check failed", 1)
    say(f"Reproduction check passed: {test_auc[BOOSTED]:.4f} = {REPRODUCED_AUC}")
    computed_threshold = float(np.quantile(test_scores[BOOSTED][y_test == 0], 0.99))
    say(f"Threshold: fixed {THRESHOLD!r}, computed here {computed_threshold!r} "
        f"({'the same' if abs(computed_threshold - THRESHOLD) < 1e-12 else 'DIFFERENT, the fixed number is used'})")
    test_draws, _ = bootstrap(y_test, test_scores[BOOSTED], group_names(test))
    say(f"Standard deviation of the test bootstrap: computed {test_draws.std():.4f}, registered s_ref {S_REF} "
        f"({'the same' if round(test_draws.std(), 4) == S_REF else 'DIFFERENT, the registered number is used'})")

    # 3. The rebuilt dataset and its build details.
    say()
    say("3. The rebuilt dataset")
    rebuilt_bytes = read_bytes(args.rebuilt)
    rebuilt_hash = sha256(rebuilt_bytes)
    say(f"Rebuilt file: {len(rebuilt_bytes):,} bytes, SHA-256 {rebuilt_hash}")
    if not test_run and rebuilt_hash == V1_SHA256:
        say("Stopped: this is the v1.0 file. The real run needs the rebuilt dataset.")
        finish("stopped: v1.0 given as rebuilt", 1)

    build_info = None
    if args.build_info:
        build_info = json.loads(read_bytes(args.build_info))
    elif not test_run:
        say("Stopped: --build-info is required in the real run.")
        finish("stopped: build info missing", 1)
    if build_info is not None:
        built_at = pd.Timestamp(build_info.get("built_at_utc"))
        label_version = str(build_info.get("label_source_version", ""))
        say(f"Built at: {built_at.isoformat()}; build window end: {build_info.get('end')}")
        say(f"Label source: {build_info.get('label_source')}, version {label_version}")
        problems = []
        if build_info.get("end") != REBUILD_END:
            problems.append(f"the build window ends on {build_info.get('end')}, not {REBUILD_END}")
        if built_at < EARLIEST_REBUILD:
            problems.append(f"it was built before {EARLIEST_REBUILD.date()}")
        if int(build_info.get("neg_pct", -1)) != 4:
            problems.append("the ordinary sample is not 4%")
        if problems and not test_run:
            say("Stopped: this is not a valid rebuild, because " + "; ".join(problems) + ".")
            finish("stopped: invalid rebuild", 1)
        if problems:
            say("Not a valid rebuild for the real run (accepted in a test run): " + "; ".join(problems) + ".")
        # The label age: days from the uploads to the label snapshot.
        found = re.search(r"\d{4}-\d{2}-\d{2}T[\d:]+(\+00:00|Z)?", label_version)
        snapshot = pd.Timestamp(found.group(0)) if found else built_at
        if snapshot.tzinfo is None:
            snapshot = snapshot.tz_localize(UTC)
        say(f"Label snapshot: {snapshot.isoformat()}. Label age: {(snapshot - month_end).days} days for the last "
            f"uploads of the month, {(snapshot - month_start).days} days for the first ones.")

    rebuilt = pd.read_parquet(io.BytesIO(rebuilt_bytes))
    missing = [column for column in NEEDED_COLUMNS if column not in rebuilt.columns]
    if missing:
        say("Stopped: the rebuilt dataset lacks the columns " + ", ".join(missing) + ".")
        finish("stopped: columns missing", 1)
    if test_run:
        # In a test run nothing from 1 December 2026 on is used, so those rows are dropped unread.
        rebuilt = rebuilt[rebuilt["release_time"] < LATE_END]
    elif len(rebuilt) != int(build_info.get("rows", -1)):
        say(f"Stopped: build_info.json gives {build_info.get('rows')} rows, the rebuilt file has {len(rebuilt):,}. "
            "They do not belong together.")
        finish("stopped: build info does not match the file", 1)
    rebuilt_rows = study_rows(rebuilt)
    assert not rebuilt_rows.duplicated(["pkg", "version"]).any()
    assert not first.duplicated(["pkg", "version"]).any()

    # 4. Completeness, before the month is scored.
    say()
    say(f"4. Completeness of the {name}: new projects per day against the median day of {previous}")
    if args.new_projects_per_day:
        per_day = pd.read_csv(io.BytesIO(read_bytes(args.new_projects_per_day)))
        if not {"day", "new_projects"} <= set(per_day.columns):
            say("Stopped: the file of new projects per day needs the columns day and new_projects.")
            finish("stopped: bad per-day file", 1)
        per_day["day"] = pd.to_datetime(per_day["day"]).dt.tz_localize(UTC)
        if test_run:
            per_day = per_day[per_day["day"] < LATE_END]
        guard(per_day.rename(columns={"day": "release_time"}), "the per-day counts")
        counts = per_day.set_index("day")["new_projects"]
        before = counts[(counts.index >= previous.start_time.tz_localize(UTC)) & (counts.index < month_start)]
        days = pd.date_range(month_start, month_end, freq="D", inclusive="left")
        this_month = counts.reindex(days, fill_value=0)
        if len(before) < previous.days_in_month:
            say(f"Warning: only {len(before)} of the {previous.days_in_month} days of {previous} are in the file.")
        median = float(before.median()) if len(before) else float("nan")
        short_days = this_month[this_month < median / 2]
        say(f"Median new projects per day in {previous}: {median:,.0f}. Half of it: {median / 2:,.0f}.")
        say(f"New projects in the month: {int(this_month.sum()):,} over {len(days)} days; "
            f"days missing from the file count as 0: {int((~days.isin(counts.index)).sum())}")
        if len(short_days):
            say(f"Days with fewer than half of the median ({len(short_days)}):")
            for day, value in short_days.items():
                say(f"  {day.date()}: {int(value):,}")
        else:
            say("No day has fewer than half of the median.")
    elif test_run:
        say("Not available in this test run: no file of new projects per day was given.")
    else:
        say("Stopped: --new-projects-per-day is required in the real run. The rebuild writes new_projects_per_day.csv.")
        finish("stopped: per-day counts missing", 1)

    # 5. The month on its own, scored once.
    say()
    say(f"5. The {name}: first releases of {month_start.date()} to {(month_end - pd.Timedelta(days=1)).date()} UTC")
    rows = rebuilt_rows[(rebuilt_rows["release_time"] >= month_start) & (rebuilt_rows["release_time"] < month_end)]
    rows = guard(rows.reset_index(drop=True), "the scored month")
    y = rows["is_malicious"].astype(int).to_numpy()
    groups = group_names(rows)
    malicious_groups = pd.Series(groups[y == 1])
    n_malicious, n_ordinary, n_groups = int(y.sum()), int((y == 0).sum()), int(malicious_groups.nunique())
    say(f"Malicious packages {n_malicious:,}, ordinary sampled packages {n_ordinary:,}, groups of malicious packages {n_groups:,}")
    if n_malicious == 0 or n_ordinary == 0:
        say("Stopped: the month has no rows of one class, so no ROC-AUC exists.")
        finish("stopped: one class only", 1)

    scores = score(rows)
    auc = {name_: roc_auc_score(y, s) for name_, s in scores.items()}
    draws, caught_draws = bootstrap(y, scores[BOOSTED], groups)
    rule = read_rule(auc[BOOSTED], draws)
    has_verdict = n_malicious >= MIN_MALICIOUS and n_groups >= MIN_GROUPS
    say(f"Bootstrap: {len(draws)} of {DRAWS} draws usable, seed {SEED}")
    say(f"Boosted trees ROC-AUC {rule['auc']:.4f}, 95% interval {rule['interval'][0]:.3f} to {rule['interval'][1]:.3f}, "
        f"s_dec {rule['s']:.4f}")
    say(f"Band: {REFERENCE_AUC} +- {Z} x sqrt({S_REF}^2 + {rule['s']:.4f}^2) = "
        f"{rule['band'][0]:.3f} to {rule['band'][1]:.3f} (width {rule['band'][1] - rule['band'][0]:.3f})")

    say()
    say("Main rule")
    if has_verdict:
        say(f"OUTCOME: {rule['outcome'].upper()} the band.")
        if rule["outcome"] == "inside":
            say("Inside means consistent with the main test result. With a wide band it is weak evidence of no change.")
        if n_malicious < CAREFUL_BELOW:
            say(f"Read with care: {n_malicious} malicious packages, between {MIN_MALICIOUS} and {CAREFUL_BELOW}.")
        say(f"FLOOR CLAIM ({FLOOR:.2f}): {'MET' if rule['floor met'] else 'NOT MET'}, lower end of the interval {rule['interval'][0]:.3f}.")
        outcome = f"{rule['outcome']}, floor {'met' if rule['floor met'] else 'not met'}"
    else:
        say(f"NO VERDICT: fewer than {MIN_MALICIOUS} malicious packages or fewer than {MIN_GROUPS} groups. "
            f"The rule would say {rule['outcome']} and the lower end of the interval is {rule['interval'][0]:.3f}; "
            "neither is read as a result.")
        outcome = "no verdict (size rule)"

    # One large campaign: the largest group of malicious packages.
    say()
    say("One large campaign")
    sizes = malicious_groups.value_counts()
    largest_share = sizes.iloc[0] / n_malicious
    largest_kind = "named campaign" if sizes.index[0].startswith("campaign ") else "set of exact metadata copies"
    say(f"Largest group: {sizes.iloc[0]} of {n_malicious} malicious packages ({100 * largest_share:.1f}%), a {largest_kind}.")
    if largest_share >= DOMINANT_SHARE:
        keep = ~((groups == sizes.index[0]) & (y == 1))
        without = read_rule(roc_auc_score(y[keep], scores[BOOSTED][keep]),
                            bootstrap(y[keep], scores[BOOSTED][keep], groups[keep])[0])
        say(f"It holds {DOMINANT_SHARE:.0%} or more, so the view without it is reported next to the verdict "
            "(the verdict stays on all rows):")
        say(f"  without it: ROC-AUC {without['auc']:.4f}, interval {without['interval'][0]:.3f} to "
            f"{without['interval'][1]:.3f}, band {without['band'][0]:.3f} to {without['band'][1]:.3f}, "
            f"would be {without['outcome']}, floor {'met' if without['floor met'] else 'not met'}")
    else:
        say(f"Below {DOMINANT_SHARE:.0%}, so no view without it is needed.")

    say()
    say("Secondary expectations (no verdict)")
    order_holds = auc[BOOSTED] > auc[LOGISTIC]
    say(f"1. Boosted trees above logistic regression: {auc[BOOSTED]:.4f} against {auc[LOGISTIC]:.4f}, "
        f"{'holds' if order_holds else 'does not hold'}. Decision tree: {auc[TREE]:.4f}.")
    alarms = int((scores[BOOSTED][y == 0] > THRESHOLD).sum())
    alarm_share = alarms / n_ordinary
    say(f"2. Ordinary packages above the threshold: {alarms} of {n_ordinary:,} ({100 * alarm_share:.2f}%), "
        f"cap {100 * FALSE_ALARM_CAP:.1f}%: {'within the cap' if alarm_share <= FALSE_ALARM_CAP else 'ABOVE THE CAP'}.")
    caught = float((scores[BOOSTED][y == 1] > THRESHOLD).mean())
    caught_low, caught_high = np.quantile(caught_draws, [0.025, 0.975])
    say(f"3. Malware above the threshold: {int((scores[BOOSTED][y == 1] > THRESHOLD).sum())} of {n_malicious} "
        f"({100 * caught:.1f}%), 95% interval {100 * caught_low:.1f}% to {100 * caught_high:.1f}%.")

    # The list of scored rows is fixed now, for the rescoring of section 7 of the registration.
    rows_path = out_dir / f"{base}_rows.csv"
    listed = rows[["pkg", "version", "release_time", "is_malicious"]].copy()
    for name_, s in scores.items():
        listed["score " + name_] = s
    listed.to_csv(rows_path, index=False)
    say(f"The scored rows (name and version) are saved in {rows_path.name}, SHA-256 {sha256(rows_path.read_bytes())}.")

    # 6. Label checks made at the same rebuild, on the main test and late periods.
    say()
    say("6. Label checks since v1.0 (main test and late periods)")
    old = first[first["release_time"] >= TRAIN_END].set_index(["pkg", "version"])
    new = rebuilt_rows[(rebuilt_rows["release_time"] >= TRAIN_END) & (rebuilt_rows["release_time"] < LATE_END)]
    new = guard(new, "the label checks").set_index(["pkg", "version"])
    both = old[["is_malicious", "release_time"]].rename(columns={"is_malicious": "is_malicious old"}).join(
        new[["is_malicious"]].rename(columns={"is_malicious": "is_malicious new"}), how="outer")
    both["release_time"] = both["release_time"].fillna(new["release_time"].reindex(both.index))
    both["period"] = np.where(both["release_time"] < TEST_END, "main test", "late")
    was_mal, now_mal = both["is_malicious old"] == True, both["is_malicious new"] == True  # noqa: E712
    was_ord, now_ord = both["is_malicious old"] == False, both["is_malicious new"] == False  # noqa: E712
    table = pd.DataFrame({
        "newly reported": (now_mal & ~was_mal),
        "  of these, in the v1.0 ordinary sample": now_mal & was_ord,
        "  of these, new rows": now_mal & both["is_malicious old"].isna(),
        "labels withdrawn": was_mal & ~now_mal,
        "  of these, now in the ordinary sample": was_mal & now_ord,
        "  of these, no longer in the rows": was_mal & both["is_malicious new"].isna(),
        "ordinary rows that left the sample, not reported": was_ord & both["is_malicious new"].isna(),
        "ordinary rows new to the sample, not withdrawn": now_ord & both["is_malicious old"].isna(),
    }).groupby(both["period"]).sum().T[["main test", "late"]]
    say(table.to_string())

    say()
    say("Newly reported packages against packages reported earlier in the same months (boosted trees)")
    new_rows = new.reset_index()
    malicious_new = new_rows[new_rows["is_malicious"]].reset_index(drop=True)
    malicious_new_scores = score(malicious_new)[BOOSTED]
    newly = (~malicious_new.set_index(["pkg", "version"]).index.isin(old.index[old["is_malicious"]])).astype(bool)
    months = malicious_new["release_time"].dt.tz_localize(None).dt.to_period("M").to_numpy()
    if newly.sum():
        lower, pairs = 0.0, 0
        for m in np.unique(months[newly]):
            late_scores = malicious_new_scores[newly & (months == m)]
            early_scores = malicious_new_scores[~newly & (months == m)]
            difference = late_scores[:, None] - early_scores[None, :]
            lower += (difference < 0).sum() + 0.5 * (difference == 0).sum()
            pairs += difference.size
        say(f"Newly reported: {int(newly.sum())}, median score {np.median(malicious_new_scores[newly]):.3f}, "
            f"{100 * (malicious_new_scores[newly] > THRESHOLD).mean():.0f}% above the threshold")
        say(f"Reported earlier: {int((~newly).sum())}, median score {np.median(malicious_new_scores[~newly]):.3f}, "
            f"{100 * (malicious_new_scores[~newly] > THRESHOLD).mean():.0f}% above the threshold")
        if pairs:
            say(f"Within the same month, a newly reported package scores lower than an earlier one in "
                f"{100 * lower / pairs:.0f}% of {pairs:,} pairs (50% means no difference). Expected: lower.")
    else:
        say("No newly reported packages.")

    say()
    say("ROC-AUC of the boosted trees with the new labels (for the label counts only, no change is claimed; "
        "the main test period part is a second look at the test period, exploratory)")
    old_scores = {"main test": test_scores[BOOSTED], "late": score(late)[BOOSTED]}
    for period_name, start, end, old_rows in [("main test", TRAIN_END, TEST_END, test), ("late", TEST_END, LATE_END, late)]:
        part = new_rows[(new_rows["release_time"] >= start) & (new_rows["release_time"] < end)].reset_index(drop=True)
        part["new_score"] = score(part)[BOOSTED]
        old_auc = roc_auc_score(old_rows["is_malicious"].astype(int), old_scores[period_name])
        new_auc = roc_auc_score(part["is_malicious"].astype(int), part["new_score"])
        # The same row in both builds should get the same score. A different score means its features changed.
        same = part.merge(old_rows[["pkg", "version"]].assign(old_score=old_scores[period_name]), on=["pkg", "version"])
        moved = int((np.abs(same["new_score"] - same["old_score"]) > 1e-9).sum())
        say(f"  {period_name}: v1.0 labels {old_auc:.4f}, new labels {new_auc:.4f}, difference {new_auc - old_auc:+.4f}; "
            f"rows in both builds {len(same):,}, of which with a different score {moved}")

    finish(outcome, 0)


if __name__ == "__main__":
    main()
