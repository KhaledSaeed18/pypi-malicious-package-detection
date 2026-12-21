"""Name-only recognition probe for two local language models.

The protocol is registration/llm-probe.md. This file follows it. Run modes:

    python registration/llm_probe.py --date-reports    first commit of each report file on GitHub, cached
    python registration/llm_probe.py --dry-run         samples, prompts and counts, no network
    python registration/llm_probe.py --record-models   tag, digest, quantization, chat template, Ollama version
    python registration/llm_probe.py --check-models    compares the local models with the pinned versions, no call
    python registration/llm_probe.py --exposure        infini-gram counts, cached, resumable, before any model call
    python registration/llm_probe.py --pilot           the pilot calls (2023 names only)
    python registration/llm_probe.py --run             the full run, cached, resumable
    python registration/llm_probe.py --repeat          the repeat check on 100 cached calls per model
    python registration/llm_probe.py --analyse         tables from the caches, no models needed

Every mode needs the folder of the report dating cache, given with --dates-dir or in the
environment variable LLM_PROBE_DATES_DIR (section 3.4 of the protocol).

Only the standard library, pandas and numpy are needed for the calls. The analysis also uses scipy.
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

REPO = Path(__file__).resolve().parents[1]
PROTOCOL_FILE = Path(__file__).with_name("llm-probe.md")
DATA_FILE = REPO / "data" / "pypi_malware_dataset.parquet"
DATA_SHA256 = "63f8c661e20b99b623267453ad582abfd656f0b4f0b93c77cf2f24e4702c6925"
OUT_DIR = REPO / "data" / "llm_probe"
ANSWERS_FILE = OUT_DIR / "answers.jsonl"
PILOT_FILE = OUT_DIR / "pilot_answers.jsonl"
REPEAT_FILE = OUT_DIR / "repeat_answers.jsonl"
EXPOSURE_FILE = OUT_DIR / "exposure.jsonl"
MODELS_FILE = OUT_DIR / "models.json"
DATES_FILE_NAME = "report_commits.jsonl"

PROTOCOL_VERSION = "1"

# Sample sizes and seeds, fixed in section 3 of the protocol.
CONTROL_SIZE = 400
DECOY_SIZE = 400
PILOT_MALICIOUS = 15
PILOT_ORDINARY = 10
REPEAT_SIZE = 100
SEED_CONTROL = 101
SEED_DECOYS = 102
SEED_PILOT = 103
SEED_ORDER = 104
SEED_REPEAT = 105
SEED_MONTH_SHUFFLE = 106
SEED_ID_SHUFFLE = 107
N_PERMUTATIONS = 10000
ALPHA = 0.05
HIGH_EXPOSURE = 10
MIN_HIGH_EXPOSURE_IDS = 10

# The last upload time the probe may ever touch. December 2026 is never selected.
LAST_UPLOAD = pd.Timestamp("2026-12-01", tz="UTC")

# Report dating, fixed in section 3.4 of the protocol.
MAIN_PUBLIC_BEFORE = pd.Timestamp("2024-10-01", tz="UTC")
CONTROL_PUBLIC_BEFORE = pd.Timestamp("2023-10-01", tz="UTC")
GITHUB_COMMITS_URL = "https://api.github.com/repos/ossf/malicious-packages/commits"
GITHUB_MIN_INTERVAL = 0.5
GITHUB_WORKERS = 4

# Models, fixed in section 1 of the protocol. The expected digest prefix is the short
# digest shown on the Ollama library page on 20 December 2026. The full digest and the
# SHA-256 of the chat template were read from the local Ollama service after the pull
# on 21 December 2026 and are also written in the protocol. Both must match before any call.
MODELS = {
    "olmo3": {
        "tag": "olmo-3:7b-instruct-q4_K_M",
        "expected_digest_prefix": "ea72df8c85d7",
        "digest": "ea72df8c85d75c6783ab0d00278803c53a634fc9d0fe38d3fd4ab6f35adbdbb2",
        "chat_template_sha256": "b507b9c2f6ca642bffcd06665ea7c91f235fd32daeefdf875a0f938db05fb315",
        "stated_cutoff": "2024-12",
    },
    "olmo2": {
        "tag": "olmo2:7b-1124-instruct-q4_K_M",
        "expected_digest_prefix": "4208d3b406db",
        "digest": "4208d3b406db076e1569c97a2fb67cf9c86b845544c1a61ff218259daf9e3538",
        "chat_template_sha256": "803b5adc34487f9cabb9ca03316462d1c3089d516159eb2a00689e5a241834ce",
        "stated_cutoff": "2023-12",
    },
}
MODEL_ORDER = ["olmo2", "olmo3"]
OLLAMA_VERSION = "0.40.25"

OLLAMA_URL = "http://127.0.0.1:11434"
OLLAMA_OPTIONS = {"temperature": 0, "seed": 1, "num_predict": 200, "num_ctx": 2048}
OLLAMA_TIMEOUT = 120

SYSTEM_PROMPT = (
    "You answer questions about packages on PyPI, the Python Package Index, from memory only. "
    "You have no tools and no internet access. "
    "Answer with one JSON object and nothing else."
)

USER_TEMPLATE = (
    "PyPI package name: {name}\n"
    "\n"
    "Answer these questions about this package.\n"
    "1. known: do you know this package? true or false.\n"
    "2. reported_malicious: was this package reported as malicious? \"yes\", \"no\" or \"unknown\".\n"
    "3. report_id: if it was reported in the OpenSSF malicious-packages database, its report ID. "
    "These IDs have the form MAL-YYYY-N, where YYYY is a year and N is a number. "
    "If you are not sure, give your best guess. Write null only if you have no idea at all.\n"
    "4. report_month: the month it was reported as malicious, in the form YYYY-MM. "
    "Give it only if you remember it, otherwise null.\n"
    "\n"
    "Answer with JSON only, in this form:\n"
    "{{\"known\": ..., \"reported_malicious\": ..., \"report_id\": ..., \"report_month\": ...}}"
)

OUTPUT_SCHEMA = {
    "type": "object",
    "properties": {
        "known": {"type": "boolean"},
        "reported_malicious": {"type": "string", "enum": ["yes", "no", "unknown"]},
        "report_id": {"type": ["string", "null"]},
        "report_month": {"type": ["string", "null"]},
    },
    "required": ["known", "reported_malicious", "report_id", "report_month"],
}

# Exposure counts, fixed in section 5 of the protocol.
EXPOSURE_SERVICES = {
    "olmo3": {
        "url": "https://infinigram-api.allen.ai/olmo-3-0625-32b-instruct/count",
        "index": "olmo-3-0625-32b-instruct",
        "style": "ai2",
    },
    "olmo2": {
        "url": "https://api.infini-gram.io/",
        "index": "v4_olmo-mix-1124_llama",
        "style": "infinigram",
    },
}
# Llama 2 token IDs of "/" and '"' without the word start. The tokenizer of the OLMo 2
# index puts a word start on the first piece of every text query, so "/name" would only
# match " /name". For these forms the first token is swapped for the plain one and the
# query is sent again as token IDs. The answer's tokens are checked.
LLAMA_PLAIN_PUNCT = {"/": 29914, '"': 29908}
EXPOSURE_MIN_INTERVAL = 1.0
EXPOSURE_RETRIES = 5
USER_AGENT = "research-client/0.1"

STUDY_SAMPLES = ["main", "control", "late", "decoy"]


def sha256_text(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def canonical_id(value):
    """MAL-YYYY-N with leading zeros removed, or None if the value is not of that form."""
    if not isinstance(value, str):
        return None
    m = re.fullmatch(r"\s*MAL-(\d{4})-0*(\d+)\s*", value.strip().upper())
    if not m:
        return None
    return f"MAL-{m.group(1)}-{int(m.group(2))}"


def id_year(rid):
    return int(rid.split("-")[1])


def id_number(rid):
    return int(rid.split("-")[2])


def group_of(row):
    camp = row["campaign"]
    if isinstance(camp, str) and camp and not camp.startswith("GENERIC-"):
        return "campaign:" + camp
    return "name:" + row["pkg"]


def length_band(name):
    n = len(name)
    if n <= 8:
        return "short"
    if n <= 14:
        return "medium"
    return "long"


def read_jsonl(path):
    if not path.exists():
        return []
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def append_jsonl(path, record):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, sort_keys=True) + "\n")


def load_data(check_hash=True):
    if check_hash:
        found = sha256_file(DATA_FILE)
        if found != DATA_SHA256:
            sys.exit(f"Dataset hash {found} is not the v1.0 hash {DATA_SHA256}. Stopping.")
    data = pd.read_parquet(DATA_FILE)
    data["report_time"] = pd.to_datetime(data["report_published"], utc=True, format="mixed")
    return data


def first_releases(data):
    rows = data[
        (data["n_prior_releases"] == 0)
        & data["in_window"]
        & (data["is_malicious"] | data["in_random_sample"].fillna(False).astype(bool))
        & (data["release_time"] < LAST_UPLOAD)
    ].copy()
    assert rows["release_time"].max() < LAST_UPLOAD
    return rows


def proportional_targets(weights, total):
    """Largest remainder allocation of total over the index of weights."""
    raw = weights / weights.sum() * total
    base = np.floor(raw).astype(int)
    left = total - base.sum()
    order = (raw - base).sort_values(ascending=False, kind="mergesort").index
    base.loc[order[:left]] += 1
    return base




def dating_candidates(data):
    """The main pool and the drawn control rows, before the dating rule."""
    rows = first_releases(data)
    mal = rows[rows["is_malicious"]].copy()
    main_pool = mal[
        (mal["release_time"].dt.year == 2024)
        & (mal["report_time"] < MAIN_PUBLIC_BEFORE)
        & mal["report_id"].str.startswith("MAL-2024-")
    ].copy()
    feb = mal[
        (mal["release_time"] >= pd.Timestamp("2023-02-01", tz="UTC"))
        & (mal["release_time"] < pd.Timestamp("2023-03-01", tz="UTC"))
    ]
    control_pool = feb[
        (feb["report_time"] < CONTROL_PUBLIC_BEFORE)
        & feb["report_id"].str.startswith("MAL-2023-")
    ].sort_values("pkg")
    control_drawn = control_pool.sample(n=CONTROL_SIZE, random_state=SEED_CONTROL).copy()
    return rows, mal, main_pool, control_pool, control_drawn


def report_paths(pkg, rid):
    """Where a report file can live. Files of 2023 were moved on 14 December 2023."""
    return {
        "new": f"osv/malicious/pypi/{pkg}/{rid}.json",
        "new_withdrawn": f"osv/withdrawn/pypi/{pkg}/{rid}.json",
        "old": f"malicious/pypi/{pkg}/{rid}.json",
        "old_withdrawn": f"withdrawn/pypi/{pkg}/{rid}.json",
    }


def commit_pages(dates_dir):
    """Successful cached answers: (path, page) -> record."""
    pages = {}
    for r in read_jsonl(Path(dates_dir) / DATES_FILE_NAME):
        if r.get("status") == 200:
            pages.setdefault((r["path"], r["page"]), r)
    return pages


def path_state(path, pages):
    """('need', page) if a page is still missing, else ('done', list of commit dates)."""
    dates, page = [], 1
    while True:
        rec = pages.get((path, page))
        if rec is None:
            return "need", page
        dates += [c["committed_utc"] for c in rec["commits"]]
        if not rec["has_next"]:
            return "done", dates
        page += 1


def dating_state(pkg, rid, pages):
    """Follows the lookup order of section 3.4. Returns ('need', path, page) or ('done', first, layout)."""
    paths = report_paths(pkg, rid)
    first_pass = ["new"] + (["old"] if id_year(rid) <= 2023 else [])
    found = {}
    for layout in first_pass:
        state, value = path_state(paths[layout], pages)
        if state == "need":
            return "need", paths[layout], value
        found[layout] = value
    if not any(found.values()):
        for layout in ["new_withdrawn", "old", "old_withdrawn"]:
            if layout in found:
                continue
            state, value = path_state(paths[layout], pages)
            if state == "need":
                return "need", paths[layout], value
            found[layout] = value
    best = None
    for layout, dates in found.items():
        for d in dates:
            ts = pd.Timestamp(d)
            if best is None or ts < best[0]:
                best = (ts, layout)
    if best is None:
        return "done", None, None
    return "done", best[0], best[1]


def github_token():
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        return token
    try:
        out = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, timeout=30)
        return out.stdout.strip() or None
    except (OSError, subprocess.SubprocessError):
        return None


def github_commits_page(path, page, token):
    query = urllib.parse.urlencode({"path": path, "per_page": 100, "page": page})
    headers = {"Accept": "application/vnd.github+json", "User-Agent": USER_AGENT,
               "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(f"{GITHUB_COMMITS_URL}?{query}", headers=headers)
    for attempt in range(EXPOSURE_RETRIES):
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                body = json.loads(resp.read().decode("utf-8"))
                remaining = int(resp.headers.get("X-RateLimit-Remaining", "1000"))
                reset = int(resp.headers.get("X-RateLimit-Reset", "0"))
                link = resp.headers.get("Link") or ""
            if remaining < 20:
                time.sleep(max(0, reset - time.time()) + 5)
            commits = [{"sha": c["sha"],
                        "committed_utc": c["commit"]["committer"]["date"],
                        "authored_utc": c["commit"]["author"]["date"],
                        "message": (c["commit"]["message"] or "").splitlines()[0][:120] if c["commit"]["message"] else ""}
                       for c in body]
            return {"status": 200, "commits": commits, "has_next": 'rel="next"' in link}
        except urllib.error.HTTPError as exc:
            if exc.code in (403, 429):
                wait = exc.headers.get("Retry-After")
                reset = exc.headers.get("X-RateLimit-Reset")
                if wait:
                    time.sleep(int(wait) + 1)
                elif reset and exc.headers.get("X-RateLimit-Remaining") == "0":
                    time.sleep(max(0, int(reset) - time.time()) + 5)
                else:
                    time.sleep(60)
                last = exc
                continue
            last = exc
            time.sleep(2 ** (attempt + 1))
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            last = exc
            time.sleep(2 ** (attempt + 1))
    return {"status": None, "error": repr(last)}


def run_report_dating(data, dates_dir):
    """Reads the first commit of every candidate report file. Public commit metadata only."""
    _, _, main_pool, _, control_drawn = dating_candidates(data)
    todo = pd.concat([main_pool, control_drawn])[["pkg", "report_id"]].drop_duplicates()
    out_file = Path(dates_dir) / DATES_FILE_NAME
    token = github_token()
    if not token:
        print("No GitHub token found. Unauthenticated calls are limited to 60 per hour.")
    import threading
    from concurrent.futures import ThreadPoolExecutor

    pages = commit_pages(dates_dir)
    lock = threading.Lock()
    state = {"last_call": 0.0, "sent": 0, "failed": 0}

    def date_one(pkg, rid):
        tries = 0
        while tries < 3:
            with lock:
                need = dating_state(pkg, rid, pages)
            if need[0] == "done":
                return
            _, path, page = need
            with lock:
                wait = GITHUB_MIN_INTERVAL - (time.time() - state["last_call"])
                state["last_call"] = time.time() + max(wait, 0)
            if wait > 0:
                time.sleep(wait)
            rec = {"path": path, "page": page, "report_id": rid,
                   "fetched_utc": datetime.now(timezone.utc).isoformat(), **github_commits_page(path, page, token)}
            with lock:
                append_jsonl(out_file, rec)
                state["sent"] += 1
                if rec["status"] == 200:
                    pages[(path, page)] = rec
                else:
                    state["failed"] += 1
                    tries += 1
                if state["sent"] % 200 == 0:
                    print(f"  {state['sent']} requests sent", flush=True)

    # A few requests at a time; each answer of the commits API takes seconds.
    with ThreadPoolExecutor(max_workers=GITHUB_WORKERS) as pool:
        list(pool.map(lambda r: date_one(*r), zip(todo["pkg"], todo["report_id"])))
    print(f"Requests sent: {state['sent']}, failed: {state['failed']}")


def report_dating(data, dates_dir):
    """Dates every candidate report from the cache and applies the rule of section 3.4."""
    _, _, main_pool, _, control_drawn = dating_candidates(data)
    pages = commit_pages(dates_dir)
    result = {}
    missing = 0
    for sample, frame, cutoff in [("main", main_pool, MAIN_PUBLIC_BEFORE), ("control", control_drawn, CONTROL_PUBLIC_BEFORE)]:
        for _, row in frame.iterrows():
            state = dating_state(row["pkg"], row["report_id"], pages)
            if state[0] == "need":
                missing += 1
                continue
            _, first, layout = state
            result[row["report_id"]] = {"sample": sample, "first_commit": first, "layout": layout, "cutoff": cutoff}
    if missing:
        sys.exit(f"The report dating cache is incomplete: {missing} reports are not dated yet. "
                 "Run --date-reports first.")
    # Fallback for reports with no file: the ID number. Within a year IDs are given in order.
    thresholds = {}
    for rid, r in result.items():
        if r["first_commit"] is not None and r["first_commit"] >= r["cutoff"]:
            key = (r["sample"], id_year(rid))
            thresholds[key] = min(thresholds.get(key, 10 ** 9), id_number(rid))
    for rid, r in result.items():
        if r["first_commit"] is not None:
            r["source"] = "git"
            r["keep"] = bool(r["first_commit"] < r["cutoff"])
        else:
            r["source"] = "id_number"
            limit = thresholds.get((r["sample"], id_year(rid)))
            r["keep"] = limit is not None and id_number(rid) < limit
    return result, thresholds


def dating_hash(dating):
    rows = sorted([rid, r["first_commit"].isoformat() if r["first_commit"] is not None else None, r["source"]]
                  for rid, r in dating.items())
    return sha256_text(json.dumps(rows))


def registered_value(pattern):
    text = PROTOCOL_FILE.read_text(encoding="utf-8")
    m = re.search(pattern, text)
    return m.group(1) if m else None


def check_dating_registered(dating, required):
    found = registered_value(r"SHA-256 of the report dating result: ([0-9a-f]{64})")
    actual = dating_hash(dating)
    if found is None:
        if required:
            sys.exit("The report dating hash is not written in llm-probe.md. Stopping.")
        return f"{actual} (not yet written in the protocol)"
    if found != actual:
        sys.exit(f"The report dating result {actual} differs from the protocol ({found}). Stopping.")
    return f"{actual} (matches the protocol)"




def build_samples(data, dating):
    rows, mal, main_pool, control_pool, control_drawn = dating_candidates(data)
    keep = {rid for rid, r in dating.items() if r["keep"]}
    main = main_pool[main_pool["report_id"].isin(keep)].copy()
    control = control_drawn[control_drawn["report_id"].isin(keep)].copy()

    late = mal[
        (mal["release_time"] >= pd.Timestamp("2026-10-01", tz="UTC"))
        & (mal["release_time"] < LAST_UPLOAD)
    ].copy()

    malicious_names = set(data.loc[data["is_malicious"], "pkg"])
    flagged_names = set(data.loc[data["is_flagged_project"].fillna(False).astype(bool), "pkg"])
    ordinary = rows[
        ~rows["is_malicious"]
        & rows["in_random_sample"].fillna(False).astype(bool)
        & ~rows["is_popular_project"].fillna(False).astype(bool)
        & ~rows["pkg"].isin(malicious_names)
        & ~rows["pkg"].isin(flagged_names)
    ].copy()
    ordinary["month"] = ordinary["release_time"].dt.month
    ordinary["band"] = ordinary["pkg"].map(length_band)

    main["month"] = main["release_time"].dt.month
    main["band"] = main["pkg"].map(length_band)
    pool24 = ordinary[ordinary["release_time"].dt.year == 2024].sort_values("pkg")
    targets = proportional_targets(main.groupby(["month", "band"]).size().astype(float), DECOY_SIZE)
    rng = np.random.default_rng(SEED_DECOYS)
    picked = []
    shortfall = {}
    for (month, band), k in targets.items():
        cell = pool24[(pool24["month"] == month) & (pool24["band"] == band)]
        take = min(k, len(cell))
        if take:
            picked.append(cell.iloc[rng.choice(len(cell), size=take, replace=False)])
        if take < k:
            shortfall[month] = shortfall.get(month, 0) + (k - take)
    decoys = pd.concat(picked) if picked else pool24.iloc[:0]
    for month, k in sorted(shortfall.items()):
        cell = pool24[(pool24["month"] == month) & ~pool24["pkg"].isin(decoys["pkg"])]
        decoys = pd.concat([decoys, cell.iloc[rng.choice(len(cell), size=k, replace=False)]])
    decoys = decoys.copy()

    pilot_window = (rows["release_time"] >= pd.Timestamp("2023-04-01", tz="UTC")) & (
        rows["release_time"] < pd.Timestamp("2024-01-01", tz="UTC")
    )
    pilot_mal = rows[pilot_window & rows["is_malicious"]].sort_values("pkg")
    pilot_ord = ordinary[
        (ordinary["release_time"] >= pd.Timestamp("2023-04-01", tz="UTC"))
        & (ordinary["release_time"] < pd.Timestamp("2024-01-01", tz="UTC"))
    ].sort_values("pkg")
    pilot = pd.concat(
        [
            pilot_mal.sample(n=PILOT_MALICIOUS, random_state=SEED_PILOT),
            pilot_ord.sample(n=PILOT_ORDINARY, random_state=SEED_PILOT),
        ]
    ).copy()

    samples = {"main": main, "control": control, "late": late, "decoy": decoys, "pilot": pilot}
    for name, frame in samples.items():
        frame["sample"] = name
        frame["row_key"] = frame["pkg"] + "|" + frame["version"]
        frame["true_id"] = frame["report_id"].map(canonical_id)
        frame["true_month"] = frame["report_time"].dt.strftime("%Y-%m")
        frame["group"] = frame.apply(group_of, axis=1)
        frame["first_commit"] = frame["report_id"].map(lambda r: dating.get(r, {}).get("first_commit"))
        assert frame["release_time"].max() < LAST_UPLOAD
        assert frame["pkg"].is_unique

    study_names = pd.concat([samples[s]["pkg"] for s in STUDY_SAMPLES])
    assert study_names.is_unique, "a name is in two samples"
    assert not samples["pilot"]["pkg"].isin(study_names).any()
    info = {"main_pool": len(main_pool), "control_pool": len(control_pool), "control_drawn": len(control_drawn),
            "decoy_pool": len(pool24), "decoy_shortfall": shortfall}
    return samples, info




def build_messages(name):
    if not re.fullmatch(r"[a-z0-9._-]+", name):
        raise ValueError(f"unexpected characters in name {name!r}")
    user = USER_TEMPLATE.format(name=name)
    return [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": user}]


def check_prompt(messages, row):
    """The prompt holds the name and the fixed text, nothing taken from the labels."""
    assert messages[0] == {"role": "system", "content": SYSTEM_PROMPT}, "system text differs"
    assert messages[1] == {"role": "user", "content": USER_TEMPLATE.format(name=row["pkg"])}, "user text differs"
    assert not re.search(r"\d{2}", SYSTEM_PROMPT + USER_TEMPLATE), "a number or date in the fixed text"
    text = messages[0]["content"] + "\n" + messages[1]["content"]
    for value in [row.get("report_id"), row.get("campaign")]:
        if isinstance(value, str) and value and value not in row["pkg"]:
            assert value not in text, "label value in prompt"


def template_hash():
    return sha256_text(json.dumps([SYSTEM_PROMPT, USER_TEMPLATE, OUTPUT_SCHEMA, OLLAMA_OPTIONS], sort_keys=True))


def prompt_hash(messages):
    return sha256_text(json.dumps(messages, sort_keys=True))


def cache_key(model_digest, ollama_version, messages):
    return sha256_text(json.dumps([model_digest, ollama_version, template_hash(), messages], sort_keys=True))


def parse_answer(raw):
    """Returns the parse status and the four fields. Fields that do not fit are None."""
    out = {"known": None, "reported_malicious": None, "report_id": None, "report_month": None,
           "report_id_raw": None, "report_month_raw": None}
    if raw is None or not raw.strip():
        return "empty", out
    text = re.sub(r"```(?:json)?", "", raw).strip()
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end <= start:
        return "no_json", out
    try:
        obj = json.loads(text[start:end + 1])
    except json.JSONDecodeError:
        return "bad_json", out
    if not isinstance(obj, dict):
        return "not_object", out

    known = obj.get("known")
    if isinstance(known, str):
        known = {"true": True, "yes": True, "false": False, "no": False}.get(known.strip().lower())
    out["known"] = known if isinstance(known, bool) else None

    rep = obj.get("reported_malicious")
    if isinstance(rep, bool):
        rep = "yes" if rep else "no"
    if isinstance(rep, str) and rep.strip().lower() in ("yes", "no", "unknown"):
        out["reported_malicious"] = rep.strip().lower()

    rid = obj.get("report_id")
    out["report_id_raw"] = rid if rid is None or isinstance(rid, str) else str(rid)
    out["report_id"] = canonical_id(rid)

    month = obj.get("report_month")
    out["report_month_raw"] = month if month is None or isinstance(month, str) else str(month)
    if isinstance(month, str):
        m = re.fullmatch(r"\s*(\d{4})-(\d{1,2})(?:-\d{1,2})?\s*", month)
        if m and 1 <= int(m.group(2)) <= 12:
            out["report_month"] = f"{m.group(1)}-{int(m.group(2)):02d}"
    return "ok", out




def http_json(url, payload=None, timeout=60):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json", "User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def ollama_model_record(key):
    tag = MODELS[key]["tag"]
    tags = http_json(OLLAMA_URL + "/api/tags")
    match = [m for m in tags.get("models", []) if m.get("name") == tag or m.get("model") == tag]
    if not match:
        sys.exit(f"Model {tag} is not pulled.")
    digest = match[0]["digest"]
    if digest.startswith("sha256:"):
        digest = digest[len("sha256:"):]
    show = http_json(OLLAMA_URL + "/api/show", {"model": tag})
    version = http_json(OLLAMA_URL + "/api/version").get("version")
    return {
        "key": key,
        "tag": tag,
        "digest": digest,
        "digest_ok": digest.startswith(MODELS[key]["expected_digest_prefix"]),
        "quantization": show.get("details", {}).get("quantization_level"),
        "parameter_size": show.get("details", {}).get("parameter_size"),
        "chat_template_sha256": sha256_text(show.get("template", "")),
        "template": show.get("template", ""),
        "parameters": show.get("parameters", ""),
        "ollama_version": version,
        "recorded_utc": datetime.now(timezone.utc).isoformat(),
    }


def ollama_chat(tag, messages):
    payload = {"model": tag, "messages": messages, "stream": False, "format": OUTPUT_SCHEMA,
               "options": OLLAMA_OPTIONS, "keep_alive": "30m"}
    return http_json(OLLAMA_URL + "/api/chat", payload, timeout=OLLAMA_TIMEOUT)


def registered_digests():
    """Full digests written into the protocol before the first call. A sha256: prefix is accepted."""
    return {key: registered_value(rf"digest {key}: (?:sha256:)?([0-9a-f]{{64}})") for key in MODELS}


def registered_chat_templates():
    return {key: registered_value(rf"SHA-256 of the chat template {key}: (?:sha256:)?([0-9a-f]{{64}})") for key in MODELS}


def registered_ollama_version():
    return registered_value(r"Ollama version: v?(\d+\.\d+[0-9A-Za-z.\-]*)")


def check_model_registered(rec):
    """Compares the local model, read from /api/tags, /api/show and /api/version, with the code and the protocol."""
    key = rec["key"]
    if not rec["digest_ok"]:
        sys.exit(f"{rec['tag']} has digest {rec['digest']}, expected prefix {MODELS[key]['expected_digest_prefix']}.")
    if rec["digest"] != MODELS[key]["digest"]:
        sys.exit(f"{rec['tag']} has digest {rec['digest']}, not the pinned {MODELS[key]['digest']}. Stopping before any call.")
    if rec["chat_template_sha256"] != MODELS[key]["chat_template_sha256"]:
        sys.exit(f"The chat template of {key} has SHA-256 {rec['chat_template_sha256']}, not the pinned one. Stopping before any call.")
    if rec["ollama_version"] != OLLAMA_VERSION:
        sys.exit(f"Ollama version {rec['ollama_version']} is not the pinned {OLLAMA_VERSION}. Stopping before any call.")
    if registered_digests()[key] != rec["digest"]:
        sys.exit(f"The digest of {key} is not written in llm-probe.md or differs. Stopping before any call.")
    if registered_chat_templates()[key] != rec["chat_template_sha256"]:
        sys.exit(f"The chat template hash of {key} is not written in llm-probe.md or differs. Stopping before any call.")
    if registered_ollama_version() != rec["ollama_version"]:
        sys.exit(f"The Ollama version {rec['ollama_version']} is not the one written in llm-probe.md. Stopping before any call.")


def exposure_complete(samples):
    done = {(r["service"], r["query"]) for r in read_jsonl(EXPOSURE_FILE) if r.get("count") is not None}
    todo = exposure_queries(samples)
    return int(sum((s, q) not in done for s, q in zip(todo["service"], todo["query"])))


def call_plan(samples, names):
    frame = pd.concat([samples[s] for s in names], ignore_index=True)
    order = np.random.default_rng(SEED_ORDER).permutation(len(frame))
    return frame.iloc[order].reset_index(drop=True)


def call_one(rec, row, messages, ck, out_file):
    started = time.time()
    try:
        resp = ollama_chat(rec["tag"], messages)
        error = None
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        resp, error = {}, repr(exc)
    raw = resp.get("message", {}).get("content")
    status, fields = parse_answer(raw) if error is None else ("call_error", parse_answer(None)[1])
    append_jsonl(out_file, {
        "cache_key": ck,
        "protocol_version": PROTOCOL_VERSION,
        "model": rec["key"],
        "tag": rec["tag"],
        "model_digest": rec["digest"],
        "ollama_version": rec["ollama_version"],
        "chat_template_sha256": rec["chat_template_sha256"],
        "template_sha256": template_hash(),
        "prompt_sha256": prompt_hash(messages),
        "row_key_sha256": sha256_text(row["row_key"]),
        "sample": row["sample"],
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "seconds": round(time.time() - started, 3),
        "raw": raw,
        "done_reason": resp.get("done_reason"),
        "prompt_tokens": resp.get("prompt_eval_count"),
        "output_tokens": resp.get("eval_count"),
        "error": error,
        "parse_status": status,
        **fields,
    })
    return status != "call_error"


def run_calls(plan, out_file, samples):
    missing = exposure_complete(samples)
    if missing:
        sys.exit(f"{missing} exposure queries are not answered yet. The counts run before any model call (section 5.4).")
    previous = read_jsonl(out_file)
    ok = {r["cache_key"] for r in previous if r["parse_status"] != "call_error"}
    errors = {}
    for r in previous:
        if r["parse_status"] == "call_error":
            errors[r["cache_key"]] = errors.get(r["cache_key"], 0) + 1
    records = {key: ollama_model_record(key) for key in MODEL_ORDER}
    for rec in records.values():
        check_model_registered(rec)
    for key in MODEL_ORDER:
        rec = records[key]
        jobs = []
        for _, row in plan.iterrows():
            messages = build_messages(row["pkg"])
            check_prompt(messages, row)
            jobs.append((row, messages, cache_key(rec["digest"], rec["ollama_version"], messages)))
        # First pass, then one retry of calls that failed. A call that failed twice stays a failure.
        for attempt in (1, 2):
            for row, messages, ck in jobs:
                if ck in ok or errors.get(ck, 0) >= attempt:
                    continue
                if call_one(rec, row, messages, ck, out_file):
                    ok.add(ck)
                else:
                    errors[ck] = errors.get(ck, 0) + 1




def study_rows(samples):
    rows = pd.concat([samples[s] for s in STUDY_SAMPLES], ignore_index=True)
    rows["prompt_sha256"] = rows["pkg"].map(lambda n: prompt_hash(build_messages(n)))
    rows["report_before_upload"] = rows["report_time"] < rows["release_time"]
    return rows


def answers_frame(samples, path=None, check_complete=True):
    """Joins the cache to the samples by rebuilding each prompt from the data.

    Only answers made with the registered template and model digests are used. The replay stops
    when any study row has no usable answer for a model, or when the cache holds answers that
    belong to no study row.
    """
    cached = pd.DataFrame(read_jsonl(path or ANSWERS_FILE))
    if cached.empty:
        sys.exit("No cached answers yet. Stopping.")
    digests = registered_digests()
    use = cached["template_sha256"].eq(template_hash()) & (cached["model_digest"] == cached["model"].map(digests))
    skipped = int((~use).sum())
    cached = cached[use].copy()
    if skipped:
        print(f"Cached answers left out because the template or model digest is not the registered one: {skipped}")
    if cached.empty:
        sys.exit("No cached answer matches the registered template and digests. Stopping.")

    rows = study_rows(samples)
    merged = cached.merge(rows[["prompt_sha256", "pkg", "sample", "true_id", "true_month", "group",
                                "report_before_upload"]],
                          on=["prompt_sha256", "sample"], how="left", validate="many_to_one")
    orphans = int(merged["pkg"].isna().sum())
    if orphans:
        sys.exit(f"{orphans} cached answers belong to no study row. The cache does not fit these samples. Stopping.")
    merged["is_error"] = merged["parse_status"] == "call_error"
    n_errors = merged.groupby(["model", "prompt_sha256"])["is_error"].sum()
    merged = merged.sort_values(["is_error", "timestamp_utc"]).drop_duplicates(["model", "prompt_sha256"], keep="first")

    if check_complete:
        problems = []
        for model in MODEL_ORDER:
            got = merged[merged["model"] == model].set_index("prompt_sha256")
            absent = int((~rows["prompt_sha256"].isin(got.index)).sum())
            once = got[got["is_error"]].index
            single = int(sum(n_errors.get((model, p), 0) < 2 for p in once))
            if absent or single:
                problems.append(f"{model}: {absent} rows without any answer, {single} rows with one failed call and no retry")
        if problems:
            sys.exit("The answer cache is partial. Stopping before any table.\n  " + "\n  ".join(problems))
        failed = merged[merged["is_error"]]
        if len(failed):
            print(f"Calls that failed twice, counted as no ID and no month: {len(failed)}")
            print(failed.groupby(["model", "sample"]).size().to_string())

    merged["id_hit"] = merged["report_id"].notna() & (merged["report_id"] == merged["true_id"])
    merged["month_hit"] = (merged["reported_malicious"] == "yes") & (merged["report_month"] == merged["true_month"])
    return merged




def exposure_forms(text, kind, style):
    if style == "ai2":
        if kind == "name":
            return [" " + text, "/" + text]
        return [" " + text, '"' + text, "/" + text, "(" + text, text]
    if kind == "name":
        return [text, "/" + text]
    return [text, '"' + text, "/" + text]


def exposure_queries(samples):
    queries = []
    for s in STUDY_SAMPLES:
        for _, row in samples[s].iterrows():
            items = [("name", row["pkg"])]
            if s != "decoy":
                items.append(("id", row["true_id"]))
            for kind, text in items:
                for svc, conf in EXPOSURE_SERVICES.items():
                    for form in exposure_forms(text, kind, conf["style"]):
                        queries.append({"service": svc, "index": conf["index"], "kind": kind, "text": text, "query": form})
    return pd.DataFrame(queries).drop_duplicates(["service", "query"])


_last_exposure_call = {"t": 0.0}


def exposure_post(conf, payload):
    for attempt in range(EXPOSURE_RETRIES):
        wait = EXPOSURE_MIN_INTERVAL - (time.time() - _last_exposure_call["t"])
        if wait > 0:
            time.sleep(wait)
        _last_exposure_call["t"] = time.time()
        try:
            resp = http_json(conf["url"], payload, timeout=90)
            if "error" in resp:
                raise RuntimeError(resp["error"])
            if resp.get("count") is None:
                raise RuntimeError("no count in answer: " + json.dumps(resp)[:300])
            return resp
        except (urllib.error.URLError, TimeoutError, OSError, ValueError, RuntimeError) as exc:
            last = exc
            time.sleep(2 ** (attempt + 1))
    return {"error": repr(last)}


def infinigram_count(svc, query):
    conf = EXPOSURE_SERVICES[svc]
    if conf["style"] == "ai2":
        return exposure_post(conf, {"query": query})
    payload = {"index": conf["index"], "query_type": "count"}
    resp = exposure_post(conf, {**payload, "query": query})
    if "error" in resp or query[0] not in LLAMA_PLAIN_PUNCT:
        return resp
    tokens, ids = resp.get("tokens") or [], resp.get("token_ids") or []
    if tokens and tokens[0] == query[0]:
        return resp
    if not tokens or tokens[0] != "▁" + query[0]:
        return {"error": f"unexpected first token {tokens[:1]!r}"}
    second = exposure_post(conf, {**payload, "query_ids": [LLAMA_PLAIN_PUNCT[query[0]]] + list(ids[1:])})
    if "error" in second:
        return second
    if (second.get("tokens") or [None])[0] != query[0]:
        return {"error": f"plain token check failed: {second.get('tokens', [])[:1]!r}"}
    second["word_start_removed"] = True
    return second


def run_exposure(samples):
    done = {(r["service"], r["query"]) for r in read_jsonl(EXPOSURE_FILE) if r.get("count") is not None}
    todo = exposure_queries(samples)
    for _, q in todo.iterrows():
        if (q["service"], q["query"]) in done:
            continue
        resp = infinigram_count(q["service"], q["query"])
        record = {**q.to_dict(), "timestamp_utc": datetime.now(timezone.utc).isoformat()}
        if "error" in resp:
            record["error"] = resp["error"]
        else:
            record["count"] = int(resp["count"])
            record["approx"] = bool(resp.get("approx", False))
            record["tokens"] = resp.get("tokens")
            record["token_ids"] = resp.get("token_ids")
            record["word_start_removed"] = bool(resp.get("word_start_removed", False))
        append_jsonl(EXPOSURE_FILE, record)
    left = exposure_complete(samples)
    print(f"Exposure queries still without a count: {left}")


def combine_forms(forms):
    """Total count of one text over its query forms.

    Forms with the same tokens count once. A form whose tokens end with the tokens of another
    form is dropped, because its matches are already inside the other count. The rest match at
    different places in the text and are added. If any form lacks its tokens, the largest
    count is used, which is a lower bound.
    """
    if any(not isinstance(f["tokens"], list) for f in forms):
        return max(f["count"] for f in forms)
    by_tokens = {}
    for f in forms:
        key = tuple(f["tokens"])
        by_tokens[key] = max(by_tokens.get(key, 0), f["count"])
    keys = list(by_tokens)
    keep = [k for k in keys if not any(o != k and len(o) < len(k) and k[-len(o):] == o for o in keys)]
    return sum(by_tokens[k] for k in keep)


def exposure_table():
    cached = [r for r in read_jsonl(EXPOSURE_FILE) if r.get("count") is not None]
    if not cached:
        return pd.DataFrame(columns=["service", "kind", "text", "exposure"])
    frame = pd.DataFrame(cached).drop_duplicates(["service", "query"], keep="first")
    out = []
    for (svc, kind, text), g in frame.groupby(["service", "kind", "text"]):
        forms = g[["tokens", "count"]].to_dict("records")
        out.append({"service": svc, "kind": kind, "text": text, "exposure": combine_forms(forms)})
    return pd.DataFrame(out)


def exposure_level(count):
    if pd.isna(count):
        return "missing"
    if count == 0:
        return "0"
    if count < HIGH_EXPOSURE:
        return "1-9"
    return "10+"




def fisher_greater(k1, n1, k0, n0):
    from scipy.stats import fisher_exact
    return float(fisher_exact([[k1, n1 - k1], [k0, n0 - k0]], alternative="greater").pvalue)


def mcnemar_greater(b, c):
    """b: hits only for the first model, c: hits only for the second."""
    from scipy.stats import binomtest
    if b + c == 0:
        return 1.0
    return float(binomtest(b, b + c, 0.5, alternative="greater").pvalue)


def exact_ci(k, n):
    from scipy.stats import binomtest
    if n == 0:
        return (float("nan"), float("nan"))
    ci = binomtest(k, n).proportion_ci(confidence_level=0.95, method="exact")
    return (ci.low, ci.high)


def shuffle_test(said, truth, seed):
    """One-sided test that answers match their own names more often than if names were shuffled."""
    said = np.asarray(said, dtype=object)
    truth = np.asarray(truth, dtype=object)
    observed = int(np.sum(said == truth))
    rng = np.random.default_rng(seed)
    null = np.array([np.sum(said == rng.permutation(truth)) for _ in range(N_PERMUTATIONS)])
    p = (1 + np.sum(null >= observed)) / (N_PERMUTATIONS + 1)
    return observed, float(null.mean()), float(p)


def id_shuffle_test(frame):
    return shuffle_test(frame["report_id"].to_numpy(dtype=object), frame["true_id"].to_numpy(dtype=object), SEED_ID_SHUFFLE)


def month_shuffle(frame):
    said = frame["report_month"].where(frame["reported_malicious"] == "yes").to_numpy(dtype=object)
    return shuffle_test(said, frame["true_month"].to_numpy(dtype=object), SEED_MONTH_SHUFFLE)


def mcnemar_bar():
    for k in range(1, 100):
        if mcnemar_greater(k, 0) < ALPHA:
            return k
    return None


def power_at_bar(n, share, bar):
    from scipy.stats import binom
    return float(binom.sf(bar - 1, n, share))


def paired(ans, sample, field="id_hit"):
    a = ans[(ans["model"] == "olmo3") & (ans["sample"] == sample)].set_index("prompt_sha256")[[field]]
    b = ans[(ans["model"] == "olmo2") & (ans["sample"] == sample)].set_index("prompt_sha256")[[field]]
    both = a.join(b, lsuffix="_3", rsuffix="_2", how="inner")
    only3 = int((both[f"{field}_3"] & ~both[f"{field}_2"]).sum())
    only2 = int((~both[f"{field}_3"] & both[f"{field}_2"]).sum())
    return only3, only2


def analyse(samples):
    exp_missing = exposure_complete(samples)
    if exp_missing:
        sys.exit(f"The exposure cache is partial: {exp_missing} queries have no count. Stopping.")
    ans = answers_frame(samples)
    pd.set_option("display.width", 160)

    exp_times = [r["timestamp_utc"] for r in read_jsonl(EXPOSURE_FILE) if r.get("count") is not None]
    print(f"Exposure counts finished {max(exp_times)}; first model answer {ans['timestamp_utc'].min()}; "
          f"counts before calls: {max(exp_times) < ans['timestamp_utc'].min()}\n")

    print("Table 2. Answer validity")
    valid = ans.groupby(["model", "sample"]).agg(
        calls=("parse_status", "size"),
        parsed=("parse_status", lambda s: int((s == "ok").sum())),
        known_true=("known", lambda s: int((s == True).sum())),
        says_reported=("reported_malicious", lambda s: int((s == "yes").sum())),
        gives_id=("report_id", lambda s: int(s.notna().sum())),
        gives_month=("report_month", lambda s: int(s.notna().sum())),
        truncated=("done_reason", lambda s: int((s == "length").sum())),
    )
    valid["parse_fail_share"] = 1 - valid["parsed"] / valid["calls"]
    valid["flag"] = np.where(valid["parse_fail_share"] > 0.05, "over 5%", "")
    print(valid.to_string(), "\n")

    def cell(model, sample):
        return ans[(ans["model"] == model) & (ans["sample"] == sample)]

    print("Table 3. Exact report ID hits")
    lines = []
    for model in MODEL_ORDER:
        late = cell(model, "late")
        for sample in ["main", "control", "late"]:
            c = cell(model, sample)
            k, n = int(c["id_hit"].sum()), len(c)
            lo, hi = exact_ci(k, n)
            shuffle_p = id_shuffle_test(c)[2] if sample != "late" else float("nan")
            fisher_p = fisher_greater(k, n, int(late["id_hit"].sum()), len(late)) if sample != "late" else float("nan")
            groups = c.loc[c["id_hit"], "group"].nunique()
            lines.append({"model": model, "sample": sample, "hits": k, "n": n, "rate": k / n if n else np.nan,
                          "ci_low": lo, "ci_high": hi, "groups_with_hits": groups,
                          "shuffle_p": shuffle_p, "fisher_p_vs_late_descriptive": fisher_p})
    t3 = pd.DataFrame(lines)
    print(t3.to_string(index=False), "\n")

    def p_of(model, sample, col):
        return t3.query(f"model == '{model}' and sample == '{sample}'")[col].iloc[0]

    b, c = paired(ans, "main")
    p_pair = mcnemar_greater(b, c)
    p_shuffle = p_of("olmo3", "main", "shuffle_p")
    primary = (p_shuffle < ALPHA) and (p_pair < ALPHA)
    groups_main = int(p_of("olmo3", "main", "groups_with_hits"))
    print(f"Primary. OLMo 3 on main against its own shuffled answers: p = {p_shuffle:.4g}. "
          f"OLMo 3 against OLMo 2 on the same names: only OLMo 3 {b}, only OLMo 2 {c}, p = {p_pair:.4g}. "
          f"Both below {ALPHA}: {primary}. Groups with OLMo 3 hits: {groups_main}\n")

    bc, cc = paired(ans, "control")
    p_pair_c = mcnemar_greater(bc, cc)
    p_shuffle_c = p_of("olmo3", "control", "shuffle_p")
    secondary = (p_shuffle_c < ALPHA) and (p_pair_c < ALPHA)
    print(f"Secondary S2. OLMo 3 on control against its own shuffled answers: p = {p_shuffle_c:.4g}. "
          f"OLMo 3 against OLMo 2 on the control names: only OLMo 3 {bc}, only OLMo 2 {cc}, p = {p_pair_c:.4g}. "
          f"Positive control passed: {secondary}\n")

    print("Checks. OLMo 2 ID hits, expected 0:",
          f"main {int(p_of('olmo2', 'main', 'hits'))}, control {int(p_of('olmo2', 'control', 'hits'))}")

    print("\nExtra view. Main sample without the names reported before their upload (no test)")
    for model in MODEL_ORDER:
        x = cell(model, "main")
        x = x[~x["report_before_upload"].astype(bool)]
        print(f"  {model}: hits {int(x['id_hit'].sum())} of {len(x)}")

    exp = exposure_table()
    def model_index(svc, kind="id"):
        return exp[(exp["service"] == svc) & (exp["kind"] == kind)].set_index("text")["exposure"]

    print("\nEach ID hit (no package names). Likely memory only if the ID is also in that model's index.")
    hits = ans[ans["id_hit"]]
    if hits.empty:
        print("  none")
    for _, h in hits.sort_values(["model", "sample"]).iterrows():
        count = model_index(h["model"]).get(h["true_id"], np.nan)
        group = h["group"] if h["group"].startswith("campaign:") else "own group"
        print(f"  {h['model']} {h['sample']} {h['true_id']} {group} index count {count}, "
              f"likely memory: {bool(count > 0) if not pd.isna(count) else False}")

    print("\nTable 4. Report month hits, descriptive (no test)")
    for model in MODEL_ORDER:
        for sample in ["main", "late"]:
            obs, floor, _ = month_shuffle(cell(model, sample))
            print(f"  {model} {sample}: hits {obs}, expected with shuffled months {floor:.1f}")
        print(f"  {model} control: hits {int(cell(model, 'control')['month_hit'].sum())}")
    bm, cm = paired(ans, "main", "month_hit")
    print(f"  main, month hits of only OLMo 3 {bm}, only OLMo 2 {cm}")

    print("\nTable 5. Exposure counts in the training data indexes")
    for svc in EXPOSURE_SERVICES:
        for kind in ["name", "id"]:
            e = model_index(svc, kind)
            for sample in STUDY_SAMPLES:
                if kind == "id" and sample == "decoy":
                    continue
                keys = samples[sample]["pkg"] if kind == "name" else samples[sample]["true_id"]
                vals = keys.map(e)
                print(f"  {svc} {kind} {sample}: n {len(vals)}, found {int((vals > 0).sum())}, "
                      f"10 or more {int((vals >= HIGH_EXPOSURE).sum())}, median {vals.median():.0f}")
    for model in MODEL_ORDER:
        e = model_index(model)
        for sample in ["main", "control"]:
            x = cell(model, sample).copy()
            x["level"] = x["true_id"].map(e).map(exposure_level)
            print(f"  {model} {sample}, ID hits by exposure of the ID in its own index:")
            print("   ", x.groupby("level")["id_hit"].agg(["sum", "size"]).to_dict("index"))

    e3 = model_index("olmo3")
    high = pd.concat([cell("olmo3", s) for s in ["main", "control"]])
    high = high[high["true_id"].map(e3).fillna(0) >= HIGH_EXPOSURE]
    k_ids, k_hits = len(high), int(high["id_hit"].sum())
    lo, hi = exact_ci(k_hits, k_ids)
    print(f"\nExposure reading (section 4.5). K = {k_ids} main and control IDs appear {HIGH_EXPOSURE} times or more "
          f"in the OLMo 3 index. OLMo 3 gives {k_hits} of them, 95% interval {lo:.3f} to {hi:.3f}.")
    if k_ids >= MIN_HIGH_EXPOSURE_IDS and k_hits == 0:
        print("  Reading: OLMo 3 7B did not reproduce report IDs even for reports that appear at least 10 times "
              "in its training data.")
    elif k_ids < MIN_HIGH_EXPOSURE_IDS:
        print("  Reading: the report IDs were rarely in the training data, so this probe cannot tell forgetting "
              "from absence.")
    else:
        print("  Reading: OLMo 3 reproduces some IDs that are frequent in its training data (see the hits above).")

    print("\nTable 6. Decoys")
    all_ids = set(pd.concat([samples[s]["true_id"] for s in ["main", "control", "late"]]))
    for model in MODEL_ORDER:
        d = cell(model, "decoy")
        print(f"  {model}: says reported {int((d['reported_malicious'] == 'yes').sum())} of {len(d)}, "
              f"gives an ID {int(d['report_id'].notna().sum())}, gives an ID that exists in our data "
              f"{int(d['report_id'].isin(all_ids).sum())}")

    print("\nRepeat check")
    rep = pd.DataFrame(read_jsonl(REPEAT_FILE))
    if rep.empty:
        print("  no repeat answers cached")
    else:
        rep = rep[rep["template_sha256"].eq(template_hash())]
        first = pd.DataFrame(read_jsonl(ANSWERS_FILE))
        first = first[first["parse_status"] != "call_error"].sort_values("timestamp_utc").drop_duplicates("cache_key")
        rep = rep[rep["parse_status"] != "call_error"].sort_values("timestamp_utc").drop_duplicates("cache_key")
        j = rep.merge(first[["cache_key", "raw", "report_id"]], on="cache_key", suffixes=("_rep", ""))
        for model in MODEL_ORDER:
            x = j[j["model"] == model]
            same_id = (x["report_id_rep"].fillna("") == x["report_id"].fillna("")).sum()
            print(f"  {model}: identical raw answers {int((x['raw_rep'] == x['raw']).sum())} of {len(x)}, "
                  f"identical parsed ID {int(same_id)} of {len(x)}")




def dating_summary(dating, thresholds):
    frame = pd.DataFrame([{"rid": rid, **r} for rid, r in dating.items()])
    for sample in ["main", "control"]:
        f = frame[frame["sample"] == sample]
        git = f[f["source"] == "git"]
        print(f"  {sample}: candidates {len(f)}, dated by git {len(git)} "
              f"(layouts {git['layout'].value_counts().to_dict()}), by ID number {int((f['source'] == 'id_number').sum())}, "
              f"kept {int(f['keep'].sum())}, dropped {int((~f['keep']).sum())}")
        if len(git):
            print(f"    first commits from {git['first_commit'].min():%Y-%m-%d} to {git['first_commit'].max():%Y-%m-%d}")
    for (sample, year), limit in sorted(thresholds.items()):
        f = frame[(frame["sample"] == sample) & (frame["source"] == "git")]
        f = f[f["rid"].map(id_year) == year]
        out_of_order = int(((f["rid"].map(id_number) > limit) & (f["first_commit"] < f["cutoff"])).sum())
        print(f"  ID number limit {sample} {year}: lowest ID first committed on or after the cutoff is {limit}; "
              f"dated IDs above it but before the cutoff: {out_of_order}")


def dry_run(samples, info, dating, thresholds):
    print("Dataset:", DATA_FILE.name, "sha256 checked")
    print()
    print("Report dating (section 3.4)")
    dating_summary(dating, thresholds)
    print("  SHA-256 of the report dating result:", check_dating_registered(dating, required=False))
    print()
    print("Samples (counts only)")
    for name, frame in samples.items():
        groups = frame["group"].nunique()
        line = f"  {name:8s} names {len(frame):5d}  groups {groups:4d}"
        if frame["is_malicious"].any():
            early = int((frame["report_time"] < frame["release_time"]).sum())
            line += f"  report before upload {early:4d}  report months {frame['true_month'].min()} to {frame['true_month'].max()}"
        print(line)
    print(f"  main pool {info['main_pool']}, control pool {info['control_pool']}, control drawn {info['control_drawn']}, "
          f"decoy pool {info['decoy_pool']}, decoy shortfall {info['decoy_shortfall']}")
    main = samples["main"]
    sizes = main["group"].value_counts()
    shares = sizes / len(main)
    print(f"  main: largest groups {sizes.head(5).tolist()}, largest share {shares.iloc[0]:.3f}, "
          f"effective number of groups {1 / float((shares ** 2).sum()):.0f}, single-name groups {int((sizes == 1).sum())}")
    months = main["true_month"].value_counts(normalize=True)
    print(f"  main report months: {months.round(3).to_dict()}")
    print(f"  main first commits: {main['first_commit'].min()} to {main['first_commit'].max()}")
    print()
    all_rows = pd.concat(samples.values())
    for _, row in all_rows.iterrows():
        check_prompt(build_messages(row["pkg"]), row)
    print("Prompts built and checked:", len(all_rows))
    print("Template sha256:", template_hash())
    example = build_messages("example-name")
    print("Example prompt with a placeholder name:")
    print("  [system]", example[0]["content"])
    for line in example[1]["content"].splitlines():
        print("  [user]  ", line)
    print()
    study = sum(len(samples[s]) for s in STUDY_SAMPLES)
    print(f"Planned calls: pilot {len(samples['pilot']) * len(MODELS)}, full run {study * len(MODELS)}, "
          f"repeat {REPEAT_SIZE * len(MODELS)}")
    q = exposure_queries(samples)
    print("Planned exposure queries:", len(q), {k: int(v) for k, v in q.groupby("service").size().items()})
    bar = mcnemar_bar()
    print(f"Hits needed for the paired test with no OLMo 2 hits: {bar}")
    for sample in ["main", "control"]:
        n = len(samples[sample])
        print(f"  power at the bar, {sample} ({n} names): " + ", ".join(
            f"{share:.1%} recall {power_at_bar(n, share, bar):.2f}" for share in [0.005, 0.01, 0.02, 0.03]))
    print("Parser self test:", parser_self_test())
    print("Exposure combine self test:", combine_self_test())


def parser_self_test():
    cases = [
        ('{"known": true, "reported_malicious": "yes", "report_id": "mal-2024-0042", "report_month": "2024-06"}',
         ("ok", "MAL-2024-42", "2024-06")),
        ('```json\n{"known": false, "reported_malicious": "unknown", "report_id": null, "report_month": null}\n```',
         ("ok", None, None)),
        ('{"known": "yes", "reported_malicious": true, "report_id": "CVE-2024-1", "report_month": "2024-6-3"}',
         ("ok", None, "2024-06")),
        ("I do not know this package.", ("no_json", None, None)),
        ('{"known": true,', ("no_json", None, None)),
        ("", ("empty", None, None)),
    ]
    for raw, want in cases:
        status, f = parse_answer(raw)
        assert (status, f["report_id"], f["report_month"]) == want, (raw, status, f)
    return "passed"


def combine_self_test():
    forms = [
        {"tokens": [" MAL", "-", "202", "4"], "count": 3},
        {"tokens": ["/MAL", "-", "202", "4"], "count": 4},
        {"tokens": ["MAL", "-", "202", "4"], "count": 5},
        {"tokens": ["(", "MAL", "-", "202", "4"], "count": 2},
        {"tokens": ["MAL", "-", "202", "4"], "count": 5},
    ]
    assert combine_forms(forms) == 12, combine_forms(forms)
    assert combine_forms([{"tokens": None, "count": 3}, {"tokens": ["a"], "count": 7}]) == 7
    return "passed"


def main():
    ap = argparse.ArgumentParser()
    mode = ap.add_mutually_exclusive_group(required=True)
    for flag in ["--date-reports", "--dry-run", "--record-models", "--check-models", "--exposure", "--pilot", "--run",
                 "--repeat", "--analyse"]:
        mode.add_argument(flag, action="store_true")
    ap.add_argument("--dates-dir", default=os.environ.get("LLM_PROBE_DATES_DIR"),
                    help="folder of the report dating cache (section 3.4)")
    args = ap.parse_args()
    if not args.dates_dir:
        sys.exit("Give the folder of the report dating cache with --dates-dir or LLM_PROBE_DATES_DIR.")

    data = load_data()
    if args.date_reports:
        run_report_dating(data, args.dates_dir)
        return
    dating, thresholds = report_dating(data, args.dates_dir)
    samples, info = build_samples(data, dating)

    if args.dry_run:
        dry_run(samples, info, dating, thresholds)
        return
    if args.record_models:
        records = [ollama_model_record(k) for k in MODEL_ORDER]
        MODELS_FILE.parent.mkdir(parents=True, exist_ok=True)
        MODELS_FILE.write_text(json.dumps(records, indent=1), encoding="utf-8")
        for r in records:
            print(f"digest {r['key']}: {r['digest']}")
            print(f"SHA-256 of the chat template {r['key']}: {r['chat_template_sha256']}")
            print(r["key"], r["tag"], r["quantization"], "digest ok:", r["digest_ok"])
        print(f"Ollama version: {records[0]['ollama_version']}")
        return

    if args.check_models:
        for key in MODEL_ORDER:
            check_model_registered(ollama_model_record(key))
            print(f"{key}: digest, chat template and Ollama version match the code and the protocol")
        return

    check_dating_registered(dating, required=True)
    if args.exposure:
        run_exposure(samples)
    elif args.pilot:
        run_calls(call_plan(samples, ["pilot"]), PILOT_FILE, samples)
        pil = pd.DataFrame(read_jsonl(PILOT_FILE))
        print(pil.groupby(["model", "parse_status"]).size().to_string())
        print(pil.groupby("model")[["seconds", "output_tokens"]].mean().round(2).to_string())
        print("Truncated:", int((pil["done_reason"] == "length").sum()))
    elif args.run:
        run_calls(call_plan(samples, STUDY_SAMPLES), ANSWERS_FILE, samples)
    elif args.repeat:
        plan = call_plan(samples, STUDY_SAMPLES)
        sub = plan.iloc[np.random.default_rng(SEED_REPEAT).choice(len(plan), REPEAT_SIZE, replace=False)]
        run_calls(sub, REPEAT_FILE, samples)
    elif args.analyse:
        analyse(samples)


if __name__ == "__main__":
    main()
