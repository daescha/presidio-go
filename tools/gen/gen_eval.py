import argparse
import glob
import gzip
import json
import random

LANGUAGES = {"English": "en", "German": "de", "Spanish": "es", "Italian": "it", "Dutch": "nl", "France": "fr", "Swedish": "sv"}

GRETEL = {
    "name": "PERSON", "first_name": "PERSON", "last_name": "PERSON",
    "company": "ORGANIZATION",
    "street_address": "LOCATION",
    "date": "DATE_TIME", "time": "DATE_TIME", "date_of_birth": "DATE_TIME", "date_time": "DATE_TIME",
    "phone_number": "PHONE_NUMBER", "email": "EMAIL_ADDRESS", "iban": "IBAN_CODE",
    "credit_card_number": "CREDIT_CARD", "ipv4": "IP_ADDRESS", "ipv6": "IP_ADDRESS",
}
GRETEL_EN = {"ssn": "US_SSN", "driver_license_number": "US_DRIVER_LICENSE", "bank_routing_number": "ABA_ROUTING_NUMBER"}

AI4PRIVACY = {
    "GIVENNAME": "PERSON", "SURNAME": "PERSON",
    "STREET": "LOCATION", "BUILDINGNUM": "LOCATION", "CITY": "LOCATION", "ZIPCODE": "LOCATION",
    "DATE": "DATE_TIME", "TIME": "DATE_TIME",
    "TELEPHONENUM": "PHONE_NUMBER", "EMAIL": "EMAIL_ADDRESS", "CREDITCARDNUMBER": "CREDIT_CARD",
}
OPENPII = AI4PRIVACY | {"IPV4": "IP_ADDRESS", "IPV6": "IP_ADDRESS", "IBAN": "IBAN_CODE", "URL": "URL", "ORGANISATION": "ORGANIZATION"}
OPENPII_US = {"SOCIALNUM": "US_SSN", "DRIVERLICENSENUM": "US_DRIVER_LICENSE", "PASSPORTNUM": "US_PASSPORT"}
OPENPII_LANGUAGES = {"en", "de", "es", "fr", "it", "nl", "sv"}


def spans(raw, mapping):
    return [{"entity_type": mapping[s["label"]], "start": s["start"], "end": s["end"]} for s in raw if s["label"] in mapping]


def gretel(directory):
    import pyarrow.parquet as pq

    for path in sorted(glob.glob(f"{directory}/*_test-*.parquet")):
        if "combined" in path:
            continue
        for row in pq.read_table(path, columns=["language", "generated_text", "pii_spans"]).to_pylist():
            language = LANGUAGES[row["language"]]
            mapping = GRETEL | GRETEL_EN if language == "en" else GRETEL
            yield {"language": language, "text": row["generated_text"], "spans": spans(json.loads(row["pii_spans"]), mapping)}


def ai4privacy(paths):
    for path in paths:
        with open(path, encoding="utf-8") as f:
            for line in f:
                row = json.loads(line)
                yield {"language": row["language"], "text": row["source_text"], "spans": spans(row["privacy_mask"], AI4PRIVACY)}


def openpii(path):
    with open(path, encoding="utf-8") as f:
        for line in f:
            row = json.loads(line)
            if row["language"] not in OPENPII_LANGUAGES:
                continue
            text = row["source_text"]
            merged = []
            mapping = OPENPII | OPENPII_US if row["region"] == "US" else OPENPII
            for s in sorted(spans(row["privacy_mask"], mapping), key=lambda s: s["start"]):
                last = merged[-1] if merged else None
                if last and s["entity_type"] == last["entity_type"] == "PERSON" and not text[last["end"]:s["start"]].strip():
                    last["end"] = s["end"]
                else:
                    merged.append(s)
            yield {"language": row["language"], "text": text, "spans": merged}


def main():
    p = argparse.ArgumentParser(description="Write a labelled PII eval set as gzipped JSON lines.")
    p.add_argument("source", choices=["gretel", "ai4privacy", "openpii"])
    p.add_argument("input", nargs="+", help="gretel: the directory of test parquet files; ai4privacy: jsonl files; openpii: validation.jsonl")
    p.add_argument("--out", required=True)
    p.add_argument("--per-language", type=int, default=300)
    a = p.parse_args()
    sources = {"gretel": lambda: gretel(a.input[0]), "ai4privacy": lambda: ai4privacy(a.input), "openpii": lambda: openpii(a.input[0])}
    docs = list(sources[a.source]())
    by_language = {}
    for d in docs:
        by_language.setdefault(d["language"], []).append(d)
    rng = random.Random(0)
    with gzip.open(a.out, "wt", encoding="utf-8", compresslevel=9) as out:
        for language in sorted(by_language):
            group = by_language[language]
            for d in rng.sample(group, min(a.per_language, len(group))):
                out.write(json.dumps(d, ensure_ascii=False) + "\n")
            print(language, min(a.per_language, len(group)), "of", len(group), flush=True)


if __name__ == "__main__":
    main()
