"""Dumps Presidio's predefined pattern recognizers, lookup tables and spaCy stop words to the JSON file in argv[1]."""
import gzip
import inspect
import json
import shutil
import sys
from pathlib import Path

import spacy_lookups_data

import presidio_analyzer.predefined_recognizers as predefined
from presidio_analyzer import EntityRecognizer, PatternRecognizer
from presidio_analyzer.predefined_recognizers.generic.iban_patterns import regex_per_country
from spacy.lang.ar.stop_words import STOP_WORDS as AR
from spacy.lang.de.stop_words import STOP_WORDS as DE
from spacy.lang.en.stop_words import STOP_WORDS as EN
from spacy.lang.es.stop_words import STOP_WORDS as ES
from spacy.lang.fi.stop_words import STOP_WORDS as FI
from spacy.lang.it.stop_words import STOP_WORDS as IT
from spacy.lang.ko.stop_words import STOP_WORDS as KO
from spacy.lang.nl.stop_words import STOP_WORDS as NL
from spacy.lang.pl.stop_words import STOP_WORDS as PL
from spacy.lang.pt.stop_words import STOP_WORDS as PT
from spacy.lang.ru.stop_words import STOP_WORDS as RU
from spacy.lang.sv.stop_words import STOP_WORDS as SV
from spacy.lang.th.stop_words import STOP_WORDS as TH
from spacy.lang.tr.stop_words import STOP_WORDS as TR

OVERRIDES = ("validate_result", "invalidate_result", "analyze", "enhance_using_context")

recognizers, others = {}, {}
for name, cls in sorted(inspect.getmembers(predefined, inspect.isclass)):
    if not issubclass(cls, EntityRecognizer) or cls is PatternRecognizer:
        continue
    try:
        r = cls()
    except Exception:
        continue
    if not isinstance(r, PatternRecognizer):
        others[name] = list(r.supported_entities)
        continue
    entry = {
        "entity": r.supported_entities[0],
        "language": r.supported_language,
        "patterns": [{"name": p.name, "regex": p.regex, "score": p.score} for p in r.patterns],
        "context": r.context or [],
        "custom": any(m in cls.__dict__ for m in OVERRIDES),
    }
    if getattr(r, "replacement_pairs", None):
        entry["replacement_pairs"] = [list(p) for p in r.replacement_pairs]
    recognizers[name] = entry

# National IDs Presidio lacks
for name, entity, lang, regex, context in (
    ("BrCpfRecognizer", "BR_CPF", "pt", r"\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b", ["cpf", "contribuinte"]),
    ("BrCnpjRecognizer", "BR_CNPJ", "pt", r"\b\d{2}\.?\d{3}\.?\d{3}/?\d{4}-?\d{2}\b", ["cnpj", "empresa"]),
    ("NlBsnRecognizer", "NL_BSN", "nl", r"\b\d{4}\.?\d{2}\.?\d{3}\b", ["bsn", "burgerservicenummer", "sofinummer"]),
    ("RuInnRecognizer", "RU_INN", "ru", r"\b(?:\d{10}|\d{12})\b", ["инн", "налогоплательщик", "налогов"]),
    ("RuSnilsRecognizer", "RU_SNILS", "ru", r"\b\d{3}-?\d{3}-?\d{3}[ -]?\d{2}\b", ["снилс", "страхов", "пенсион"]),
    ("AeEmiratesIdRecognizer", "AE_EMIRATES_ID", "ar", r"\b784-?\d{4}-?\d{7}-?\d\b", ["هوي", "إمارات", "امارات", "emirates"]),
    ("SaNationalIdRecognizer", "SA_NATIONAL_ID", "ar", r"\b[12]\d{9}\b", ["هوي", "إقام", "اقام", "مدني", "iqama"]),
):
    assert name not in recognizers, name
    recognizers[name] = {"entity": entity, "language": lang, "patterns": [{"name": entity, "regex": regex, "score": 0.3}], "context": context, "custom": True}

vehicle = predefined.InVehicleRegistrationRecognizer()
tables = {
    "iban_per_country": regex_per_country,
    "in_vehicle_two_factor_prefix": sorted(vehicle.two_factor_registration_prefix),
    "in_vehicle_districts": {k: sorted(v) for k, v in sorted(vehicle.state_rto_district_map.items())},
    "in_vehicle_diplomatic_codes": sorted(vehicle.in_vehicle_diplomatic_codes),
    "in_vehicle_foreign_mission_codes": sorted(int(c) for c in vehicle.in_vehicle_foreign_mission_codes),
}
stop_words = {lang: sorted(words) for lang, words in (("ar", AR), ("de", DE), ("en", EN), ("es", ES), ("fi", FI), ("it", IT), ("ko", KO), ("nl", NL), ("pl", PL), ("pt", PT), ("ru", RU), ("sv", SV), ("th", TH), ("tr", TR))}

with open(sys.argv[1], "w", encoding="utf-8") as out:
    json.dump({"recognizers": recognizers, "others": others, "tables": tables, "stop_words": stop_words}, out, ensure_ascii=False, indent=1, sort_keys=True)
    out.write("\n")
lookups = Path(spacy_lookups_data.__file__).parent / "data"
# es_ent_wiki_sm lemmatizes with this lookup table; Presidio matches context words against those lemmas
shutil.copyfile(lookups / "es_lemma_lookup.json.gz", Path(sys.argv[1]).parent / "es_lemma_lookup.json.gz")
# it_core_news_sm lemmatizes by POS; context words are nouns, adjectives or verbs, and nouns win a clash
it = {}
for pos in ("verb", "adj", "noun"):
    with gzip.open(lookups / f"it_lemma_lookup_{pos}.json.gz") as f:
        it |= json.load(f)
with gzip.GzipFile(Path(sys.argv[1]).parent / "it_lemma_lookup.json.gz", "wb", mtime=0) as f:
    f.write(json.dumps(it, sort_keys=True, ensure_ascii=False).encode())
# en_core_web_lg lemmatizes by POS tag and keeps base forms (number stays number), so the table drops them
with gzip.open(lookups / "en_lemma_index.json.gz") as idx, gzip.open(lookups / "en_lemma_lookup.json.gz") as lookup:
    base = set().union(*json.load(idx).values())
    en = {k: v for k, v in json.load(lookup).items() if k not in base}
with gzip.GzipFile(Path(sys.argv[1]).parent / "en_lemma_lookup.json.gz", "wb", mtime=0) as f:
    f.write(json.dumps(en, sort_keys=True, ensure_ascii=False).encode())
