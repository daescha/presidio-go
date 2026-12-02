import json
import sys
import tempfile

import spacy
from presidio_analyzer import AnalyzerEngine, RecognizerRegistry
from presidio_analyzer.context_aware_enhancers import LemmaContextAwareEnhancer
from presidio_analyzer import predefined_recognizers as pr
from presidio_analyzer.nlp_engine import SpacyNlpEngine

MODELS = {"it": "it_core_news_sm", "fi": "fi_core_news_sm", "pl": "pl_core_news_sm", "sv": "sv_core_news_sm"}

CASES = {
    "it": [
        "Il codice fiscale del cliente è RSSMRA85T10A562S.",
        "Codici fiscali allegati: RSSMRA85T10A562S e BNCLRA70A41H501Y.",
        "RSSMRA85T10A562S",
        "La partita IVA della società è 07643520567.",
        "Partite IVA registrate: 07643520567, 00743110157.",
        "Numero di patente U1H75H7680 rilasciata a Roma.",
        "Le patenti U1H75H7680 sono scadute.",
        "Passaporto numero YA1234567, carta d'identità CA00000AA.",
        "I passaporti YA1234567 e la carta identita AY1234567 sono validi.",
        "Il passaporto d'emergenza YA1234567 è scaduto.",
        "La carta l'altra CA00000AA è valida.",
        "Numeri elettronici YA1234567 registrati.",
        "Numero viaggiando YA1234567 all'estero.",
        "Nessun dato personale in questa frase.",
    ],
    "fi": [
        "Henkilötunnus on 131052-308T.",
        "Henkilötunnukset 131052-308T ja 010101A123N tarkistettiin.",
        "Asiakkaan henkilötunnuksen 131052-308T perusteella.",
        "Tunnus 131052-308T ja hetu 010594Y9032.",
        "131052-308T",
        "Ei henkilötietoja tässä lauseessa.",
    ],
    "pl": [
        "Numer PESEL klienta to 44051401359.",
        "Numery PESEL 44051401359 oraz 02070803628 zostały sprawdzone.",
        "Peselu 44051401359 nie podano.",
        "44051401359",
        "Brak danych osobowych w tym zdaniu.",
    ],
    "sv": [
        "Mitt personnummer är 811228-9874.",
        "Personnumret 19811228-9874 och personnumren 811228+9874 kontrollerades.",
        "811228-9874",
        "Organisationsnummer 556016-0680 tillhör företaget.",
        "Företagets organisationsnumret är 556036-0793.",
        "Inga personuppgifter i denna mening.",
    ],
    "tr": [
        "T.C. kimlik numarası 10000000146 olarak kayıtlı.",
        "Kimlik numaraları 10000000146 ve 12345678950 doğrulandı.",
        "10000000146",
        "Aracın plakası 34 ABC 123 olarak kayıtlı.",
        "Plakalar 06 AB 1234 ve 35 A 12345 sorgulandı.",
        "Bu cümlede kişisel veri yok.",
    ],
}

with tempfile.TemporaryDirectory() as tr:
    spacy.blank("tr").to_disk(tr)
    models = [{"lang_code": l, "model_name": m} for l, m in MODELS.items()] + [{"lang_code": "tr", "model_name": tr}]
    nlp = SpacyNlpEngine(models=models)
    nlp.load()
    langs = list(CASES)
    registry = RecognizerRegistry(supported_languages=langs)
    registry.load_predefined_recognizers(languages=langs, nlp_engine=nlp)
    for name in ("FiPersonalIdentityCode", "SePersonnummer", "SeOrganisationsnummer", "TrNationalId", "TrLicensePlate"):
        registry.add_recognizer(getattr(pr, name + "Recognizer")())
    enhancer = LemmaContextAwareEnhancer(context_prefix_count=2, context_suffix_count=1)
    engine = AnalyzerEngine(registry=registry, nlp_engine=nlp, supported_languages=langs, context_aware_enhancer=enhancer)
    out = []
    for lang, texts in CASES.items():
        entities = sorted({e for r in registry.get_recognizers(lang, all_fields=True) for e in r.supported_entities} - {
            e for r in registry.get_recognizers(lang, all_fields=True) if r.name == "SpacyRecognizer" for e in r.supported_entities})
        for text in texts:
            res = engine.analyze(text=text, language=lang, entities=entities)
            out.append({"language": lang, "text": text, "entities": entities,
                        "results": sorted([r.entity_type, r.start, r.end, r.score] for r in res)})
            print(lang, len(res), file=sys.stderr, flush=True)

print('{"cases": [\n' + ",\n".join(json.dumps(c, ensure_ascii=False) for c in out) + "\n]}")
