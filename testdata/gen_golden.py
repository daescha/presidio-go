"""Records anonymize and deanonymize goldens from presidio_anonymizer with deterministic operators."""
import json
from presidio_anonymizer import AnonymizerEngine, DeanonymizeEngine
from presidio_anonymizer.entities import RecognizerResult, OperatorConfig, OperatorResult
from presidio_anonymizer.operators import Operator, OperatorType
from typing import Dict


class DetAnon(Operator):
    def operate(self, text: str, params: Dict = None) -> str:
        return "<" + text.encode("utf-8").hex() + ">"

    def validate(self, params: Dict = None) -> None:
        pass

    def operator_name(self) -> str:
        return "detanon"

    def operator_type(self) -> OperatorType:
        return OperatorType.Anonymize


class DetDeanon(Operator):
    def operate(self, text: str, params: Dict = None) -> str:
        return "R(" + text + ")"

    def validate(self, params: Dict = None) -> None:
        pass

    def operator_name(self) -> str:
        return "detdeanon"

    def operator_type(self) -> OperatorType:
        return OperatorType.Deanonymize


anon = AnonymizerEngine()
anon.add_anonymizer(DetAnon)
deanon = DeanonymizeEngine()
deanon.add_deanonymizer(DetDeanon)

ANON_CASES = [
    ("single", "My card is 4111111111111111 ok", [("CREDIT_CARD", 11, 27, 0.9)]),
    ("two_persons_space_merge", "John Smith", [("PERSON", 0, 4, 0.85), ("PERSON", 5, 10, 0.85)]),
    ("two_persons_tab_no_merge", "John\tSmith", [("PERSON", 0, 4, 0.85), ("PERSON", 5, 10, 0.85)]),
    ("multi_space_merge", "A   B", [("PERSON", 0, 1, 0.8), ("PERSON", 4, 5, 0.8)]),
    ("adjacent_no_space", "JohnSmith", [("PERSON", 0, 4, 0.8), ("PERSON", 4, 9, 0.8)]),
    ("contained_diff_type", "abcdefgh", [("A", 0, 8, 0.5), ("B", 2, 4, 0.9)]),
    ("equal_indices_diff_score", "abcd", [("X", 0, 4, 0.5), ("Y", 0, 4, 0.9)]),
    ("same_type_overlap_merge", "abcdefgh", [("A", 0, 4, 0.5), ("A", 2, 6, 0.9)]),
    ("accented_merge", "Jose Lopez", [("PERSON", 0, 4, 0.9), ("PERSON", 5, 10, 0.9)]),
    ("multibyte_accented", "café 4111 end", [("MISC", 0, 4, 0.9), ("CREDIT_CARD", 5, 9, 0.9)]),
    ("emoji_index", "PII\U0001F389 4111 end", [("CREDIT_CARD", 6, 10, 0.9)]),
    ("at_end", "call 4111", [("CREDIT_CARD", 5, 9, 0.9)]),
    ("three_mixed", "a 4111 b bob@x.io c", [("CREDIT_CARD", 2, 6, 0.9), ("EMAIL", 9, 17, 0.9)]),
    ("unsorted_input", "aaa bbb ccc", [("T", 8, 11, 0.7), ("T", 0, 3, 0.7)]),
    ("partial_overlap_diff_type", "abcdefgh", [("A", 0, 5, 0.5), ("B", 3, 8, 0.9)]),
    ("contained_same_start", "abcdefgh", [("A", 0, 5, 0.9), ("B", 0, 3, 0.5)]),
    ("three_same_type_two_merge", "aa bb  cc", [("T", 0, 2, 0.8), ("T", 3, 5, 0.8), ("T", 7, 9, 0.8)]),
]

DEANON_CASES = [
    ("single", "start <deadbeef> end", [("CREDIT_CARD", 6, 16)]),
    ("two_tokens", "<aa> mid <bb>", [("T", 0, 4), ("T", 9, 13)]),
    ("multibyte_before", "café <aa> x", [("T", 5, 9)]),
]


def entity_types(results):
    return {r[0] for r in results}


out = {"anonymize": [], "deanonymize": []}

for name, text, results in ANON_CASES:
    ar = [RecognizerResult(entity_type=e, start=s, end=en, score=sc) for (e, s, en, sc) in results]
    ops = {e: OperatorConfig("detanon") for e in entity_types(results)}
    res = anon.anonymize(text=text, analyzer_results=ar, operators=ops)
    out["anonymize"].append({
        "name": name,
        "text": text,
        "results": [{"entity_type": e, "start": s, "end": en, "score": sc} for (e, s, en, sc) in results],
        "expected": res.text,
    })

for name, text, results in DEANON_CASES:
    ents = [OperatorResult(start=s, end=en, entity_type=e, text="", operator="detdeanon") for (e, s, en) in results]
    ops = {e: OperatorConfig("detdeanon") for e in {r[0] for r in results}}
    res = deanon.deanonymize(text=text, entities=ents, operators=ops)
    out["deanonymize"].append({
        "name": name,
        "text": text,
        "results": [{"entity_type": e, "start": s, "end": en, "score": 1.0} for (e, s, en) in results],
        "expected": res.text,
    })

print(json.dumps(out, ensure_ascii=False, indent=2))
