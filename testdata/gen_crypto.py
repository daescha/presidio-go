"""Records encrypt goldens from presidio_anonymizer and checks the Go ciphertexts with its decrypt operator."""
import json
import os
from presidio_anonymizer.operators import Decrypt, Encrypt

PATH = os.path.join(os.path.dirname(__file__), "crypto_golden.json")
KEYS = ["TEST-KEY-16bytes", "TEST-KEY-24-bytes-ABCDEF", "TEST-KEY-32-bytes-ABCDEFGHIJKLMN"]
PLAINS = ["", "Anna", "exactly16 bytes!", "Zoë Müller, 東京 📞 +1 212 555 0123"]

old = {(c["Key"], c["Plain"]): c for c in json.load(open(PATH))} if os.path.exists(PATH) else {}
cases = []
for key in KEYS:
    for plain in PLAINS:
        go = old.get((key, plain), {}).get("Go", "")
        if go:
            assert Decrypt().operate(go, {"key": key}) == plain, (key, plain)
        cases.append({"Key": key, "Plain": plain, "Python": Encrypt().operate(plain, {"key": key}), "Go": go})
json.dump(cases, open(PATH, "w"), ensure_ascii=False, indent=1)
print("go ciphertexts verified:", sum(1 for c in cases if c["Go"]), "of", len(cases))
