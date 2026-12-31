import base64, hashlib, json, os
from datetime import date
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ROOT = os.path.dirname(os.path.abspath(__file__))
SECRET_PATH = r"C:\Users\dakar\.secrets\jkh-dashboard-password.txt"
PLAIN_PATH = os.path.join(ROOT, "data.plain.json")
SETTLEMENTS_PATH = os.path.join(ROOT, "settlements.plain.json")
ENC_PATH = os.path.join(ROOT, "data.enc.json")

with open(SECRET_PATH, "r", encoding="utf-8") as f:
    password = f.read().strip()

with open(PLAIN_PATH, "r", encoding="utf-8") as f:
    objects_data = json.load(f)

settlements_data = []
if os.path.exists(SETTLEMENTS_PATH):
    with open(SETTLEMENTS_PATH, "r", encoding="utf-8") as f:
        settlements_data = json.load(f)

bundle = {
    "version": 3,
    "updatedAt": date.today().isoformat(),
    "objects": objects_data,
    "settlements": settlements_data,
}
plain_bytes = json.dumps(bundle, ensure_ascii=False).encode("utf-8")

salt = os.urandom(16)
iv = os.urandom(12)
iterations = 150000
key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations, dklen=32)
ct = AESGCM(key).encrypt(iv, plain_bytes, None)

out = {
    "v": 1,
    "alg": "PBKDF2-SHA256-AES-256-GCM",
    "iter": iterations,
    "salt": base64.b64encode(salt).decode("ascii"),
    "iv": base64.b64encode(iv).decode("ascii"),
    "ct": base64.b64encode(ct).decode("ascii"),
}
with open(ENC_PATH, "w", encoding="utf-8") as f:
    json.dump(out, f, indent=2)

# Self-verify decryption
dec = AESGCM(key).decrypt(iv, ct, None)
parsed = json.loads(dec.decode("utf-8"))
print(
    f"ENCRYPTED_OK: {len(parsed['objects'])} objects + "
    f"{len(parsed['settlements'])} settlements -> {ENC_PATH}"
)
