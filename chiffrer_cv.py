#!/usr/bin/env python3
"""
chiffrer_cv.py — Chiffre cv.html avec un code d'accès.

Sécurité :
  - Clé dérivée du code avec PBKDF2-HMAC-SHA256 (600 000 itérations, sel aléatoire)
  - Chiffrement authentifié AES-256-GCM (confidentialité + intégrité)
  - Le CV en clair n'est jamais publié : seul cv.enc.js va sur le site.

Usage :
  pip install cryptography
  python chiffrer_cv.py            # demande le code d'accès (non affiché)
"""
import base64
import getpass
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

ITERATIONS = 600_000
SOURCE = Path(__file__).with_name("cv.html")
SORTIE = Path(__file__).with_name("cv.enc.js")


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def deriver_cle(code: str, sel: bytes) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=sel, iterations=ITERATIONS)
    return kdf.derive(code.encode("utf-8"))


def main() -> None:
    code = os.environ.get("CV_CODE") or getpass.getpass("Code d'accès : ")
    if len(code) < 8:
        raise SystemExit("Erreur : le code doit contenir au moins 8 caractères.")

    sel, iv = os.urandom(16), os.urandom(12)
    chiffre = AESGCM(deriver_cle(code, sel)).encrypt(iv, SOURCE.read_bytes(), None)

    donnees = {"iter": ITERATIONS, "sel": b64(sel), "iv": b64(iv), "data": b64(chiffre)}
    SORTIE.write_text("const CV_CHIFFRE = " + json.dumps(donnees) + ";\n", encoding="utf-8")
    print(f"OK : {SORTIE.name} généré ({len(chiffre)} octets chiffrés).")


if __name__ == "__main__":
    main()
