#!/usr/bin/env python3
"""
Commandes disponibles:
  - decrypt: déchiffrer un fichier avec la clé actuelle ou fournie
  - init-env: initialiser les variables d'environnement (.env) et générer une clé
  - rotate-key: générer une nouvelle clé en sauvegardant l'ancienne (.env.old)
  - rollback-key: restaurer la clé depuis .env.old
"""

import argparse
import getpass
import os
import shutil
import sys
from typing import Dict

from cryptography.fernet import Fernet

ENV_PATH = ".env"
BACKUP_PATH = ".env.old"


def load_env(path: str) -> Dict[str, str]:
    data: Dict[str, str] = {}
    if not os.path.exists(path):
        return data
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            data[key.strip()] = val.strip().strip('"')
    return data


def write_env(path: str, values: Dict[str, str]) -> None:
    lines = [f"{k}={v}" for k, v in values.items()]
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def decrypt_file(args) -> int:
    env = load_env(ENV_PATH)
    key = args.key or env.get("CIPHER_KEY")
    output_path = args.output or f"{args.input}.clear"
    if not key:
        print("✗ Aucune clé trouvée (passer --key ou configurer CIPHER_KEY dans .env)")
        return 1
    try:
        if isinstance(key, str):
            key = key.encode()
        fernet = Fernet(key)
        with open(args.input, "rb") as f:
            encrypted = f.read()
        decrypted = fernet.decrypt(encrypted)
        with open(output_path, "wb") as f:
            f.write(decrypted)
        print(f"✓ Fichier déchiffré: {output_path}")
        return 0
    except Exception as e:  # noqa: BLE001
        print(f"✗ Erreur de déchiffrement: {e}")
        return 1


def init_env(args) -> int:
    env = load_env(ENV_PATH)
    mail_from = input(f"Mail expéditeur [default: {env.get('MAIL_FROM','')}]: ") or env.get("MAIL_FROM") or ""
    mail_to = input(f"Mail destinataire [default: {env.get('MAIL_TO','')}]: ") or env.get("MAIL_TO") or ""
    mail_password = getpass.getpass("Mot de passe ou app password SMTP: https://myaccount.google.com/apppasswords: ") or env.get("MAIL_PASSWORD") or ""
    cipher_key = env.get("CIPHER_KEY") or Fernet.generate_key().decode()
    if args.generate_key:
        cipher_key = Fernet.generate_key().decode()
        print("✓ Nouvelle clé générée")

    if not mail_from or not mail_to or not mail_password:
        print("✗ Champs requis manquants (MAIL_FROM, MAIL_TO, MAIL_PASSWORD)")
        return 1

    values = {
        "MAIL_FROM": mail_from,
        "MAIL_TO": mail_to,
        "MAIL_PASSWORD": mail_password,
        "CIPHER_KEY": cipher_key,
    }
    write_env(ENV_PATH, values)
    print("✓ .env initialisé")
    return 0


def rotate_key(args) -> int:  # noqa: ARG001
    env = load_env(ENV_PATH)
    if not env:
        print("✗ Aucun .env trouvé, lancez d'abord init-env")
        return 1
    if os.path.exists(ENV_PATH):
        shutil.copyfile(ENV_PATH, BACKUP_PATH)
    new_key = Fernet.generate_key().decode()
    env["CIPHER_KEY"] = new_key
    write_env(ENV_PATH, env)
    print(f"✓ Nouvelle clé générée et .env sauvegardé vers {BACKUP_PATH}")
    return 0


def rollback_key(args) -> int:  # noqa: ARG001
    if not os.path.exists(BACKUP_PATH):
        print("✗ Aucun backup trouvé (.env.old manquant)")
        return 1
    shutil.copyfile(BACKUP_PATH, ENV_PATH)
    print("✓ Clé restaurée depuis .env.old")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Outils NIDS")
    sub = parser.add_subparsers(dest="command", required=True)

    p_dec = sub.add_parser("decrypt", help="Déchiffrer un fichier")
    p_dec.add_argument("input", help="Fichier chiffré")
    p_dec.add_argument("output", nargs="?", help="Fichier de sortie (défaut: <input>.clear)")
    p_dec.add_argument("--key", help="Clé Fernet (sinon prend CIPHER_KEY du .env)")
    p_dec.set_defaults(func=decrypt_file)

    p_init = sub.add_parser("init-env", help="Initialiser .env et générer une clé")
    p_init.add_argument("--generate-key", action="store_true", help="Forcer la génération d'une nouvelle clé")
    p_init.set_defaults(func=init_env)

    p_rot = sub.add_parser("rotate-key", help="Générer une nouvelle clé en sauvegardant l'ancienne")
    p_rot.set_defaults(func=rotate_key)

    p_rb = sub.add_parser("rollback-key", help="Restaurer la clé depuis .env.old")
    p_rb.set_defaults(func=rollback_key)

    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
