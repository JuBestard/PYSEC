# Outils hors conteneur (`tools.py`)

Prérequis : Python 3 + `pip install cryptography` (sur l'hôte) et docker pour exécuter le NIDS.

## Initialiser la configuration (.env)
```bash
python3 ./tools.py init-env --generate-key
```
Prompts pour : `MAIL_FROM`, `MAIL_TO`, `MAIL_PASSWORD` (app password SMTP), génère une clé `CIPHER_KEY` si besoin (argument generate-key).

## Déchiffrer un fichier chiffré
```bash
python3 ./tools.py decrypt applogsnids_alerts.log
```
Ou avec un nom de sortie explicite :
```bash
python3 ./tools.py decrypt applogsnids_alerts.log /tmp/rapport.log
```

## Rotation de clé de chiffrement
```bash
python3 ./tools.py rotate-key
# sauvegarde l'ancien .env en .env.old
```

## Rollback de clé
```bash
python3 ./tools.py rollback-key
```