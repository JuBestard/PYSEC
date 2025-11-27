#!/usr/bin/env python3
"""
Script pour déchiffrer les fichiers chiffrés envoyés par le NIDS.
Usage: python3 dechiffrer.py <fichier_chiffre> <fichier_sortie> <cle_chiffrement>
"""

import sys
from cryptography.fernet import Fernet


def dechiffrer(fichier_chiffre, fichier_sortie, cle):
    """
    Déchiffre un fichier chiffré avec Fernet.
    
    Args:
        fichier_chiffre (str): Chemin du fichier chiffré à déchiffrer
        fichier_sortie (str): Chemin où sauvegarder le fichier déchiffré
        cle (str): Clé de chiffrement Fernet (en base64)
    
    Returns:
        bool: True si le déchiffrement a réussi, False sinon
    """
    try:
        # Convertir la clé en bytes si nécessaire
        if isinstance(cle, str):
            cle = cle.encode()
        
        # Créer l'objet Fernet
        fernet = Fernet(cle)
        
        # Lire le fichier chiffré
        with open(fichier_chiffre, 'rb') as f:
            donnees_chiffrees = f.read()
        
        # Déchiffrer les données
        donnees_dechiffrees = fernet.decrypt(donnees_chiffrees)
        
        # Écrire les données déchiffrées
        with open(fichier_sortie, 'wb') as f:
            f.write(donnees_dechiffrees)
        
        print(f"✓ Fichier déchiffré avec succès: {fichier_sortie}")
        return True
        
    except FileNotFoundError:
        print(f"✗ Erreur: Le fichier '{fichier_chiffre}' n'existe pas")
        return False
    except Exception as e:
        print(f"✗ Erreur lors du déchiffrement: {e}")
        return False


def main():
    """Point d'entrée principal du script."""
    if len(sys.argv) != 4:
        print("Usage: python3 dechiffrer.py <fichier_chiffre> <fichier_sortie> <cle_chiffrement>")
        print("\nExemple:")
        print("  python3 dechiffrer.py rapport.log.encrypted rapport.log 'votre-cle-fernet'")
        sys.exit(1)
    
    fichier_chiffre = sys.argv[1]
    fichier_sortie = sys.argv[2]
    cle = sys.argv[3]
    
    # Déchiffrer le fichier
    succes = dechiffrer(fichier_chiffre, fichier_sortie, cle)
    
    sys.exit(0 if succes else 1)


if __name__ == "__main__":
    main()
