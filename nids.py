from scapy.all import sniff, IP, TCP
from collections import defaultdict
import time

# Dictionnaire pour stocker les tentatives de connexion par adresse IP
nbrConnection = defaultdict(list)
# Limite de tentatives pour considérer une attaque par force brute
limite = 10
# Fenêtre de temps en secondes pour analyser les tentatives de connexion
time_window = 60
# Liste des ports à surveiller
ports_surveilles = [22, 23]

def detect_bruteforce(packet):
    if IP in packet and TCP in packet:
       ipSource = packet[IP].src
       ipDest = packet[IP].dst
       portSource = packet[TCP].sport
       portDest = packet[TCP].dport
       date = time.time()
       
       # Enregistrer la tentative de connexion
       nbrConnection[ipSource].append(date)
       
       # Nettoyer les tentatives plus anciennes que la fenêtre de temps
       nbrConnection[ipSource] = [t for t in nbrConnection[ipSource] if date - t <= time_window]
       
       # Détecter une attaque par force brute
       if len(nbrConnection[ipSource]) == limite:
         timestamp = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(date))
         
         if portDest in ports_surveilles:
            nbrConnection[ipSource] = [] # Réinitialiser après détection
            return alert_bruteforce(ipSource, ipDest, portSource, portDest, timestamp)
    
    return None

def alert_bruteforce(ipSource, ipDest, portSource, portDest, date):
   info = {
      'ipSource': ipSource,
      'ipDest': ipDest,
      'portSource': portSource,
      'portDest': portDest,
      'horodatage': date,
      'activite': 'BruteForce',
      'description': f'Tentative de force brute détectée sur le service à destination du port {portDest}'
    }
   
   return info

sniff(filter="tcp", prn=detect_bruteforce)
