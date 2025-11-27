#!/usr/bin/env python3
"""
NIDS - Network Intrusion Detection System for Cowrie Honeypot
Docker-optimized version
Detects: Brute force, DoS attacks, Port scans
"""

from scapy.all import sniff, IP, TCP, ICMP
from collections import defaultdict
import time
import json
import logging
import sys
import os
from datetime import datetime

# ============== CONFIGURATION ==============
CONFIG = {
    # Network monitoring - eth0 is the default Docker interface
    'INTERFACE': 'eth0',
    'MONITORED_PORTS': [2222, 2223, 22, 23],  # SSH and Telnet ports
    
    # Detection thresholds
    'BRUTEFORCE_LIMIT': 10,  # Number of connections
    'BRUTEFORCE_WINDOW': 60,  # seconds
    'DOS_LIMIT': 100,  # packets per second
    'DOS_WINDOW': 10,  # seconds
    'PORTSCAN_LIMIT': 15,  # unique ports
    'PORTSCAN_WINDOW': 60,  # seconds
    
    # Logging
    'LOG_FILE': '/app/logs/nids_alerts.log',
    'REPORT_FILE': '/app/logs/nids_daily_report.json',
    'STATS_FILE': '/app/logs/nids_stats.json'
}

# Ensure log directory exists
os.makedirs('/app/logs', exist_ok=True)

# ============== LOGGING SETUP ==============
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler(CONFIG['LOG_FILE']),
        logging.StreamHandler(sys.stdout)
    ]
)
logger = logging.getLogger(__name__)

# ============== GLOBAL STATE ==============
class DetectionState:
    def __init__(self):
        # Brute force detection
        self.bruteforce_attempts = defaultdict(list)
        
        # DoS detection
        self.dos_packets = defaultdict(list)
        
        # Port scan detection
        self.portscan_attempts = defaultdict(set)
        self.portscan_timestamps = defaultdict(list)
        
        # Statistics
        self.stats = {
            'total_packets': 0,
            'bruteforce_detected': 0,
            'dos_detected': 0,
            'portscan_detected': 0,
            'start_time': datetime.now().isoformat(),
            'alerts': []
        }
        
        # Blacklist for detected attackers (temporary)
        self.blacklist = {}  # IP -> expiry timestamp
        
        # Last stats save time
        self.last_stats_save = time.time()

state = DetectionState()

# ============== DETECTION FUNCTIONS ==============

def detect_bruteforce(packet):
    """Detect SSH/Telnet brute force attempts"""
    if not (IP in packet and TCP in packet):
        return None
    
    ip_src = packet[IP].src
    ip_dst = packet[IP].dst
    port_dst = packet[TCP].dport
    current_time = time.time()
    
    # Only monitor specified ports
    if port_dst not in CONFIG['MONITORED_PORTS']:
        return None
    
    # Check for SYN flag (connection attempt)
    if packet[TCP].flags & 0x02:  # SYN flag
        state.bruteforce_attempts[ip_src].append(current_time)
        
        # Clean old attempts outside time window
        state.bruteforce_attempts[ip_src] = [
            t for t in state.bruteforce_attempts[ip_src]
            if current_time - t <= CONFIG['BRUTEFORCE_WINDOW']
        ]
        
        # Check if threshold exceeded
        if len(state.bruteforce_attempts[ip_src]) >= CONFIG['BRUTEFORCE_LIMIT']:
            alert = create_alert(
                alert_type='BRUTEFORCE',
                ip_src=ip_src,
                ip_dst=ip_dst,
                port_dst=port_dst,
                details=f"{len(state.bruteforce_attempts[ip_src])} attempts in {CONFIG['BRUTEFORCE_WINDOW']}s"
            )
            
            # Reset counter and add to blacklist
            state.bruteforce_attempts[ip_src] = []
            state.blacklist[ip_src] = current_time + 300  # Block for 5 minutes
            state.stats['bruteforce_detected'] += 1
            
            return alert
    
    return None


def detect_dos(packet):
    """Detect DoS attacks (SYN flood, ICMP flood)"""
    if not (IP in packet):
        return None
    
    ip_src = packet[IP].src
    current_time = time.time()
    
    # Count all packets from this IP
    state.dos_packets[ip_src].append(current_time)
    
    # Clean old packets
    state.dos_packets[ip_src] = [
        t for t in state.dos_packets[ip_src]
        if current_time - t <= CONFIG['DOS_WINDOW']
    ]
    
    packet_count = len(state.dos_packets[ip_src])
    
    # Check threshold
    if packet_count >= CONFIG['DOS_LIMIT']:
        # Determine attack type
        attack_type = 'SYN_FLOOD' if TCP in packet else 'ICMP_FLOOD' if ICMP in packet else 'DOS'
        
        alert = create_alert(
            alert_type=attack_type,
            ip_src=ip_src,
            ip_dst=packet[IP].dst if IP in packet else 'N/A',
            port_dst=packet[TCP].dport if TCP in packet else 0,
            details=f"{packet_count} packets in {CONFIG['DOS_WINDOW']}s"
        )
        
        # Reset counter and blacklist
        state.dos_packets[ip_src] = []
        state.blacklist[ip_src] = current_time + 600  # Block for 10 minutes
        state.stats['dos_detected'] += 1
        
        return alert
    
    return None


def detect_portscan(packet):
    """Detect port scanning activity"""
    if not (IP in packet and TCP in packet):
        return None
    
    ip_src = packet[IP].src
    port_dst = packet[TCP].dport
    current_time = time.time()
    
    # Track unique ports accessed
    state.portscan_attempts[ip_src].add(port_dst)
    state.portscan_timestamps[ip_src].append(current_time)
    
    # Clean old timestamps
    state.portscan_timestamps[ip_src] = [
        t for t in state.portscan_timestamps[ip_src]
        if current_time - t <= CONFIG['PORTSCAN_WINDOW']
    ]
    
    # Check if threshold exceeded
    unique_ports = len(state.portscan_attempts[ip_src])
    if unique_ports >= CONFIG['PORTSCAN_LIMIT']:
        alert = create_alert(
            alert_type='PORTSCAN',
            ip_src=ip_src,
            ip_dst=packet[IP].dst,
            port_dst=port_dst,
            details=f"{unique_ports} unique ports scanned in {CONFIG['PORTSCAN_WINDOW']}s"
        )
        
        # Reset
        state.portscan_attempts[ip_src] = set()
        state.portscan_timestamps[ip_src] = []
        state.blacklist[ip_src] = current_time + 300
        state.stats['portscan_detected'] += 1
        
        return alert
    
    return None


def create_alert(alert_type, ip_src, ip_dst, port_dst, details):
    """Create a standardized alert dictionary"""
    alert = {
        'timestamp': datetime.now().isoformat(),
        'type': alert_type,
        'source_ip': ip_src,
        'destination_ip': ip_dst,
        'destination_port': port_dst,
        'details': details
    }
    
    # Log alert
    logger.warning(f"🚨 ALERT: {alert_type} from {ip_src} - {details}")
    
    # Store in statistics
    state.stats['alerts'].append(alert)
    
    # Write to log file
    try:
        with open(CONFIG['LOG_FILE'], 'a') as f:
            f.write(json.dumps(alert) + '\n')
    except Exception as e:
        logger.error(f"Failed to write alert to log: {e}")
    
    return alert


def save_stats():
    """Periodically save statistics to file"""
    try:
        stats_data = {
            'timestamp': datetime.now().isoformat(),
            'uptime_seconds': (datetime.now() - datetime.fromisoformat(state.stats['start_time'])).total_seconds(),
            'statistics': {
                'total_packets': state.stats['total_packets'],
                'bruteforce_detected': state.stats['bruteforce_detected'],
                'dos_detected': state.stats['dos_detected'],
                'portscan_detected': state.stats['portscan_detected'],
                'total_alerts': len(state.stats['alerts'])
            },
            'recent_alerts': state.stats['alerts'][-20:]  # Last 20 alerts
        }
        
        with open(CONFIG['STATS_FILE'], 'w') as f:
            json.dump(stats_data, f, indent=2)
    except Exception as e:
        logger.error(f"Failed to save stats: {e}")


# ============== PACKET HANDLER ==============

def packet_handler(packet):
    """Main packet processing function"""
    state.stats['total_packets'] += 1
    
    # Check if source IP is blacklisted
    if IP in packet:
        ip_src = packet[IP].src
        if ip_src in state.blacklist:
            if time.time() < state.blacklist[ip_src]:
                # Still blacklisted, ignore packet
                return
            else:
                # Blacklist expired
                del state.blacklist[ip_src]
    
    # Run all detection functions
    try:
        alert = detect_bruteforce(packet)
        if not alert:
            alert = detect_dos(packet)
        if not alert:
            alert = detect_portscan(packet)
        
        # Save stats every 60 seconds
        current_time = time.time()
        if current_time - state.last_stats_save >= 60:
            save_stats()
            state.last_stats_save = current_time
            
    except Exception as e:
        logger.error(f"Error in packet processing: {e}")


# ============== MAIN PROGRAM ==============

def print_banner():
    """Print startup banner"""
    banner = """
╔═══════════════════════════════════════════════════════════╗
║           NIDS - Network Intrusion Detection System      ║
║                   🛡️  Cowrie Honeypot                    ║
║                    Docker Version                         ║
╚═══════════════════════════════════════════════════════════╝
    """
    print(banner)
    print(f"[*] Interface: {CONFIG['INTERFACE']}")
    print(f"[*] Monitoring ports: {CONFIG['MONITORED_PORTS']}")
    print(f"[*] Brute force threshold: {CONFIG['BRUTEFORCE_LIMIT']} attempts/{CONFIG['BRUTEFORCE_WINDOW']}s")
    print(f"[*] DoS threshold: {CONFIG['DOS_LIMIT']} packets/{CONFIG['DOS_WINDOW']}s")
    print(f"[*] Port scan threshold: {CONFIG['PORTSCAN_LIMIT']} ports/{CONFIG['PORTSCAN_WINDOW']}s")
    print(f"[*] Log file: {CONFIG['LOG_FILE']}")
    print(f"[*] Stats file: {CONFIG['STATS_FILE']}")
    print("="*60 + "\n")


def main():
    """Main function"""
    print_banner()
    logger.info("NIDS started successfully in Docker container")
    
    try:
        logger.info("🔍 Starting packet capture...")
        logger.info("Container will run continuously. Use 'docker stop nids' to stop\n")
        
        # Start packet sniffing
        sniff(
            iface=CONFIG['INTERFACE'],
            prn=packet_handler,
            store=0  # Don't store packets in memory
        )
        
    except KeyboardInterrupt:
        logger.info("\n\n🛑 NIDS stopped by signal")
        save_stats()
        logger.info(f"Final statistics saved to {CONFIG['STATS_FILE']}")
        
    except Exception as e:
        logger.error(f"Fatal error: {e}")
        save_stats()
        sys.exit(1)


if __name__ == "__main__":
    main()