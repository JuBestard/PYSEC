#!/usr/bin/env python3
"""
NIDS - Network Intrusion Detection System for Cowrie Honeypot
Docker-optimized version with packet blocking
Detects: SSH/Telnet Brute force, Malicious commands, TCP SYN Flood, ICMP Flood, Connection Spam
Blocks: Detected attackers using iptables
"""

from email.mime.application import MIMEApplication
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from cryptography.fernet import Fernet
import smtplib
from scapy.all import sniff, IP, TCP, ICMP, Raw
from collections import defaultdict
import time
import json
import logging
import sys
import os
from datetime import datetime
import re
import subprocess

# ============== CONFIGURATION ==============
CONFIG = {
    # Network monitoring
    'INTERFACE': 'eth0',
    'SSH_PORTS': [22, 2222],
    'TELNET_PORTS': [23, 2223],
    'ALL_MONITORED_PORTS': [22, 2222, 23, 2223],
    
    # Detection thresholds
    # Brute force
    'SSH_BRUTEFORCE_LIMIT': 3,
    'TELNET_BRUTEFORCE_LIMIT': 3,
    'BRUTEFORCE_WINDOW': 60,
    
    'BRUTEFORCE_VOLUME_LIMIT': 15,
    'BRUTEFORCE_VOLUME_WINDOW': 300,
    
    # DoS attacks
    'SYN_FLOOD_LIMIT': 30,
    'SYN_FLOOD_WINDOW': 10,
    
    'ICMP_FLOOD_LIMIT': 20,
    'ICMP_FLOOD_WINDOW': 10,
    
    'CONNECTION_SPAM_LIMIT': 10,
    'CONNECTION_SPAM_WINDOW': 60,
    
    # Port scan
    'PORTSCAN_LIMIT': 15,
    'PORTSCAN_WINDOW': 60,
    
    # Active sessions
    'ACTIVE_SESSION_TIMEOUT': 300,

    # Blocking
    'BLOCK_DURATION': 600,  # 10 minutes in seconds
    'AUTO_BLOCK_ATTACKS': ['SYN_FLOOD', 'ICMP_FLOOD', 'ConnectionSpam', 'PortScan'],
    
    # Logging
    'LOG_FILE': '/app/logs/nids_alerts.log',
    'STATS_FILE': '/app/logs/nids_stats.json',
    'BLOCKED_IPS_FILE': '/app/logs/blocked_ips.json'
}

# Malicious command patterns
MALICIOUS_PATTERNS = [
    (r'wget.*http', 'wget download'),
    (r'curl.*http', 'curl download'),
    (r'nc\s+-e', 'netcat reverse shell'),
    (r'/bin/(ba)?sh', 'shell execution'),
    (r'python.*socket', 'python reverse shell'),
    (r'cat\s+/etc/(passwd|shadow)', 'password file access'),
    (r'chmod.*\+x', 'making file executable'),
    (r'/dev/tcp/', 'bash reverse shell'),
    (r'bash\s+-i', 'interactive bash'),
    (r'eval\(', 'code evaluation'),
    (r'base64.*decode', 'base64 encoded payload'),
    (r'rm\s+-rf', 'destructive command'),
    (r'(wget|curl).*\|.*(sh|bash)', 'download and execute'),
]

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

# ============== IPTABLES BLOCKING FUNCTIONS ==============

def init_iptables():
    """Initialize iptables chain for NIDS blocking"""
    try:
        # Create custom chain for NIDS if it doesn't exist
        subprocess.run(['iptables', '-N', 'NIDS_BLOCK'], 
                      stderr=subprocess.DEVNULL, check=False)
        
        # Insert rule to jump to NIDS_BLOCK chain at the beginning of INPUT
        # Check if rule already exists
        result = subprocess.run(['iptables', '-C', 'INPUT', '-j', 'NIDS_BLOCK'],
                              stderr=subprocess.DEVNULL, check=False)
        if result.returncode != 0:
            subprocess.run(['iptables', '-I', 'INPUT', '1', '-j', 'NIDS_BLOCK'], check=True)
        
        logger.info("✅ iptables NIDS_BLOCK chain initialized")
        
        # Load previously blocked IPs if they exist
        load_blocked_ips()
        
    except Exception as e:
        logger.error(f"Failed to initialize iptables: {e}")


def block_ip(ip_address, reason, duration=None):
    """Block an IP address using iptables"""
    if duration is None:
        duration = CONFIG['BLOCK_DURATION']
    
    try:
        # Check if IP is already blocked
        result = subprocess.run(
            ['iptables', '-C', 'NIDS_BLOCK', '-s', ip_address, '-j', 'DROP'],
            stderr=subprocess.DEVNULL,
            check=False
        )
        
        if result.returncode == 0:
            logger.debug(f"IP {ip_address} is already blocked")
            return False
        
        # Add DROP rule
        subprocess.run(
            ['iptables', '-A', 'NIDS_BLOCK', '-s', ip_address, '-j', 'DROP'],
            check=True
        )
        
        expiry_time = time.time() + duration
        state.blocked_ips[ip_address] = {
            'reason': reason,
            'blocked_at': datetime.now().isoformat(),
            'expiry': expiry_time
        }
        
        logger.warning(f"🚫 BLOCKED IP: {ip_address} - Reason: {reason} - Duration: {duration}s")
        save_blocked_ips()
        
        return True
        
    except subprocess.CalledProcessError as e:
        logger.error(f"Failed to block IP {ip_address}: {e}")
        return False
    except Exception as e:
        logger.error(f"Error blocking IP {ip_address}: {e}")
        return False


def unblock_ip(ip_address):
    """Unblock an IP address"""
    try:
        # Remove DROP rule
        subprocess.run(
            ['iptables', '-D', 'NIDS_BLOCK', '-s', ip_address, '-j', 'DROP'],
            check=True
        )
        
        if ip_address in state.blocked_ips:
            del state.blocked_ips[ip_address]
        
        logger.info(f"🔓 UNBLOCKED IP: {ip_address}")
        save_blocked_ips()
        
        return True
        
    except subprocess.CalledProcessError:
        # Rule might not exist
        if ip_address in state.blocked_ips:
            del state.blocked_ips[ip_address]
        return False
    except Exception as e:
        logger.error(f"Error unblocking IP {ip_address}: {e}")
        return False


def check_expired_blocks():
    """Check and remove expired blocks"""
    current_time = time.time()
    expired_ips = []
    
    for ip, info in state.blocked_ips.items():
        if current_time >= info['expiry']:
            expired_ips.append(ip)
    
    for ip in expired_ips:
        unblock_ip(ip)


def save_blocked_ips():
    """Save blocked IPs to file"""
    try:
        with open(CONFIG['BLOCKED_IPS_FILE'], 'w') as f:
            json.dump(state.blocked_ips, f, indent=2)
    except Exception as e:
        logger.error(f"Failed to save blocked IPs: {e}")


def load_blocked_ips():
    """Load previously blocked IPs and restore iptables rules"""
    try:
        if os.path.exists(CONFIG['BLOCKED_IPS_FILE']):
            with open(CONFIG['BLOCKED_IPS_FILE'], 'r') as f:
                blocked_ips = json.load(f)
            
            current_time = time.time()
            restored = 0
            expired = 0
            
            for ip, info in blocked_ips.items():
                if current_time < info['expiry']:
                    # Re-add iptables rule
                    subprocess.run(
                        ['iptables', '-A', 'NIDS_BLOCK', '-s', ip, '-j', 'DROP'],
                        stderr=subprocess.DEVNULL,
                        check=False
                    )
                    state.blocked_ips[ip] = info
                    restored += 1
                else:
                    expired += 1
            
            if restored > 0:
                logger.info(f"✅ Restored {restored} blocked IPs from previous session")
            if expired > 0:
                logger.info(f"⏰ Skipped {expired} expired blocks")
                
    except Exception as e:
        logger.error(f"Failed to load blocked IPs: {e}")


def cleanup_iptables():
    """Clean up iptables rules on exit"""
    try:
        # Flush NIDS_BLOCK chain
        subprocess.run(['iptables', '-F', 'NIDS_BLOCK'], 
                      stderr=subprocess.DEVNULL, check=False)
        
        # Remove jump to NIDS_BLOCK
        subprocess.run(['iptables', '-D', 'INPUT', '-j', 'NIDS_BLOCK'],
                      stderr=subprocess.DEVNULL, check=False)
        
        # Delete NIDS_BLOCK chain
        subprocess.run(['iptables', '-X', 'NIDS_BLOCK'],
                      stderr=subprocess.DEVNULL, check=False)
        
        logger.info("✅ iptables rules cleaned up")
    except Exception as e:
        logger.error(f"Failed to cleanup iptables: {e}")


# ============== GLOBAL STATE ==============
class DetectionState:
    def __init__(self):
        # SSH Brute force detection
        self.ssh_bruteforce_attempts = defaultdict(list)
        
        # Telnet Brute force detection
        self.telnet_bruteforce_attempts = defaultdict(list)
        
        # High volume brute force (combined SSH + Telnet)
        self.bruteforce_volume = defaultdict(list)
        
        # SYN Flood detection
        self.syn_flood_packets = defaultdict(list)
        
        # ICMP Flood detection
        self.icmp_flood_packets = defaultdict(list)
        
        # Connection Spam detection
        self.connection_spam = defaultdict(list)
        
        # Active sessions tracking
        self.active_sessions = {}
        
        # Port scan detection
        self.portscan_attempts = defaultdict(set)
        self.portscan_timestamps = defaultdict(list)
        
        # Command detection
        self.malicious_commands = defaultdict(list)
        
        # Blocked IPs
        self.blocked_ips = {}  # {ip: {reason, blocked_at, expiry}}
        
        # Statistics
        self.stats = {
            'total_packets': 0,
            'ssh_bruteforce_detected': 0,
            'telnet_bruteforce_detected': 0,
            'bruteforce_volume_detected': 0,
            'syn_flood_detected': 0,
            'icmp_flood_detected': 0,
            'connection_spam_detected': 0,
            'malicious_commands_detected': 0,
            'active_sessions_detected': 0,
            'portscan_detected': 0,
            'ips_blocked': 0,
            'start_time': datetime.now().isoformat(),
            'alerts': []
        }
        
        # Blacklist for detected attackers (tracking only)
        self.blacklist = {}
        
        # Last stats save time
        self.last_stats_save = time.time()
        
        # Track alerted IPs to avoid spam
        self.alerted_ips = defaultdict(lambda: defaultdict(float))

state = DetectionState()

# ============== DETECTION FUNCTIONS ==============

def detect_ssh_bruteforce(packet):
    """Detect SSH brute force attempts"""
    if not (IP in packet and TCP in packet):
        return None
    
    ip_src = packet[IP].src
    ip_dst = packet[IP].dst
    port_dst = packet[TCP].dport
    current_time = time.time()
    
    if port_dst not in CONFIG['SSH_PORTS']:
        return None
    
    if packet[TCP].flags & 0x02:
        state.ssh_bruteforce_attempts[ip_src].append(current_time)
        state.bruteforce_volume[ip_src].append(current_time)
        
        state.ssh_bruteforce_attempts[ip_src] = [
            t for t in state.ssh_bruteforce_attempts[ip_src]
            if current_time - t <= CONFIG['BRUTEFORCE_WINDOW']
        ]
        
        attempts_count = len(state.ssh_bruteforce_attempts[ip_src])
        
        if attempts_count > CONFIG['SSH_BRUTEFORCE_LIMIT']:
            last_alert_time = state.alerted_ips[ip_src]['ssh_bruteforce']
            if current_time - last_alert_time < 15:
                return None
            
            alert = create_alert(
                alert_type='SSHBruteForce',
                severity='warning',
                ip_src=ip_src,
                ip_dst=ip_dst,
                port_dst=port_dst,
                details=f"{attempts_count} SSH login attempts in last minute (threshold: {CONFIG['SSH_BRUTEFORCE_LIMIT']})"
            )
            
            state.alerted_ips[ip_src]['ssh_bruteforce'] = current_time
            state.stats['ssh_bruteforce_detected'] += 1
            
            return alert
    
    return None


def detect_telnet_bruteforce(packet):
    """Detect Telnet brute force attempts"""
    if not (IP in packet and TCP in packet):
        return None
    
    ip_src = packet[IP].src
    ip_dst = packet[IP].dst
    port_dst = packet[TCP].dport
    current_time = time.time()
    
    if port_dst not in CONFIG['TELNET_PORTS']:
        return None
    
    if packet[TCP].flags & 0x02:
        state.telnet_bruteforce_attempts[ip_src].append(current_time)
        state.bruteforce_volume[ip_src].append(current_time)
        
        state.telnet_bruteforce_attempts[ip_src] = [
            t for t in state.telnet_bruteforce_attempts[ip_src]
            if current_time - t <= CONFIG['BRUTEFORCE_WINDOW']
        ]
        
        attempts_count = len(state.telnet_bruteforce_attempts[ip_src])
        
        if attempts_count > CONFIG['TELNET_BRUTEFORCE_LIMIT']:
            last_alert_time = state.alerted_ips[ip_src]['telnet_bruteforce']
            if current_time - last_alert_time < 15:
                return None
            
            alert = create_alert(
                alert_type='TelnetBruteForce',
                severity='warning',
                ip_src=ip_src,
                ip_dst=ip_dst,
                port_dst=port_dst,
                details=f"{attempts_count} Telnet login attempts in last minute (threshold: {CONFIG['TELNET_BRUTEFORCE_LIMIT']})"
            )
            
            state.alerted_ips[ip_src]['telnet_bruteforce'] = current_time
            state.stats['telnet_bruteforce_detected'] += 1
            
            return alert
    
    return None


def detect_bruteforce_volume(packet):
    """Detect high volume of brute force attempts"""
    if not (IP in packet and TCP in packet):
        return None
    
    ip_src = packet[IP].src
    ip_dst = packet[IP].dst
    port_dst = packet[TCP].dport
    current_time = time.time()
    
    state.bruteforce_volume[ip_src] = [
        t for t in state.bruteforce_volume[ip_src]
        if current_time - t <= CONFIG['BRUTEFORCE_VOLUME_WINDOW']
    ]
    
    attempts_count = len(state.bruteforce_volume[ip_src])
    
    if attempts_count > CONFIG['BRUTEFORCE_VOLUME_LIMIT']:
        last_alert_time = state.alerted_ips[ip_src]['bruteforce_volume']
        if current_time - last_alert_time < 60:
            return None
        
        alert = create_alert(
            alert_type='HighBruteForceVolume',
            severity='warning',
            ip_src=ip_src,
            ip_dst=ip_dst,
            port_dst=port_dst,
            details=f"{attempts_count} total attempts (SSH+Telnet) in last 5 minutes (threshold: {CONFIG['BRUTEFORCE_VOLUME_LIMIT']})"
        )
        
        state.alerted_ips[ip_src]['bruteforce_volume'] = current_time
        state.stats['bruteforce_volume_detected'] += 1
        
        return alert
    
    return None


def detect_syn_flood(packet):
    """Detect TCP SYN Flood attacks"""
    if not (IP in packet and TCP in packet):
        return None
    
    ip_src = packet[IP].src
    ip_dst = packet[IP].dst
    port_dst = packet[TCP].dport
    current_time = time.time()
    
    if packet[TCP].flags & 0x02:
        state.syn_flood_packets[ip_src].append(current_time)
        
        state.syn_flood_packets[ip_src] = [
            t for t in state.syn_flood_packets[ip_src]
            if current_time - t <= CONFIG['SYN_FLOOD_WINDOW']
        ]
        
        packet_count = len(state.syn_flood_packets[ip_src])
        
        if packet_count >= CONFIG['SYN_FLOOD_LIMIT']:
            last_alert_time = state.alerted_ips[ip_src]['syn_flood']
            if current_time - last_alert_time < 15:
                return None
            
            alert = create_alert(
                alert_type='SYN_FLOOD',
                severity='critical',
                ip_src=ip_src,
                ip_dst=ip_dst,
                port_dst=port_dst,
                details=f"{packet_count} SYN packets in {CONFIG['SYN_FLOOD_WINDOW']}s - TCP SYN Flood detected (threshold: {CONFIG['SYN_FLOOD_LIMIT']})"
            )
            
            # Auto-block SYN flood attackers
            if 'SYN_FLOOD' in CONFIG['AUTO_BLOCK_ATTACKS']:
                block_ip(ip_src, 'SYN_FLOOD', CONFIG['BLOCK_DURATION'])
                state.stats['ips_blocked'] += 1
            
            state.syn_flood_packets[ip_src] = []
            state.alerted_ips[ip_src]['syn_flood'] = current_time
            state.blacklist[ip_src] = current_time + 600
            state.stats['syn_flood_detected'] += 1
            
            return alert
    
    return None


def detect_icmp_flood(packet):
    """Detect ICMP Flood attacks"""
    if not (IP in packet and ICMP in packet):
        return None
    
    ip_src = packet[IP].src
    ip_dst = packet[IP].dst
    current_time = time.time()
    
    state.icmp_flood_packets[ip_src].append(current_time)
    
    state.icmp_flood_packets[ip_src] = [
        t for t in state.icmp_flood_packets[ip_src]
        if current_time - t <= CONFIG['ICMP_FLOOD_WINDOW']
    ]
    
    packet_count = len(state.icmp_flood_packets[ip_src])
    
    if packet_count >= CONFIG['ICMP_FLOOD_LIMIT']:
        last_alert_time = state.alerted_ips[ip_src]['icmp_flood']
        if current_time - last_alert_time < 30:
            return None
        
        alert = create_alert(
            alert_type='ICMP_FLOOD',
            severity='critical',
            ip_src=ip_src,
            ip_dst=ip_dst,
            port_dst=0,
            details=f"{packet_count} ICMP packets in {CONFIG['ICMP_FLOOD_WINDOW']}s - ICMP Flood detected (threshold: {CONFIG['ICMP_FLOOD_LIMIT']})"
        )
        
        # Auto-block ICMP flood attackers
        if 'ICMP_FLOOD' in CONFIG['AUTO_BLOCK_ATTACKS']:
            block_ip(ip_src, 'ICMP_FLOOD', CONFIG['BLOCK_DURATION'])
            state.stats['ips_blocked'] += 1
        
        state.icmp_flood_packets[ip_src] = []
        state.alerted_ips[ip_src]['icmp_flood'] = current_time
        state.blacklist[ip_src] = current_time + 600
        state.stats['icmp_flood_detected'] += 1
        
        return alert
    
    return None


def detect_connection_spam(packet):
    """Detect rapid connection spam"""
    if not (IP in packet and TCP in packet):
        return None
    
    ip_src = packet[IP].src
    ip_dst = packet[IP].dst
    port_dst = packet[TCP].dport
    current_time = time.time()
    
    if port_dst not in CONFIG['ALL_MONITORED_PORTS']:
        return None
    
    if packet[TCP].flags & 0x02:
        state.connection_spam[ip_src].append(current_time)
        
        state.connection_spam[ip_src] = [
            t for t in state.connection_spam[ip_src]
            if current_time - t <= CONFIG['CONNECTION_SPAM_WINDOW']
        ]
        
        connection_count = len(state.connection_spam[ip_src])
        
        if connection_count >= CONFIG['CONNECTION_SPAM_LIMIT']:
            last_alert_time = state.alerted_ips[ip_src]['connection_spam']
            if current_time - last_alert_time < 15:
                return None
            
            alert = create_alert(
                alert_type='ConnectionSpam',
                severity='critical',
                ip_src=ip_src,
                ip_dst=ip_dst,
                port_dst=port_dst,
                details=f"{connection_count} rapid connections in {CONFIG['CONNECTION_SPAM_WINDOW']}s - Connection spam detected (threshold: {CONFIG['CONNECTION_SPAM_LIMIT']})"
            )
            
            # Auto-block connection spam attackers
            if 'ConnectionSpam' in CONFIG['AUTO_BLOCK_ATTACKS']:
                block_ip(ip_src, 'ConnectionSpam', CONFIG['BLOCK_DURATION'])
                state.stats['ips_blocked'] += 1
            
            state.alerted_ips[ip_src]['connection_spam'] = current_time
            state.blacklist[ip_src] = current_time + 300
            state.stats['connection_spam_detected'] += 1
            
            return alert
    
    return None


def detect_malicious_commands(packet):
    """Detect malicious commands in packet payloads"""
    if not (IP in packet and TCP in packet and Raw in packet):
        return None
    
    try:
        payload = packet[Raw].load.decode('utf-8', errors='ignore')
        
        for pattern, description in MALICIOUS_PATTERNS:
            if re.search(pattern, payload, re.IGNORECASE):
                ip_src = packet[IP].src
                ip_dst = packet[IP].dst
                port_dst = packet[TCP].dport
                current_time = time.time()
                
                last_alert_time = state.alerted_ips[ip_src]['malicious_command']
                if current_time - last_alert_time < 5:
                    return None
                
                payload_preview = payload[:100].replace('\n', ' ').replace('\r', '')
                
                alert = create_alert(
                    alert_type='MaliciousCommand',
                    severity='high',
                    ip_src=ip_src,
                    ip_dst=ip_dst,
                    port_dst=port_dst,
                    details=f"Detected: {description} - Payload: '{payload_preview}...'"
                )
                
                state.alerted_ips[ip_src]['malicious_command'] = current_time
                state.stats['malicious_commands_detected'] += 1
                
                return alert
                
    except Exception:
        pass
    
    return None


def detect_active_session(packet):
    """Detect active sessions on the honeypot"""
    if not (IP in packet and TCP in packet):
        return None
    
    ip_src = packet[IP].src
    ip_dst = packet[IP].dst
    port_dst = packet[TCP].dport
    current_time = time.time()
    
    if port_dst not in CONFIG['ALL_MONITORED_PORTS']:
        return None
    
    if (packet[TCP].flags & 0x10) and not (packet[TCP].flags & 0x02):
        session_key = (ip_src, port_dst)
        
        if session_key not in state.active_sessions:
            state.active_sessions[session_key] = current_time
            
            last_alert_time = state.alerted_ips[ip_src]['active_session']
            if current_time - last_alert_time < 5:
                return None
            
            service = 'SSH' if port_dst in CONFIG['SSH_PORTS'] else 'Telnet'
            
            alert = create_alert(
                alert_type='ActiveSession',
                severity='high',
                ip_src=ip_src,
                ip_dst=ip_dst,
                port_dst=port_dst,
                details=f"Active {service} session established on port {port_dst}"
            )
            
            state.alerted_ips[ip_src]['active_session'] = current_time
            state.stats['active_sessions_detected'] += 1
            
            return alert
        else:
            state.active_sessions[session_key] = current_time
    
    inactive_sessions = [
        key for key, last_time in state.active_sessions.items()
        if current_time - last_time > CONFIG['ACTIVE_SESSION_TIMEOUT']
    ]
    for key in inactive_sessions:
        del state.active_sessions[key]
    
    return None


def detect_portscan(packet):
    """Detect port scanning activity"""
    if not (IP in packet and TCP in packet):
        return None
    
    ip_src = packet[IP].src
    port_dst = packet[TCP].dport
    current_time = time.time()
    
    state.portscan_attempts[ip_src].add(port_dst)
    state.portscan_timestamps[ip_src].append(current_time)
    
    state.portscan_timestamps[ip_src] = [
        t for t in state.portscan_timestamps[ip_src]
        if current_time - t <= CONFIG['PORTSCAN_WINDOW']
    ]
    
    unique_ports = len(state.portscan_attempts[ip_src])
    if unique_ports >= CONFIG['PORTSCAN_LIMIT']:
        last_alert_time = state.alerted_ips[ip_src]['portscan']
        if current_time - last_alert_time < 60:
            return None
        
        alert = create_alert(
            alert_type='PortScan',
            severity='warning',
            ip_src=ip_src,
            ip_dst=packet[IP].dst,
            port_dst=port_dst,
            details=f"{unique_ports} unique ports scanned in {CONFIG['PORTSCAN_WINDOW']}s (threshold: {CONFIG['PORTSCAN_LIMIT']})"
        )
        
        # Auto-block port scanners
        if 'PortScan' in CONFIG['AUTO_BLOCK_ATTACKS']:
            block_ip(ip_src, 'PortScan', CONFIG['BLOCK_DURATION'])
            state.stats['ips_blocked'] += 1
        
        state.portscan_attempts[ip_src] = set()
        state.portscan_timestamps[ip_src] = []
        state.alerted_ips[ip_src]['portscan'] = current_time
        state.blacklist[ip_src] = current_time + 300
        state.stats['portscan_detected'] += 1
        
        return alert
    
    return None


def create_alert(alert_type, severity, ip_src, ip_dst, port_dst, details):
    """Create a standardized alert dictionary"""
    alert = {
        'timestamp': datetime.now().isoformat(),
        'type': alert_type,
        'severity': severity,
        'source_ip': ip_src,
        'destination_ip': ip_dst,
        'destination_port': port_dst,
        'details': details
    }
    
    severity_emoji = {
        'warning': '⚠️',
        'high': '🔴',
        'critical': '🚨'
    }
    emoji = severity_emoji.get(severity, '⚠️')
    
    logger.warning(f"{emoji} ALERT [{severity.upper()}]: {alert_type} from {ip_src} - {details}")
    
    state.stats['alerts'].append(alert)
    
    try:
        with open(CONFIG['LOG_FILE'], 'a') as f:
            f.write(json.dumps(alert) + '\n')
    except Exception as e:
        logger.error(f"Failed to write alert to log: {e}")
    
    return alert


def save_stats():
    """Periodically save statistics to file"""
    try:
        ssh_tracking = sum(len(v) for v in state.ssh_bruteforce_attempts.values())
        telnet_tracking = sum(len(v) for v in state.telnet_bruteforce_attempts.values())
        
        stats_data = {
            'timestamp': datetime.now().isoformat(),
            'uptime_seconds': (datetime.now() - datetime.fromisoformat(state.stats['start_time'])).total_seconds(),
            'active_sessions_count': len(state.active_sessions),
            'blacklisted_ips': len(state.blacklist),
            'blocked_ips_count': len(state.blocked_ips),
            'currently_tracking': {
                'ssh_attempts': ssh_tracking,
                'telnet_attempts': telnet_tracking,
                'unique_ips_ssh': len(state.ssh_bruteforce_attempts),
                'unique_ips_telnet': len(state.telnet_bruteforce_attempts)
            },
            'statistics': {
                'total_packets': state.stats['total_packets'],
                'ssh_bruteforce_detected': state.stats['ssh_bruteforce_detected'],
                'telnet_bruteforce_detected': state.stats['telnet_bruteforce_detected'],
                'bruteforce_volume_detected': state.stats['bruteforce_volume_detected'],
                'syn_flood_detected': state.stats['syn_flood_detected'],
                'icmp_flood_detected': state.stats['icmp_flood_detected'],
                'connection_spam_detected': state.stats['connection_spam_detected'],
                'malicious_commands_detected': state.stats['malicious_commands_detected'],
                'active_sessions_detected': state.stats['active_sessions_detected'],
                'portscan_detected': state.stats['portscan_detected'],
                'ips_blocked': state.stats['ips_blocked'],
                'total_alerts': len(state.stats['alerts'])
            },
            'detection_thresholds': {
                'ssh_bruteforce_1m': CONFIG['SSH_BRUTEFORCE_LIMIT'],
                'telnet_bruteforce_1m': CONFIG['TELNET_BRUTEFORCE_LIMIT'],
                'bruteforce_5m': CONFIG['BRUTEFORCE_VOLUME_LIMIT'],
                'syn_flood': CONFIG['SYN_FLOOD_LIMIT'],
                'icmp_flood': CONFIG['ICMP_FLOOD_LIMIT'],
                'connection_spam': CONFIG['CONNECTION_SPAM_LIMIT'],
                'portscan_ports': CONFIG['PORTSCAN_LIMIT']
            },
            'recent_alerts': state.stats['alerts'][-20:]
        }
        
        with open(CONFIG['STATS_FILE'], 'w') as f:
            json.dump(stats_data, f, indent=2)
            
        logger.info(f"📊 Stats saved - Active: {len(state.active_sessions)}, Blocked: {len(state.blocked_ips)}, Alerts: {len(state.stats['alerts'])}")
    except Exception as e:
        logger.error(f"Failed to save stats: {e}")


# ============== PACKET HANDLER ==============

def packet_handler(packet):
    """Main packet processing function"""
    state.stats['total_packets'] += 1
    
    # Check for expired blocks periodically
    if state.stats['total_packets'] % 100 == 0:
        check_expired_blocks()
    
    if IP in packet:
        ip_src = packet[IP].src
        if ip_src in state.blacklist:
            if time.time() >= state.blacklist[ip_src]:
                del state.blacklist[ip_src]
                logger.info(f"🔓 IP {ip_src} removed from blacklist")
    
    try:
        alerts = []
        
        # Critical attacks (with auto-blocking)
        alert = detect_syn_flood(packet)
        if alert:
            alerts.append(alert)
            
        alert = detect_icmp_flood(packet)
        if alert:
            alerts.append(alert)
            
        alert = detect_connection_spam(packet)
        if alert:
            alerts.append(alert)
        
        # Brute force attacks
        alert = detect_ssh_bruteforce(packet)
        if alert:
            alerts.append(alert)
            
        alert = detect_telnet_bruteforce(packet)
        if alert:
            alerts.append(alert)
            
        alert = detect_bruteforce_volume(packet)
        if alert:
            alerts.append(alert)
        
        # Malicious activity
        alert = detect_malicious_commands(packet)
        if alert:
            alerts.append(alert)
            
        alert = detect_active_session(packet)
        if alert:
            alerts.append(alert)
        
        # Reconnaissance (with auto-blocking)
        alert = detect_portscan(packet)
        if alert:
            alerts.append(alert)
        
        # Save stats every 60 seconds
        current_time = time.time()
        if current_time - state.last_stats_save >= 60:
            save_stats()
            state.last_stats_save = current_time

        if len(alerts) > 0:
            envoyer_email_gmail()
            
    except Exception as e:
        logger.error(f"Error in packet processing: {e}", exc_info=True)


def envoyer_email_gmail():
    expediteur = os.getenv('MAIL_FROM')
    destinataire = os.getenv('MAIL_TO')
    mot_de_passe = os.getenv('MAIL_PASSWORD')
    cle_env = os.getenv('CIPHER_KEY')
    body = "Veuillez trouver ci-joint le rapport du NIDS."
    serveur_smtp = "smtp.gmail.com"
    port = 587

    if not expediteur or not mot_de_passe or not cle_env or not destinataire:
        logger.error("Missing required environment variables: MAIL_FROM, MAIL_TO, MAIL_PASSWORD, or CIPHER_KEY")
        return

    cle_chiffrement = cle_env.encode('utf-8')

    email = MIMEMultipart()
    email['From'] = expediteur
    email['To'] = destinataire
    email['Subject'] = "Rapport NIDS"
    email.attach(MIMEText(body, 'plain'))

    filename = CONFIG['LOG_FILE']
    content = chiffrer_bytes(filename, cle_chiffrement)
    part = MIMEApplication(content, Name=filename)
    part['Content-Disposition'] = f'attachment; filename="{filename}"'
    email.attach(part)

    try:
        with smtplib.SMTP(serveur_smtp, port) as serveur:
            serveur.starttls()
            serveur.login(expediteur, mot_de_passe)
            serveur.send_message(email)
        print("Email envoyé avec succès!")
    except Exception as e:
        print(f"Erreur: {e}")


def chiffrer_bytes(filename, key):
    """Chiffre le contenu d'un fichier en bytes."""
    fernet = Fernet(key)
    with open(filename, 'rb') as file:
        original = file.read()
    encrypted = fernet.encrypt(original)
    return encrypted


# ============== MAIN PROGRAM ==============

def print_banner():
    """Print startup banner"""
    banner = """
╔═══════════════════════════════════════════════════════════╗
║           NIDS - Network Intrusion Detection System      ║
║                   🛡️  Cowrie Honeypot                    ║
║             Enhanced Detection Suite + Blocking          ║
╚═══════════════════════════════════════════════════════════╝
    """
    print(banner)
    print(f"[*] Interface: {CONFIG['INTERFACE']}")
    print(f"[*] SSH Ports: {CONFIG['SSH_PORTS']}")
    print(f"[*] Telnet Ports: {CONFIG['TELNET_PORTS']}")
    print(f"[*] Block Duration: {CONFIG['BLOCK_DURATION']}s")
    print(f"[*] Auto-block: {', '.join(CONFIG['AUTO_BLOCK_ATTACKS'])}")
    print("\n🎯 Detection Capabilities:")
    print(f"    1. SSH Brute Force      : >{CONFIG['SSH_BRUTEFORCE_LIMIT']} attempts/minute")
    print(f"    2. Telnet Brute Force   : >{CONFIG['TELNET_BRUTEFORCE_LIMIT']} attempts/minute")
    print(f"    3. Brute Force Volume   : >{CONFIG['BRUTEFORCE_VOLUME_LIMIT']} attempts/5min")
    print(f"    4. TCP SYN Flood        : {CONFIG['SYN_FLOOD_LIMIT']} packets/{CONFIG['SYN_FLOOD_WINDOW']}s [AUTO-BLOCK]")
    print(f"    5. ICMP Flood           : {CONFIG['ICMP_FLOOD_LIMIT']} packets/{CONFIG['ICMP_FLOOD_WINDOW']}s [AUTO-BLOCK]")
    print(f"    6. Connection Spam      : {CONFIG['CONNECTION_SPAM_LIMIT']} connections/{CONFIG['CONNECTION_SPAM_WINDOW']}s [AUTO-BLOCK]")
    print(f"    7. Malicious Commands   : Pattern matching in payloads")
    print(f"    8. Active Sessions      : Real-time session tracking")
    print(f"    9. Port Scanning        : {CONFIG['PORTSCAN_LIMIT']} ports/{CONFIG['PORTSCAN_WINDOW']}s [AUTO-BLOCK]")
    print(f"\n[*] Log file: {CONFIG['LOG_FILE']}")
    print(f"[*] Stats file: {CONFIG['STATS_FILE']}")
    print(f"[*] Blocked IPs file: {CONFIG['BLOCKED_IPS_FILE']}")
    print("="*60 + "\n")


def main():
    """Main function"""
    print_banner()
    
    # Initialize iptables
    init_iptables()
    
    logger.info("✅ NIDS started successfully")
    
    try:
        logger.info("🔍 Starting packet capture...")
        logger.info("📡 Monitoring all attack vectors\n")
        
        # Start packet sniffing
        sniff(
            iface=CONFIG['INTERFACE'],
            prn=packet_handler,
            store=0
        )
        
    except KeyboardInterrupt:
        logger.info("\n\n🛑 NIDS stopped by signal")
        save_stats()
        cleanup_iptables()
        logger.info(f"Final statistics saved to {CONFIG['STATS_FILE']}")
        
    except Exception as e:
        logger.error(f"Fatal error: {e}", exc_info=True)
        save_stats()
        cleanup_iptables()
        sys.exit(1)


if __name__ == "__main__":
    main()