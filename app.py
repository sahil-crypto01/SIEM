#!/usr/bin/env python
"""
REAL Windows SIEM System - Detects Actual Security Events
Monitors: Windows Event Logs, Processes, Network, File System
"""

import os
import sys
import json
import sqlite3
import threading
import queue
import time
import logging
from datetime import datetime, timedelta
from collections import defaultdict, Counter
import re
import random
import uuid

# Web Framework
from flask import Flask, render_template, jsonify, request
from flask_socketio import SocketIO, emit
from flask_cors import CORS

# Windows-specific imports
try:
    import win32evtlog
    import win32evtlogutil
    import win32security
    import win32api
    WIN32_AVAILABLE = True
except ImportError:
    WIN32_AVAILABLE = False
    print("Warning: pywin32 not installed. Run: pip install pywin32")

try:
    import wmi
    WMI_AVAILABLE = True
except ImportError:
    WMI_AVAILABLE = False
    print("Warning: wmi not installed. Run: pip install wmi")

# System Monitoring
import psutil
import socket
import subprocess

# File monitoring
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

# HTTP Requests for Threat Intel
import requests

# Configuration for Real Detection
class Config:
    SECRET_KEY = 'real-siem-production-key-2024'
    DATABASE_PATH = 'siem_realtime.db'
    
    # API Keys for Threat Intelligence
    ABUSEIPDB_API_KEY = ''  # Optional: Get from https://www.abuseipdb.com/register
    VIRUSTOTAL_API_KEY = ''  # Optional
    
    # Detection Thresholds
    BRUTE_FORCE_THRESHOLD = 3  # Failed logins in 5 minutes
    BRUTE_FORCE_WINDOW = 300
    
    # Windows Event IDs to monitor
    WINDOWS_EVENT_IDS = {
        4624: 'LOGIN_SUCCESS',
        4625: 'LOGIN_FAILURE',
        4648: 'LOGON_ATTEMPT',
        4672: 'ADMIN_LOGIN',
        4688: 'PROCESS_CREATION',
        4689: 'PROCESS_TERMINATION',
        4698: 'SCHEDULED_TASK_CREATED',
        4702: 'SCHEDULED_TASK_UPDATED',
        4720: 'USER_CREATED',
        4722: 'USER_ENABLED',
        4723: 'PASSWORD_CHANGE',
        4724: 'PASSWORD_RESET',
        4726: 'USER_DELETED',
        4732: 'GROUP_MEMBER_ADDED',
        4733: 'GROUP_MEMBER_REMOVED',
        5140: 'NETWORK_SHARE_ACCESSED',
        5142: 'NETWORK_SHARE_ADDED',
        5145: 'NETWORK_SHARE_ACCESS_DENIED'
    }
    
    # Suspicious processes to monitor
    SUSPICIOUS_PROCESSES = [
        'mimikatz', 'powershell -enc', 'rundll32', 'regsvr32',
        'certutil', 'wmic', 'cscript', 'wscript', 'mshta',
        'netcat', 'ncat', 'nc.exe', 'plink', 'ssh'
    ]
    
    # Sensitive directories to monitor
    SENSITIVE_PATHS = [
        'C:\\Windows\\System32\\config',
        'C:\\Windows\\System32\\drivers\\etc',
        'C:\\ProgramData\\Microsoft\\Crypto'
    ]

# Initialize Flask
app = Flask(__name__, static_folder='static', template_folder='templates')
app.config['SECRET_KEY'] = Config.SECRET_KEY
CORS(app)
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading')

# Setup logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

# Database Manager
class DatabaseManager:
    def __init__(self):
        self.db_path = Config.DATABASE_PATH
        self.init_database()
    
    def init_database(self):
        """Initialize database tables"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Events table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME,
                event_type TEXT,
                severity TEXT,
                source_ip TEXT,
                username TEXT,
                message TEXT,
                threat_score INTEGER,
                source TEXT,
                process_name TEXT,
                file_path TEXT
            )
        ''')
        
        # Alerts table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id TEXT UNIQUE,
                timestamp DATETIME,
                title TEXT,
                description TEXT,
                severity TEXT,
                rule_name TEXT,
                source_ip TEXT,
                status TEXT DEFAULT 'new'
            )
        ''')
        
        # Incidents table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id TEXT UNIQUE,
                title TEXT,
                description TEXT,
                severity TEXT,
                status TEXT DEFAULT 'open',
                created_at DATETIME
            )
        ''')
        
        # Threat Intel table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS threat_intel (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                indicator TEXT,
                indicator_type TEXT,
                threat_type TEXT,
                confidence INTEGER,
                first_seen DATETIME
            )
        ''')
        
        conn.commit()
        conn.close()
    
    def save_event(self, event):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO events (timestamp, event_type, severity, source_ip, username, message, threat_score, source, process_name, file_path)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (event.get('timestamp'), event.get('event_type'), event.get('severity'),
              event.get('source_ip'), event.get('username'), event.get('message'),
              event.get('threat_score', 0), event.get('source'),
              event.get('process_name'), event.get('file_path')))
        conn.commit()
        conn.close()
    
    def get_events(self, limit=100):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM events ORDER BY timestamp DESC LIMIT ?", (limit,))
        rows = cursor.fetchall()
        conn.close()
        
        return [{
            'id': row[0],
            'timestamp': row[1],
            'event_type': row[2],
            'severity': row[3],
            'source_ip': row[4],
            'username': row[5],
            'message': row[6],
            'threat_score': row[7]
        } for row in rows]
    
    def save_alert(self, alert):
        alert_id = str(uuid.uuid4())[:8]
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO alerts (alert_id, timestamp, title, description, severity, rule_name, source_ip, status)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ''', (alert_id, alert.get('timestamp'), alert.get('title'), alert.get('description'),
              alert.get('severity'), alert.get('rule_name'), alert.get('source_ip'), 'new'))
        conn.commit()
        conn.close()
        return alert_id
    
    def get_alerts(self, limit=100):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM alerts ORDER BY timestamp DESC LIMIT ?", (limit,))
        rows = cursor.fetchall()
        conn.close()
        
        return [{
            'id': row[0],
            'alert_id': row[1],
            'timestamp': row[2],
            'title': row[3],
            'description': row[4],
            'severity': row[5],
            'status': row[8]
        } for row in rows]
    
    def create_incident(self, incident):
        incident_id = f"INC-{datetime.now().strftime('%Y%m%d')}-{random.randint(100, 999)}"
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO incidents (incident_id, title, description, severity, created_at)
            VALUES (?, ?, ?, ?, ?)
        ''', (incident_id, incident['title'], incident['description'], 
              incident['severity'], datetime.now().isoformat()))
        conn.commit()
        conn.close()
        return incident_id
    
    def get_incidents(self, limit=50):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM incidents ORDER BY created_at DESC LIMIT ?", (limit,))
        rows = cursor.fetchall()
        conn.close()
        
        return [{
            'id': row[0],
            'incident_id': row[1],
            'title': row[2],
            'description': row[3],
            'severity': row[4],
            'status': row[5],
            'created_at': row[6]
        } for row in rows]

# Real Windows Event Log Monitor
class WindowsEventMonitor:
    def __init__(self, event_queue):
        self.event_queue = event_queue
        self.last_event_time = {}
        self.running = True
        
    def monitor_security_log(self):
        """Monitor Windows Security Event Log in real-time"""
        if not WIN32_AVAILABLE:
            print("Windows Event Log monitoring not available")
            return
        
        log_file = "Security"
        
        while self.running:
            try:
                # Open the Security event log
                hand = win32evtlog.OpenEventLog(None, log_file)
                
                # Get events from the end
                flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
                
                # Read events
                events = win32evtlog.ReadEventLog(hand, flags, 0)
                
                for event in events:
                    event_id = event.EventID & 0xFFFF  # Get low 16 bits
                    
                    if event_id in Config.WINDOWS_EVENT_IDS:
                        self.process_security_event(event, event_id)
                
                win32evtlog.CloseEventLog(hand)
                
            except Exception as e:
                logging.error(f"Error reading Windows Event Log: {e}")
            
            time.sleep(2)  # Check every 2 seconds
    
    def process_security_event(self, event, event_id):
        """Process Windows Security Event"""
        event_type = Config.WINDOWS_EVENT_IDS.get(event_id, 'UNKNOWN')
        
        # Extract data from event
        source_ip = None
        username = None
        message = str(event.StringInserts) if event.StringInserts else ""
        
        # Parse based on event type
        if event_id == 4625:  # Failed login
            if len(event.StringInserts) > 5:
                username = event.StringInserts[5]  # Target username
                source_ip = event.StringInserts[18] if len(event.StringInserts) > 18 else None
            
            event_data = {
                'timestamp': datetime.now().isoformat(),
                'event_type': 'LOGIN_FAILURE',
                'severity': 'medium',
                'source_ip': source_ip,
                'username': username,
                'message': f"Failed login attempt for user '{username}' from {source_ip or 'unknown'}",
                'threat_score': 40,
                'source': 'Windows Security Log'
            }
            self.event_queue.put(event_data)
            logging.info(f"REAL EVENT: Failed login for {username} from {source_ip}")
        
        elif event_id == 4624:  # Successful login
            if len(event.StringInserts) > 5:
                username = event.StringInserts[5]
                source_ip = event.StringInserts[18] if len(event.StringInserts) > 18 else None
            
            event_data = {
                'timestamp': datetime.now().isoformat(),
                'event_type': 'LOGIN_SUCCESS',
                'severity': 'info',
                'source_ip': source_ip,
                'username': username,
                'message': f"Successful login for user '{username}' from {source_ip or 'local'}",
                'threat_score': 0,
                'source': 'Windows Security Log'
            }
            self.event_queue.put(event_data)
        
        elif event_id == 4688:  # Process creation
            if len(event.StringInserts) > 5:
                process_name = event.StringInserts[5] if len(event.StringInserts) > 5 else "Unknown"
                
                # Check for suspicious processes
                for susp in Config.SUSPICIOUS_PROCESSES:
                    if susp.lower() in process_name.lower():
                        event_data = {
                            'timestamp': datetime.now().isoformat(),
                            'event_type': 'SUSPICIOUS_PROCESS',
                            'severity': 'high',
                            'message': f"Suspicious process detected: {process_name}",
                            'threat_score': 75,
                            'source': 'Windows Security Log',
                            'process_name': process_name
                        }
                        self.event_queue.put(event_data)
                        logging.info(f"REAL EVENT: Suspicious process - {process_name}")
                        break
        
        elif event_id == 4720:  # User created
            if len(event.StringInserts) > 0:
                username = event.StringInserts[0]
                event_data = {
                    'timestamp': datetime.now().isoformat(),
                    'event_type': 'USER_CREATED',
                    'severity': 'high',
                    'username': username,
                    'message': f"New user account created: {username}",
                    'threat_score': 60,
                    'source': 'Windows Security Log'
                }
                self.event_queue.put(event_data)
                logging.info(f"REAL EVENT: New user created - {username}")

# Real System Monitor
class SystemMonitor:
    def __init__(self, event_queue):
        self.event_queue = event_queue
        self.running = True
        self.known_connections = {}
        
    def monitor_processes(self):
        """Monitor running processes for suspicious activity"""
        while self.running:
            try:
                for proc in psutil.process_iter(['pid', 'name', 'cmdline', 'connections']):
                    try:
                        proc_name = proc.info['name'].lower() if proc.info['name'] else ''
                        cmdline = ' '.join(proc.info['cmdline'] or []).lower()
                        
                        # Check for suspicious processes
                        for suspicious in Config.SUSPICIOUS_PROCESSES:
                            if suspicious in proc_name or suspicious in cmdline:
                                event = {
                                    'timestamp': datetime.now().isoformat(),
                                    'event_type': 'SUSPICIOUS_PROCESS',
                                    'severity': 'high',
                                    'message': f"Suspicious process running: {proc_name} - {cmdline[:100]}",
                                    'threat_score': 80,
                                    'source': 'Process Monitor',
                                    'process_name': proc_name
                                }
                                self.event_queue.put(event)
                                logging.warning(f"REAL THREAT: Suspicious process - {proc_name}")
                                break
                                
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        continue
                        
            except Exception as e:
                logging.error(f"Process monitoring error: {e}")
            
            time.sleep(10)  # Check every 10 seconds
    
    def monitor_network_connections(self):
        """Monitor network connections for suspicious activity"""
        suspicious_ports = [22, 23, 3389, 4444, 5555, 6666, 7777, 8888, 9999]
        
        while self.running:
            try:
                connections = psutil.net_connections(kind='inet')
                
                for conn in connections:
                    if conn.status == 'ESTABLISHED' and conn.raddr:
                        # Check for connections to suspicious ports
                        if conn.raddr.port in suspicious_ports:
                            # Avoid duplicate alerts
                            conn_key = f"{conn.raddr.ip}:{conn.raddr.port}"
                            last_seen = self.known_connections.get(conn_key)
                            
                            if not last_seen or (datetime.now() - last_seen).seconds > 300:
                                event = {
                                    'timestamp': datetime.now().isoformat(),
                                    'event_type': 'SUSPICIOUS_CONNECTION',
                                    'severity': 'medium',
                                    'source_ip': conn.raddr.ip,
                                    'message': f"Suspicious connection to {conn.raddr.ip}:{conn.raddr.port}",
                                    'threat_score': 60,
                                    'source': 'Network Monitor'
                                }
                                self.event_queue.put(event)
                                logging.info(f"REAL EVENT: Suspicious connection to {conn.raddr.ip}:{conn.raddr.port}")
                                self.known_connections[conn_key] = datetime.now()
                
                # Clean old entries
                now = datetime.now()
                self.known_connections = {k: v for k, v in self.known_connections.items() 
                                         if (now - v).seconds < 3600}
                
            except Exception as e:
                logging.error(f"Network monitoring error: {e}")
            
            time.sleep(5)  # Check every 5 seconds
    
    def monitor_system_resources(self):
        """Monitor system resources for anomalies"""
        while self.running:
            try:
                cpu_percent = psutil.cpu_percent(interval=1)
                memory = psutil.virtual_memory()
                
                # High CPU usage alert
                if cpu_percent > 85:
                    event = {
                        'timestamp': datetime.now().isoformat(),
                        'event_type': 'HIGH_CPU_USAGE',
                        'severity': 'medium',
                        'message': f"High CPU usage detected: {cpu_percent}%",
                        'threat_score': 30,
                        'source': 'System Monitor'
                    }
                    self.event_queue.put(event)
                    logging.info(f"REAL EVENT: High CPU usage - {cpu_percent}%")
                
                # High memory usage alert
                if memory.percent > 90:
                    event = {
                        'timestamp': datetime.now().isoformat(),
                        'event_type': 'HIGH_MEMORY_USAGE',
                        'severity': 'medium',
                        'message': f"High memory usage detected: {memory.percent}%",
                        'threat_score': 30,
                        'source': 'System Monitor'
                    }
                    self.event_queue.put(event)
                    
            except Exception as e:
                logging.error(f"Resource monitoring error: {e}")
            
            time.sleep(30)  # Check every 30 seconds

# File System Monitor
class FileSystemMonitor(FileSystemEventHandler):
    def __init__(self, event_queue):
        self.event_queue = event_queue
        super().__init__()
    
    def on_modified(self, event):
        if not event.is_directory:
            self.check_sensitive_file(event.src_path)
    
    def on_created(self, event):
        if not event.is_directory:
            self.check_sensitive_file(event.src_path)
    
    def check_sensitive_file(self, filepath):
        """Check if file is in sensitive locations"""
        for sensitive_path in Config.SENSITIVE_PATHS:
            if sensitive_path.lower() in filepath.lower():
                event = {
                    'timestamp': datetime.now().isoformat(),
                    'event_type': 'SENSITIVE_FILE_ACCESS',
                    'severity': 'high',
                    'message': f"Sensitive file accessed: {filepath}",
                    'threat_score': 70,
                    'source': 'File Monitor',
                    'file_path': filepath
                }
                self.event_queue.put(event)
                logging.warning(f"REAL THREAT: Sensitive file access - {filepath}")
                break

# Real SIEM Engine
class RealSiemEngine:
    def __init__(self):
        self.event_queue = queue.Queue()
        self.db = DatabaseManager()
        self.events = []
        self.alerts = []
        self.running = True
        
        # Initialize real monitors
        self.windows_monitor = WindowsEventMonitor(self.event_queue)
        self.system_monitor = SystemMonitor(self.event_queue)
        
        # Start real monitoring threads
        self.start_real_monitors()
        
        # Start processing thread
        self.processor_thread = threading.Thread(target=self.process_events, daemon=True)
        self.processor_thread.start()
        
        print("✅ REAL SIEM Engine initialized - Monitoring actual security events!")
    
    def start_real_monitors(self):
        """Start all real monitoring threads"""
        
        # Windows Event Log monitor
        if WIN32_AVAILABLE:
            log_thread = threading.Thread(target=self.windows_monitor.monitor_security_log, daemon=True)
            log_thread.start()
            print("✅ Windows Event Log monitoring active")
        else:
            print("⚠️ Windows Event Log monitoring not available. Install pywin32")
        
        # Process monitor
        proc_thread = threading.Thread(target=self.system_monitor.monitor_processes, daemon=True)
        proc_thread.start()
        print("✅ Process monitoring active")
        
        # Network monitor
        net_thread = threading.Thread(target=self.system_monitor.monitor_network_connections, daemon=True)
        net_thread.start()
        print("✅ Network monitoring active")
        
        # Resource monitor
        resource_thread = threading.Thread(target=self.system_monitor.monitor_system_resources, daemon=True)
        resource_thread.start()
        print("✅ Resource monitoring active")
        
        # File system monitor (optional)
        try:
            file_observer = Observer()
            for path in Config.SENSITIVE_PATHS:
                if os.path.exists(path):
                    file_handler = FileSystemMonitor(self.event_queue)
                    file_observer.schedule(file_handler, path, recursive=True)
            file_observer.start()
            print("✅ File system monitoring active")
        except Exception as e:
            print(f"⚠️ File system monitoring not available: {e}")
    
    def process_events(self):
        """Process real events"""
        while self.running:
            try:
                event = self.event_queue.get(timeout=1)
                
                # Save to database
                self.db.save_event(event)
                self.events.append(event)
                
                # Limit memory
                if len(self.events) > 1000:
                    self.events = self.events[-1000:]
                
                # Generate alerts for high severity events
                if event.get('threat_score', 0) >= 60:
                    alert = {
                        'timestamp': event['timestamp'],
                        'title': f"{event['event_type']} Detected",
                        'description': event['message'],
                        'severity': 'high' if event['threat_score'] > 70 else 'medium',
                        'rule_name': 'REAL_TIME_DETECTION',
                        'source_ip': event.get('source_ip')
                    }
                    self.db.save_alert(alert)
                    self.alerts.append(alert)
                    socketio.emit('new_alert', alert)
                    print(f"🚨 ALERT: {alert['title']} - {alert['description'][:100]}")
                
                # Broadcast to dashboard
                socketio.emit('new_event', event)
                
            except queue.Empty:
                pass
            except Exception as e:
                logging.error(f"Event processing error: {e}")
    
    def get_stats(self):
        """Get system statistics"""
        return {
            'total_events': len(self.events),
            'total_alerts': len(self.alerts),
            'critical_alerts': len([a for a in self.alerts if a.get('severity') == 'high']),
            'events_per_second': self.calculate_eps(),
            'system_health': self.get_system_health()
        }
    
    def calculate_eps(self):
        if not self.events:
            return 0
        recent = [e for e in self.events[-50:] 
                 if (datetime.now() - datetime.fromisoformat(e['timestamp'])).seconds < 10]
        return len(recent) / 10
    
    def get_system_health(self):
        try:
            return {
                'cpu_usage': psutil.cpu_percent(),
                'memory_usage': psutil.virtual_memory().percent,
                'disk_usage': psutil.disk_usage('/').percent
            }
        except:
            return {'cpu_usage': 0, 'memory_usage': 0, 'disk_usage': 0}
    
    def get_threat_hunting_data(self):
        """Get threat hunting data from real events"""
        return {
            'top_attackers': Counter([e.get('source_ip') for e in self.events if e.get('source_ip') and e.get('severity') in ['high', 'medium']]).most_common(10),
            'attack_patterns': Counter([e.get('event_type') for e in self.events]).most_common(10),
            'suspicious_processes': Counter([e.get('process_name') for e in self.events if e.get('process_name')]).most_common(10)
        }

# Initialize Real SIEM Engine
siem = RealSiemEngine()

# Flask Routes
@app.route('/')
def dashboard():
    return render_template('dashboard.html')

@app.route('/threats')
def threats():
    return render_template('threats.html')

@app.route('/incidents')
def incidents():
    return render_template('incidents.html')

@app.route('/hunting')
def hunting():
    return render_template('hunting.html')

@app.route('/compliance')
def compliance():
    return render_template('compliance.html')

@app.route('/reports')
def reports():
    return render_template('reports.html')

@app.route('/settings')
def settings():
    return render_template('settings.html')

# API Endpoints
@app.route('/api/events')
def api_events():
    limit = request.args.get('limit', 100, type=int)
    return jsonify(siem.db.get_events(limit))

@app.route('/api/alerts')
def api_alerts():
    limit = request.args.get('limit', 100, type=int)
    return jsonify(siem.db.get_alerts(limit))

@app.route('/api/stats')
def api_stats():
    return jsonify(siem.get_stats())

@app.route('/api/hunting')
def api_hunting():
    return jsonify(siem.get_threat_hunting_data())

@app.route('/api/incidents')
def api_incidents():
    return jsonify(siem.db.get_incidents())

@app.route('/api/inject', methods=['POST'])
def inject_event():
    """Manual event injection for testing"""
    data = request.json
    event = {
        'timestamp': datetime.now().isoformat(),
        'event_type': data.get('type', 'TEST'),
        'severity': data.get('severity', 'medium'),
        'source_ip': data.get('src_ip'),
        'message': data.get('message', 'Manual test event'),
        'threat_score': data.get('threat_score', 50),
        'source': 'manual'
    }
    siem.event_queue.put(event)
    return jsonify({'status': 'success'})

# WebSocket events
@socketio.on('connect')
def handle_connect():
    print('Client connected to REAL SIEM')
    emit('connected', {'message': 'Connected to Real SIEM System'})

# Broadcast thread
def broadcast_loop():
    while True:
        time.sleep(2)
        try:
            stats = siem.get_stats()
            socketio.emit('stats_update', stats)
        except Exception as e:
            logging.error(f"Broadcast error: {e}")

if __name__ == '__main__':
    # Create directories
    os.makedirs('templates', exist_ok=True)
    os.makedirs('static/css', exist_ok=True)
    os.makedirs('static/js', exist_ok=True)
    
    print("""
    ╔══════════════════════════════════════════════════════════════════╗
    ║         REAL WINDOWS SIEM SYSTEM - Active Threat Detection      ║
    ║                                                                   ║
    ║  MONITORING:                                                      ║
    ║  ✓ Windows Event Logs (Security, System)                         ║
    ║  ✓ Running Processes                                             ║
    ║  ✓ Network Connections                                           ║
    ║  ✓ System Resources                                              ║
    ║  ✓ File System Changes                                           ║
    ╚══════════════════════════════════════════════════════════════════╝
    
    🌐 SIEM Server: http://localhost:5000
    📊 Monitoring REAL security events on your system
    
    Press CTRL+C to stop
    """)
    
    # Start broadcast thread
    broadcast_thread = threading.Thread(target=broadcast_loop, daemon=True)
    broadcast_thread.start()
    
    # Run the application
    socketio.run(app, host='0.0.0.0', port=5000, debug=False, use_reloader=False)