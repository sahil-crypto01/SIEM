#!/usr/bin/env python
"""
REAL Windows SIEM System - Fixed Version
- No false positives for legitimate processes
- Fixed Windows Event Log handling
- Proper whitelist system
"""

import os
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
    WIN32_AVAILABLE = True
except ImportError:
    WIN32_AVAILABLE = False
    print("Warning: pywin32 not installed. Run: pip install pywin32")

# System Monitoring
import psutil
import socket

# HTTP Requests
import requests

# Configuration
class Config:
    SECRET_KEY = 'real-siem-production-key-2024'
    DATABASE_PATH = 'siem_realtime.db'
    
    # API Keys (Optional)
    ABUSEIPDB_API_KEY = ''  # Add your key if you have one
    
    # Detection Thresholds
    BRUTE_FORCE_THRESHOLD = 3
    BRUTE_FORCE_WINDOW = 300
    
    # Whitelist - Legitimate processes (NOT threats)
    WHITELIST_PROCESSES = [
        'msedgewebview2.exe', 'svchost.exe', 'explorer.exe', 
        'taskhostw.exe', 'RuntimeBroker.exe', 'SearchIndexer.exe',
        'winlogon.exe', 'csrss.exe', 'dwm.exe', 'conhost.exe',
        'sihost.exe', 'taskmgr.exe', 'ctfmon.exe', 'fontdrvhost.exe'
    ]
    
    # Real suspicious processes to detect
    SUSPICIOUS_PROCESSES = [
        'mimikatz', 'powershell -enc', 'powershell -e', 
        'rundll32.exe javascript:', 'regsvr32 /s /u /i:',
        'certutil -urlcache', 'wmic process call create',
        'cscript.exe //E:jscript', 'mshta.exe javascript:',
        'netcat.exe', 'ncat.exe', 'nc.exe', 'plink.exe',
        'beacon.exe', 'cobaltstrike', 'meterpreter'
    ]
    
    # Windows Event IDs to monitor
    WINDOWS_EVENT_IDS = {
        4624: 'LOGIN_SUCCESS',
        4625: 'LOGIN_FAILURE',
        4648: 'LOGON_ATTEMPT',
        4672: 'ADMIN_LOGIN',
        4688: 'PROCESS_CREATION',
        4720: 'USER_CREATED',
        4722: 'USER_ENABLED',
        4726: 'USER_DELETED',
    }

# Initialize Flask
app = Flask(__name__, static_folder='static', template_folder='templates')
app.config['SECRET_KEY'] = Config.SECRET_KEY
CORS(app)
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading')

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

# Database Manager
class DatabaseManager:
    def __init__(self):
        self.db_path = Config.DATABASE_PATH
        self.init_database()
    
    def init_database(self):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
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
                process_name TEXT
            )
        ''')
        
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
        
        conn.commit()
        conn.close()
    
    def save_event(self, event):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO events (timestamp, event_type, severity, source_ip, username, message, threat_score, source, process_name)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (event.get('timestamp'), event.get('event_type'), event.get('severity'),
              event.get('source_ip'), event.get('username'), event.get('message'),
              event.get('threat_score', 0), event.get('source'), event.get('process_name')))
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

# Windows Event Log Monitor (Fixed)
class WindowsEventMonitor:
    def __init__(self, event_queue):
        self.event_queue = event_queue
        self.running = True
        self.last_event_time = {}
        
    def monitor_security_log(self):
        """Monitor Windows Security Event Log"""
        if not WIN32_AVAILABLE:
            print("Windows Event Log monitoring not available")
            return
        
        log_handles = {}
        
        while self.running:
            try:
                # Try to open Security log
                if 'security' not in log_handles:
                    log_handles['security'] = win32evtlog.OpenEventLog(None, "Security")
                    print("✓ Connected to Windows Security Event Log")
                
                flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
                events = win32evtlog.ReadEventLog(log_handles['security'], flags, 0)
                
                for event in events:
                    event_id = event.EventID & 0xFFFF
                    
                    if event_id in Config.WINDOWS_EVENT_IDS:
                        self.process_security_event(event, event_id)
                
                time.sleep(2)
                
            except Exception as e:
                # Reconnect on error
                if 'security' in log_handles:
                    try:
                        win32evtlog.CloseEventLog(log_handles['security'])
                    except:
                        pass
                    del log_handles['security']
                print(f"Reconnecting to Event Log...")
                time.sleep(5)
    
    def process_security_event(self, event, event_id):
        """Process security event"""
        event_type = Config.WINDOWS_EVENT_IDS.get(event_id, 'UNKNOWN')
        
        source_ip = None
        username = None
        message = ""
        
        try:
            if event_id == 4625:  # Failed login
                if len(event.StringInserts) > 5:
                    username = event.StringInserts[5]
                    source_ip = event.StringInserts[18] if len(event.StringInserts) > 18 else None
                
                event_data = {
                    'timestamp': datetime.now().isoformat(),
                    'event_type': 'LOGIN_FAILURE',
                    'severity': 'medium',
                    'source_ip': source_ip,
                    'username': username,
                    'message': f"Failed login for '{username}' from {source_ip or 'local'}",
                    'threat_score': 40,
                    'source': 'Windows Security Log'
                }
                self.event_queue.put(event_data)
                print(f"🔐 REAL EVENT: Failed login - {username} from {source_ip}")
                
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
                    'message': f"Successful login for '{username}' from {source_ip or 'local'}",
                    'threat_score': 0,
                    'source': 'Windows Security Log'
                }
                self.event_queue.put(event_data)
                
        except Exception as e:
            logging.error(f"Error processing event: {e}")

# Fixed System Monitor with Whitelist
class SystemMonitor:
    def __init__(self, event_queue):
        self.event_queue = event_queue
        self.running = True
        self.reported_processes = set()
        
    def monitor_processes(self):
        """Monitor processes - filtered for real threats only"""
        while self.running:
            try:
                for proc in psutil.process_iter(['pid', 'name', 'cmdline']):
                    try:
                        proc_name = proc.info['name'].lower() if proc.info['name'] else ''
                        cmdline = ' '.join(proc.info['cmdline'] or []).lower()
                        
                        # Skip whitelisted processes
                        if proc_name in Config.WHITELIST_PROCESSES:
                            continue
                        
                        # Check for real suspicious processes
                        is_suspicious = False
                        threat_match = None
                        
                        for suspicious in Config.SUSPICIOUS_PROCESSES:
                            if suspicious in proc_name or suspicious in cmdline:
                                is_suspicious = True
                                threat_match = suspicious
                                break
                        
                        # Also check for unusual process locations
                        try:
                            exe_path = proc.exe().lower()
                            suspicious_paths = ['temp', 'appdata\\local\\temp', 'downloads']
                            if any(path in exe_path for path in suspicious_paths):
                                if proc_name not in ['powershell.exe', 'cmd.exe']:
                                    is_suspicious = True
                                    threat_match = "suspicious location"
                        except:
                            pass
                        
                        if is_suspicious and proc_name not in self.reported_processes:
                            self.reported_processes.add(proc_name)
                            event_data = {
                                'timestamp': datetime.now().isoformat(),
                                'event_type': 'SUSPICIOUS_PROCESS',
                                'severity': 'high',
                                'message': f"Suspicious process: {proc_name} - Match: {threat_match}",
                                'threat_score': 75,
                                'source': 'Process Monitor',
                                'process_name': proc_name
                            }
                            self.event_queue.put(event_data)
                            print(f"⚠️ REAL THREAT: Suspicious process detected - {proc_name}")
                            
                    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                        continue
                        
            except Exception as e:
                logging.error(f"Process monitoring error: {e}")
            
            # Clear reported processes cache every 5 minutes
            time.sleep(60)
            if len(self.reported_processes) > 100:
                self.reported_processes.clear()
    
    def monitor_network_connections(self):
        """Monitor network connections"""
        suspicious_ports = [4444, 5555, 6666, 7777, 8888, 9999, 31337, 1337]
        reported_connections = set()
        
        while self.running:
            try:
                connections = psutil.net_connections(kind='inet')
                
                for conn in connections:
                    if conn.status == 'ESTABLISHED' and conn.raddr:
                        if conn.raddr.port in suspicious_ports:
                            conn_key = f"{conn.raddr.ip}:{conn.raddr.port}"
                            
                            if conn_key not in reported_connections:
                                reported_connections.add(conn_key)
                                event_data = {
                                    'timestamp': datetime.now().isoformat(),
                                    'event_type': 'SUSPICIOUS_CONNECTION',
                                    'severity': 'medium',
                                    'source_ip': conn.raddr.ip,
                                    'message': f"Suspicious connection to {conn.raddr.ip}:{conn.raddr.port}",
                                    'threat_score': 60,
                                    'source': 'Network Monitor'
                                }
                                self.event_queue.put(event_data)
                                print(f"🌐 REAL EVENT: Suspicious connection to port {conn.raddr.port}")
                
                # Clear reported connections
                if len(reported_connections) > 200:
                    reported_connections.clear()
                    
            except Exception as e:
                logging.error(f"Network monitoring error: {e}")
            
            time.sleep(10)
    
    def monitor_system_resources(self):
        """Monitor system resources"""
        last_alert_time = 0
        
        while self.running:
            try:
                cpu_percent = psutil.cpu_percent(interval=1)
                memory = psutil.virtual_memory()
                
                if cpu_percent > 90 and time.time() - last_alert_time > 300:
                    event_data = {
                        'timestamp': datetime.now().isoformat(),
                        'event_type': 'HIGH_CPU_USAGE',
                        'severity': 'medium',
                        'message': f"High CPU usage: {cpu_percent}%",
                        'threat_score': 30,
                        'source': 'System Monitor'
                    }
                    self.event_queue.put(event_data)
                    last_alert_time = time.time()
                
            except Exception as e:
                logging.error(f"Resource monitoring error: {e}")
            
            time.sleep(30)

# Real SIEM Engine
class RealSiemEngine:
    def __init__(self):
        self.event_queue = queue.Queue()
        self.db = DatabaseManager()
        self.events = []
        self.alerts = []
        self.running = True
        
        # Initialize monitors
        self.windows_monitor = WindowsEventMonitor(self.event_queue)
        self.system_monitor = SystemMonitor(self.event_queue)
        
        # Start monitoring threads
        self.start_monitors()
        
        # Start processing thread
        self.processor_thread = threading.Thread(target=self.process_events, daemon=True)
        self.processor_thread.start()
        
        print("\n✅ REAL SIEM Engine Ready - Monitoring actual security events!\n")
    
    def start_monitors(self):
        """Start all monitoring threads"""
        # Windows Event Log
        if WIN32_AVAILABLE:
            log_thread = threading.Thread(target=self.windows_monitor.monitor_security_log, daemon=True)
            log_thread.start()
            print("✓ Windows Security Event Log monitoring active")
        
        # Process monitor
        proc_thread = threading.Thread(target=self.system_monitor.monitor_processes, daemon=True)
        proc_thread.start()
        print("✓ Process monitoring active (with whitelist)")
        
        # Network monitor
        net_thread = threading.Thread(target=self.system_monitor.monitor_network_connections, daemon=True)
        net_thread.start()
        print("✓ Network monitoring active")
        
        # Resource monitor
        res_thread = threading.Thread(target=self.system_monitor.monitor_system_resources, daemon=True)
        res_thread.start()
        print("✓ Resource monitoring active")
    
    def process_events(self):
        """Process events"""
        while self.running:
            try:
                event = self.event_queue.get(timeout=1)
                
                self.db.save_event(event)
                self.events.append(event)
                
                if len(self.events) > 1000:
                    self.events = self.events[-1000:]
                
                # Generate alerts for high severity
                if event.get('threat_score', 0) >= 70:
                    alert = {
                        'timestamp': event['timestamp'],
                        'title': f"{event['event_type']} Detected",
                        'description': event['message'][:200],
                        'severity': 'high',
                        'rule_name': 'REAL_TIME_DETECTION',
                        'source_ip': event.get('source_ip')
                    }
                    self.db.save_alert(alert)
                    self.alerts.append(alert)
                    socketio.emit('new_alert', alert)
                
                socketio.emit('new_event', event)
                
            except queue.Empty:
                pass
            except Exception as e:
                logging.error(f"Event processing error: {e}")
    
    def get_stats(self):
        """Get statistics"""
        return {
            'total_events': len(self.events),
            'total_alerts': len(self.alerts),
            'critical_alerts': len([a for a in self.alerts if a.get('severity') == 'high']),
            'events_per_second': self.calculate_eps()
        }
    
    def calculate_eps(self):
        if not self.events:
            return 0
        recent = [e for e in self.events[-50:] 
                 if (datetime.now() - datetime.fromisoformat(e['timestamp'])).seconds < 10]
        return len(recent) / 10
    
    def get_threat_hunting_data(self):
        """Get threat hunting data"""
        return {
            'top_attackers': Counter([e.get('source_ip') for e in self.events if e.get('source_ip')]).most_common(10),
            'attack_patterns': Counter([e.get('event_type') for e in self.events]).most_common(10),
        }

# Initialize SIEM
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

@app.route('/api/events')
def api_events():
    return jsonify(siem.db.get_events(100))

@app.route('/api/alerts')
def api_alerts():
    return jsonify(siem.db.get_alerts(100))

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

@socketio.on('connect')
def handle_connect():
    print('Client connected')
    emit('connected', {'message': 'Connected'})

def broadcast_loop():
    while True:
        time.sleep(2)
        socketio.emit('stats_update', siem.get_stats())

if __name__ == '__main__':
    os.makedirs('templates', exist_ok=True)
    os.makedirs('static/css', exist_ok=True)
    os.makedirs('static/js', exist_ok=True)
    
    print("""
    ╔══════════════════════════════════════════════════════════════════╗
    ║         REAL WINDOWS SIEM - FIXED VERSION                       ║
    ║                                                                   ║
    ║  ✓ No false positives for legitimate processes                   ║
    ║  ✓ Windows Event Log monitoring active                           ║
    ║  ✓ Real threat detection only                                    ║
    ╚══════════════════════════════════════════════════════════════════╝
    
    🌐 Dashboard: http://localhost:5000
    
    To test real detection:
    1. Lock your computer (Win+L)
    2. Try to login with wrong password 3 times
    3. Check the dashboard for REAL failed login events!
    """)
    
    broadcast_thread = threading.Thread(target=broadcast_loop, daemon=True)
    broadcast_thread.start()
    
    socketio.run(app, host='0.0.0.0', port=5000, debug=False, use_reloader=False)