#!/usr/bin/env python
"""
Complete SIEM System with Authentication
Features: Login/Signup, Incident Management, Report Generation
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
from functools import wraps

# Web Framework
from flask import Flask, render_template, jsonify, request, session, redirect, url_for, make_response
from flask_socketio import SocketIO, emit
from flask_cors import CORS

# Security
import bcrypt

# System Monitoring
import psutil

# HTTP Requests
import requests

# Configuration
class Config:
    SECRET_KEY = 'siem-secret-key-2024'
    DATABASE_PATH = 'siem_complete.db'
    SESSION_TIMEOUT = 3600  # 1 hour
    
    # Detection Thresholds
    BRUTE_FORCE_THRESHOLD = 3
    BRUTE_FORCE_WINDOW = 300

# Initialize Flask
app = Flask(__name__, static_folder='static', template_folder='templates')
app.config['SECRET_KEY'] = Config.SECRET_KEY
app.config['SESSION_COOKIE_SECURE'] = False  # Set to True in production with HTTPS
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(seconds=Config.SESSION_TIMEOUT)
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
        
        # Users table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                created_at DATETIME,
                last_login DATETIME,
                role TEXT DEFAULT 'user'
            )
        ''')
        
        # Events table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT UNIQUE,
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
                status TEXT DEFAULT 'new',
                assigned_to TEXT,
                resolved_at DATETIME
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
                created_at DATETIME,
                updated_at DATETIME,
                assigned_to TEXT,
                resolution_notes TEXT,
                affected_assets TEXT,
                created_by TEXT
            )
        ''')
        
        # Reports table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                report_id TEXT UNIQUE,
                title TEXT,
                report_type TEXT,
                generated_at DATETIME,
                data TEXT,
                format TEXT,
                generated_by TEXT
            )
        ''')
        
        # Sessions table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT UNIQUE,
                user_id INTEGER,
                login_time DATETIME,
                ip_address TEXT,
                user_agent TEXT
            )
        ''')
        
        conn.commit()
        
        # Create default admin user if not exists
        cursor.execute("SELECT COUNT(*) FROM users WHERE username='admin'")
        if cursor.fetchone()[0] == 0:
            hashed = bcrypt.hashpw(b'admin123', bcrypt.gensalt())
            cursor.execute('''
                INSERT INTO users (username, email, password, created_at, role)
                VALUES (?, ?, ?, ?, ?)
            ''', ('admin', 'admin@siem.com', hashed, datetime.now().isoformat(), 'admin'))
            conn.commit()
        
        conn.close()
    
    def create_user(self, username, email, password):
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            hashed = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())
            cursor.execute('''
                INSERT INTO users (username, email, password, created_at, role)
                VALUES (?, ?, ?, ?, ?)
            ''', (username, email, hashed, datetime.now().isoformat(), 'user'))
            conn.commit()
            conn.close()
            return True
        except sqlite3.IntegrityError:
            return False
    
    def verify_user(self, username, password):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute('SELECT id, username, password, role FROM users WHERE username=?', (username,))
        user = cursor.fetchone()
        conn.close()
        
        if user and bcrypt.checkpw(password.encode('utf-8'), user[2]):
            return {'id': user[0], 'username': user[1], 'role': user[3]}
        return None
    
    def save_event(self, event):
        event_id = str(uuid.uuid4())[:8]
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO events (event_id, timestamp, event_type, severity, source_ip, username, message, threat_score, source, process_name)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (event_id, event.get('timestamp'), event.get('event_type'), event.get('severity'),
              event.get('source_ip'), event.get('username'), event.get('message'),
              event.get('threat_score', 0), event.get('source'), event.get('process_name')))
        conn.commit()
        conn.close()
        return event_id
    
    def get_events(self, limit=100):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("SELECT timestamp, event_type, severity, source_ip, username, message, threat_score FROM events ORDER BY timestamp DESC LIMIT ?", (limit,))
        rows = cursor.fetchall()
        conn.close()
        
        return [{
            'timestamp': row[0],
            'event_type': row[1],
            'severity': row[2],
            'source_ip': row[3],
            'username': row[4],
            'message': row[5],
            'threat_score': row[6]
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
        cursor.execute("SELECT alert_id, timestamp, title, description, severity, status FROM alerts ORDER BY timestamp DESC LIMIT ?", (limit,))
        rows = cursor.fetchall()
        conn.close()
        
        return [{
            'alert_id': row[0],
            'timestamp': row[1],
            'title': row[2],
            'description': row[3],
            'severity': row[4],
            'status': row[5]
        } for row in rows]
    
    def create_incident(self, incident):
        incident_id = f"INC-{datetime.now().strftime('%Y%m%d')}-{random.randint(100, 999)}"
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO incidents (incident_id, title, description, severity, created_at, updated_at, assigned_to, affected_assets, created_by)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (incident_id, incident['title'], incident['description'], incident['severity'],
              datetime.now().isoformat(), datetime.now().isoformat(), 
              incident.get('assigned_to'), incident.get('affected_assets'), incident.get('created_by')))
        conn.commit()
        conn.close()
        return incident_id
    
    def get_incidents(self, limit=50):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("SELECT incident_id, title, description, severity, status, created_at, assigned_to FROM incidents ORDER BY created_at DESC LIMIT ?", (limit,))
        rows = cursor.fetchall()
        conn.close()
        
        return [{
            'incident_id': row[0],
            'title': row[1],
            'description': row[2],
            'severity': row[3],
            'status': row[4],
            'created_at': row[5],
            'assigned_to': row[6]
        } for row in rows]
    
    def update_incident(self, incident_id, status, resolution_notes=None):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        if resolution_notes:
            cursor.execute('''
                UPDATE incidents SET status=?, updated_at=?, resolution_notes=? WHERE incident_id=?
            ''', (status, datetime.now().isoformat(), resolution_notes, incident_id))
        else:
            cursor.execute('''
                UPDATE incidents SET status=?, updated_at=? WHERE incident_id=?
            ''', (status, datetime.now().isoformat(), incident_id))
        conn.commit()
        conn.close()
    
    def save_report(self, report):
        report_id = f"RPT-{datetime.now().strftime('%Y%m%d')}-{random.randint(100, 999)}"
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO reports (report_id, title, report_type, generated_at, data, format, generated_by)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (report_id, report['title'], report['report_type'], datetime.now().isoformat(),
              json.dumps(report['data']), report['format'], report.get('generated_by')))
        conn.commit()
        conn.close()
        return report_id
    
    def get_reports(self, limit=20):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("SELECT report_id, title, report_type, generated_at, format FROM reports ORDER BY generated_at DESC LIMIT ?", (limit,))
        rows = cursor.fetchall()
        conn.close()
        
        return [{
            'report_id': row[0],
            'title': row[1],
            'report_type': row[2],
            'generated_at': row[3],
            'format': row[4]
        } for row in rows]

# Authentication decorator
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

# SIEM Engine
class SiemEngine:
    def __init__(self, db):
        self.db = db
        self.event_queue = queue.Queue()
        self.events = []
        self.alerts = []
        self.running = True
        
        # Start processing thread
        self.processor_thread = threading.Thread(target=self.process_events, daemon=True)
        self.processor_thread.start()
        
        # Start event generator (for demo)
        self.start_demo_events()
    
    def start_demo_events(self):
        """Generate demo events for testing"""
        def generate():
            while self.running:
                time.sleep(random.uniform(2, 5))
                event = {
                    'timestamp': datetime.now().isoformat(),
                    'event_type': random.choice(['LOGIN_FAILURE', 'LOGIN_SUCCESS', 'WEB_ATTACK', 'SUSPICIOUS_PROCESS']),
                    'severity': random.choice(['info', 'low', 'medium', 'high']),
                    'source_ip': f"192.168.{random.randint(1,255)}.{random.randint(1,255)}",
                    'username': f"user_{random.randint(1,50)}",
                    'message': f"Demo security event - {random.randint(1000,9999)}",
                    'threat_score': random.randint(10, 90),
                    'source': 'demo_generator'
                }
                self.event_queue.put(event)
        
        thread = threading.Thread(target=generate, daemon=True)
        thread.start()
    
    def process_events(self):
        while self.running:
            try:
                event = self.event_queue.get(timeout=1)
                self.db.save_event(event)
                self.events.append(event)
                
                if len(self.events) > 500:
                    self.events = self.events[-500:]
                
                # Generate alert for high threat score
                if event.get('threat_score', 0) >= 70:
                    alert = {
                        'timestamp': event['timestamp'],
                        'title': f"High Risk: {event['event_type']}",
                        'description': event['message'][:200],
                        'severity': 'high',
                        'rule_name': 'THREAT_SCORE_ALERT',
                        'source_ip': event.get('source_ip')
                    }
                    self.db.save_alert(alert)
                    self.alerts.append(alert)
                    socketio.emit('new_alert', alert)
                
                socketio.emit('new_event', event)
                
            except queue.Empty:
                pass
    
    def get_stats(self):
        return {
            'total_events': len(self.events),
            'total_alerts': len(self.alerts),
            'critical_alerts': len([a for a in self.alerts if a.get('severity') == 'high']),
            'events_per_second': len([e for e in self.events if (datetime.now() - datetime.fromisoformat(e['timestamp'])).seconds < 10]) / 10 if self.events else 0
        }
    
    def generate_report_data(self, report_type, start_date=None, end_date=None):
        """Generate report data based on type"""
        events = self.db.get_events(500)
        
        if report_type == 'security_summary':
            severity_counts = Counter([e['severity'] for e in events])
            event_type_counts = Counter([e['event_type'] for e in events])
            top_ips = Counter([e['source_ip'] for e in events if e.get('source_ip')]).most_common(10)
            
            return {
                'title': 'Security Summary Report',
                'generated_at': datetime.now().isoformat(),
                'total_events': len(events),
                'severity_distribution': dict(severity_counts),
                'event_type_distribution': dict(event_type_counts),
                'top_source_ips': top_ips,
                'alert_count': len(self.alerts)
            }
        
        elif report_type == 'threat_intel':
            alerts = self.db.get_alerts(50)
            return {
                'title': 'Threat Intelligence Report',
                'generated_at': datetime.now().isoformat(),
                'total_alerts': len(alerts),
                'alerts_by_severity': Counter([a['severity'] for a in alerts]),
                'recent_alerts': alerts[:20]
            }
        
        elif report_type == 'incident_response':
            incidents = self.db.get_incidents(20)
            return {
                'title': 'Incident Response Report',
                'generated_at': datetime.now().isoformat(),
                'total_incidents': len(incidents),
                'open_incidents': len([i for i in incidents if i['status'] == 'open']),
                'resolved_incidents': len([i for i in incidents if i['status'] == 'resolved']),
                'incidents': incidents
            }
        
        elif report_type == 'compliance':
            return {
                'title': 'Compliance Report',
                'generated_at': datetime.now().isoformat(),
                'frameworks': {
                    'GDPR': {'compliance': 85, 'controls': 32, 'passed': 27},
                    'HIPAA': {'compliance': 78, 'controls': 45, 'passed': 35},
                    'PCI-DSS': {'compliance': 92, 'controls': 50, 'passed': 46},
                    'SOX': {'compliance': 88, 'controls': 30, 'passed': 26}
                }
            }
        
        return {'title': 'Report', 'message': 'No data available'}

# Initialize
db = DatabaseManager()
siem = SiemEngine(db)

# Authentication Routes
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        user = db.verify_user(username, password)
        if user:
            session['user_id'] = user['id']
            session['username'] = user['username']
            session['role'] = user['role']
            session.permanent = True
            return redirect(url_for('dashboard'))
        else:
            return render_template('login.html', error='Invalid username or password')
    
    return render_template('login.html')

@app.route('/signup', methods=['GET', 'POST'])
def signup():
    if request.method == 'POST':
        username = request.form.get('username')
        email = request.form.get('email')
        password = request.form.get('password')
        
        if len(password) < 6:
            return render_template('signup.html', error='Password must be at least 6 characters')
        
        if db.create_user(username, email, password):
            return redirect(url_for('login'))
        else:
            return render_template('signup.html', error='Username or email already exists')
    
    return render_template('signup.html')

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

# Main Routes
@app.route('/')
@login_required
def dashboard():
    return render_template('dashboard.html', username=session.get('username'))

@app.route('/threats')
@login_required
def threats():
    return render_template('threats.html')

@app.route('/incidents')
@login_required
def incidents():
    return render_template('incidents.html')

@app.route('/hunting')
@login_required
def hunting():
    return render_template('hunting.html')

@app.route('/compliance')
@login_required
def compliance():
    return render_template('compliance.html')

@app.route('/reports')
@login_required
def reports():
    return render_template('reports.html')

@app.route('/settings')
@login_required
def settings():
    return render_template('settings.html')

# API Routes
@app.route('/api/events')
@login_required
def api_events():
    limit = request.args.get('limit', 100, type=int)
    return jsonify(db.get_events(limit))

@app.route('/api/alerts')
@login_required
def api_alerts():
    limit = request.args.get('limit', 100, type=int)
    return jsonify(db.get_alerts(limit))

@app.route('/api/stats')
@login_required
def api_stats():
    return jsonify(siem.get_stats())

@app.route('/api/incidents')
@login_required
def api_incidents():
    return jsonify(db.get_incidents())

@app.route('/api/incidents/create', methods=['POST'])
@login_required
def api_create_incident():
    data = request.json
    incident = {
        'title': data.get('title'),
        'description': data.get('description'),
        'severity': data.get('severity', 'medium'),
        'assigned_to': data.get('assigned_to'),
        'affected_assets': data.get('affected_assets'),
        'created_by': session.get('username')
    }
    incident_id = db.create_incident(incident)
    return jsonify({'success': True, 'incident_id': incident_id})

@app.route('/api/incidents/<incident_id>/update', methods=['PUT'])
@login_required
def api_update_incident(incident_id):
    data = request.json
    db.update_incident(incident_id, data.get('status'), data.get('resolution_notes'))
    return jsonify({'success': True})

@app.route('/api/reports/generate', methods=['POST'])
@login_required
def api_generate_report():
    data = request.json
    report_type = data.get('type', 'security_summary')
    format_type = data.get('format', 'json')
    
    report_data = siem.generate_report_data(report_type)
    
    report = {
        'title': report_data.get('title', f'{report_type.replace("_", " ").title()} Report'),
        'report_type': report_type,
        'data': report_data,
        'format': format_type,
        'generated_by': session.get('username')
    }
    
    report_id = db.save_report(report)
    
    if format_type == 'json':
        return jsonify({'success': True, 'report_id': report_id, 'data': report_data})
    elif format_type == 'html':
        return render_template('report_preview.html', report=report_data)
    else:
        return jsonify({'success': True, 'report_id': report_id})

@app.route('/api/reports/list')
@login_required
def api_reports_list():
    return jsonify(db.get_reports())

@app.route('/api/reports/<report_id>/download')
@login_required
def api_download_report(report_id):
    # Implementation for downloading reports
    return jsonify({'message': f'Report {report_id} would be downloaded'})

@app.route('/api/inject', methods=['POST'])
@login_required
def api_inject():
    data = request.json
    event = {
        'timestamp': datetime.now().isoformat(),
        'event_type': data.get('type', 'MANUAL'),
        'severity': data.get('severity', 'medium'),
        'source_ip': data.get('src_ip', '127.0.0.1'),
        'username': session.get('username'),
        'message': data.get('message', 'Manual test event'),
        'threat_score': data.get('threat_score', 50),
        'source': 'manual'
    }
    siem.event_queue.put(event)
    return jsonify({'success': True, 'message': 'Event injected'})

@socketio.on('connect')
def handle_connect():
    print(f'Client connected: {request.sid}')

def broadcast_loop():
    while True:
        time.sleep(2)
        stats = siem.get_stats()
        socketio.emit('stats_update', stats)

if __name__ == '__main__':
    os.makedirs('templates', exist_ok=True)
    os.makedirs('static/css', exist_ok=True)
    os.makedirs('static/js', exist_ok=True)
    
    print("""
    ╔══════════════════════════════════════════════════════════════════╗
    ║         COMPLETE SIEM SYSTEM - With Authentication              ║
    ║                                                                   ║
    ║  Default Admin Login:                                            ║
    ║    Username: admin                                               ║
    ║    Password: admin123                                            ║
    ╚══════════════════════════════════════════════════════════════════╝
    """)
    
    broadcast_thread = threading.Thread(target=broadcast_loop, daemon=True)
    broadcast_thread.start()
    
    socketio.run(app, host='0.0.0.0', port=5000, debug=True, use_reloader=False)