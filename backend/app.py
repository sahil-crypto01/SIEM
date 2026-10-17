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

from flask import Flask, render_template, jsonify, request, session, redirect, url_for, make_response
from flask_socketio import SocketIO, emit
from flask_cors import CORS
import bcrypt
import psutil
import requests

class Config:
    SECRET_KEY = os.environ.get('SECRET_KEY', 'siem-enterprise-secret-2024')
    DATABASE_PATH = os.environ.get('DATABASE_PATH', os.path.join(os.path.dirname(__file__), 'siem_complete.db'))
    SESSION_TIMEOUT = 3600
    BRUTE_FORCE_THRESHOLD = 3
    BRUTE_FORCE_WINDOW = 300

app = Flask(__name__, static_folder='static', template_folder='templates')
app.config['SECRET_KEY'] = Config.SECRET_KEY
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(seconds=Config.SESSION_TIMEOUT)

CORS(app, resources={r"/*": {"origins": "*"}}, allow_headers=["Content-Type", "Authorization", "X-Auth-Token"])
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading')

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

class DatabaseManager:
    def __init__(self, db_path=Config.DATABASE_PATH):
        self.db_path = db_path
        self.init_database()
    
    def get_connection(self):
        return sqlite3.connect(self.db_path)
    
    def init_database(self):
        conn = self.get_connection()
        cursor = conn.cursor()
        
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
        
        cursor.execute("SELECT COUNT(*) FROM users WHERE username='admin'")
        if cursor.fetchone()[0] == 0:
            hashed = bcrypt.hashpw(b'admin123', bcrypt.gensalt()).decode('utf-8')
            cursor.execute('''
                INSERT INTO users (username, email, password, created_at, role)
                VALUES (?, ?, ?, ?, ?)
            ''', ('admin', 'admin@siem.com', hashed, datetime.now().isoformat(), 'admin'))
            conn.commit()
        
        conn.close()
    
    def create_user(self, username, email, password):
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            hashed = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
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
        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute('SELECT id, username, password, role FROM users WHERE username=?', (username,))
        user = cursor.fetchone()
        conn.close()
        
        if user:
            stored_pwd = user[2]
            if isinstance(stored_pwd, str):
                stored_pwd = stored_pwd.encode('utf-8')
            if bcrypt.checkpw(password.encode('utf-8'), stored_pwd):
                return {'id': user[0], 'username': user[1], 'role': user[3]}
        return None

    def create_session_token(self, user_id, ip_address='', user_agent=''):
        token = str(uuid.uuid4())
        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO sessions (session_id, user_id, login_time, ip_address, user_agent)
            VALUES (?, ?, ?, ?, ?)
        ''', (token, user_id, datetime.now().isoformat(), ip_address, user_agent))
        conn.commit()
        conn.close()
        return token

    def get_user_by_token(self, token):
        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute('''
            SELECT u.id, u.username, u.role FROM users u
            JOIN sessions s ON u.id = s.user_id
            WHERE s.session_id = ?
        ''', (token,))
        row = cursor.fetchone()
        conn.close()
        if row:
            return {'id': row[0], 'username': row[1], 'role': row[2]}
        return None

    def delete_session(self, token):
        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute('DELETE FROM sessions WHERE session_id = ?', (token,))
        conn.commit()
        conn.close()
    
    def save_event(self, event):
        event_id = str(uuid.uuid4())[:8]
        conn = self.get_connection()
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
        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT timestamp, event_type, severity, source_ip, username, message, threat_score, process_name FROM events ORDER BY timestamp DESC LIMIT ?", (limit,))
        rows = cursor.fetchall()
        conn.close()
        
        return [{
            'timestamp': row[0],
            'event_type': row[1],
            'severity': row[2],
            'source_ip': row[3],
            'username': row[4],
            'message': row[5],
            'threat_score': row[6],
            'process_name': row[7]
        } for row in rows]
    
    def save_alert(self, alert):
        alert_id = str(uuid.uuid4())[:8]
        conn = self.get_connection()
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
        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT alert_id, timestamp, title, description, severity, status, source_ip FROM alerts ORDER BY timestamp DESC LIMIT ?", (limit,))
        rows = cursor.fetchall()
        conn.close()
        
        return [{
            'alert_id': row[0],
            'timestamp': row[1],
            'title': row[2],
            'description': row[3],
            'severity': row[4],
            'status': row[5],
            'source_ip': row[6]
        } for row in rows]

    def resolve_alert(self, alert_id):
        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute("UPDATE alerts SET status='resolved', resolved_at=? WHERE alert_id=?", (datetime.now().isoformat(), alert_id))
        conn.commit()
        conn.close()
    
    def create_incident(self, incident):
        incident_id = f"INC-{datetime.now().strftime('%Y%m%d')}-{random.randint(100, 999)}"
        conn = self.get_connection()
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
        conn = self.get_connection()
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
        conn = self.get_connection()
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
        conn = self.get_connection()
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
        conn = self.get_connection()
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

db = DatabaseManager()

def get_current_user():
    auth_header = request.headers.get('Authorization')
    token = None
    if auth_header and auth_header.startswith('Bearer '):
        token = auth_header.split(' ', 1)[1].strip()
    elif request.headers.get('X-Auth-Token'):
        token = request.headers.get('X-Auth-Token').strip()
    
    if token:
        user = db.get_user_by_token(token)
        if user:
            return user
            
    if 'user_id' in session:
        return {'id': session['user_id'], 'username': session.get('username'), 'role': session.get('role')}
    return None

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        user = get_current_user()
        if not user:
            if request.is_json or request.path.startswith('/api/'):
                return jsonify({'error': 'Unauthorized', 'authenticated': False}), 401
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

class SiemEngine:
    def __init__(self, db_manager):
        self.db = db_manager
        self.event_queue = queue.Queue()
        self.events = self.db.get_events(100)
        self.alerts = self.db.get_alerts(50)
        self.running = True
        
        self.processor_thread = threading.Thread(target=self.process_events, daemon=True)
        self.processor_thread.start()
        self.start_demo_events()
    
    def start_demo_events(self):
        def generate():
            while self.running:
                time.sleep(random.uniform(3, 7))
                event = {
                    'timestamp': datetime.now().isoformat(),
                    'event_type': random.choice(['LOGIN_FAILURE', 'LOGIN_SUCCESS', 'WEB_ATTACK', 'SUSPICIOUS_PROCESS', 'PORT_SCAN']),
                    'severity': random.choice(['info', 'low', 'medium', 'high']),
                    'source_ip': f"192.168.{random.randint(1,255)}.{random.randint(1,255)}",
                    'username': f"user_{random.randint(1,50)}",
                    'message': f"Automated security detection - {random.randint(1000,9999)}",
                    'threat_score': random.randint(10, 95),
                    'source': 'network_monitor',
                    'process_name': random.choice(['powershell.exe', 'cmd.exe', 'curl.exe', 'svchost.exe', 'python.exe'])
                }
                self.event_queue.put(event)
        
        thread = threading.Thread(target=generate, daemon=True)
        thread.start()
    
    def process_events(self):
        while self.running:
            try:
                event = self.event_queue.get(timeout=1)
                self.db.save_event(event)
                self.events.insert(0, event)
                
                if len(self.events) > 500:
                    self.events.pop()
                
                if event.get('threat_score', 0) >= 70:
                    alert = {
                        'timestamp': event['timestamp'],
                        'title': f"High Risk: {event['event_type']}",
                        'description': event['message'][:200],
                        'severity': 'high',
                        'rule_name': 'THREAT_SCORE_ALERT',
                        'source_ip': event.get('source_ip')
                    }
                    alert_id = self.db.save_alert(alert)
                    alert['alert_id'] = alert_id
                    alert['status'] = 'new'
                    self.alerts.insert(0, alert)
                    if len(self.alerts) > 200:
                        self.alerts.pop()
                    socketio.emit('new_alert', alert)
                
                socketio.emit('new_event', event)
            except queue.Empty:
                pass

    def get_stats(self):
        recent_events = [e for e in self.events if (datetime.now() - datetime.fromisoformat(e['timestamp'])).total_seconds() < 60]
        return {
            'total_events': len(self.events),
            'total_alerts': len(self.alerts),
            'critical_alerts': len([a for a in self.alerts if a.get('severity') in ['high', 'critical']]),
            'events_per_second': round(len(recent_events) / 60.0, 2) if recent_events else 0.5
        }

    def get_threat_hunting_data(self):
        events = self.db.get_events(300)
        return {
            'top_attackers': Counter([e.get('source_ip') for e in events if e.get('source_ip') and e.get('severity') in ['high', 'medium']]).most_common(10),
            'attack_patterns': Counter([e.get('event_type') for e in events if e.get('event_type')]).most_common(10),
            'suspicious_processes': Counter([e.get('process_name') for e in events if e.get('process_name')]).most_common(10)
        }
    
    def generate_report_data(self, report_type):
        events = self.db.get_events(500)
        if report_type == 'security_summary':
            return {
                'title': 'Security Summary Report',
                'generated_at': datetime.now().isoformat(),
                'total_events': len(events),
                'severity_distribution': dict(Counter([e['severity'] for e in events])),
                'event_type_distribution': dict(Counter([e['event_type'] for e in events])),
                'top_source_ips': Counter([e['source_ip'] for e in events if e.get('source_ip')]).most_common(10),
                'alert_count': len(self.alerts)
            }
        elif report_type == 'threat_intel':
            alerts = self.db.get_alerts(50)
            return {
                'title': 'Threat Intelligence Report',
                'generated_at': datetime.now().isoformat(),
                'total_alerts': len(alerts),
                'alerts_by_severity': dict(Counter([a['severity'] for a in alerts])),
                'recent_alerts': alerts[:20]
            }
        return {'title': 'Report', 'message': 'No data available'}

siem = SiemEngine(db)

# Healthcheck for Render deployment
@app.route('/health')
@app.route('/api/health')
def health():
    return jsonify({'status': 'ok', 'service': 'siem-backend', 'timestamp': datetime.now().isoformat()})

# Auth Endpoints
@app.route('/api/auth/login', methods=['POST'])
def api_login():
    data = request.get_json(silent=True) or request.form
    username = data.get('username')
    password = data.get('password')
    
    user = db.verify_user(username, password)
    if user:
        token = db.create_session_token(user['id'], request.remote_addr, request.headers.get('User-Agent', ''))
        session['user_id'] = user['id']
        session['username'] = user['username']
        session['role'] = user['role']
        return jsonify({'success': True, 'token': token, 'user': user})
    return jsonify({'success': False, 'error': 'Invalid username or password'}), 401

@app.route('/api/auth/signup', methods=['POST'])
def api_signup():
    data = request.get_json(silent=True) or request.form
    username = data.get('username')
    email = data.get('email')
    password = data.get('password')
    
    if not username or not email or not password or len(password) < 6:
        return jsonify({'success': False, 'error': 'Password must be at least 6 characters'}), 400
    
    if db.create_user(username, email, password):
        return jsonify({'success': True, 'message': 'Account created successfully'})
    return jsonify({'success': False, 'error': 'Username or email already exists'}), 409

@app.route('/api/auth/logout', methods=['POST', 'GET'])
def api_logout():
    auth_header = request.headers.get('Authorization')
    if auth_header and auth_header.startswith('Bearer '):
        token = auth_header.split(' ', 1)[1].strip()
        db.delete_session(token)
    session.clear()
    return jsonify({'success': True, 'message': 'Logged out'})

@app.route('/api/auth/me', methods=['GET'])
def api_me():
    user = get_current_user()
    if user:
        return jsonify({'authenticated': True, 'user': user})
    return jsonify({'authenticated': False}), 401

# Template Routes (for direct access on Render)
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
        return render_template('signup.html', error='Username or email already exists')
    return render_template('signup.html')

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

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

# API Endpoints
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

@app.route('/api/alerts/<alert_id>/resolve', methods=['POST'])
@login_required
def api_resolve_alert(alert_id):
    db.resolve_alert(alert_id)
    return jsonify({'success': True, 'message': f'Alert {alert_id} resolved'})

@app.route('/api/stats')
@login_required
def api_stats():
    return jsonify(siem.get_stats())

@app.route('/api/hunting')
@login_required
def api_hunting():
    return jsonify(siem.get_threat_hunting_data())

@app.route('/api/incidents')
@login_required
def api_incidents():
    return jsonify(db.get_incidents())

@app.route('/api/incidents/create', methods=['POST'])
@login_required
def api_create_incident():
    data = request.json or {}
    user = get_current_user()
    incident = {
        'title': data.get('title'),
        'description': data.get('description'),
        'severity': data.get('severity', 'medium'),
        'assigned_to': data.get('assigned_to'),
        'affected_assets': data.get('affected_assets'),
        'created_by': user['username'] if user else 'anonymous'
    }
    incident_id = db.create_incident(incident)
    return jsonify({'success': True, 'incident_id': incident_id})

@app.route('/api/incidents/<incident_id>/update', methods=['PUT'])
@login_required
def api_update_incident(incident_id):
    data = request.json or {}
    db.update_incident(incident_id, data.get('status'), data.get('resolution_notes'))
    return jsonify({'success': True})

@app.route('/api/reports/generate', methods=['POST'])
@login_required
def api_generate_report():
    data = request.json or {}
    report_type = data.get('type', 'security_summary')
    format_type = data.get('format', 'json')
    report_data = siem.generate_report_data(report_type)
    user = get_current_user()
    report = {
        'title': report_data.get('title', 'SIEM Report'),
        'report_type': report_type,
        'data': report_data,
        'format': format_type,
        'generated_by': user['username'] if user else 'system'
    }
    report_id = db.save_report(report)
    return jsonify({'success': True, 'report_id': report_id, 'data': report_data})

@app.route('/api/reports/list')
@login_required
def api_list_reports():
    return jsonify(db.get_reports())

@app.route('/api/inject', methods=['POST'])
@login_required
def api_inject():
    data = request.json or {}
    user = get_current_user()
    event = {
        'timestamp': datetime.now().isoformat(),
        'event_type': data.get('type', 'MANUAL'),
        'severity': data.get('severity', 'medium'),
        'source_ip': data.get('src_ip', '127.0.0.1'),
        'username': user['username'] if user else 'manual',
        'message': data.get('message', 'Manual test event'),
        'threat_score': data.get('threat_score', 50),
        'source': 'manual',
        'process_name': data.get('process_name', 'manual_test')
    }
    siem.event_queue.put(event)
    return jsonify({'success': True, 'message': 'Event injected'})

@socketio.on('connect')
def handle_connect():
    pass

def broadcast_loop():
    while True:
        time.sleep(3)
        stats = siem.get_stats()
        socketio.emit('stats_update', stats)

broadcast_thread = threading.Thread(target=broadcast_loop, daemon=True)
broadcast_thread.start()

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    print(f"Server starting on port {port}...")
    socketio.run(app, host='0.0.0.0', port=port, debug=False)
