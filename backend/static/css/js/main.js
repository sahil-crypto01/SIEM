// static/js/main.js - Complete SIEM JavaScript Functions

// Global Variables
let socket = null;
let eventQueue = [];
let alertQueue = [];
let charts = {};
let refreshIntervals = [];
let currentUser = null;
let notificationPermission = false;

// SIEM Configuration
const SIEM_CONFIG = {
    autoRefresh: true,
    refreshInterval: 5000,
    maxEventsDisplay: 100,
    maxAlertsDisplay: 50,
    soundAlerts: true,
    desktopNotifications: true,
    chartAnimations: true,
    debugMode: false
};

// ==================== Initialization ====================

document.addEventListener('DOMContentLoaded', function() {
    initializeSIEM();
    setupEventListeners();
    loadUserPreferences();
    requestNotificationPermission();
});

function initializeSIEM() {
    console.log('Initializing SIEM System...');
    
    // Initialize Socket.IO connection
    initializeSocket();
    
    // Load initial data
    loadInitialData();
    
    // Start auto-refresh
    startAutoRefresh();
    
    // Setup keyboard shortcuts
    setupKeyboardShortcuts();
    
    // Initialize service worker for offline support
    registerServiceWorker();
}

// ==================== Socket.IO Connection ====================

function initializeSocket() {
    socket = io({
        transports: ['websocket', 'polling'],
        reconnection: true,
        reconnectionAttempts: 10,
        reconnectionDelay: 1000,
        reconnectionDelayMax: 5000
    });
    
    socket.on('connect', onSocketConnect);
    socket.on('disconnect', onSocketDisconnect);
    socket.on('connect_error', onSocketError);
    socket.on('new_event', onNewEvent);
    socket.on('new_alert', onNewAlert);
    socket.on('stats_update', onStatsUpdate);
    socket.on('connected', onSocketConnected);
}

function onSocketConnect() {
    console.log('WebSocket connected to SIEM server');
    updateConnectionStatus(true);
    showToast('Connected to SIEM Server', 'success');
    
    // Subscribe to real-time streams
    socket.emit('subscribe', { streams: ['events', 'alerts', 'stats'] });
}

function onSocketDisconnect() {
    console.log('WebSocket disconnected');
    updateConnectionStatus(false);
    showToast('Disconnected from SIEM Server', 'error');
}

function onSocketError(error) {
    console.error('Socket error:', error);
    updateConnectionStatus(false);
}

function onSocketConnected(data) {
    console.log('SIEM connection established:', data);
}

// ==================== Data Loading ====================

async function loadInitialData() {
    await Promise.all([
        loadEvents(),
        loadAlerts(),
        loadStats(),
        loadThreatIntel(),
        loadIncidents()
    ]);
}

async function loadEvents(limit = 100) {
    try {
        const response = await fetch(`/api/events?limit=${limit}`);
        const events = await response.json();
        updateEventsDisplay(events);
        updateCharts(events);
        return events;
    } catch (error) {
        console.error('Failed to load events:', error);
        showToast('Failed to load events', 'error');
        return [];
    }
}

async function loadAlerts(limit = 100, status = null, severity = null) {
    let url = `/api/alerts?limit=${limit}`;
    if (status) url += `&status=${status}`;
    if (severity) url += `&severity=${severity}`;
    
    try {
        const response = await fetch(url);
        const alerts = await response.json();
        updateAlertsDisplay(alerts);
        return alerts;
    } catch (error) {
        console.error('Failed to load alerts:', error);
        return [];
    }
}

async function loadStats() {
    try {
        const response = await fetch('/api/stats');
        const stats = await response.json();
        updateStatsDisplay(stats);
        return stats;
    } catch (error) {
        console.error('Failed to load stats:', error);
        return null;
    }
}

async function loadThreatIntel() {
    try {
        const response = await fetch('/api/hunting');
        const data = await response.json();
        updateThreatIntelDisplay(data);
        return data;
    } catch (error) {
        console.error('Failed to load threat intel:', error);
        return null;
    }
}

async function loadIncidents() {
    try {
        const response = await fetch('/api/incidents');
        const incidents = await response.json();
        updateIncidentsDisplay(incidents);
        return incidents;
    } catch (error) {
        console.error('Failed to load incidents:', error);
        return [];
    }
}

// ==================== Display Updates ====================

function updateEventsDisplay(events) {
    const container = document.getElementById('eventsTableBody');
    if (!container) return;
    
    if (!events || events.length === 0) {
        container.innerHTML = '<tr><td colspan="6" style="text-align: center;">No events found</td></tr>';
        return;
    }
    
    const limitedEvents = events.slice(0, SIEM_CONFIG.maxEventsDisplay);
    container.innerHTML = limitedEvents.map(event => createEventRow(event)).join('');
    
    // Update event count
    const eventCountElement = document.getElementById('eventCount');
    if (eventCountElement) {
        eventCountElement.textContent = `${events.length} events`;
    }
}

function createEventRow(event) {
    const severityClass = getSeverityClass(event.severity);
    const threatScoreClass = getThreatScoreClass(event.threat_score);
    const timeAgo = getTimeAgo(event.timestamp);
    
    return `
        <tr class="event-row" data-event-id="${event.id}">
            <td class="timestamp-cell">${formatTimestamp(event.timestamp)}</td>
            <td><span class="event-type-badge">${escapeHtml(event.event_type || 'UNKNOWN')}</span></td>
            <td><span class="severity-badge ${severityClass}">${(event.severity || 'info').toUpperCase()}</span></td>
            <td class="ip-cell">${event.source_ip || '-'}</td>
            <td class="message-cell" title="${escapeHtml(event.message || '')}">${escapeHtml(truncate(event.message, 60))}</td>
            <td><span class="threat-score ${threatScoreClass}">${event.threat_score || 0}</span></td>
        </tr>
    `;
}

function updateAlertsDisplay(alerts) {
    const container = document.getElementById('alertsContainer');
    if (!container) return;
    
    if (!alerts || alerts.length === 0) {
        container.innerHTML = '<div class="text-center p-4">No alerts found</div>';
        return;
    }
    
    const limitedAlerts = alerts.slice(0, SIEM_CONFIG.maxAlertsDisplay);
    container.innerHTML = limitedAlerts.map(alert => createAlertCard(alert)).join('');
}

function createAlertCard(alert) {
    const severityClass = `alert-${alert.severity}`;
    const timeAgo = getTimeAgo(alert.timestamp);
    
    return `
        <div class="alert-card ${severityClass}" onclick="showAlertDetails('${alert.alert_id}')">
            <div class="alert-header">
                <div class="alert-title">
                    <i class="fas ${getAlertIcon(alert.severity)}"></i>
                    ${escapeHtml(alert.title)}
                </div>
                <div class="alert-time" title="${formatTimestamp(alert.timestamp)}">${timeAgo}</div>
            </div>
            <div class="alert-description">${escapeHtml(truncate(alert.description, 150))}</div>
            <div class="alert-meta">
                <span><i class="fas fa-tag"></i> Severity: ${alert.severity.toUpperCase()}</span>
                ${alert.source_ip ? `<span><i class="fas fa-network-wired"></i> ${alert.source_ip}</span>` : ''}
                <span><i class="fas fa-clock"></i> Status: ${alert.status || 'new'}</span>
            </div>
            ${alert.status === 'new' ? `<button class="resolve-btn" onclick="event.stopPropagation(); resolveAlert('${alert.alert_id}')">Mark as Resolved</button>` : ''}
        </div>
    `;
}

function updateStatsDisplay(stats) {
    if (!stats) return;
    
    const elements = {
        totalEvents: stats.total_events || 0,
        criticalAlerts: stats.critical_alerts || 0,
        eventsPerSec: (stats.events_per_second || 0).toFixed(1),
        mlDetections: stats.ml_detections || 0,
        threatIntelHits: stats.threat_intel_hits || 0,
        systemHealth: calculateSystemHealth(stats.system_health)
    };
    
    for (const [key, value] of Object.entries(elements)) {
        const element = document.getElementById(key);
        if (element) element.textContent = value;
    }
}

function updateThreatIntelDisplay(data) {
    if (!data) return;
    
    // Update malicious IPs
    if (data.top_attackers && document.getElementById('maliciousIPs')) {
        const ipList = data.top_attackers.slice(0, 5);
        document.getElementById('maliciousIPs').innerHTML = ipList.map(([ip, count]) => `
            <div class="indicator-item">
                <span><i class="fas fa-ip"></i> ${escapeHtml(ip)}</span>
                <span style="color: #ff6600;">${count} attacks</span>
            </div>
        `).join('');
    }
    
    // Update attack patterns
    if (data.attack_patterns && document.getElementById('attackPatterns')) {
        const patterns = data.attack_patterns.slice(0, 5);
        document.getElementById('attackPatterns').innerHTML = patterns.map(([pattern, count]) => `
            <div class="indicator-item">
                <span><i class="fas fa-bug"></i> ${escapeHtml(pattern)}</span>
                <span>${count} occurrences</span>
            </div>
        `).join('');
    }
}

// ==================== Chart Functions ====================

function initializeCharts() {
    // Timeline Chart
    const ctx1 = document.getElementById('timelineChart');
    if (ctx1) {
        charts.timeline = new Chart(ctx1.getContext('2d'), {
            type: 'line',
            data: {
                labels: [],
                datasets: [{
                    label: 'Events',
                    data: [],
                    borderColor: '#00ff9d',
                    backgroundColor: 'rgba(0, 255, 157, 0.1)',
                    tension: 0.4,
                    fill: true
                }]
            },
            options: getChartOptions('Events Timeline')
        });
    }
    
    // Severity Chart
    const ctx2 = document.getElementById('severityChart');
    if (ctx2) {
        charts.severity = new Chart(ctx2.getContext('2d'), {
            type: 'doughnut',
            data: {
                labels: ['Critical', 'High', 'Medium', 'Low', 'Info'],
                datasets: [{
                    data: [0, 0, 0, 0, 0],
                    backgroundColor: ['#ff0000', '#ff6600', '#ffcc00', '#00ff00', '#00b8ff']
                }]
            },
            options: getChartOptions('Severity Distribution')
        });
    }
    
    // Attack Types Chart
    const ctx3 = document.getElementById('attackTypesChart');
    if (ctx3) {
        charts.attackTypes = new Chart(ctx3.getContext('2d'), {
            type: 'bar',
            data: {
                labels: [],
                datasets: [{
                    label: 'Count',
                    data: [],
                    backgroundColor: '#00ff9d'
                }]
            },
            options: getChartOptions('Top Attack Types', true)
        });
    }
}

function updateCharts(events) {
    if (!events || events.length === 0) return;
    
    // Update timeline
    if (charts.timeline) {
        const last24h = events.filter(e => new Date(e.timestamp) > new Date(Date.now() - 24 * 3600000));
        const hours = [...new Set(last24h.map(e => new Date(e.timestamp).getHours()))].sort();
        const counts = hours.map(h => last24h.filter(e => new Date(e.timestamp).getHours() === h).length);
        
        charts.timeline.data.labels = hours.map(h => `${h}:00`);
        charts.timeline.data.datasets[0].data = counts;
        charts.timeline.update();
    }
    
    // Update severity distribution
    if (charts.severity) {
        const severityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
        events.forEach(e => {
            if (severityCounts[e.severity] !== undefined) severityCounts[e.severity]++;
        });
        charts.severity.data.datasets[0].data = [
            severityCounts.critical,
            severityCounts.high,
            severityCounts.medium,
            severityCounts.low,
            severityCounts.info
        ];
        charts.severity.update();
    }
    
    // Update attack types
    if (charts.attackTypes) {
        const attackTypes = {};
        events.forEach(e => {
            attackTypes[e.event_type] = (attackTypes[e.event_type] || 0) + 1;
        });
        const topAttacks = Object.entries(attackTypes).sort((a, b) => b[1] - a[1]).slice(0, 5);
        
        charts.attackTypes.data.labels = topAttacks.map(a => a[0]);
        charts.attackTypes.data.datasets[0].data = topAttacks.map(a => a[1]);
        charts.attackTypes.update();
    }
}

function getChartOptions(title, isBar = false) {
    return {
        responsive: true,
        maintainAspectRatio: true,
        plugins: {
            legend: {
                labels: { color: '#e2e8f0' }
            },
            tooltip: {
                mode: 'index',
                intersect: false,
                backgroundColor: 'rgba(0, 0, 0, 0.8)',
                titleColor: '#00ff9d',
                bodyColor: '#e2e8f0'
            }
        },
        scales: isBar ? {
            y: {
                beginAtZero: true,
                grid: { color: 'rgba(255, 255, 255, 0.1)' },
                ticks: { color: '#e2e8f0' }
            },
            x: {
                grid: { color: 'rgba(255, 255, 255, 0.1)' },
                ticks: { color: '#e2e8f0' }
            }
        } : {
            y: {
                beginAtZero: true,
                grid: { color: 'rgba(255, 255, 255, 0.1)' },
                ticks: { color: '#e2e8f0' }
            },
            x: {
                grid: { color: 'rgba(255, 255, 255, 0.1)' },
                ticks: { color: '#e2e8f0', maxRotation: 45, minRotation: 45 }
            }
        }
    };
}

// ==================== Real-time Handlers ====================

function onNewEvent(event) {
    console.log('New event received:', event);
    
    // Add to event queue
    eventQueue.unshift(event);
    if (eventQueue.length > SIEM_CONFIG.maxEventsDisplay) eventQueue.pop();
    
    // Update display
    updateEventsDisplay(eventQueue);
    updateCharts(eventQueue);
    
    // Play sound for high severity events
    if (event.severity === 'critical' || event.severity === 'high') {
        playAlertSound();
    }
}

function onNewAlert(alert) {
    console.log('New alert received:', alert);
    
    // Add to alert queue
    alertQueue.unshift(alert);
    if (alertQueue.length > SIEM_CONFIG.maxAlertsDisplay) alertQueue.pop();
    
    // Update display
    updateAlertsDisplay(alertQueue);
    
    // Show desktop notification
    if (SIEM_CONFIG.desktopNotifications && notificationPermission) {
        showDesktopNotification(alert.title, alert.description, alert.severity);
    }
    
    // Play sound
    if (SIEM_CONFIG.soundAlerts) {
        playAlertSound();
    }
    
    // Visual feedback
    highlightNewAlert();
}

function onStatsUpdate(stats) {
    updateStatsDisplay(stats);
}

// ==================== Helper Functions ====================

function getSeverityClass(severity) {
    const classes = {
        'critical': 'severity-critical',
        'high': 'severity-high',
        'medium': 'severity-medium',
        'low': 'severity-low',
        'info': 'severity-info'
    };
    return classes[severity] || 'severity-info';
}

function getThreatScoreClass(score) {
    if (score >= 70) return 'high-score';
    if (score >= 40) return 'medium-score';
    return 'low-score';
}

function getAlertIcon(severity) {
    const icons = {
        'critical': 'fa-skull-crosswalk',
        'high': 'fa-exclamation-triangle',
        'medium': 'fa-exclamation-circle',
        'low': 'fa-info-circle',
        'info': 'fa-info-circle'
    };
    return icons[severity] || 'fa-bell';
}

function formatTimestamp(timestamp) {
    if (!timestamp) return 'N/A';
    const date = new Date(timestamp);
    return date.toLocaleString();
}

function getTimeAgo(timestamp) {
    const seconds = Math.floor((new Date() - new Date(timestamp)) / 1000);
    
    if (seconds < 60) return `${seconds} seconds ago`;
    const minutes = Math.floor(seconds / 60);
    if (minutes < 60) return `${minutes} minutes ago`;
    const hours = Math.floor(minutes / 60);
    if (hours < 24) return `${hours} hours ago`;
    const days = Math.floor(hours / 24);
    return `${days} days ago`;
}

function truncate(str, length) {
    if (!str) return '';
    return str.length > length ? str.substring(0, length) + '...' : str;
}

function escapeHtml(str) {
    if (!str) return '';
    const div = document.createElement('div');
    div.textContent = str;
    return div.innerHTML;
}

function calculateSystemHealth(health) {
    if (!health) return '100%';
    const avgHealth = (100 - (health.cpu_usage + health.memory_usage) / 2).toFixed(0);
    return `${avgHealth}%`;
}

// ==================== User Actions ====================

async function resolveAlert(alertId) {
    try {
        const response = await fetch(`/api/alerts/${alertId}/resolve`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ assigned_to: currentUser || 'SOC_Analyst' })
        });
        
        if (response.ok) {
            showToast('Alert resolved successfully', 'success');
            loadAlerts();
        } else {
            showToast('Failed to resolve alert', 'error');
        }
    } catch (error) {
        console.error('Error resolving alert:', error);
        showToast('Error resolving alert', 'error');
    }
}

async function injectTestEvent() {
    const eventData = {
        type: document.getElementById('eventType')?.value || 'TEST_EVENT',
        severity: document.getElementById('eventSeverity')?.value || 'medium',
        src_ip: document.getElementById('eventIP')?.value || '192.168.1.100',
        message: document.getElementById('eventMsg')?.value || 'Test security event',
        threat_score: Math.floor(Math.random() * 100)
    };
    
    try {
        const response = await fetch('/api/inject', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(eventData)
        });
        
        if (response.ok) {
            showToast('Test event injected successfully', 'success');
            // Clear input
            if (document.getElementById('eventMsg')) {
                document.getElementById('eventMsg').value = '';
            }
        } else {
            showToast('Failed to inject event', 'error');
        }
    } catch (error) {
        console.error('Error injecting event:', error);
        showToast('Error injecting event', 'error');
    }
}

function clearDashboard() {
    if (confirm('Are you sure you want to clear the dashboard? This will only clear local display.')) {
        eventQueue = [];
        alertQueue = [];
        updateEventsDisplay([]);
        updateAlertsDisplay([]);
        showToast('Dashboard cleared', 'info');
    }
}

// ==================== Notifications ====================

function requestNotificationPermission() {
    if ('Notification' in window) {
        Notification.requestPermission().then(permission => {
            notificationPermission = permission === 'granted';
        });
    }
}

function showDesktopNotification(title, body, severity) {
    const options = {
        body: body,
        icon: severity === 'critical' ? '/static/icons/critical.png' : '/static/icons/alert.png',
        tag: 'siem-alert',
        requireInteraction: severity === 'critical'
    };
    
    new Notification(`SIEM Alert: ${title}`, options);
}

function playAlertSound() {
    try {
        const audio = new Audio('/static/sounds/alert.mp3');
        audio.volume = 0.5;
        audio.play().catch(e => console.log('Audio play failed:', e));
    } catch (error) {
        console.log('Audio not supported');
    }
}

function showToast(message, type = 'info') {
    const toastContainer = document.getElementById('toastContainer');
    if (!toastContainer) return;
    
    const toast = document.createElement('div');
    toast.className = `toast ${type}`;
    toast.innerHTML = `
        <div class="toast-title">${type.toUpperCase()}</div>
        <div class="toast-message">${escapeHtml(message)}</div>
    `;
    
    toastContainer.appendChild(toast);
    
    setTimeout(() => {
        toast.style.animation = 'fadeOut 0.3s ease';
        setTimeout(() => toast.remove(), 300);
    }, 5000);
}

function highlightNewAlert() {
    const alertsContainer = document.getElementById('alertsContainer');
    if (alertsContainer) {
        alertsContainer.style.animation = 'none';
        alertsContainer.offsetHeight; // Trigger reflow
        alertsContainer.style.animation = 'pulse 0.5s ease';
        setTimeout(() => {
            alertsContainer.style.animation = '';
        }, 500);
    }
}

// ==================== Connection Management ====================

function updateConnectionStatus(connected) {
    const statusElement = document.getElementById('connectionStatus');
    const liveBadge = document.querySelector('.live-badge');
    
    if (statusElement) {
        if (connected) {
            statusElement.innerHTML = '<i class="fas fa-check-circle"></i> Connected';
            statusElement.style.color = '#00ff9d';
        } else {
            statusElement.innerHTML = '<i class="fas fa-exclamation-triangle"></i> Reconnecting...';
            statusElement.style.color = '#ff4444';
        }
    }
    
    if (liveBadge) {
        if (connected) {
            liveBadge.style.background = 'rgba(0, 255, 157, 0.2)';
            liveBadge.style.color = '#00ff9d';
        } else {
            liveBadge.style.background = 'rgba(255, 0, 0, 0.2)';
            liveBadge.style.color = '#ff4444';
        }
    }
}

// ==================== Auto Refresh ====================

function startAutoRefresh() {
    if (SIEM_CONFIG.autoRefresh) {
        const interval = setInterval(() => {
            refreshData();
        }, SIEM_CONFIG.refreshInterval);
        refreshIntervals.push(interval);
    }
}

async function refreshData() {
    await Promise.all([
        loadStats(),
        loadEvents(50),
        loadAlerts(50)
    ]);
}

// ==================== Keyboard Shortcuts ====================

function setupKeyboardShortcuts() {
    document.addEventListener('keydown', (e) => {
        // Ctrl + R: Refresh data
        if (e.ctrlKey && e.key === 'r') {
            e.preventDefault();
            refreshData();
            showToast('Refreshing data...', 'info');
        }
        
        // Ctrl + I: Inject test event
        if (e.ctrlKey && e.key === 'i') {
            e.preventDefault();
            injectTestEvent();
        }
        
        // Ctrl + C: Clear dashboard
        if (e.ctrlKey && e.key === 'c') {
            e.preventDefault();
            clearDashboard();
        }
        
        // Escape: Close modals
        if (e.key === 'Escape') {
            closeAllModals();
        }
    });
}

function closeAllModals() {
    document.querySelectorAll('.modal.active').forEach(modal => {
        modal.classList.remove('active');
    });
}

// ==================== Event Listeners ====================

function setupEventListeners() {
    // Filter buttons
    document.querySelectorAll('.filter-btn').forEach(btn => {
        btn.addEventListener('click', function() {
            const severity = this.getAttribute('data-severity');
            if (severity) {
                loadAlerts(100, null, severity);
            }
            document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
            this.classList.add('active');
        });
    });
    
    // Modal close buttons
    document.querySelectorAll('.modal-close').forEach(btn => {
        btn.addEventListener('click', () => {
            closeAllModals();
        });
    });
    
    // Click outside modal to close
    document.querySelectorAll('.modal').forEach(modal => {
        modal.addEventListener('click', (e) => {
            if (e.target === modal) {
                modal.classList.remove('active');
            }
        });
    });
}

// ==================== Service Worker ====================

function registerServiceWorker() {
    if ('serviceWorker' in navigator) {
        navigator.serviceWorker.register('/sw.js').then(registration => {
            console.log('ServiceWorker registered:', registration);
        }).catch(error => {
            console.log('ServiceWorker registration failed:', error);
        });
    }
}

// ==================== User Preferences ====================

function loadUserPreferences() {
    const savedConfig = localStorage.getItem('siem_config');
    if (savedConfig) {
        try {
            const config = JSON.parse(savedConfig);
            Object.assign(SIEM_CONFIG, config);
        } catch (e) {
            console.error('Failed to load preferences:', e);
        }
    }
}

function saveUserPreferences() {
    localStorage.setItem('siem_config', JSON.stringify(SIEM_CONFIG));
}

// ==================== Modal Functions ====================

function showModal(modalId) {
    const modal = document.getElementById(modalId);
    if (modal) {
        modal.classList.add('active');
    }
}

function hideModal(modalId) {
    const modal = document.getElementById(modalId);
    if (modal) {
        modal.classList.remove('active');
    }
}

function showAlertDetails(alertId) {
    // Fetch alert details and show in modal
    fetch(`/api/alerts/${alertId}`)
        .then(response => response.json())
        .then(alert => {
            const modalContent = document.getElementById('modalContent');
            if (modalContent) {
                modalContent.innerHTML = `
                    <h3>${escapeHtml(alert.title)}</h3>
                    <p><strong>Description:</strong> ${escapeHtml(alert.description)}</p>
                    <p><strong>Severity:</strong> ${alert.severity}</p>
                    <p><strong>Time:</strong> ${formatTimestamp(alert.timestamp)}</p>
                    ${alert.source_ip ? `<p><strong>Source IP:</strong> ${alert.source_ip}</p>` : ''}
                    ${alert.mitre_attack_id ? `<p><strong>MITRE ATT&CK:</strong> ${alert.mitre_attack_id}</p>` : ''}
                `;
            }
            showModal('alertModal');
        })
        .catch(error => {
            console.error('Failed to load alert details:', error);
            showToast('Failed to load alert details', 'error');
        });
}

// ==================== Export Functions ====================

function exportData(format = 'json') {
    const data = {
        events: eventQueue,
        alerts: alertQueue,
        timestamp: new Date().toISOString(),
        exportType: format
    };
    
    let blob;
    let filename;
    
    if (format === 'json') {
        blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
        filename = `siem_export_${Date.now()}.json`;
    } else if (format === 'csv') {
        const csv = convertToCSV(eventQueue);
        blob = new Blob([csv], { type: 'text/csv' });
        filename = `siem_export_${Date.now()}.csv`;
    }
    
    if (blob) {
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        a.click();
        URL.revokeObjectURL(url);
        showToast(`Data exported as ${format.toUpperCase()}`, 'success');
    }
}

function convertToCSV(events) {
    if (!events.length) return '';
    
    const headers = Object.keys(events[0]);
    const rows = events.map(event => headers.map(header => JSON.stringify(event[header] || '')).join(','));
    return [headers.join(','), ...rows].join('\n');
}

// ==================== Debug Functions ====================

if (SIEM_CONFIG.debugMode) {
    window.debug = {
        events: () => console.log('Events:', eventQueue),
        alerts: () => console.log('Alerts:', alertQueue),
        config: () => console.log('Config:', SIEM_CONFIG),
        stats: () => loadStats(),
        clear: () => clearDashboard(),
        dump: () => ({ events: eventQueue, alerts: alertQueue, config: SIEM_CONFIG })
    };
    console.log('Debug mode enabled. Use window.debug() commands');
}

// ==================== Export to Global Scope ====================

window.SIEM = {
    refreshData,
    injectTestEvent,
    clearDashboard,
    exportData,
    showToast,
    loadEvents,
    loadAlerts,
    loadStats,
    resolveAlert
};

console.log('SIEM System initialized successfully');