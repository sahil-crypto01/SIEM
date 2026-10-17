// SIEM Backend URL Configuration
// Priority: window override -> localStorage setting -> Localhost detection -> Render URL
const BACKEND_URL = 
    window.BACKEND_URL || 
    localStorage.getItem('SIEM_BACKEND_URL') || 
    (window.location.hostname === 'localhost' || window.location.hostname === '127.0.0.1' 
        ? 'http://localhost:5000' 
        : 'https://siem-enterprise-backend.onrender.com');

console.log('Connecting to SIEM Backend:', BACKEND_URL);
