// SIEM Backend URL Configuration
// Priority: URL query param (?api=...) -> window override -> localStorage setting -> Localhost -> Default
const urlParams = new URLSearchParams(window.location.search);
if (urlParams.get('api')) {
    const rawApi = urlParams.get('api').trim().replace(/\/+$/, '');
    if (rawApi) {
        localStorage.setItem('SIEM_BACKEND_URL', rawApi);
    }
}

const BACKEND_URL = 
    window.BACKEND_URL || 
    localStorage.getItem('SIEM_BACKEND_URL') || 
    (window.location.hostname === 'localhost' || window.location.hostname === '127.0.0.1' 
        ? 'http://localhost:5000' 
        : 'https://siem-backend.onrender.com');

console.log('Connecting to SIEM Backend:', BACKEND_URL);
