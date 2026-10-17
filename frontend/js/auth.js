// SIEM Authentication & Helper Functions
function getAuthToken() {
    return localStorage.getItem('siem_token');
}

function getCurrentUser() {
    try {
        return JSON.parse(localStorage.getItem('siem_user') || 'null');
    } catch (e) {
        return null;
    }
}

function checkAuth() {
    const token = getAuthToken();
    const isAuthPage = window.location.pathname.endsWith('login.html') || window.location.pathname.endsWith('signup.html');
    if (!token && !isAuthPage) {
        window.location.href = 'login.html';
    }
}

function authFetch(url, options = {}) {
    options.headers = options.headers || {};
    const token = getAuthToken();
    if (token) {
        options.headers['Authorization'] = `Bearer ${token}`;
    }
    return fetch(url, options).then(res => {
        if (res.status === 401 && !window.location.pathname.endsWith('login.html')) {
            localStorage.removeItem('siem_token');
            localStorage.removeItem('siem_user');
            window.location.href = 'login.html';
        }
        return res;
    });
}

function logout() {
    const token = getAuthToken();
    if (token) {
        fetch(`${BACKEND_URL}/api/auth/logout`, {
            method: 'POST',
            headers: { 'Authorization': `Bearer ${token}` }
        }).catch(() => {});
    }
    localStorage.removeItem('siem_token');
    localStorage.removeItem('siem_user');
    window.location.href = 'login.html';
}

function initNavigation() {
    const user = getCurrentUser();
    const userDisplay = document.getElementById('userDisplay');
    if (userDisplay && user) {
        userDisplay.innerText = user.username || 'User';
    }
}

document.addEventListener('DOMContentLoaded', initNavigation);
