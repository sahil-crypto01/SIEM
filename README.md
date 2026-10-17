# SIEM Enterprise Security Platform

Deployable architecture separated into **Backend (Render)** and **Frontend (Vercel)**.

---

## 📁 Project Structure

```
siem_enterprise/
├── backend/                  # Python Flask + Socket.IO (Deploy to Render)
│   ├── app.py                # REST API, WebSockets, background event generator
│   ├── requirements.txt      # Gunicorn, Eventlet, Flask, Bcrypt, Socket.IO
│   ├── Procfile              # Web service run command
│   ├── render.yaml           # Render blueprint spec
│   ├── siem_complete.db      # SQLite database
│   ├── static/               # Direct Flask fallback static files
│   └── templates/            # Direct Flask fallback Jinja templates
├── frontend/                 # Static Web Dashboard (Deploy to Vercel)
│   ├── index.html            # Main real-time security dashboard
│   ├── login.html            # Authentication (Default: admin / admin123)
│   ├── signup.html           # User registration
│   ├── threats.html          # Alerts & Threat Intel
│   ├── incidents.html        # Incident management
│   ├── hunting.html          # Threat hunting & IOCs
│   ├── compliance.html       # GDPR, HIPAA, PCI-DSS compliance status
│   ├── reports.html          # Report generator & archive
│   ├── settings.html         # Detection rules & Backend URL switcher
│   ├── css/style.css         # Styling
│   ├── js/config.js          # Backend API & Socket.IO URL configuration
│   ├── js/auth.js            # Token authentication & session state
│   └── vercel.json           # Vercel routing configuration
├── vercel.json               # Root fallback configuration for Vercel
└── .gitignore
```

---

## 🚀 1. Deploy Backend on Render

1. Go to [Render Dashboard](https://dashboard.render.com/) -> **New** -> **Web Service**.
2. Connect your GitHub repository.
3. Configure settings:
   - **Name**: `siem-backend`
   - **Root Directory**: `backend`
   - **Environment**: `Python 3`
   - **Build Command**: `pip install -r requirements.txt`
   - **Start Command**: `gunicorn --worker-class eventlet -w 1 --bind 0.0.0.0:$PORT app:app`
4. Click **Deploy Web Service**.
5. Copy your Render service URL (e.g., `https://siem-backend.onrender.com`).

---

## ⚡ 2. Deploy Frontend on Vercel

1. Go to [Vercel Dashboard](https://vercel.com/dashboard) -> **Add New...** -> **Project**.
2. Import your GitHub repository.
3. In **Root Directory**, click **Edit** and select `frontend`.
4. Click **Deploy**.
5. Once deployed, open your Vercel app URL (e.g., `https://your-siem.vercel.app`).

---

## 🔗 3. Connect Frontend to Backend

You have two easy options to point your Vercel frontend to your Render backend:

- **Option A (Instant - via UI)**:
  Open your deployed frontend on Vercel -> Go to **Settings** -> In **Backend Service Endpoint**, paste your Render URL -> Click **Save Backend URL**.

- **Option B (Code)**:
  In `frontend/js/config.js`, replace the fallback Render URL with your actual Render service URL:
  ```javascript
  const BACKEND_URL = window.BACKEND_URL || 
      localStorage.getItem('SIEM_BACKEND_URL') || 
      'https://YOUR-BACKEND.onrender.com';
  ```

---

## 🔑 Default Credentials

- **Username**: `admin`
- **Password**: `admin123`
