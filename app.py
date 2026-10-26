import os
import sys

# Ensure backend directory is in path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'backend'))

from backend.app import app, socketio, db, siem

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    print(f"SIEM Backend starting on port {port}...")
    socketio.run(app, host='0.0.0.0', port=port, debug=False)
