"""
Application Entry Point.
Runs the Flask development server and ensures database initialization.
"""

from src.app import create_app
from src.database.db import init_db
from src.config import Config

app = create_app(Config)

if __name__ == "__main__":
    # Ensure SQLite database schema is initialized on boot
    init_db()
    print("=" * 60)
    print("AI-Based Network Attack Forecasting System")
    print("Server running on: http://127.0.0.1:5000")
    print("=" * 60)
    app.run(host="127.0.0.1", port=5000, debug=True)
