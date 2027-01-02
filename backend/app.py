from flask import Flask
from flask_cors import CORS
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from routes.qr_routes import qr_bp
from routes.url_routes import url_bp
from routes.email_routes import email_bp
from routes.log_routes import log_bp
from database.db_connection import db, init_db
from models.scan import Scan

app = Flask(__name__)
init_db(app)


CORS(
    app,
    resources={
        r"/api/*": {
            "origins": [
                "http://localhost:3000",
                "http://127.0.0.1:3000"
            ]
        }
    }
)

app.register_blueprint(url_bp)
app.register_blueprint(email_bp)
app.register_blueprint(qr_bp)
app.register_blueprint(log_bp)

@app.route("/")
def home():
    return {
        "message": "Welcome to SCAMORYX Backend",
        "status": "running"
    }


@app.route("/health")
def health():
    try:
        db.session.execute(text("SELECT 1"))

        return {
            "status": "healthy",
            "database": "connected"
        }, 200

    except SQLAlchemyError:
        db.session.rollback()

        return {
            "status": "unhealthy",
            "database": "disconnected"
        }, 503

if __name__ == "__main__":
    app.run(debug=True)