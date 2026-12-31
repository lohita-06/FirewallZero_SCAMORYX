from flask import Flask
from flask_cors import CORS
from routes.qr_routes import qr_bp
from routes.url_routes import url_bp
from routes.email_routes import email_bp
from routes.log_routes import log_bp
from database.db_connection import db, init_db
from models.scan import Scan

app = Flask(__name__)
init_db(app)
with app.app_context():
    db.create_all()

CORS(app)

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
    return {
        "status": "healthy"
    }


if __name__ == "__main__":
    app.run(debug=True)