
from flask import Flask


def create_app():
    app = Flask(__name__)

    @app.route("/")
    def home():
        return {
            "project": "VulnScope",
            "status": "Running",
            "message": "Network Vulnerability Assessment System"
        }

    return app


if __name__ == "__main__":
    app = create_app()
    app.run(debug=True)
