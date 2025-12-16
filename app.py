from flask import Flask, render_template, jsonify
import json
import threading

from detector import DoSDetector

app = Flask(__name__)

# ---------- LOAD CONFIG ----------
with open("config.json") as f:
    config = json.load(f)

detector = DoSDetector(config)

# ---------- START DETECTOR ----------
threading.Thread(target=detector.start, daemon=True).start()


# ---------- ROUTES ----------

@app.route("/")
def dashboard():
    snapshot = detector.get_api_snapshot()
    return render_template("dashboard.html", snapshot=snapshot)


@app.route("/config")
def config_page():
    with open("config.json") as f:
        cfg = json.load(f)
    return render_template("config.html", config=cfg)


@app.route("/api/stats")
def api_stats():
    return jsonify(detector.get_api_snapshot())


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
