from flask import Flask, request, jsonify
from flask_cors import CORS
import os

print("1")
from utils.csv_analyzer import *
print("2")

from utils.pcap_analyzer import *
print("3")

from utils.predictor import *
print("4")

from utils.defense_engine import *
print("5")

from utils.timeline import *
print("6")

from utils.history import *
print("7")




app = Flask(__name__)
CORS(app)

UPLOAD_FOLDER = "uploads"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

initialize_database()


@app.route("/")
def home():
    return {
        "Project": "ChronoSentinel",
        "Status": "Backend Running",
        "Version": "1.0"
    }


@app.route("/analyze", methods=["POST"])
def analyze():

    if "file" not in request.files:
        return jsonify({"error": "No file uploaded"}), 400

    file = request.files["file"]

    if file.filename == "":
        return jsonify({"error": "No file selected"}), 400

    filepath = os.path.join(UPLOAD_FOLDER, file.filename)
    file.save(filepath)

    filename = file.filename.lower()

    try:

        if filename.endswith(".csv"):

            report = generate_csv_report(filepath)

        elif filename.endswith(".pcap") or filename.endswith(".pcapng"):

            packet_df = analyze_pcap(filepath)
            report = generate_pcap_report(packet_df)

        else:

            return jsonify({
                "error": "Unsupported file format"
            }), 400

        prediction = predict_next_attack(report)

        report["Next Attack Prediction"] = prediction["Next Attack"]

        defense = generate_defense_response(report, prediction)

        timeline = generate_attack_timeline(report)

        save_scan(report, file.filename)

        return jsonify({

            "report": report,

            "prediction": prediction,

            "defense": defense,

            "timeline": timeline

        })

    except Exception as e:

        app.logger.exception(e)

        return jsonify({
            "error": str(e)
        }), 500


@app.route("/history", methods=["GET"])
def history():

    data = load_history()

    return jsonify(data.to_dict(orient="records"))



if __name__ == "__main__":
    app.run(debug=True)