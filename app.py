from flask import Flask, request, jsonify, render_template_string
import joblib
import pandas as pd

app = Flask(__name__)

model = joblib.load("model.pkl")
colonnes = joblib.load("colonnes.pkl")

PAGE = """
<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8">
<title>Detection d'intrusion reseau</title>
<style>
    * { box-sizing: border-box; }
    body {
        font-family: 'Segoe UI', Arial, sans-serif;
        background: linear-gradient(135deg, #1e293b, #0f172a);
        margin: 0;
        padding: 40px 20px;
        min-height: 100vh;
        display: flex;
        justify-content: center;
    }
    .card {
        background: #ffffff;
        border-radius: 16px;
        padding: 36px 40px;
        max-width: 520px;
        width: 100%;
        box-shadow: 0 20px 50px rgba(0,0,0,0.3);
    }
    h1 {
        font-size: 22px;
        color: #0f172a;
        margin-bottom: 4px;
    }
    .subtitle {
        color: #64748b;
        font-size: 14px;
        margin-bottom: 28px;
    }
    .field {
        margin-bottom: 16px;
    }
    label {
        display: block;
        font-size: 13px;
        font-weight: 600;
        color: #334155;
        margin-bottom: 6px;
    }
    input {
        width: 100%;
        padding: 10px 12px;
        border: 1px solid #cbd5e1;
        border-radius: 8px;
        font-size: 14px;
        transition: border-color 0.2s;
    }
    input:focus {
        outline: none;
        border-color: #2563eb;
        box-shadow: 0 0 0 3px rgba(37,99,235,0.15);
    }
    .grid {
        display: grid;
        grid-template-columns: 1fr 1fr;
        gap: 0 16px;
    }
    button {
        width: 100%;
        background: #2563eb;
        color: white;
        border: none;
        padding: 13px;
        border-radius: 8px;
        font-size: 15px;
        font-weight: 600;
        cursor: pointer;
        margin-top: 10px;
        transition: background 0.2s;
    }
    button:hover { background: #1d4ed8; }
    .result {
        margin-top: 24px;
        padding: 16px 18px;
        border-radius: 10px;
        font-weight: 700;
        font-size: 16px;
        text-align: center;
    }
    .result.attaque {
        background: #fef2f2;
        color: #b91c1c;
        border: 1px solid #fecaca;
    }
    .result.normal {
        background: #f0fdf4;
        color: #15803d;
        border: 1px solid #bbf7d0;
    }
</style>
</head>
<body>
<div class="card">
    <h1>Detection d'intrusion reseau</h1>
    <p class="subtitle">Classification du trafic : normal ou attaque</p>
    <form method="POST" action="/predict_form">
        <div class="grid">
            <div class="field">
                <label>Temps relatif</label>
                <input name="frame.time_relative" value="271.49" step="any">
            </div>
            <div class="field">
                <label>Protocole IP</label>
                <input name="ip.proto" value="6">
            </div>
            <div class="field">
                <label>Taille trame</label>
                <input name="frame.len" value="74">
            </div>
            <div class="field">
                <label>Port source TCP</label>
                <input name="tcp.srcport" value="55914">
            </div>
            <div class="field">
                <label>Port destination TCP</label>
                <input name="tcp.dstport" value="80">
            </div>
            <div class="field">
                <label>Flags TCP (hex)</label>
                <input name="tcp.flags" value="0x0002">
            </div>
            <div class="field">
                <label>Fenetre TCP</label>
                <input name="tcp.window_size" value="64240">
            </div>
            <div class="field">
                <label>Longueur UDP</label>
                <input name="udp.length" value="0">
            </div>
        </div>
        <button type="submit">Analyser le trafic</button>
    </form>
    {% if resultat %}
    <div class="result {{ classe }}">{{ resultat }}</div>
    {% endif %}
</div>
</body>
</html>
"""

def preparer_donnees(data_dict):
    df = pd.DataFrame([data_dict])
    if "tcp.flags" in df.columns:
        df["tcp.flags"] = df["tcp.flags"].apply(
            lambda x: int(str(x), 16) if str(x).startswith("0x") else pd.to_numeric(x, errors="coerce")
        )
    for col in colonnes:
        if col not in df.columns:
            df[col] = 0
        df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0)
    return df[colonnes]

@app.route("/", methods=["GET"])
def accueil():
    return render_template_string(PAGE, resultat=None, classe=None)

@app.route("/predict_form", methods=["POST"])
def predict_form():
    data = {k: request.form.get(k) for k in request.form}
    X = preparer_donnees(data)
    pred = int(model.predict(X)[0])
    if pred == 1:
        resultat = "Attaque detectee"
        classe = "attaque"
    else:
        resultat = "Trafic normal"
        classe = "normal"
    return render_template_string(PAGE, resultat=resultat, classe=classe)

@app.route("/predict", methods=["POST"])
def predict_api():
    data = request.get_json()
    X = preparer_donnees(data)
    pred = int(model.predict(X)[0])
    return jsonify({"prediction": "attaque" if pred == 1 else "normal", "label": pred})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)