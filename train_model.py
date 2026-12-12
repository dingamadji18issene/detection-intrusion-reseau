import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier
from sklearn.metrics import (accuracy_score, precision_score, recall_score,
                              f1_score, confusion_matrix, classification_report)
import joblib

# 1. Chargement du dataset (propre : separateur virgule, encodage UTF-8)
df = pd.read_csv("dataset.csv")

print("Dimensions du dataset :", df.shape)
print("Colonnes :", df.columns.tolist())
print("\nRepartition des labels :")
print(df["label"].value_counts())

# 2. Nettoyage
df = df.dropna(subset=["ip.src", "ip.dst"])

# Conversion de tcp.flags (ex: "0x0018") en valeur numerique
if df["tcp.flags"].dtype == object:
    df["tcp.flags"] = df["tcp.flags"].apply(
        lambda x: int(str(x), 16) if pd.notna(x) and str(x).startswith("0x") else np.nan
    )

colonnes_num = ["frame.time_relative", "ip.proto", "frame.len",
                "tcp.srcport", "tcp.dstport", "tcp.flags",
                "tcp.window_size", "udp.length"]
for col in colonnes_num:
    if col in df.columns:
        df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0)

# 3. Preparation des features (X) et de la cible (y)
X = df.drop(columns=["label", "ip.src", "ip.dst"])
y = df["label"]

print("\nColonnes utilisees pour l'entrainement :", X.columns.tolist())

# 4. Separation train/test
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)
print(f"\nTrain : {X_train.shape[0]} lignes | Test : {X_test.shape[0]} lignes")

# 5. Modeles a comparer
modeles = {
    "Logistic Regression": LogisticRegression(max_iter=1000),
    "Decision Tree": DecisionTreeClassifier(random_state=42),
    "Random Forest": RandomForestClassifier(n_estimators=100, random_state=42),
}

resultats = {}
for nom, modele in modeles.items():
    print(f"\n{'='*50}")
    print(f"Modele : {nom}")
    print('='*50)

    modele.fit(X_train, y_train)
    y_pred = modele.predict(X_test)

    acc = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred)
    rec = recall_score(y_test, y_pred)
    f1 = f1_score(y_test, y_pred)

    print(f"Accuracy  : {acc:.4f}")
    print(f"Precision : {prec:.4f}")
    print(f"Rappel    : {rec:.4f}")
    print(f"F1-score  : {f1:.4f}")
    print("\nMatrice de confusion :")
    print(confusion_matrix(y_test, y_pred))
    print("\nRapport detaille :")
    print(classification_report(y_test, y_pred, target_names=["normal", "attaque"]))

    resultats[nom] = {"modele": modele, "accuracy": acc, "f1": f1}

meilleur_nom = max(resultats, key=lambda n: resultats[n]["f1"])
meilleur_modele = resultats[meilleur_nom]["modele"]

print(f"\n{'='*50}")
print(f"Meilleur modele : {meilleur_nom} (F1-score = {resultats[meilleur_nom]['f1']:.4f})")
print('='*50)

joblib.dump(meilleur_modele, "model.pkl")
joblib.dump(list(X.columns), "colonnes.pkl")

print("\nModele sauvegarde dans model.pkl")
print("Colonnes sauvegardees dans colonnes.pkl")
