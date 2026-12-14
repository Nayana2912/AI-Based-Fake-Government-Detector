"""Train TF-IDF + Logistic Regression on the illustrative dataset."""
from pathlib import Path
import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import Pipeline
from modules.ml_detection import MODEL_PATH, preprocess

BASE = Path(__file__).parent

def main():
    data = pd.read_csv(BASE / "dataset.csv")
    data["clean"] = data["url"].map(preprocess)
    before = len(data)
    data = data.dropna().drop_duplicates("clean").reset_index(drop=True)
    print("Duplicates removed:", before - len(data))
    x, y = data["clean"], data["label"]
    # Stratified, and whole domains are held out to prevent leakage.
    split = StratifiedGroupKFold(n_splits=4, shuffle=True, random_state=42)
    train, test = next(split.split(x, y, data["group"]))
    assert not set(data["group"].iloc[train]) & set(data["group"].iloc[test]), "data leakage"
    model = Pipeline([("tfidf", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5))),
                      ("clf", LogisticRegression(max_iter=1000))])
    model.fit(x.iloc[train], y.iloc[train])
    pred = model.predict(x.iloc[test])
    report = (f"Test samples: {len(test)}\nAccuracy: {accuracy_score(y.iloc[test], pred):.2f}\n"
              f"Confusion matrix:\n{confusion_matrix(y.iloc[test], pred)}\n"
              f"{classification_report(y.iloc[test], pred, zero_division=0)}\n"
              "Small made-up dataset: these numbers do NOT show real-world reliability.\n")
    print(report)
    model.fit(x, y)  # final model uses all rows
    MODEL_PATH.parent.mkdir(exist_ok=True)
    joblib.dump(model, MODEL_PATH)
    (MODEL_PATH.parent / "metrics.txt").write_text(report, encoding="utf-8")
    print("Saved", MODEL_PATH)

if __name__ == "__main__":
    main()
