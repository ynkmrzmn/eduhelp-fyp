# Stage 2: trains the FINAL EXAM risk model.
# Same dataset, same methodology as data_prep.py — only two things differ:
#   1. test2 is now INCLUDED as a feature (it's no longer the outcome being predicted)
#   2. the label is finalexam < 10, not test2 < 10
#
# This model is only ever used once test2 has actually been recorded for a student
# (see app.py), so having test2 as an input feature here is NOT the same leakage
# problem as the original model — at prediction time test2 is real, known data,
# not the thing being predicted.

#loading the data
import pandas as pd

df = pd.read_excel("data/train/student-por-train.xlsx", engine="openpyxl")
print(df.shape)
print(df.head())

#drop identifier/contact columns not used for training
df = df.drop(columns=["student id", "student_email", "advisor_email"])

#cleaning any rows that are exact duplicates of another row
df = df.drop_duplicates().reset_index(drop=True)
print("After removing duplicates:", df.shape)
print("Missing values per column:")
print(df.isnull().sum().sum())

#create FINAL EXAM risk label — based on finalexam, the actual outcome this model predicts
df["final_at_risk"] = (df["finalexam"] < 10).astype(int)
print("At-risk students (final exam):", df["final_at_risk"].sum(), "out of", len(df))
print("At-risk rate:", df["final_at_risk"].mean())
print()

#encode the categorical column / lookup table
#famsize is EXCLUDED: not realistically collectible by school admin without a dedicated survey
binary_map_cols = {
    "sex": {"F": 0, "M": 1},
    "address": {"U": 0, "R": 1},
    "Pstatus": {"T": 0, "A": 1},  # hostel students are treated as "A" (living apart from parents)
}

for col, mapping in binary_map_cols.items():
    df[col] = df[col].map(mapping)

print(df[["sex", "address", "Pstatus"]].head())

#encode the yes/no column for remaining (yes=1, no=0)
#only 'activities' is kept here; schoolsup/famsup/paid/nursery/higher/internet/romantic are
#dropped below, since they are not realistically collectible by school admin without a survey
yesno_cols = ["activities"]

for col in yesno_cols:
    df[col] = df[col].map({"yes": 1, "no": 0})

print(df[yesno_cols].head())

#encode the multi-category columns
#reason is EXCLUDED: not realistically collectible by school admin without a dedicated survey
df = pd.get_dummies(df, columns=["Mjob", "Fjob", "guardian"], drop_first=True)
print(df.shape)
print(df.columns.tolist())

#drop remaining columns not realistically collectible by school admin without a dedicated survey
not_collectible = [
    "famsize", "Medu", "Fedu", "reason", "traveltime", "studytime",
    "schoolsup", "famsup", "paid", "nursery", "higher", "internet",
    "romantic", "famrel", "freetime", "goout",
]
df = df.drop(columns=[c for c in not_collectible if c in df.columns])
print("Shape after dropping non-collectible features:", df.shape)
print(df.columns.tolist())

print("Data types:")
print(df.dtypes)

#decide what to drop (grab only numeric)
numeric_df = df.select_dtypes(include="number")
corr = numeric_df.corr()["final_at_risk"].sort_values(key=abs, ascending=False)
print(corr.head(15))

#keep only final_at_risk as target
#finalexam is the OUTCOME (what this model predicts), so it is excluded as a feature.
#test2 IS kept as a feature here — unlike the stage-1 model, this model only ever
#runs once test2 is already known, so test2 is legitimate input, not leakage.
feature_cols = [c for c in df.columns if c not in ["finalexam", "final_at_risk"]]
print("Number of features:", len(feature_cols))

#train_test_split (split BEFORE scaling to avoid data leakage)
from sklearn.model_selection import train_test_split

X = df[feature_cols]
y = df["final_at_risk"]

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)

print("Train size:", X_train.shape)
print("Test size:", X_test.shape)
print("Train at-risk rate:", y_train.mean())
print("Test at-risk rate:", y_test.mean())

#standardization (fit ONLY on training data, then apply to both)
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline

#test-try (Logistic Regression wrapped in a Pipeline so scaling happens correctly)
from sklearn.linear_model import LogisticRegression

model = Pipeline([
    ("scaler", StandardScaler()),
    ("classifier", LogisticRegression(max_iter=1000, class_weight="balanced")),
])
model.fit(X_train, y_train)

accuracy = model.score(X_test, y_test)
print("Basic accuracy:", accuracy)

#load three measurement tools
from sklearn.metrics import recall_score, precision_score, confusion_matrix

y_pred = model.predict(X_test)

print("Recall (at-risk):", recall_score(y_test, y_pred))
print("Precision (at-risk):", precision_score(y_test, y_pred))
print("Confusion matrix:")
print(confusion_matrix(y_test, y_pred))
print()

#build other model (random forest and decision tree)
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier

dt_model = DecisionTreeClassifier(class_weight="balanced", random_state=42)
dt_model.fit(X_train, y_train)
dt_pred = dt_model.predict(X_test)

rf_model = RandomForestClassifier(class_weight="balanced", random_state=42)
rf_model.fit(X_train, y_train)
rf_pred = rf_model.predict(X_test)

print("Decision Tree recall:", recall_score(y_test, dt_pred))
print("Decision Tree precision:", precision_score(y_test, dt_pred))

print("Random Forest recall:", recall_score(y_test, rf_pred))
print("Random Forest precision:", precision_score(y_test, rf_pred))

print()

#tuned_decision_tree
from sklearn.model_selection import GridSearchCV, StratifiedKFold

cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)

dt_params = {
    "max_depth": [3, 5, 7, 10],
    "min_samples_split": [2, 5, 10],
    "min_samples_leaf": [1, 2, 4],
}

dt_search = GridSearchCV(
    DecisionTreeClassifier(class_weight="balanced", random_state=42),
    dt_params,
    scoring="recall",
    cv=cv,
)
dt_search.fit(X_train, y_train)

print("Best Decision Tree params:", dt_search.best_params_)
best_dt = dt_search.best_estimator_
dt_pred_tuned = best_dt.predict(X_test)
print("Tuned Decision Tree recall:", recall_score(y_test, dt_pred_tuned))
print("Tuned Decision Tree precision:", precision_score(y_test, dt_pred_tuned))

#tuned_random_forest
rf_params = {
    "n_estimators": [100, 200],
    "max_depth": [5, 10, 15],
    "min_samples_split": [2, 5],
    "min_samples_leaf": [1, 2],
}

rf_search = GridSearchCV(
    RandomForestClassifier(class_weight="balanced", random_state=42),
    rf_params,
    scoring="recall",
    cv=cv,
)
rf_search.fit(X_train, y_train)

print("Best Random Forest params:", rf_search.best_params_)
best_rf = rf_search.best_estimator_
rf_pred_tuned = best_rf.predict(X_test)
print("Tuned Random Forest recall:", recall_score(y_test, rf_pred_tuned))
print("Tuned Random Forest precision:", precision_score(y_test, rf_pred_tuned))

#full_metric for all 3
from sklearn.metrics import accuracy_score, f1_score, roc_auc_score

lr_proba = model.predict_proba(X_test)[:, 1]
dt_proba = best_dt.predict_proba(X_test)[:, 1]
rf_proba = best_rf.predict_proba(X_test)[:, 1]

results = {
    "Logistic Regression": {
        "accuracy": accuracy_score(y_test, y_pred),
        "precision": precision_score(y_test, y_pred),
        "recall": recall_score(y_test, y_pred),
        "f1": f1_score(y_test, y_pred),
        "roc_auc": roc_auc_score(y_test, lr_proba),
    },
    "Decision Tree": {
        "accuracy": accuracy_score(y_test, dt_pred_tuned),
        "precision": precision_score(y_test, dt_pred_tuned),
        "recall": recall_score(y_test, dt_pred_tuned),
        "f1": f1_score(y_test, dt_pred_tuned),
        "roc_auc": roc_auc_score(y_test, dt_proba),
    },
    "Random Forest": {
        "accuracy": accuracy_score(y_test, rf_pred_tuned),
        "precision": precision_score(y_test, rf_pred_tuned),
        "recall": recall_score(y_test, rf_pred_tuned),
        "f1": f1_score(y_test, rf_pred_tuned),
        "roc_auc": roc_auc_score(y_test, rf_proba),
    },
}

comparison = pd.DataFrame(results).T
print("\nModel comparison: ")
print(comparison.round(4))

#save best model + tuned risk threshold
import os, json, joblib
import numpy as np
from sklearn.base import clone
from sklearn.model_selection import cross_val_predict
from sklearn.metrics import average_precision_score, precision_recall_curve

os.makedirs("models", exist_ok=True)

def variant(**overrides):
    m = clone(best_rf)
    m.set_params(**overrides)
    return m

candidates = {
    "balanced (current)": variant(),
    "balanced_subsample": variant(class_weight="balanced_subsample"),
    "no class weight": variant(class_weight=None),
}

cv_probs = {}
for name, m in candidates.items():
    p = cross_val_predict(m, X_train, y_train, cv=cv, method="predict_proba")[:, 1]
    cv_probs[name] = p
    print(f"{name:20s} ROC-AUC={roc_auc_score(y_train, p):.3f}  "
          f"AvgPrecision={average_precision_score(y_train, p):.3f}")

best_name = max(cv_probs, key=lambda n: average_precision_score(y_train, cv_probs[n]))
print("Winner:", best_name)

prec, rec, thr = precision_recall_curve(y_train, cv_probs[best_name])
f2 = 5 * prec * rec / (4 * prec + rec + 1e-9)
i = int(np.argmax(f2[:-1]))
best_thr = float(thr[i])
print(f"Chosen threshold: {best_thr:.3f}  "
      f"(train-CV precision={prec[i]:.2f}, recall={rec[i]:.2f})")

final_rf = clone(candidates[best_name]).fit(X_train, y_train)
test_probs = final_rf.predict_proba(X_test)[:, 1]
final_pred = (test_probs >= best_thr).astype(int)
tn, fp, fn, tp = confusion_matrix(y_test, final_pred).ravel()
print(f"\nTEST RESULT -> TP={tp} FN={fn} FP={fp} TN={tn}")

print("\nTest results at other thresholds:")
for t in [0.5, 0.4, 0.35, 0.3, 0.25]:
    pr = (test_probs >= t).astype(int)
    a, b, c, d = confusion_matrix(y_test, pr).ravel()
    print(f"t={t:.2f} | TP={d:2d} FN={c:2d} FP={b:3d} TN={a:3d}")

metrics = {
    "threshold": best_thr,
    "accuracy": accuracy_score(y_test, final_pred),
    "precision": precision_score(y_test, final_pred),
    "recall": recall_score(y_test, final_pred),
    "f1": f1_score(y_test, final_pred),
    "roc_auc": roc_auc_score(y_test, test_probs),
    "tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp),
}
print("\n", metrics)

joblib.dump(final_rf, "models/final_risk_model.joblib")
joblib.dump(feature_cols, "models/final_feature_cols.joblib")
with open("models/final_threshold.json", "w") as f:
    json.dump(metrics, f, indent=2)

print("Final-exam model, feature list and threshold saved to /models!!!")

#compute SHA256 hashes for .env, same pattern as MODEL_SHA256 / FEATURES_SHA256 —
#app.py's verify_file_hash() checks these against FINAL_MODEL_SHA256 / FINAL_FEATURES_SHA256
import hashlib

def sha256_of(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()

print("\nAdd these two lines to your .env file:")
print(f"FINAL_MODEL_SHA256={sha256_of('models/final_risk_model.joblib')}")
print(f"FINAL_FEATURES_SHA256={sha256_of('models/final_feature_cols.joblib')}")