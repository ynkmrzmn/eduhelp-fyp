# Compares the saved final-exam model with alternatives, for the README's "Model comparison".
# Read-only: it never writes to models/, so the app keeps using the saved model.
#
# Why not just use the 130-student test set? Only 39 of those students fail the final exam,
# so one miss moves recall by about 3 points: too noisy to tell two models apart. Instead,
# every model is trained and tested on the same 50 splits (5-fold cross-validation,
# repeated 10 times with different shuffles), and compared split by split.
#
# Run from the project root:  python src/compare_final_models.py

import warnings
import numpy as np
import pandas as pd
import joblib
from scipy.stats import norm
from sklearn.base import clone
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LinearRegression, LogisticRegression
from sklearn.metrics import average_precision_score, brier_score_loss, roc_auc_score
from sklearn.model_selection import RepeatedStratifiedKFold
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

warnings.filterwarnings("ignore")

#same preparation as data_prep_final.py
df = pd.read_excel("data/train/student-por-train.xlsx", engine="openpyxl")
df = df.drop(columns=["student id", "student_email", "advisor_email"]).drop_duplicates().reset_index(drop=True)
df["sex"] = df["sex"].map({"F": 0, "M": 1})
df["address"] = df["address"].map({"U": 0, "R": 1})
df["Pstatus"] = df["Pstatus"].map({"T": 0, "A": 1})
df["activities"] = df["activities"].map({"yes": 1, "no": 0})
df = pd.get_dummies(df, columns=["Mjob", "Fjob", "guardian"], drop_first=True)

features = joblib.load("models/final_feature_cols.joblib")
X = df[features].astype(float)
final_mark = df["finalexam"].astype(float)
y = (final_mark < 10).astype(int)
MARKS = ["test2", "test1", "quiz", "assignment", "labtuto", "absences", "failures"]

#how the (simulated) final-exam mark relates to Test 2: this sets the ceiling for every model
gap = final_mark - df["test2"]
print(f"{len(X)} students, {y.mean() * 100:.1f}% fail the final exam")
print(f"Final exam - Test 2: mean {gap.mean():+.2f}, sd {gap.std():.2f} marks "
      f"(correlation {df['test2'].corr(final_mark):.2f})\n")


class ScoreRegression:
    """Predicts the final-exam MARK with linear regression, then P(mark < 10) from the
    spread of its past errors. Learns from the whole 0-20 mark, not just pass/fail."""
    def __init__(self, cols):
        self.cols = cols

    def fit(self, X, y, mark):
        self.lr = LinearRegression().fit(X[self.cols], mark)
        self.sd = float((mark - self.lr.predict(X[self.cols])).std())
        return self

    def predict_proba(self, X):
        p = norm.cdf((9.5 - self.lr.predict(X[self.cols])) / self.sd)
        return np.column_stack([1 - p, p])


class Columns:
    """A classifier trained on a subset of the columns."""
    def __init__(self, cols, model):
        self.cols, self.model = cols, model

    def fit(self, X, y, mark):
        self.model.fit(X[self.cols], y)
        return self

    def predict_proba(self, X):
        return self.model.predict_proba(X[self.cols])


class AllColumns(Columns):
    def __init__(self, model):
        super().__init__(features, model)


saved = joblib.load("models/final_risk_model.joblib")
CANDIDATES = {
    "Random Forest, 22 inputs (saved model)": lambda: AllColumns(clone(saved)),
    "Random Forest, marks only": lambda: Columns(MARKS, RandomForestClassifier(
        n_estimators=300, min_samples_leaf=5, class_weight="balanced", random_state=42)),
    "Logistic regression, 22 inputs": lambda: AllColumns(Pipeline([
        ("scale", StandardScaler()), ("model", LogisticRegression(max_iter=2000, class_weight="balanced"))])),
    "Logistic regression, marks only": lambda: Columns(MARKS, Pipeline([
        ("scale", StandardScaler()), ("model", LogisticRegression(max_iter=2000, class_weight="balanced"))])),
    "Score regression, marks only": lambda: ScoreRegression(MARKS),
    "Test 2 alone (baseline)": lambda: ScoreRegression(["test2"]),
}

results = {name: {"auc": [], "pr_auc": [], "brier": [], "false_alarms": []} for name in CANDIDATES}
splits = RepeatedStratifiedKFold(n_splits=5, n_repeats=10, random_state=0)
for train, test in splits.split(X, y):
    y_test = y.iloc[test].values
    for name, make in CANDIDATES.items():
        model = make().fit(X.iloc[train], y.iloc[train], final_mark.iloc[train])
        p = model.predict_proba(X.iloc[test])[:, 1]
        r = results[name]
        r["auc"].append(roc_auc_score(y_test, p))
        r["pr_auc"].append(average_precision_score(y_test, p))
        r["brier"].append(brier_score_loss(y_test, p))
        #false alarms when the cut-off catches 90% of this split's at-risk students,
        #scaled to 130 students (the size of the Model Performance test set)
        cutoff = np.sort(p[y_test == 1])[int(0.10 * (y_test == 1).sum())]
        r["false_alarms"].append(((p >= cutoff) & (y_test == 0)).sum() / len(y_test) * 130)

baseline = results["Random Forest, 22 inputs (saved model)"]
rows = []
for name, r in results.items():
    better = (np.array(r["auc"]) > np.array(baseline["auc"])).sum()
    rows.append({
        "model": name,
        "ROC-AUC": np.mean(r["auc"]),
        "PR-AUC": np.mean(r["pr_auc"]),
        "Brier": np.mean(r["brier"]),
        "false alarms /130 at 90% recall": np.mean(r["false_alarms"]),
        "AUC beats saved model (of 50)": "-" if r is baseline else int(better),
    })
print(pd.DataFrame(rows).set_index("model").round(3).to_string())
