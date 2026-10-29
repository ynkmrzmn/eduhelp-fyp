"""
validate_model.py — one-off local validation of the Random Forest's risk predictions
against real students whose Test 2 outcome is now known. Pulls from your REAL
eduhelp_db (not the test database) — run this directly with `python validate_model.py`,
never through pytest.
"""
from app import get_db_connection, get_class_dataframe
from sklearn.metrics import confusion_matrix, classification_report
import pandas as pd


def load_all_students_with_outcome():
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT id, class_name FROM classes")
    classes = cursor.fetchall()
    cursor.close()
    conn.close()

    rows = []
    for c in classes:
        df = get_class_dataframe(c["id"])
        if "actual_at_risk" not in df.columns or "risk_tier" not in df.columns:
            continue
        df = df[df["actual_at_risk"].notna()].copy()
        df["class_id"] = c["id"]
        rows.append(df)
    if not rows:
        return pd.DataFrame()
    return pd.concat(rows, ignore_index=True)


def notified_pairs():
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT DISTINCT student_id, class_id FROM interventions")
    rows = cursor.fetchall()
    cursor.close()
    conn.close()
    return set((r["student_id"], r["class_id"]) for r in rows)


def report(subset, label):
    if len(subset) == 0:
        print(f"\n{label}: no students in this group.")
        return
    print(f"\n--- {label} (n={len(subset)}) ---")
    y_true = subset["actual_at_risk"].astype(int)
    y_pred = subset["predicted_high"]
    print("Confusion matrix [rows=actual, cols=predicted] [[TN FP] [FN TP]]:")
    print(confusion_matrix(y_true, y_pred))
    print(classification_report(y_true, y_pred, target_names=["Not at risk", "At risk"], zero_division=0))


def run():
    df = load_all_students_with_outcome()
    if df.empty:
        print("No students with a recorded Test 2 outcome were found across any class.")
        print("Upload or bulk-update Test 2 marks for at least one class, then run this again.")
        return

    notified = notified_pairs()
    df["was_notified"] = df.apply(lambda r: (r["student_id"], r["class_id"]) in notified, axis=1)
    df["predicted_high"] = (df["risk_tier"] == "High").astype(int)

    print(f"\nTotal students with a known Test 2 outcome: {len(df)}")
    print(f"  Never notified (cleanest read on raw model accuracy): {(~df['was_notified']).sum()}")
    print(f"  Notified (outcome may reflect the intervention, not just the model): {df['was_notified'].sum()}")

    report(df, "ALL students with a known outcome")
    report(df[~df["was_notified"]], "NEVER notified (uncontaminated by any intervention)")
    report(df[df["was_notified"]], "Notified (outcome may include an intervention effect)")


if __name__ == "__main__":
    run()