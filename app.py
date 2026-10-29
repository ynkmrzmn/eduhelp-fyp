from dotenv import load_dotenv
import os
import json
import csv
import io as io_module

load_dotenv()


from flask import Flask, json, render_template, request, flash, redirect, send_file, url_for, session, jsonify
import joblib
import pandas as pd
import smtplib
from email.mime.text import MIMEText
import mysql.connector
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime, timedelta
from flask import send_file

import secrets
import hmac
import hashlib
import threading
from html import escape
from flask import abort
from flask_wtf.csrf import CSRFProtect, CSRFError

from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY")
if not app.secret_key:
    raise RuntimeError("SECRET_KEY is missing. Add it to your .env file.")

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=(os.getenv("HTTPS_ENABLED") == "1"),
    MAX_CONTENT_LENGTH=5 * 1024 * 1024,
    PERMANENT_SESSION_LIFETIME=timedelta(days=30),
    WTF_CSRF_TIME_LIMIT=None,
)
csrf = CSRFProtect(app)

limiter = Limiter(get_remote_address, app=app, default_limits=[], storage_uri="memory://")

@app.errorhandler(429)
def too_many_requests(e):
    return "Too many requests. Please wait a minute and try again.", 429
@app.errorhandler(CSRFError)
def handle_csrf_error(e):
    log_event("csrf_rejected", success=False, detail=e.description)
    flash("Your form expired or was invalid. Please try again.")
    return redirect(url_for("home") if "user_id" in session else url_for("login"))


@app.errorhandler(413)
def file_too_large(e):
    flash("The file is too large. The maximum size is 5 MB.")
    return redirect(url_for("import_page"))


@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src https://fonts.gstatic.com; "
        "img-src 'self' data:; connect-src 'self'; "
        "frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'"
    )
    if os.getenv("HTTPS_ENABLED") == "1":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if request.endpoint != "static":
        response.headers["Cache-Control"] = "no-store"   # back button won't show pages after logout
    return response

@app.before_request
def require_login():
    allowed_routes = ["login", "register", "forgot_password", "reset_password", "verify_email", "verify_login_code", "static"]
    if request.endpoint not in allowed_routes and "user_id" not in session:
        return redirect(url_for("login"))
    
EMAIL_ADDRESS = os.getenv("EMAIL_ADDRESS")
EMAIL_APP_PASSWORD = os.getenv("EMAIL_APP_PASSWORD")
STUDENT_ALERT_EMAIL = os.getenv("STUDENT_ALERT_EMAIL")
EMAILS_ENABLED = True  # Set to True to actually send emails

DB_HOST = os.getenv("DB_HOST")
DB_PORT = os.getenv("DB_PORT")
DB_USER = os.getenv("DB_USER")
DB_PASSWORD = os.getenv("DB_PASSWORD")
DB_NAME = os.getenv("DB_NAME")

def get_db_connection():
    return mysql.connector.connect(
        host=DB_HOST,
        port=DB_PORT,
        user=DB_USER,
        password=DB_PASSWORD,
        database=DB_NAME,
    )

import re

COMMON_PASSWORDS = {
    "password", "password123", "12345678", "123456789", "qwerty123",
    "letmein123", "admin123", "iloveyou", "welcome123", "abc12345",
}

def get_teacher_classes(teacher_id):
    """Fetch all classes belonging to this teacher as a dict, matching the old classes_store shape."""
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT * FROM classes WHERE teacher_id = %s", (teacher_id,))
    class_rows = cursor.fetchall()

    result = {}
    for row in class_rows:
        class_key = f"{row['class_name']} ({row['semester']})"
        result[class_key] = {
            "id": row["id"],
            "class_name": row["class_name"],
            "subject": row["subject"],
            "semester": row["semester"],
            "created_at": row["created_at"],
            "total_students": row["total_students"],
            "at_risk_count": row["at_risk_count"],
            "not_at_risk_count": row["not_at_risk_count"],
            "at_risk_percentage": row["at_risk_percentage"],
            "low_count": row["low_count"],
            "medium_count": row["medium_count"],
            "high_count": row["high_count"],
            "data": None,  # loaded separately, only when actually needed (see below)
        }

    cursor.close()
    conn.close()
    return result

def get_class_dataframe(class_id):
    """Rebuild the full student DataFrame for one class from its stored JSON rows."""
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT full_data FROM students WHERE class_id = %s", (class_id,))
    rows = cursor.fetchall()
    cursor.close()
    conn.close()

    records = [json.loads(row["full_data"]) for row in rows]
    return pd.DataFrame(records)

def get_class_students_summary(class_id):
    """Fetch ONLY the columns needed for the student table/list views,
    using MySQL's JSON_EXTRACT so we don't pull or parse the full student record."""
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute(
        """SELECT
             s.student_number AS student_id,
             s.risk_probability,
             s.risk_tier,
             JSON_UNQUOTE(JSON_EXTRACT(s.full_data, '$.sex')) AS sex,
             JSON_UNQUOTE(JSON_EXTRACT(s.full_data, '$.age')) AS age,
             JSON_UNQUOTE(JSON_EXTRACT(s.full_data, '$.failures')) AS failures,
             JSON_UNQUOTE(JSON_EXTRACT(s.full_data, '$.absences')) AS absences,
             JSON_UNQUOTE(JSON_EXTRACT(s.full_data, '$.activities')) AS activities,
             JSON_UNQUOTE(JSON_EXTRACT(s.full_data, '$.health')) AS health,
             JSON_UNQUOTE(JSON_EXTRACT(s.full_data, '$.actual_at_risk')) AS actual_at_risk,
             JSON_UNQUOTE(JSON_EXTRACT(s.full_data, '$.final_risk_probability')) AS final_risk_probability,
             EXISTS (
                 SELECT 1 FROM interventions iv
                 WHERE iv.class_id = s.class_id AND iv.student_id = s.student_number
             ) AS notified
           FROM students s
           WHERE s.class_id = %s""",
        (class_id,)
    )
    rows = cursor.fetchall()
    cursor.close()
    conn.close()
    return rows

def get_student_progress(classes_store, class_name, student_number):
    """Find this same student across every semester the class name has been uploaded under."""
    progress = []
    for key, info in classes_store.items():
        if info["class_name"] != class_name:
            continue
        rows = get_class_students_summary(info["id"])
        for row in rows:
            if int(row["student_id"]) == student_number:
                progress.append({
                    "semester": info["semester"],
                    "risk_probability": row["risk_probability"],
                    "risk_tier": row["risk_tier"],
                })
                break
    progress.sort(key=lambda p: semester_sort_key(p["semester"]))
    return progress

def validate_password_strength(password, name="", email=""):
    errors = []

    if len(password) < 8:
        errors.append("Password must be at least 8 characters long (12+ recommended).")
    if not re.search(r"[A-Z]", password):
        errors.append("Password must contain at least one uppercase letter.")
    if not re.search(r"[a-z]", password):
        errors.append("Password must contain at least one lowercase letter.")
    if not re.search(r"[0-9]", password):
        errors.append("Password must contain at least one number.")
    if not re.search(r"[!@#$%^&*]", password):
        errors.append("Password must contain at least one special character (!@#$%^&*).")

    lower_pw = password.lower()
    if name and name.lower() in lower_pw:
        errors.append("Password cannot contain your name.")
    if email:
        email_local_part = email.split("@")[0].lower()
        if email_local_part in lower_pw:
            errors.append("Password cannot contain your email.")
    if lower_pw in COMMON_PASSWORDS:
        errors.append("This password is too common. Please choose a stronger one.")

    return errors

def excel_safe(value):
    """Defense-in-depth against CSV/Excel formula injection (CWE-1236):
    neutralize values that would be interpreted as a formula if opened in Excel."""
    if isinstance(value, str) and value and value[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value

def send_email_raw(to_address, subject, html_body):
    """Actually sends an email — always fires, regardless of any setting.
    Used for critical auth emails (login codes, verification, password reset)."""
    msg = MIMEText(html_body, "html")
    msg["Subject"] = subject
    msg["From"] = EMAIL_ADDRESS
    msg["To"] = to_address

    try:
        with smtplib.SMTP("smtp.gmail.com", 587) as server:
            server.starttls()
            server.login(EMAIL_ADDRESS, EMAIL_APP_PASSWORD)
            server.send_message(msg)
        return True
    except Exception as e:
        print(f"Email failed to send: {e}")
        return False


def send_email(to_address, subject, html_body):
    """Sends a STUDENT REMINDER email."""
    return send_email_raw(to_address, subject, html_body)

def verify_file_hash(path, env_name):
    expected = (os.getenv(env_name) or "").strip().lower()
    if not expected:
        raise RuntimeError(f"{env_name} is missing from .env, so {path} cannot be verified.")
    with open(path, "rb") as f:
        actual = hashlib.sha256(f.read()).hexdigest()
    if not hmac.compare_digest(actual, expected):
        raise RuntimeError(f"Integrity check FAILED for {path}. The file was changed. Refusing to load it.")

verify_file_hash("models/best_model.joblib", "MODEL_SHA256")
verify_file_hash("models/feature_cols.joblib", "FEATURES_SHA256")

model = joblib.load("models/best_model.joblib")
feature_cols = joblib.load("models/feature_cols.joblib")

# Model evaluation results from the training/testing phase (data_prep.py).
# These reflect performance on the held-out test set (130 students, 20 genuinely at-risk)
# and don't change per class upload — they describe the model itself.
MODEL_METRICS = {
    "model_name": "Random Forest",
    "accuracy": 88.46,
    "precision": 58.06,
    "recall": 90.0,
    "f1_score": 70.59,
    "roc_auc": 93.5,
    "confusion_matrix": {
        "true_negative": 97,   # Correctly predicted Not At-Risk
        "false_positive": 13,  # Incorrectly flagged as At-Risk
        "false_negative": 2,   # Missed genuinely At-Risk students
        "true_positive": 18,   # Correctly predicted At-Risk
    },
    "test_set_size": 130,
}

import json as std_json

RISK_THRESHOLD = 0.5  # fallback if threshold.json doesn't exist yet

try:
    with open("models/threshold.json") as f:
        _saved = std_json.load(f)
    RISK_THRESHOLD = float(_saved["threshold"])
    MODEL_METRICS = {
        "model_name": "Random Forest",
        "accuracy": round(_saved["accuracy"] * 100, 2),
        "precision": round(_saved["precision"] * 100, 2),
        "recall": round(_saved["recall"] * 100, 2),
        "f1_score": round(_saved["f1"] * 100, 2),
        "roc_auc": round(_saved["roc_auc"] * 100, 1),
        "confusion_matrix": {
            "true_negative": _saved["tn"],
            "false_positive": _saved["fp"],
            "false_negative": _saved["fn"],
            "true_positive": _saved["tp"],
        },
        "test_set_size": _saved["tn"] + _saved["fp"] + _saved["fn"] + _saved["tp"],
        "threshold": RISK_THRESHOLD,
    }
except FileNotFoundError:
    print("threshold.json not found - using default threshold 0.5")

LOW_CUTOFF = RISK_THRESHOLD / 2

# Stage 2 model: predicts risk of the FINAL EXAM, once Test 2 is available.
# Includes test2 as a feature (safe here — the target it was trained on is the
# final exam outcome, not test2 itself, so this isn't the same leakage problem
# as the original model). Optional: the app runs fine without it until you
# train and drop these files in.
FINAL_MODEL_PATH = "models/final_risk_model.joblib"
FINAL_FEATURES_PATH = "models/final_feature_cols.joblib"
FINAL_THRESHOLD_PATH = "models/final_threshold.json"

final_model = None
final_feature_cols = None
FINAL_RISK_THRESHOLD = 0.5
FINAL_LOW_CUTOFF = 0.25

if os.path.exists(FINAL_MODEL_PATH) and os.path.exists(FINAL_FEATURES_PATH):
    verify_file_hash(FINAL_MODEL_PATH, "FINAL_MODEL_SHA256")
    verify_file_hash(FINAL_FEATURES_PATH, "FINAL_FEATURES_SHA256")
    final_model = joblib.load(FINAL_MODEL_PATH)
    final_feature_cols = joblib.load(FINAL_FEATURES_PATH)
    if os.path.exists(FINAL_THRESHOLD_PATH):
        with open(FINAL_THRESHOLD_PATH) as f:
            _final_saved = std_json.load(f)
        FINAL_RISK_THRESHOLD = float(_final_saved["threshold"])
        FINAL_LOW_CUTOFF = FINAL_RISK_THRESHOLD / 2
    print(f"Final-exam risk model loaded. Threshold: {FINAL_RISK_THRESHOLD:.3f}")
else:
    print("Final-exam risk model not found yet — final risk predictions disabled until trained.")

def tier_from_probability_final(p):
    if p >= FINAL_RISK_THRESHOLD:
        return "High"
    if p >= FINAL_LOW_CUTOFF:
        return "Medium"
    return "Low"

def tier_from_probability(p):
    if p >= RISK_THRESHOLD:
        return "High"
    if p >= LOW_CUTOFF:
        return "Medium"
    return "Low"

print(f"Risk threshold: {RISK_THRESHOLD:.3f}")

FEATURE_DISPLAY_NAMES = {
    "failures": "Previous Class Failures",
    "absences": "Absences",
    "health": "Health Status",
    "age": "Age",
    "activities": "Extracurricular Activities",
    "quiz": "Quiz Score",
    "sex": "Gender",
    "address": "Address Type",
    "Pstatus": "Parent Cohabitation Status",
    "guardian": "Guardian",
    "Mjob": "Mother's Job",
    "Fjob": "Father's Job",
    "test1": "Test 1 Score",
    "test2": "Test 2 Score",
    "labtuto": "Lab/Tuto Score",
    "assignment": "Assignment Score",
}

def get_friendly_name(feature):
    if feature in FEATURE_DISPLAY_NAMES:
        return FEATURE_DISPLAY_NAMES[feature]
    return feature.replace("_", " ").title()

# Compute top risk factors once, since the model doesn't change between requests
if hasattr(model, "feature_importances_"):
    importances = list(zip(feature_cols, model.feature_importances_))
    importances.sort(key=lambda x: x[1], reverse=True)
    top_5 = importances[:5]
    max_importance = top_5[0][1] if top_5 else 1

    TOP_RISK_FACTORS = [
        {
            "name": get_friendly_name(feat),
            "importance": round(score * 100, 1),
            "bar_width": round((score / max_importance) * 100),
        }
        for feat, score in top_5
    ]
else:
    TOP_RISK_FACTORS = []

if final_model is not None and hasattr(final_model, "feature_importances_"):
    final_importances = list(zip(final_feature_cols, final_model.feature_importances_))
    final_importances.sort(key=lambda x: x[1], reverse=True)
    final_top_5 = final_importances[:5]
    final_max_importance = final_top_5[0][1] if final_top_5 else 1

    FINAL_TOP_RISK_FACTORS = [
        {
            "feature": feat,
            "name": get_friendly_name(feat),
            "importance": round(score * 100, 1),
            "bar_width": round((score / final_max_importance) * 100),
        }
        for feat, score in final_top_5
    ]
else:
    FINAL_TOP_RISK_FACTORS = []

BASE_URL = (os.getenv("BASE_URL") or "http://127.0.0.1:5000").rstrip("/")
DUMMY_HASH = generate_password_hash("eduhelp-dummy-password")
DEFAULT_SETTINGS = {
    "notify_at_risk": True, "notify_warnings": False, "notify_performance": False,
    "default_view": "overall",
}


def external_url(endpoint, **values):
    """Build absolute links from BASE_URL, never from the request's Host header."""
    return BASE_URL + url_for(endpoint, **values)


def hash_code(code):
    """Keyed hash so 2FA codes are not stored in plain text."""
    return hmac.new(app.secret_key.encode(), code.encode(), hashlib.sha256).hexdigest()


def send_email_async(to_address, subject, html_body):
    """Send in the background so response time doesn't reveal whether an account exists."""
    threading.Thread(target=send_email_raw, args=(to_address, subject, html_body), daemon=True).start()


def is_admin():
    return session.get("user_role") == "admin"


def log_event(event, success=True, user_id=None, email=None, detail=None):
    """Write a security event. Never lets a logging failure break the request."""
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            """INSERT INTO security_events (user_id, email, event, success, ip, user_agent, detail)
               VALUES (%s, %s, %s, %s, %s, %s, %s)""",
            (user_id or session.get("user_id"), (email or "")[:255] or None, event,
             1 if success else 0, request.remote_addr,
             (request.headers.get("User-Agent") or "")[:255], (detail or "")[:255] or None),
        )
        conn.commit()
        cursor.close()
        conn.close()
    except Exception as e:
        print(f"Audit log error: {e}")

def get_recent_admin_activity(limit=8):
    """Most recent system activity, for the admin homepage feed."""
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute(
        """SELECT event, detail, created_at
           FROM security_events
           WHERE success = 1 AND event IN (
               'class_uploaded', 'class_replaced', 'class_deleted',
               'master_data_uploaded', 'high_risk_students_notified',
               'advisors_notified', 'students_notified', 'subject_added'
           )
           ORDER BY created_at DESC
           LIMIT %s""",
        (limit,),
    )
    rows = cursor.fetchall()
    cursor.close()
    conn.close()

    event_labels = {
        "class_uploaded": "Class uploaded",
        "class_replaced": "Class re-uploaded",
        "class_deleted": "Class deleted",
        "master_data_uploaded": "Master data updated",
        "high_risk_students_notified": "High-risk check-ins sent",
        "advisors_notified": "Advisors notified",
        "students_notified": "Students notified",
        "subject_added": "Subject added",
    }
    for row in rows:
        row["label"] = event_labels.get(row["event"], row["event"].replace("_", " ").title())

    return rows

def get_settings(user_id):
    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        cursor.execute(
            "SELECT notify_at_risk, notify_warnings, notify_performance, default_view FROM users WHERE id = %s",
            (user_id,),
        )
        row = cursor.fetchone()
        cursor.close()
        conn.close()
    except Exception as e:
        print(f"Settings load error: {e}")
        return dict(DEFAULT_SETTINGS)
    if not row:
        return dict(DEFAULT_SETTINGS)
    return {
        "notify_at_risk": bool(row["notify_at_risk"]),
        "notify_warnings": bool(row["notify_warnings"]),
        "notify_performance": bool(row["notify_performance"]),
        "default_view": row["default_view"],
    }


# Categories gated by a lecturer notification preference. Categories not listed here
# (upload confirmations, delete confirmations, email-sent confirmations) always fire,
# since they're direct confirmations of the teacher's own action, not proactive alerts.
NOTIFICATION_PREFERENCE_MAP = {
    "high_risk": "notify_at_risk",
    "improvement": "notify_performance",
}


def add_notification(message, category="info", link_url=None):
    """category: 'high_risk', 'upload', 'improvement', 'warning', 'delete', 'email', 'info'"""
    user_id = session.get("user_id")
    if not user_id:
        return

    preference_key = NOTIFICATION_PREFERENCE_MAP.get(category)
    if preference_key and not get_settings(user_id).get(preference_key, True):
        return  # teacher has opted out of this alert category

    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO notifications (user_id, message, icon, link_url) VALUES (%s, %s, %s, %s)",
            (user_id, message[:255], category, link_url),
        )
        conn.commit()
        cursor.close()
        conn.close()
    except Exception as e:
        print(f"Notification save error: {e}")


def get_notifications(user_id, limit=20):
    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        cursor.execute(
            "SELECT id, message, icon, is_read, link_url FROM notifications WHERE user_id = %s ORDER BY id DESC LIMIT %s",
            (user_id, limit),
        )
        rows = cursor.fetchall()
        cursor.close()
        conn.close()
        return rows
    except Exception as e:
        print(f"Notification load error: {e}")
        return []


def get_unread_notification_count(user_id):
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            "SELECT COUNT(*) FROM notifications WHERE user_id = %s AND is_read = 0",
            (user_id,),
        )
        count = cursor.fetchone()[0]
        cursor.close()
        conn.close()
        return count
    except Exception as e:
        print(f"Unread count error: {e}")
        return 0


@app.context_processor
def inject_globals():
    user_id = session.get("user_id")
    if not user_id:
        return {"notifications": [], "unread_notification_count": 0, "teacher_settings": dict(DEFAULT_SETTINGS), "is_admin": False}
    return {
        "notifications": get_notifications(user_id),
        "unread_notification_count": get_unread_notification_count(user_id),
        "teacher_settings": get_settings(user_id),
        "is_admin": is_admin(),
    }

print("Model loaded. Expecting", len(feature_cols), "features.")

ADMIN_REQUIRED_COLUMNS = [
    "class name", "student id", "sex", "age", "address", "Pstatus",
    "Mjob", "Fjob", "guardian", "failures", "activities", "health",
    "student_email", "advisor_email",
]


@app.route("/admin/upload-master", methods=["POST"])
def admin_upload_master():
    if not is_admin():
        abort(404)

    class_name = re.sub(r"[/\\?#%]", "-", " ".join(request.form.get("class_name", "").split()))[:100]
    if not class_name:
        flash("Please enter a class name.")
        return redirect(url_for("import_page"))

    uploaded_file = request.files.get("master_file")
    if uploaded_file is None or uploaded_file.filename == "":
        flash("No file was uploaded.")
        return redirect(url_for("import_page"))

    filename = uploaded_file.filename.lower()
    if not filename.endswith(".xlsx"):
        flash("Invalid file type. Please upload an Excel (.xlsx) file.")
        return redirect(url_for("import_page"))

    header = uploaded_file.stream.read(4)
    uploaded_file.stream.seek(0)
    if header != b"PK\x03\x04":
        flash("Invalid file. This is not a real Excel (.xlsx) workbook.")
        return redirect(url_for("import_page"))

    try:
        df = pd.read_excel(uploaded_file, engine="openpyxl")
    except Exception as e:
        print(f"Admin master upload read error: {e}")
        flash("The uploaded file could not be read. Please check that it is a valid Excel file.")
        return redirect(url_for("import_page"))

    if df.empty:
        flash("The uploaded file is empty.")
        return redirect(url_for("import_page"))

    missing_cols = [col for col in ADMIN_REQUIRED_COLUMNS if col not in df.columns and col != "class name"]
    if missing_cols:
        flash(f"Invalid dataset. The following required columns are missing: {', '.join(missing_cols)}")
        return redirect(url_for("import_page"))

    ids = pd.to_numeric(df["student id"], errors="coerce")
    if ids.isna().any() or (ids % 1 != 0).any():
        flash("Invalid dataset. Every student id must be a whole number.")
        return redirect(url_for("import_page"))
    if ids.duplicated().any():
        flash("Invalid dataset. Student ids must be unique within this file.")
        return redirect(url_for("import_page"))

    email_ok = df["student_email"].astype(str).str.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    advisor_ok = df["advisor_email"].astype(str).str.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    if not email_ok.all() or not advisor_ok.all():
        flash("Invalid dataset. One or more email addresses are not valid.")
        return redirect(url_for("import_page"))

    teacher_id = session["user_id"]
    inserted, updated = 0, 0

    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        for _, row in df.iterrows():
            sid = int(row["student id"])
            cursor.execute(
                "SELECT id FROM students_master WHERE student_id = %s AND class_name = %s",
                (sid, class_name),
            )
            exists = cursor.fetchone()

            params = (
                str(row["sex"]), int(row["age"]), str(row["address"]), str(row["Pstatus"]),
                str(row["Mjob"]), str(row["Fjob"]), str(row["guardian"]),
                int(row["failures"]), str(row["activities"]), int(row["health"]),
                str(row["student_email"]), str(row["advisor_email"]), teacher_id, sid, class_name,
            )

            if exists:
                cursor.execute(
                    """UPDATE students_master SET sex=%s, age=%s, address=%s, Pstatus=%s,
                       Mjob=%s, Fjob=%s, guardian=%s, failures=%s, activities=%s, health=%s,
                       student_email=%s, advisor_email=%s, uploaded_by=%s
                       WHERE student_id = %s AND class_name = %s""",
                    params,
                )
                updated += 1
            else:
                cursor.execute(
                    """INSERT INTO students_master
                       (sex, age, address, Pstatus, Mjob, Fjob, guardian, failures, activities,
                        health, student_email, advisor_email, uploaded_by, student_id, class_name)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                    params,
                )
                inserted += 1
        conn.commit()
        cursor.close()
        conn.close()
    except Exception as e:
        print(f"Admin master upload save error: {e}")
        flash("There was a problem saving the master data. Please try again.")
        return redirect(url_for("import_page"))

    log_event("master_data_uploaded", detail=f"{class_name}: {inserted} new, {updated} updated")
    flash(f"Master database for '{class_name}' updated: {inserted} new student(s), {updated} updated.", "success")
    return redirect(url_for("import_page"))

def _resolve_filter_source(classes_store, selected_class, selected_subject, class_names):
    """Determine which classes belong to the current filter view (year/semester/overall),
    then narrow further by subject if one is selected. Returns None for a specific-class view."""
    if selected_class.startswith("year:"):
        selected_year = selected_class.replace("year:", "")
        source = {k: v for k, v in classes_store.items() if v["semester"].split()[-1] == selected_year}
    elif selected_class.startswith("semester:"):
        target_semester = selected_class.replace("semester:", "")
        source = {k: v for k, v in classes_store.items() if v["semester"] == target_semester}
    elif selected_class == "overall" or not class_names:
        source = classes_store
    else:
        source = None

    # Subject filter applies ON TOP of whatever source was selected above (combinable, not exclusive)
    if source is not None and selected_subject:
        source = {k: v for k, v in source.items() if v.get("subject") == selected_subject}

    return source


def _build_aggregate_dashboard_data(source, classes_store, selected_class):
    """Builds all headline numbers, charts and summaries for the aggregate views
    (Overall / Year / Semester / Subject — any view spanning multiple classes)."""
    # Keep only each class's most recent semester, so headline numbers
    # reflect "where things stand now" rather than summing every semester ever uploaded
    latest_by_class = {}
    for info in source.values():
        cname = info["class_name"]
        if cname not in latest_by_class or semester_sort_key(info["semester"]) > semester_sort_key(latest_by_class[cname]["semester"]):
            latest_by_class[cname] = info
    latest_rows = list(latest_by_class.values())

    total_students = sum(c["total_students"] for c in latest_rows)
    at_risk_count = sum(c["at_risk_count"] for c in latest_rows)
    not_at_risk_count = sum(c["not_at_risk_count"] for c in latest_rows)
    low_count = sum(c["low_count"] for c in latest_rows)
    medium_count = sum(c["medium_count"] for c in latest_rows)
    high_count = sum(c["high_count"] for c in latest_rows)
    total_rows = total_students
    at_risk_percentage = round((at_risk_count / total_rows) * 100, 1) if total_rows > 0 else 0

    grouped = {}
    for key, info in source.items():
        cname = info["class_name"]
        grouped.setdefault(cname, {"semesters": []})
        grouped[cname]["semesters"].append({
            "semester": info["semester"],
            "total_students": info["total_students"],
            "at_risk_count": info["at_risk_count"],
            "at_risk_percentage": info["at_risk_percentage"],
            "class_key": key,
        })

    class_comparison = []
    for cname, data in grouped.items():
        sems = sorted(data["semesters"], key=lambda s: semester_sort_key(s["semester"]))
        latest = sems[-1]
        class_comparison.append({
            "class_name": cname,
            "total_students": latest["total_students"],
            "at_risk_percentage": latest["at_risk_percentage"],
            "semesters": sems,
        })

    classes_by_semester = get_classes_by_semester(classes_store)
    latest_dfs_with_names = [(c["class_name"], get_class_risk_probabilities(c["id"])) for c in latest_rows]
    latest_dfs_with_names = [(n, d) for n, d in latest_dfs_with_names if len(d)]
    probability_distribution = get_probability_distribution(latest_dfs_with_names)

    all_classes_latest = []
    seen_names = set()
    for info in sorted(source.values(), key=lambda i: semester_sort_key(i["semester"]), reverse=True):
        if info["class_name"] not in seen_names:
            seen_names.add(info["class_name"])
            key = f"{info['class_name']} ({info['semester']})"
            all_classes_latest.append({"class_name": info["class_name"], "class_key": key, "subject": info.get("subject")})
    all_classes_latest.sort(key=lambda c: c["class_name"])

    if is_admin():
        master_total, master_class_count = get_master_total_and_classes()
        demographic_breakdown = get_master_demographics()
        gender_tier_breakdown = None
        age_breakdown = get_master_age_breakdown()
        address_breakdown = get_master_address_breakdown()
        class_size_comparison = get_master_class_size_comparison()
    else:
        master_total, master_class_count = None, None
        demographic_breakdown = get_aggregate_demographics(source)
        gender_tier_breakdown = get_gender_tier_breakdown_per_class(source)
        age_breakdown = None
        address_breakdown = None
        class_size_comparison = None

    return {
        "stacked_distribution": None,
        "tier_breakdown": get_tier_breakdown_per_class(source),
        "selected_class": selected_class,
        "total_students": master_total if is_admin() else total_students,
        "at_risk_count": at_risk_count,
        "not_at_risk_count": not_at_risk_count,
        "at_risk_percentage": at_risk_percentage,
        "low_count": low_count,
        "medium_count": medium_count,
        "high_count": high_count,
        "class_comparison": class_comparison,
        "sibling_classes": [],
        "all_classes_latest": all_classes_latest,
        "student_scatter_data": [],
        "classes_by_semester": classes_by_semester,
        "alerts": generate_rich_alerts(source, classes_store),
        "demographic_breakdown": demographic_breakdown,
        "gender_tier_breakdown": gender_tier_breakdown if not is_admin() else None,
        "risk_trend": get_risk_trend(selected_class, source, classes_store),
        "risk_comparison": get_risk_comparison_per_class(source),
        "grade_trend": None,
        "current_class_name": None,
        "current_class_id": None,
        "probability_distribution": probability_distribution,
        "semester_tabs": [],
        "age_breakdown": age_breakdown,
        "address_breakdown": address_breakdown,
        "class_size_comparison": class_size_comparison,
        **({"unique_class_names": master_class_count} if is_admin() else {}),
    }

ADMIN_EDITABLE_FIELDS = {
    "sex": {"type": "choice", "options": ["F", "M"]},
    "age": {"type": "int", "min": 10, "max": 25},
    "address": {"type": "choice", "options": ["U", "R"]},
    "Pstatus": {"type": "choice", "options": ["T", "A"]},
    "Mjob": {"type": "text"},
    "Fjob": {"type": "text"},
    "guardian": {"type": "text"},
    "failures": {"type": "int", "min": 0, "max": 10},
    "activities": {"type": "yesno"},
    "health": {"type": "int", "min": 1, "max": 5},
}

def get_absence_risk_breakdown(source):
    """High-risk percentage by absence range, using each physical student's
    most recent semester. Used for the 'Risk by Absence Range' chart."""
    latest = {}
    for info in sorted(source.values(), key=lambda i: semester_sort_key(i["semester"])):
        for row in get_class_students_summary(info["id"]):
            latest[row["student_id"]] = row

    buckets = [("0-5", 0, 5), ("6-10", 6, 10), ("11-15", 11, 15), ("16+", 16, None)]

    labels, high_pct, counts = [], [], []
    for label, lo, hi in buckets:
        rows = [
            r for r in latest.values()
            if r.get("absences") is not None and r["absences"] >= lo
            and (hi is None or r["absences"] <= hi)
        ]
        total = len(rows)
        high = sum(1 for r in rows if r["risk_tier"] == "High")
        labels.append(label)
        high_pct.append(round((high / total * 100), 1) if total else 0)
        counts.append({"total": total, "high": high})

    return {"labels": labels, "high_pct": high_pct, "counts": counts}

@app.route("/admin/student/<class_name>/<int:student_id>/edit", methods=["POST"])
def admin_edit_student(class_name, student_id):
    if not is_admin():
        abort(404)

    new_values = {}
    for field, rules in ADMIN_EDITABLE_FIELDS.items():
        raw = request.form.get(field)
        if raw is None:
            continue
        if rules["type"] == "int":
            try:
                value = int(raw)
            except ValueError:
                flash(f"'{field}' must be a whole number.")
                return redirect(url_for("student_detail", class_name=class_name, student_id=student_id))
            if not (rules["min"] <= value <= rules["max"]):
                flash(f"'{field}' must be between {rules['min']} and {rules['max']}.")
                return redirect(url_for("student_detail", class_name=class_name, student_id=student_id))
            new_values[field] = value
        elif rules["type"] == "yesno":
            new_values[field] = "yes" if raw == "yes" else "no"
        elif rules["type"] == "choice":
            if raw not in rules["options"]:
                flash(f"'{field}' has an invalid value.")
                return redirect(url_for("student_detail", class_name=class_name, student_id=student_id))
            new_values[field] = raw
        else:
            # Text fields (Mjob/Fjob/guardian) are compared case- and whitespace-sensitively
            # against the stored value below — this is intentional, not an oversight, so a
            # cosmetic-only correction (e.g. capitalization) is still logged as a real change.
            # Empty values are rejected outright: these fields describe known demographic
            # facts, and a blank value would be ambiguous between "not yet known" and
            # "accidentally cleared" with no way to distinguish the two later.
            cleaned = raw.strip()
            if not cleaned:
                flash(f"'{field}' cannot be left blank.")
                return redirect(url_for("student_detail", class_name=class_name, student_id=student_id))
            new_values[field] = cleaned
    if not new_values:
        flash("No changes were submitted.")
        return redirect(url_for("student_detail", class_name=class_name, student_id=student_id))

    actual_class_name = class_name.split("(")[0].strip()

    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)

        # Fetch current values first, so we can log exactly what changed
        field_list = ", ".join(new_values.keys())
        cursor.execute(
            f"SELECT {field_list} FROM students_master WHERE student_id = %s AND class_name = %s",
            (student_id, actual_class_name),
        )
        old_row = cursor.fetchone()

        if old_row is None:
            cursor.close()
            conn.close()
            flash("Student not found in the master database for this class.")
            return redirect(url_for("student_detail", class_name=class_name, student_id=student_id))

        changes = []
        for field, new_val in new_values.items():
            old_val = old_row[field]
            if str(old_val) != str(new_val):
                changes.append(f"{field}: {old_val} → {new_val}")

        if not changes:
            cursor.close()
            conn.close()
            flash("No changes were submitted (values are the same as before).")
            return redirect(url_for("student_detail", class_name=class_name, student_id=student_id))

        set_clause = ", ".join(f"{k} = %s" for k in new_values)
        cursor.execute(
            f"UPDATE students_master SET {set_clause} WHERE student_id = %s AND class_name = %s",
            (*new_values.values(), student_id, actual_class_name),
        )
        conn.commit()
        cursor.close()
        conn.close()
    except Exception as e:
        print(f"Admin edit student error: {e}")
        flash("There was a problem saving the changes. Please try again.")
        return redirect(url_for("student_detail", class_name=class_name, student_id=student_id))

    log_event("master_student_edited", detail=f"Student {student_id} in {actual_class_name}: {'; '.join(changes)}")
    flash("Master record updated. Note: this student's risk prediction will reflect the change next time the lecturer re-uploads marks for this class.", "success")
    return redirect(url_for("student_detail", class_name=class_name, student_id=student_id))

def _build_single_class_dashboard_data(class_info, classes_store, selected_class):
    """Builds all headline numbers, charts and summaries for one specific
    class+semester drill-down view."""
    semester_tabs = get_semester_tabs(class_info["class_name"], classes_store)
    class_info["data"] = get_class_dataframe(class_info["id"])
    has_data = len(class_info["data"]) > 0

    if is_admin():
        demographic_breakdown = get_master_demographics(class_info["class_name"])
        master_total_students, _ = get_master_total_and_classes(class_info["class_name"])
        address_breakdown = get_master_address_breakdown(class_info["class_name"])
        gender_tier_breakdown = None
        absence_risk_breakdown = None
    else:
        demographic_breakdown = get_demographic_breakdown(class_info["data"]) if has_data else None
        master_total_students = None
        address_breakdown = None
        gender_tier_breakdown = get_gender_tier_breakdown_single(class_info["data"], class_info["class_name"]) if has_data else None
        absence_risk_breakdown = get_absence_risk_breakdown(class_info["data"]) if has_data else None
        
    probability_distribution = get_probability_distribution(
        [(class_info["class_name"], class_info["data"])]
    ) if has_data else None
    stacked_distribution = get_stacked_distribution(class_info["data"], "absences") if has_data else None
    grade_distribution = get_stacked_distribution(class_info["data"], "quiz") if has_data else None

    student_scatter_data = []
    if has_data:
        for _, s in class_info["data"].iterrows():
            student_scatter_data.append({
                "student_id": int(s["student_id"]),
                "absences": int(s["absences"]),
                "failures": int(s["failures"]),
                "quiz": int(s["quiz"]),
                "activities": int(s["activities"]),
                "risk_probability": round(float(s["risk_probability"]) * 100, 1),
                "risk_tier": s["risk_tier"],
            })

    sibling_classes = [
        {"class_name": info["class_name"], "class_key": key, "subject": info.get("subject")}
        for key, info in classes_store.items()
        if info["semester"] == class_info["semester"]
    ]
    sibling_classes.sort(key=lambda c: c["class_name"])

    return {
        "stacked_distribution": stacked_distribution,
        "tier_breakdown": get_tier_breakdown_per_class(classes_store),
        "selected_class": selected_class,
        "total_students": class_info["total_students"],
        "at_risk_count": class_info["at_risk_count"],
        "not_at_risk_count": class_info["not_at_risk_count"],
        "at_risk_percentage": class_info["at_risk_percentage"],
        "low_count": class_info["low_count"],
        "medium_count": class_info["medium_count"],
        "high_count": class_info["high_count"],
        "class_comparison": [],
        "sibling_classes": sibling_classes,
        "all_classes_latest": [],
        "student_scatter_data": student_scatter_data,
        "classes_by_semester": None,
        "alerts": generate_rich_alerts({selected_class: class_info}, classes_store),
        "demographic_breakdown": demographic_breakdown,
        "gender_tier_breakdown": gender_tier_breakdown,
        "absence_risk_breakdown": absence_risk_breakdown,
        "grade_distribution": get_stacked_distribution(class_info["data"], "quiz") if has_data else None,
        "risk_trend": get_risk_trend(selected_class, None, classes_store),
        "risk_comparison": None,
        "grade_trend": None,
        "current_class_name": class_info["class_name"],
        "current_class_id": class_info["id"],
        "current_class_semester": class_info["semester"],
        "current_class_subject": class_info.get("subject"),
        "probability_distribution": probability_distribution,
        "semester_tabs": semester_tabs,
        "intervention_outcomes": get_intervention_outcomes(class_info["id"]),
        "age_breakdown": get_master_age_breakdown(class_info["class_name"]) if is_admin() else None,
        "address_breakdown": address_breakdown,
        "class_size_comparison": None,
        **({"total_students": master_total_students} if is_admin() else {}),
    }

def build_dashboard_context():
    """Assembles every value the Dashboard/Overview templates need, for whichever
    filter view the teacher currently has selected (Overall/Year/Semester/Subject,
    or a specific class+semester drill-down)."""
    # Admins can view any lecturer's dashboard by passing ?teacher_id=X in the URL
    # (used from the Admin Overview page). Regular lecturers always see their own data.

    teacher_id_param = request.args.get("teacher_id")
    if is_admin() and teacher_id_param and teacher_id_param.isdigit():
        teacher_id = int(teacher_id_param)
        classes_store = get_teacher_classes(teacher_id)
    elif is_admin():
        teacher_id = None
        classes_store = get_all_classes_admin()
    else:
        teacher_id = session["user_id"]
        classes_store = get_teacher_classes(teacher_id)


    selected_class = request.args.get("class", "overall")
    selected_subject = request.args.get("subject", "")

    # The Subject dropdown narrows to match whichever Year/Semester is currently
    # selected — but NOT by subject itself, so picking a subject never hides it.
    if selected_class.startswith("year:"):
        _year_val = selected_class.split(":", 1)[1]
        _year_semester_scope = {k: v for k, v in classes_store.items() if v["semester"].split()[-1] == _year_val}
    elif selected_class.startswith("semester:"):
        _sem_val = selected_class.split(":", 1)[1]
        _year_semester_scope = {k: v for k, v in classes_store.items() if v["semester"] == _sem_val}
    elif selected_class in classes_store:
        _year_semester_scope = {selected_class: classes_store[selected_class]}
    else:
        _year_semester_scope = classes_store

    available_subjects = get_available_subjects(_year_semester_scope)

    subject_filtered_classes = (
        {k: v for k, v in classes_store.items() if v.get("subject") == selected_subject}
        if selected_subject else classes_store
    )

    class_names = list(subject_filtered_classes.keys())

    available_years = sorted(set(
        info["semester"].split()[-1] for info in subject_filtered_classes.values()
    ), reverse=True)

    # Once a Year is picked, the Semester dropdown should only offer semesters
    # within that year — otherwise another year's semester leaks into the list
    # even though the underlying data is already correctly filtered.
    selected_year_filter = selected_class.split(":", 1)[1] if selected_class.startswith("year:") else None
    semester_source_classes = (
        {k: v for k, v in subject_filtered_classes.items() if v["semester"].split()[-1] == selected_year_filter}
        if selected_year_filter else subject_filtered_classes
    )

    unique_class_names = get_unique_class_names(subject_filtered_classes)

    master_class_names = get_master_class_names() if is_admin() else []

    if is_admin() and selected_class not in ("overall",) and not selected_class.startswith(("year:", "semester:")) and selected_class not in classes_store:
        # Admin selected a class that's only registered in students_master —
        # no lecturer has uploaded marks for it yet, so build a lightweight
        # master-only view instead of going through the classes_store lookup.
        master_total, _ = get_master_total_and_classes(selected_class)
        view_data = {
            "stacked_distribution": None,
            "tier_breakdown": {},
            "selected_class": selected_class,
            "total_students": master_total,
            "at_risk_count": 0,
            "not_at_risk_count": 0,
            "at_risk_percentage": 0,
            "low_count": 0,
            "medium_count": 0,
            "high_count": 0,
            "class_comparison": [],
            "sibling_classes": [],
            "all_classes_latest": [],
            "student_scatter_data": [],
            "classes_by_semester": None,
            "alerts": [],
            "demographic_breakdown": get_master_demographics(selected_class),
            "risk_trend": None,
            "risk_comparison": None,
            "grade_trend": None,
            "current_class_name": selected_class,
            "current_class_id": None,
            "probability_distribution": None,
            "semester_tabs": [],
            "intervention_outcomes": None,
            "age_breakdown": get_master_age_breakdown(selected_class),
            "address_breakdown": get_master_address_breakdown(selected_class),
            "class_size_comparison": None,
            "unique_class_names": 1,
        }
    else:
        source = _resolve_filter_source(classes_store, selected_class, selected_subject, class_names)

        if source is not None:
            view_data = _build_aggregate_dashboard_data(source, classes_store, selected_class)
        else:
            if selected_class not in classes_store:
                return None  # signals caller to redirect
            class_info = classes_store[selected_class]
            view_data = _build_single_class_dashboard_data(class_info, classes_store, selected_class)

    return {
        "current_month_year": datetime.now().strftime("%B %Y"),
        "class_names": class_names,
        "available_years": available_years,
        "all_semesters": get_all_semesters(semester_source_classes),
        "unique_class_names": unique_class_names,
        "top_risk_factors": TOP_RISK_FACTORS,
        "final_top_risk_factors": FINAL_TOP_RISK_FACTORS,
        "low_cutoff_display": round(LOW_CUTOFF * 100),
        "high_cutoff_display": round(RISK_THRESHOLD * 100),
        "available_subjects": available_subjects,
        "has_active_filter": bool(selected_subject) or selected_class not in ("overall",),
        "viewing_teacher_id": teacher_id if is_admin() else None,
        "master_class_names": master_class_names,
        **view_data,
    }

@app.route("/")
def home():
    if is_admin():
        ctx = build_dashboard_context()
        if ctx is None:
            ctx = build_dashboard_context()

        all_classes = get_all_classes_admin()
        submitted_class_names = set(info["class_name"] for info in all_classes.values())

        master_classes = get_all_master_classes()
        pending_classes = [mc for mc in master_classes if mc["class_name"] not in submitted_class_names]

        recent_activity = get_recent_admin_activity()

        return render_template("admin_overview.html", pending_classes=pending_classes, recent_activity=recent_activity, **ctx)

    ctx = build_dashboard_context()
    if ctx is None:
        return redirect(url_for("home"))
    return render_template("index.html", **ctx)

def get_master_address_breakdown(class_name=None):
    """Urban/Rural breakdown straight from students_master."""
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    if class_name:
        cursor.execute("SELECT address FROM students_master WHERE class_name = %s", (class_name,))
    else:
        cursor.execute("SELECT address FROM students_master")
    rows = cursor.fetchall()
    cursor.close()
    conn.close()

    total = len(rows)
    if total == 0:
        return None

    urban_count = sum(1 for r in rows if r["address"] == "U")
    rural_count = total - urban_count

    return {
        "urban_count": urban_count,
        "urban_pct": round(urban_count / total * 100, 1),
        "rural_count": rural_count,
        "rural_pct": round(rural_count / total * 100, 1),
    }


def get_master_class_size_comparison():
    """Registered student count per class, from students_master — for the
    admin's Overall view only."""
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute(
        "SELECT class_name, COUNT(*) AS count FROM students_master GROUP BY class_name ORDER BY count DESC"
    )
    rows = cursor.fetchall()
    cursor.close()
    conn.close()
    return rows

@app.route("/dashboard")
def dashboard_page():
    ctx = build_dashboard_context()
    if ctx is None:
        flash("That class could not be found.")
        return redirect(url_for("dashboard_page"))
    return render_template("dashboard.html", **ctx)

@app.route("/admin/delete-master-class", methods=["POST"])
def delete_master_class():
    if not is_admin():
        abort(404)

    class_name = request.form.get("class_name", "").strip()
    if not class_name:
        flash("No class specified.")
        return redirect(url_for("students_page"))

    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)

        # Deleting students_master here does NOT touch the students/classes tables —
        # any already-submitted lecturer marks/predictions for this class_name would
        # silently keep referencing demographic data that no longer exists. Check for
        # that BEFORE deleting, and require explicit confirmation if it's non-empty.
        cursor.execute(
            """SELECT COUNT(*) AS cnt FROM students s
               JOIN classes c ON s.class_id = c.id
               WHERE c.class_name = %s""",
            (class_name,),
        )
        affected_count = cursor.fetchone()["cnt"]

        if affected_count > 0 and request.form.get("confirm") != "1":
            cursor.close()
            conn.close()
            flash(
                f"'{class_name}' has {affected_count} student record(s) with already-submitted "
                f"marks and predictions. Deleting the master data will NOT remove those records, "
                f"but their demographic data will no longer exist for them. Submit again with "
                f"confirmation to proceed anyway.",
                "warning",
            )
            return redirect(url_for("students_page"))

        cursor.execute("DELETE FROM students_master WHERE class_name = %s", (class_name,))
        deleted_count = cursor.rowcount
        conn.commit()
        cursor.close()
        conn.close()
    except Exception as e:
        print(f"Delete master class error: {e}")
        flash("There was a problem deleting this class data. Please try again.")
        return redirect(url_for("students_page"))

    log_event(
        "master_class_deleted",
        detail=f"{class_name}: {deleted_count} student(s) removed"
        + (f" ({affected_count} had already-submitted marks, now orphaned)" if affected_count else ""),
    )
    flash(f"'{class_name}' removed from the master database ({deleted_count} student record(s) deleted).", "success")
    return redirect(url_for("students_page"))

@app.route("/dashboard/scatter-data")
def dashboard_scatter_data():
    class_key = request.args.get("class")
    field = request.args.get("field", "absences")
    if field not in ("absences", "failures", "quiz", "health", "age", "labtuto", "assignment", "test1", "test2"):
        field = "absences"

    classes_store = get_teacher_classes(session["user_id"])
    if class_key not in classes_store:
        return jsonify({"error": "not found"}), 404

    df = get_class_dataframe(classes_store[class_key]["id"])

    if field == "test2" and (df is None or "test2" not in df.columns or df["test2"].dropna().empty):
        return jsonify({"labels": [], "low": [], "medium": [], "high": [], "unavailable": True})

    result = get_stacked_distribution(df, field)
    return jsonify(result or {"labels": [], "low": [], "medium": [], "high": []})

@app.route("/notifications/mark-read", methods=["POST"])
@csrf.exempt
def mark_notifications_read():
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            "UPDATE notifications SET is_read = 1 WHERE user_id = %s AND is_read = 0",
            (session["user_id"],),
        )
        conn.commit()
        cursor.close()
        conn.close()
        return jsonify({"success": True})
    except Exception as e:
        print(f"Mark read error: {e}")
        return jsonify({"success": False}), 500

REQUIRED_COLUMNS = [
    "student id", "sex", "age", "address", "Pstatus",
    "Mjob", "Fjob", "guardian",
    "failures", "activities", "health", "absences",
    "quiz", "test1", "test2", "student_email", "advisor_email",
]

# What a LECTURER actually submits per upload — just the ID and the two
# assessments they own (absences, quiz, test1, test2). Everything else
# (sex, age, address, Pstatus, Mjob, Fjob, guardian, failures, activities,
# health, student_email, advisor_email) comes from students_master, maintained by Admin.

LECTURER_REQUIRED_COLUMNS = ["student id", "absences", "quiz", "assignment", "labtuto", "test1"]
# test2 is intentionally NOT required here: lecturers upload BEFORE test2 exists, so they
# can intervene early. If a "test2" column is present in the file, it's used later to
# compare the model's prediction against the actual outcome (see update-test2 flow).

MASTER_FIELDS = ["sex", "age", "address", "Pstatus", "Mjob", "Fjob", "guardian",
                  "failures", "activities", "health", "student_email", "advisor_email"]

def preprocess_dataframe(df):
    # Remove exact duplicate rows
    
    before = len(df)
    df = df.drop_duplicates().reset_index(drop=True)
    duplicates_removed = before - len(df)

    # Check missing values
    missing_total = df.isnull().sum().sum()

    # Binary encoding
    # famsize excluded: not realistically collectible by school admin without a dedicated survey
    binary_map_cols = {
        "sex": {"F": 0, "M": 1},
        "address": {"U": 0, "R": 1},
        "Pstatus": {"T": 0, "A": 1},  # hostel students are treated as "A" (living apart from parents)
    }
    for col, mapping in binary_map_cols.items():
        df[col] = df[col].map(mapping)

    # Yes/no encoding
    # only 'activities' kept here; schoolsup/famsup/paid/nursery/higher/internet/romantic
    # are not realistically collectible by school admin without a dedicated survey
    yesno_cols = ["activities"]
    for col in yesno_cols:
        df[col] = df[col].map({"yes": 1, "no": 0})

    # One-hot encoding
    # reason excluded: not realistically collectible by school admin without a dedicated survey
    df = pd.get_dummies(df, columns=["Mjob", "Fjob", "guardian"], drop_first=True)

    # Create the at_risk label (for reference/reporting, not used as a feature)
    # test2 is the near-final assessment, not the actual final exam — may be missing
    # if the lecturer uploaded before test2 was given (pending the actual outcome)
    df["at_risk"] = df["test2"].apply(lambda v: int(v < 10) if pd.notna(v) else None)

    summary = {
        "original_records": before,
        "duplicates_removed": duplicates_removed,
        "final_records": len(df),
        "missing_values": int(missing_total),
    }

    return df, summary

DISPLAY_LABELS = {
    "sex": {0: "F", 1: "M"},
    "address": {0: "U", 1: "R"},
    "Pstatus": {0: "T", 1: "A"},
}
def add_display_columns(df):
    df = df.copy()
    for col, mapping in DISPLAY_LABELS.items():
        df[col] = df[col].map(mapping)
    return df

def get_at_risk_reasons(row):
    """Check specific risk factors for a student and return which alerts apply."""
    reasons = []

    # High absences — a reasonable threshold based on this dataset's typical range
    if row["absences"] > 10:
        reasons.append("absences")

    # Not involved in extracurricular activities
    if row["activities"] == 0:
        reasons.append("no_activities")

    return reasons

def get_available_subjects(classes_store):
    """Distinct subjects actually uploaded by this teacher, for the Dashboard filter."""
    return sorted({info["subject"] for info in classes_store.values() if info.get("subject")})

# Demographic attributes are excluded from actionable risk factors — a teacher cannot
# act on a student's gender, age, or family background, and highlighting these risks
# reinforcing bias rather than guiding genuine intervention.
DEMOGRAPHIC_COLUMNS = ["sex", "age", "address", "Pstatus"]

DEFAULT_SUBJECTS = ["English", "Bahasa Malaysia", "Mathematics", "Science", "History", "Geography"]


def seed_default_subjects(teacher_id):
    """Give a newly-registered teacher the standard starting subject list."""
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        for subj in DEFAULT_SUBJECTS:
            cursor.execute(
                "INSERT IGNORE INTO subjects (teacher_id, name) VALUES (%s, %s)",
                (teacher_id, subj),
            )
        conn.commit()
        cursor.close()
        conn.close()
    except Exception as e:
        print(f"Subject seeding error: {e}")


def get_teacher_subjects(teacher_id):
    """This teacher's full subject list (defaults + any they've added), alphabetical."""
    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        cursor.execute(
            "SELECT name FROM subjects WHERE teacher_id = %s ORDER BY name",
            (teacher_id,),
        )
        rows = cursor.fetchall()
        cursor.close()
        conn.close()
        return [r["name"] for r in rows]
    except Exception as e:
        print(f"Subject list error: {e}")
        return list(DEFAULT_SUBJECTS)


def normalize_subject_name(raw_name):
    """'bahasa malaysia' -> 'Bahasa Malaysia'. Title-cases every word."""
    cleaned = " ".join(raw_name.strip().split())
    return cleaned.title() if cleaned else ""

def get_class_risk_correlations(df, top_n=5):
    """Calculate which ACTIONABLE features correlate most strongly with at_risk within this specific class's data."""
    if "at_risk" not in df.columns:
        return []

    numeric_df = df.select_dtypes(include="number")
    corr = numeric_df.corr()["at_risk"].drop("at_risk", errors="ignore")
    corr = corr.drop(
        ["test1", "test2", "risk_probability", "student_id"] + DEMOGRAPHIC_COLUMNS,
        errors="ignore"
    )
    corr = corr.dropna().sort_values(key=abs, ascending=False)

    top_features = corr.head(top_n)
    if top_features.empty:
        return []

    max_abs = abs(top_features.iloc[0])

    return [
        {
            "name": get_friendly_name(feat),
            "correlation": round(score, 3),
            "bar_width": round((abs(score) / max_abs) * 100) if max_abs > 0 else 0,
            "direction": "increases" if score > 0 else "decreases",
        }
        for feat, score in top_features.items()
    ]

def generate_rich_alerts(source, classes_store):
    """Narrative alerts built from real semester-over-semester comparisons."""
    alerts = []

    def previous_semester(class_name, current_semester):
        candidates = [
            i for i in classes_store.values()
            if i["class_name"] == class_name
            and semester_sort_key(i["semester"]) < semester_sort_key(current_semester)
        ]
        if not candidates:
            return None
        candidates.sort(key=lambda i: semester_sort_key(i["semester"]))
        return candidates[-1]

    for info in source.values():
        prev = previous_semester(info["class_name"], info["semester"])
        when = relative_time(info.get("created_at"))
        df = get_class_dataframe(info["id"])
        prev_df = get_class_dataframe(prev["id"]) if prev else None

        if prev and info["high_count"] > prev["high_count"]:
            alerts.append({
                "level": "high", "when": when,
                "message": f"{info['high_count']} students in {info['class_name']} are now High risk",
                "detail": f"Up from {prev['high_count']} last semester. Absences are the main driver.",
                "action": "Notify the student's academic advisor",
                "class_id": info["id"],
                "class_name": info["class_name"],
            })

        if prev and 0 < info["high_count"] < prev["high_count"]:
            moved = prev["high_count"] - info["high_count"]
            add_notification(f"{info['class_name']} average risk dropped", category="improvement", link_url=url_for("dashboard_page", **{"class": f"{info['class_name']} ({info['semester']})"}))
            alerts.append({
                "level": "low", "when": when,
                "message": f"{info['class_name']} is improving",
                "detail": f"{moved} student{'s' if moved != 1 else ''} moved from Medium to Low risk.",
                "action": "Share the good news with the class.",
            })

        if prev_df is not None and len(df) and len(prev_df) and prev_df["absences"].mean() > 0:
            cur_avg, prev_avg = df["absences"].mean(), prev_df["absences"].mean()
            change = (cur_avg - prev_avg) / prev_avg
            if change > 0.15:
                flagged = int((df["absences"] > 6).sum())
                alerts.append({
                    "level": "medium", "when": when,
                    "message": f"Absences up {round(change * 100)}% in {info['class_name']}",
                    "detail": f"{flagged} student{'s' if flagged != 1 else ''} missed more than 6 days this semester.",
                    "action": "Send an attendance note to guardians, and a warm check-in first.",
                })

        watch_range = int(((df["absences"] >= 8) & (df["absences"] <= 10)).sum()) if len(df) else 0
        if watch_range > 0:
            alerts.append({
                "level": "medium", "when": when,
                "message": f"{watch_range} student{'s' if watch_range != 1 else ''} in {info['class_name']} nearing the attendance threshold",
                "detail": f"{watch_range} student{'s' if watch_range != 1 else ''} at 8-10 absences this semester.",
                "action": "See the students",
                "class_id": info["id"],
                "class_name": info["class_name"],
                "link_class_key": f"{info['class_name']} ({info['semester']})",
                "link_query": "absence_min=8&absence_max=10",
            })

        if prev_df is not None and len(df) and len(prev_df):
            merged = df.merge(
                prev_df[["student_id", "risk_probability"]],
                on="student_id", suffixes=("", "_prev")
            )
            if len(merged):
                merged["failed_subjects"] = (merged[["quiz", "test1", "test2"]] < 10).sum(axis=1)
                jumped = merged[
                    (merged["risk_probability"] - merged["risk_probability_prev"] > 0.15)
                    & (merged["failed_subjects"] >= 2)
                ]
                if len(jumped):
                    worst = jumped.sort_values("risk_probability", ascending=False).iloc[0]
                    alerts.append({
                        "level": "high", "when": when,
                        "message": f"Student S-{int(worst['student_id']):04d} has failed {int(worst['failed_subjects'])} assessments",
                        "detail": f"Risk rose from {round(worst['risk_probability_prev'] * 100)}% to {round(worst['risk_probability'] * 100)}% since the last import.",
                        "action": "Refer to the school counsellor.",
                    })

    if not alerts:
        alerts.append({
            "level": "low", "when": "",
            "message": "No significant risk changes detected",
            "detail": "Everything looks steady compared to last semester.",
            "action": "Continue regular monitoring.",
        })

    order = {"high": 0, "medium": 1, "low": 2}
    alerts.sort(key=lambda a: order.get(a["level"], 3))
    return alerts[:4]

def get_demographic_breakdown(df):
    """Simple gender split and risk comparison for the current view."""
    if "sex" not in df.columns or len(df) == 0:
        return None

    total = len(df)
    male_count = (df["sex"] == 1).sum()
    female_count = (df["sex"] == 0).sum()

    male_pct = round((male_count / total) * 100, 1) if total > 0 else 0
    female_pct = round((female_count / total) * 100, 1) if total > 0 else 0

    male_df = df[df["sex"] == 1]
    female_df = df[df["sex"] == 0]

    def tier_count(group_df, tier):
        return int((group_df["risk_tier"] == tier).sum())

    male_high_count = tier_count(male_df, "High")
    female_high_count = tier_count(female_df, "High")
    male_medium_count = tier_count(male_df, "Medium")
    female_medium_count = tier_count(female_df, "Medium")
    male_low_count = tier_count(male_df, "Low")
    female_low_count = tier_count(female_df, "Low")

    male_at_risk_pct = round(male_high_count / len(male_df) * 100, 1) if len(male_df) > 0 else 0
    female_at_risk_pct = round(female_high_count / len(female_df) * 100, 1) if len(female_df) > 0 else 0

    return {
        "male_count": int(male_count),
        "female_count": int(female_count),
        "male_pct": male_pct,
        "female_pct": female_pct,
        "male_at_risk_pct": male_at_risk_pct,
        "female_at_risk_pct": female_at_risk_pct,
        "male_high_count": male_high_count,
        "female_high_count": female_high_count,
        "male_medium_count": male_medium_count,
        "female_medium_count": female_medium_count,
        "male_low_count": male_low_count,
        "female_low_count": female_low_count,
    }

def get_gender_tier_breakdown_single(df, class_name):
    """Low/Medium/High counts for one class, split by gender and overall.
    Shaped to match get_gender_tier_breakdown_per_class's output, so the same
    tooltip JS works for the gender donut chart in the single-class dashboard."""
    result = {
        "overall": {"low": [], "medium": [], "high": []},
        "female": {"low": [], "medium": [], "high": []},
        "male": {"low": [], "medium": [], "high": []},
    }
    if df is None or len(df) == 0 or "sex" not in df.columns:
        return result

    for tier_key, tier_label in (("low", "Low"), ("medium", "Medium"), ("high", "High")):
        subset = df[df["risk_tier"] == tier_label]
        count = len(subset)
        if count:
            result["overall"][tier_key] = [{"class_name": class_name, "count": count}]
        female_count = int((subset["sex"] == 0).sum())
        male_count = count - female_count
        if female_count:
            result["female"][tier_key] = [{"class_name": class_name, "count": female_count}]
        if male_count:
            result["male"][tier_key] = [{"class_name": class_name, "count": male_count}]
    return result


def get_absence_risk_breakdown(df):
    """High-risk percentage by fixed absence range, for the current class.
    Used for the 'Risk by Absence Range' chart."""
    if df is None or len(df) == 0 or "absences" not in df.columns:
        return None

    buckets = [("0-5", 0, 5), ("6-10", 6, 10), ("11-15", 11, 15), ("16+", 16, None)]
    labels, high_pct, counts = [], [], []
    for label, lo, hi in buckets:
        subset = df[df["absences"] >= lo] if hi is None else df[(df["absences"] >= lo) & (df["absences"] <= hi)]
        total = len(subset)
        high = int((subset["risk_tier"] == "High").sum())
        labels.append(label)
        high_pct.append(round((high / total * 100), 1) if total else 0)
        counts.append({"total": total, "high": high})

    return {"labels": labels, "high_pct": high_pct, "counts": counts}

MONTH_ORDER = {
    "January": 1, "February": 2, "March": 3, "April": 4, "May": 5, "June": 6,
    "July": 7, "August": 8, "September": 9, "October": 10, "November": 11, "December": 12,
}

SUBJECT_OPTIONS = ["English", "Bahasa Malaysia", "Mathematics", "Science", "History", "Geography"]

def get_aggregate_demographics(source):
    """Gender split and high-risk rate across several classes/semesters.
    Each physical student is counted once, using their most recent semester."""
    latest = {}
    for info in sorted(source.values(), key=lambda i: semester_sort_key(i["semester"])):
        for row in get_class_students_summary(info["id"]):
            latest[(info["class_name"], row["student_id"])] = row  # later semesters overwrite earlier ones

    if not latest:
        return None

    males = [r for r in latest.values() if str(r["sex"]) == "1"]
    females = [r for r in latest.values() if str(r["sex"]) == "0"]
    total = len(latest)

    def high_count(group):
        return sum(1 for r in group if r["risk_tier"] == "High")

    def high_pct(group):
        if not group:
            return 0
        return round(high_count(group) / len(group) * 100, 1)

    def tier_count(group, tier):
        return sum(1 for r in group if r["risk_tier"] == tier)

    def tier_pct(group, tier):
        if not group:
            return 0
        return round(tier_count(group, tier) / len(group) * 100, 1)

    return {
        "male_count": len(males),
        "female_count": len(females),
        "male_pct": round(len(males) / total * 100, 1),
        "female_pct": round(len(females) / total * 100, 1),
        "male_at_risk_pct": high_pct(males),
        "female_at_risk_pct": high_pct(females),
        "male_high_count": high_count(males),
        "female_high_count": high_count(females),
        "male_low_count": tier_count(males, "Low"),
        "male_medium_count": tier_count(males, "Medium"),
        "female_low_count": tier_count(females, "Low"),
        "female_medium_count": tier_count(females, "Medium"),
        "male_low_pct": tier_pct(males, "Low"),
        "male_medium_pct": tier_pct(males, "Medium"),
        "male_high_pct": tier_pct(males, "High"),
        "female_low_pct": tier_pct(females, "Low"),
        "female_medium_pct": tier_pct(females, "Medium"),
        "female_high_pct": tier_pct(females, "High"),
    }

def _age_breakdown_from_rows(rows):
    """Shared helper: builds {labels, counts, average_age} from any iterable
    of rows/dicts that have an 'age' key — used for the admin's
    demographics-only dashboard (no risk data involved)."""
    ages = [int(r["age"]) for r in rows]
    if not ages:
        return None
    counts = {}
    for a in ages:
        counts[a] = counts.get(a, 0) + 1
    sorted_ages = sorted(counts.keys())
    return {
        "labels": [str(a) for a in sorted_ages],
        "counts": [counts[a] for a in sorted_ages],
        "average_age": round(sum(ages) / len(ages), 1),
    }


def get_aggregate_age_breakdown(source):
    """Age distribution across several classes/semesters, deduplicated so each
    physical student counts once (their most recent semester)."""
    latest = {}
    for info in sorted(source.values(), key=lambda i: semester_sort_key(i["semester"])):
        for row in get_class_students_summary(info["id"]):
            latest[(info["class_name"], row["student_id"])] = row
    return _age_breakdown_from_rows(latest.values())


def get_age_breakdown_from_df(df):
    """Age distribution for a single class's DataFrame."""
    if df is None or len(df) == 0:
        return None
    return _age_breakdown_from_rows(df.to_dict("records"))


def get_master_demographics(class_name=None):
    """Gender breakdown straight from students_master — reflects what Admin has
    registered, independent of whether any lecturer has uploaded marks yet."""
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    if class_name:
        cursor.execute("SELECT sex FROM students_master WHERE class_name = %s", (class_name,))
    else:
        cursor.execute("SELECT sex FROM students_master")
    rows = cursor.fetchall()
    cursor.close()
    conn.close()

    total = len(rows)
    if total == 0:
        return None

    female_count = sum(1 for r in rows if r["sex"] == "F")
    male_count = total - female_count

    return {
        "female_count": female_count,
        "female_pct": round(female_count / total * 100, 1),
        "male_count": male_count,
        "male_pct": round(male_count / total * 100, 1),
    }


def get_master_age_breakdown(class_name=None):
    """Age distribution straight from students_master."""
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    if class_name:
        cursor.execute("SELECT age FROM students_master WHERE class_name = %s", (class_name,))
    else:
        cursor.execute("SELECT age FROM students_master")
    rows = cursor.fetchall()
    cursor.close()
    conn.close()
    return _age_breakdown_from_rows(rows)


def get_master_total_and_classes(class_name=None):
    """Total registered students (and distinct class count) from students_master."""
    conn = get_db_connection()
    cursor = conn.cursor()
    if class_name:
        cursor.execute("SELECT COUNT(*) FROM students_master WHERE class_name = %s", (class_name,))
        total = cursor.fetchone()[0]
        class_count = 1 if total > 0 else 0
    else:
        cursor.execute("SELECT COUNT(*) FROM students_master")
        total = cursor.fetchone()[0]
        cursor.execute("SELECT COUNT(DISTINCT class_name) FROM students_master")
        class_count = cursor.fetchone()[0]
    cursor.close()
    conn.close()
    return total, class_count

def count_high_absence_students(source):
    """Deduplicated count of students with more than 10 absences, across the current view."""
    latest = {}
    for info in sorted(source.values(), key=lambda i: semester_sort_key(i["semester"])):
        for row in get_class_students_summary(info["id"]):
            latest[(info["class_name"], row["student_id"])] = row
    return sum(1 for r in latest.values() if int(r["absences"]) > 10)

def semester_sort_key(semester):
    """Turn 'May 2026' into (2026, 5) so semesters sort in real chronological order."""
    month, year = semester.split()
    return (int(year), MONTH_ORDER.get(month, 0))

def relative_time(dt):
    if dt is None:
        return ""
    delta = datetime.now() - dt
    if delta.total_seconds() < 3600:
        return f"{max(1, int(delta.total_seconds() // 60))}m ago"
    if delta.total_seconds() < 86400:
        return f"{int(delta.total_seconds() // 3600)}h ago"
    days = delta.days
    if days == 1:
        return "Yesterday"
    return f"{days} days ago"

def get_risk_trend(selected_class, source, classes_store):
    """Build chronological Medium/High risk trends, either across all classes (aggregate view)
    or across every semester the SAME class name has been uploaded under (specific class view)."""
    semester_totals = {}

    if source is not None:
        for info in source.values():
            sem = info["semester"]
            semester_totals.setdefault(sem, {"total": 0, "medium": 0, "high": 0})
            semester_totals[sem]["total"] += info["total_students"]
            semester_totals[sem]["medium"] += info["medium_count"]
            semester_totals[sem]["high"] += info["high_count"]
    else:
        target_name = classes_store[selected_class]["class_name"]
        for info in classes_store.values():
            if info["class_name"] != target_name:
                continue
            sem = info["semester"]
            semester_totals[sem] = {
                "total": info["total_students"],
                "medium": info["medium_count"],
                "high": info["high_count"],
            }

    if len(semester_totals) < 2:
        return None

    sorted_semesters = sorted(semester_totals.keys(), key=semester_sort_key)

    def pct(sem, key):
        t = semester_totals[sem]["total"]
        return round((semester_totals[sem][key] / t) * 100, 1) if t > 0 else 0

    high_pct = [pct(s, "high") for s in sorted_semesters]
    medium_pct = [pct(s, "medium") for s in sorted_semesters]
    combined_counts = [semester_totals[s]["medium"] + semester_totals[s]["high"] for s in sorted_semesters]

    return {
        "labels": sorted_semesters,
        "high_percentages": high_pct,
        "medium_percentages": medium_pct,
        "combined_counts": combined_counts,
    }

def get_risk_comparison_per_class(source):
    """Current High and Medium risk % for each class, using each class's latest uploaded semester.
    No semester history required — just a snapshot comparison across classes."""
    latest_by_class = {}
    for info in source.values():
        cname = info["class_name"]
        if cname not in latest_by_class or semester_sort_key(info["semester"]) > semester_sort_key(latest_by_class[cname]["semester"]):
            latest_by_class[cname] = info

    if not latest_by_class:
        return None

    rows = []
    for cname, info in sorted(latest_by_class.items()):
        total = info["total_students"]
        high_pct = round((info["high_count"] / total) * 100, 1) if total > 0 else 0
        medium_pct = round((info["medium_count"] / total) * 100, 1) if total > 0 else 0
        rows.append({"class_name": cname, "high_percentage": high_pct, "medium_percentage": medium_pct})

    return rows

def get_tier_breakdown_per_class(source):
    """Low/Medium/High student counts for each class, using its latest uploaded semester.
    Used for tooltip detail on the 'Where everyone stands' summary."""
    latest_by_class = {}
    for info in source.values():
        cname = info["class_name"]
        if cname not in latest_by_class or semester_sort_key(info["semester"]) > semester_sort_key(latest_by_class[cname]["semester"]):
            latest_by_class[cname] = info

    breakdown = {"low": [], "medium": [], "high": []}
    for cname, info in sorted(latest_by_class.items()):
        breakdown["low"].append({"class_name": cname, "count": info["low_count"]})
        breakdown["medium"].append({"class_name": cname, "count": info["medium_count"]})
        breakdown["high"].append({"class_name": cname, "count": info["high_count"]})
    return breakdown

def get_gender_tier_breakdown_per_class(source):
    """Low/Medium/High student counts for each class, split by gender and overall,
    using each physical student's most recent semester. Used for tooltip detail
    on the Risk Distribution by Gender chart."""
    latest = {}
    class_names_seen = set()
    for info in sorted(source.values(), key=lambda i: semester_sort_key(i["semester"])):
        cname = info["class_name"]
        class_names_seen.add(cname)
        for row in get_class_students_summary(info["id"]):
            latest[(cname, row["student_id"])] = (cname, row)

    counts = {
        "overall": {"low": {}, "medium": {}, "high": {}},
        "female": {"low": {}, "medium": {}, "high": {}},
        "male": {"low": {}, "medium": {}, "high": {}},
    }

    def bump(group, tier, cname):
        counts[group][tier][cname] = counts[group][tier].get(cname, 0) + 1

    for cname, row in latest.values():
        tier = row["risk_tier"]
        if tier not in ("Low", "Medium", "High"):
            continue
        tier_key = tier.lower()
        bump("overall", tier_key, cname)
        gender_group = "female" if str(row["sex"]) == "0" else "male"
        bump(gender_group, tier_key, cname)

    result = {}
    for group in ("overall", "female", "male"):
        result[group] = {}
        for tier_key in ("low", "medium", "high"):
            result[group][tier_key] = [
                {"class_name": cname, "count": counts[group][tier_key][cname]}
                for cname in sorted(class_names_seen)
                if counts[group][tier_key].get(cname)
            ]
    return result

def get_intervention_outcomes(class_id):
    """Tracks how the class's at-risk students are trending once Test 2 becomes
    available: how many have ever been notified (advisor alert or attendance
    reminder), how many improved vs stayed at risk vs worsened (per
    compute_student_status's probability-delta rule — the same rule used on the
    Students page Status column, so the two stay consistent), and how many are
    still awaiting Test 2."""
    df = get_class_dataframe(class_id)
    if "student_id" not in df.columns or "risk_tier" not in df.columns:
        return None

    has_outcome_col = "actual_at_risk" in df.columns
    has_final_col = "final_risk_probability" in df.columns

    improved = 0
    stayed_at_risk = 0
    worsened = 0
    pending = 0

    for _, s in df.iterrows():
        actual = s.get("actual_at_risk") if has_outcome_col else None
        final_prob = s.get("final_risk_probability") if has_final_col else None
        status = compute_student_status(
            s["risk_tier"],
            actual if pd.notna(actual) else None,
            s.get("risk_probability"),
            final_prob if pd.notna(final_prob) else None,
        )

        if status == "Improved":
            improved += 1
        elif status == "Stayed At Risk":
            stayed_at_risk += 1
        elif status == "Worsened":
            worsened += 1
        elif status == "Awaiting Test 2":
            pending += 1
        # "On Track" isn't counted here — this strip is specifically about
        # students who were ever flagged at risk or turned out at risk.

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute(
        "SELECT COUNT(DISTINCT student_id) AS cnt FROM interventions WHERE class_id = %s",
        (class_id,),
    )
    notified_count = cursor.fetchone()["cnt"]
    cursor.close()
    conn.close()

    if improved + stayed_at_risk + worsened + pending + notified_count == 0:
        return None

    return {
        "notified": notified_count,
        "improved": improved,
        "stayed_at_risk": stayed_at_risk,
        "worsened": worsened,
        "pending": pending,
    }

def get_probability_distribution(dfs_with_names):
    """Histogram of risk_probability across 10%-wide bins, combined and broken down per class."""
    import pandas as pd
    if not dfs_with_names:
        return None

    all_dfs = [d for _, d in dfs_with_names]
    combined = pd.concat(all_dfs, ignore_index=True) if len(all_dfs) > 1 else all_dfs[0]
    if len(combined) == 0:
        return None

    bins = [i / 10 for i in range(11)]  # 0.0, 0.1, ..., 1.0
    labels = [f"{i*10}-{(i+1)*10}" for i in range(10)]
    counts = pd.cut(combined["risk_probability"], bins=bins, labels=labels, include_lowest=True).value_counts()
    counts = counts.reindex(labels, fill_value=0)

    bar_colors = []
    for i in range(10):
        bin_mid = (i + 0.5) / 10
        if bin_mid >= RISK_THRESHOLD:
            bar_colors.append("#b8402f")   # High
        elif bin_mid >= LOW_CUTOFF:
            bar_colors.append("#c98a1f")   # Medium
        else:
            bar_colors.append("#2f5aa8")   # Low

    # Per-class breakdown for each bin, used for hover tooltips
    per_bin_breakdown = []
    for label in labels:
        lo, hi = label.split("-")
        lo, hi = int(lo) / 100, int(hi) / 100
        bin_rows = []
        for class_name, df in dfs_with_names:
            if label == labels[-1]:
                mask = (df["risk_probability"] >= lo) & (df["risk_probability"] <= hi)
            else:
                mask = (df["risk_probability"] >= lo) & (df["risk_probability"] < hi)
            class_count = int(mask.sum())
            if class_count > 0:
                bin_rows.append({"class_name": class_name, "count": class_count})
        per_bin_breakdown.append(bin_rows)

    return {
        "labels": labels,
        "counts": [int(c) for c in counts.tolist()],
        "colors": bar_colors,
        "breakdown": per_bin_breakdown,
    }


def get_stacked_distribution(df, field, num_bins=5):
    """Bin students by a numeric field (absences, failures, quiz) into num_bins
    equal-width ranges, and count how many fall into each risk tier within each bin."""
    if df is None or len(df) == 0 or field not in df.columns:
        return None

    values = df[field]
    min_val, max_val = values.min(), values.max()

    # If the range is too narrow to split into num_bins distinct whole-number ranges,
    # bin by each individual whole-number value instead (e.g. "0", "1", "2", "3")
    # rather than lumping everyone into one bucket.
    if max_val - min_val < num_bins:
        labels = [str(v) for v in range(int(min_val), int(max_val) + 1)]
        bin_index = values.round().astype(int).astype(str)
    else:
        bin_edges = [min_val + (max_val - min_val) * i / num_bins for i in range(num_bins + 1)]
        labels = []
        for i in range(num_bins):
            lo, hi = round(bin_edges[i]), round(bin_edges[i + 1])
            labels.append(f"{lo}-{hi}")
        bin_index = pd.cut(values, bins=bin_edges, labels=labels, include_lowest=True)

    actual_bins = len(labels)
    counts = {"Low": [0] * actual_bins, "Medium": [0] * actual_bins, "High": [0] * actual_bins}
    for tier in ("Low", "Medium", "High"):
        tier_counts = df[df["risk_tier"] == tier].groupby(bin_index, observed=False).size()
        for i, label in enumerate(labels):
            counts[tier][i] = int(tier_counts.get(label, 0))

    return {"labels": labels, "low": counts["Low"], "medium": counts["Medium"], "high": counts["High"]}

def get_grade_trend(selected_class, source, classes_store):
    """Average test2 (near-final assessment) per semester, for the same class/classes as the risk trend."""
    semester_grades = {}

    if source is not None:
        for info in source.values():
            df = get_class_dataframe(info["id"])
            if len(df) and "test2" in df.columns:
                sem = info["semester"]
                semester_grades.setdefault(sem, []).extend(df["test2"].tolist())
    else:
        target_name = classes_store[selected_class]["class_name"]
        for info in classes_store.values():
            if info["class_name"] != target_name:
                continue
            df = get_class_dataframe(info["id"])
            if len(df) and "test2" in df.columns:
                semester_grades[info["semester"]] = df["test2"].tolist()

    if len(semester_grades) < 2:
        return None

    sorted_semesters = sorted(semester_grades.keys(), key=semester_sort_key)
    averages = [round(sum(semester_grades[s]) / len(semester_grades[s]), 1) for s in sorted_semesters]

    return {"labels": sorted_semesters, "averages": averages}
def get_semester_tabs(class_name, classes_store):
    """List every semester this class name has been uploaded under, sorted chronologically."""
    matches = [(key, info) for key, info in classes_store.items() if info["class_name"] == class_name]
    matches.sort(key=lambda item: semester_sort_key(item[1]["semester"]))
    return [{"class_key": key, "semester": info["semester"]} for key, info in matches]

def get_unique_class_names(classes_store):
    return sorted(set(info["class_name"] for info in classes_store.values()))
def get_classes_by_semester(classes_store):
    """Group all uploaded classes by semester, so each semester shows which classes
    (and how many) were taught then — since a teacher's classes can differ each semester."""
    by_semester = {}
    for key, info in classes_store.items():
        sem = info["semester"]
        by_semester.setdefault(sem, []).append({
            "class_name": info["class_name"],
            "class_key": key,
            "total_students": info["total_students"],
            "high_count": info["high_count"],
            "at_risk_percentage": info["at_risk_percentage"],
            "teacher_id": info.get("teacher_id"),
            "teacher_name": info.get("teacher_name"),
        })

    result = []
    for sem in sorted(by_semester.keys(), key=semester_sort_key):
        classes = sorted(by_semester[sem], key=lambda c: c["class_name"])
        result.append({"semester": sem, "classes": classes})
    return result

def get_all_semesters(classes_store):
    """All distinct semesters across every class this teacher has uploaded, sorted chronologically."""
    semesters = sorted(
        {info["semester"] for info in classes_store.values()},
        key=semester_sort_key
    )
    return semesters

def validate_categorical_values(df):
    warnings = []

    valid_values = {
        "sex": ["F", "M"],
        "address": ["U", "R"],
        "Pstatus": ["T", "A"],
    }
    for col, allowed in valid_values.items():
        bad_values = df[~df[col].isin(allowed)][col].unique()
        if len(bad_values) > 0:
            warnings.append(f"Column '{col}' contains unexpected values: {list(bad_values)}")

    yesno_cols = ["activities"]
    for col in yesno_cols:
        bad_values = df[~df[col].isin(["yes", "no"])][col].unique()
        if len(bad_values) > 0:
            warnings.append(f"Column '{col}' contains unexpected values: {list(bad_values)}")

    return warnings

@app.route("/import")
def import_page():
    prefill = {
        "class_name": request.args.get("class_name", ""),
        "subject": request.args.get("subject", ""),
        "semester_month": request.args.get("semester_month", ""),
        "semester_year": request.args.get("semester_year", ""),
    }
    if is_admin():
        return render_template("import.html", prefill=prefill, master_class_names=get_master_class_names())
    return render_template("import.html", subject_options=get_teacher_subjects(session["user_id"]), prefill=prefill)

@app.route("/subjects/add", methods=["POST"])
def add_subject():
    teacher_id = session["user_id"]
    raw_name = request.form.get("new_subject", "")
    name = normalize_subject_name(raw_name)

    if not name or len(name) > 50:
        flash("Please enter a valid subject name (1-50 characters).")
        return redirect(url_for("import_page"))

    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            "INSERT IGNORE INTO subjects (teacher_id, name) VALUES (%s, %s)",
            (teacher_id, name),
        )
        conn.commit()
        cursor.close()
        conn.close()
    except Exception as e:
        print(f"Add subject error: {e}")
        flash("Could not add the subject. Please try again.")
        return redirect(url_for("import_page"))

    log_event("subject_added", detail=name)
    flash(f"'{name}' has been added to your subject list.", "success")
    return redirect(url_for("import_page"))

def get_all_classes_admin():
    """All classes across ALL teachers, for the admin's aggregate Dashboard view."""
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute(
        """SELECT c.*, u.name AS teacher_name
           FROM classes c
           JOIN users u ON c.teacher_id = u.id"""
    )
    class_rows = cursor.fetchall()

    result = {}
    for row in class_rows:
        class_key = f"{row['class_name']} ({row['semester']})"
        result[class_key] = {
            "id": row["id"],
            "teacher_id": row["teacher_id"],
            "class_name": row["class_name"],
            "subject": row["subject"],
            "semester": row["semester"],
            "created_at": row["created_at"],
            "total_students": row["total_students"],
            "at_risk_count": row["at_risk_count"],
            "not_at_risk_count": row["not_at_risk_count"],
            "at_risk_percentage": row["at_risk_percentage"],
            "low_count": row["low_count"],
            "medium_count": row["medium_count"],
            "high_count": row["high_count"],
            "teacher_name": row["teacher_name"],
            "data": None,
        }
    cursor.close()
    conn.close()
    return result

@app.route("/students")
def students_page():
    if is_admin():
        selected_class = request.args.get("class", "all")
        selected_year = request.args.get("year", "all")
        selected_semester = request.args.get("semester", "all")
        selected_tier = request.args.get("tier", "")
        selected_subject = request.args.get("subject", "all")
        search_query = request.args.get("search", "").strip()

        def to_int(value, default, low, high):
            try:
                return max(low, min(int(value), high))
            except (TypeError, ValueError):
                return default

        page = to_int(request.args.get("page"), 1, 1, 100000)
        per_page = to_int(request.args.get("per_page"), 25, 1, 100)

        # selected_class may be a plain class name (from this page's own Class dropdown)
        # or a "Name (Semester)" class_key (from a dashboard link to one specific offering).
        # Strip to the plain name for the SQL-level pre-filter; _scoped_admin below still
        # matches precisely against the full class_key when one was given.
        plain_class_name = selected_class.rsplit(" (", 1)[0] if selected_class != "all" else "all"
        raw_rows = get_all_students_for_admin(None if plain_class_name == "all" else plain_class_name)

        for row in raw_rows:
            row["sex"] = "M" if row["sex"] == "1" else "F"
            row["has_marks"] = row["risk_tier"] is not None
            row["risk_tier"] = row["risk_tier"] or "Pending"
            row["risk_probability"] = row["risk_probability"] if row["risk_probability"] is not None else 0
            row["absences"] = int(row["absences"]) if row["absences"] is not None else None
            row["quiz"] = row["quiz"] if row["quiz"] is not None else None
            row["subject"] = row["subject"] or "—"
            row["semester"] = row["semester"] or "—"
            row["class_key"] = f"{row['class_name']} ({row['semester']})" if row["semester"] != "—" else row["class_name"]

        # Each dropdown's options are scoped by every OTHER active filter (never by itself),
        # so Class/Year/Semester/Subject mutually narrow each other — same model as the
        # lecturer branch's _scoped() helper, adapted here to operate on a flat row list.
        def _scoped_admin(exclude):
            result = raw_rows
            if exclude != "class" and selected_class != "all":
                result = [r for r in result if r["class_name"] == selected_class or r["class_key"] == selected_class]
            if exclude != "year" and selected_year != "all":
                result = [r for r in result if r["semester"].split()[-1] == selected_year]
            if exclude != "semester" and selected_semester != "all":
                result = [r for r in result if r["semester"] == selected_semester]
            if exclude != "subject" and selected_subject != "all":
                result = [r for r in result if r["subject"] == selected_subject]
            return result

        all_class_names = sorted(set(r["class_name"] for r in _scoped_admin("class")))
        available_years = sorted(set(
            r["semester"].split()[-1] for r in _scoped_admin("year") if r["semester"] != "—"
        ), reverse=True)
        available_semesters_admin = sorted(
            set(r["semester"] for r in _scoped_admin("semester") if r["semester"] != "—"),
            key=semester_sort_key, reverse=True
        )
        available_subjects_admin = sorted(set(
            r["subject"] for r in _scoped_admin("subject") if r["subject"] != "—"
        ))

        all_rows = _scoped_admin(None)

        absence_min = request.args.get("absence_min", type=int)
        absence_max = request.args.get("absence_max", type=int)
        if absence_min is not None:
            all_rows = [r for r in all_rows if r["absences"] is not None and r["absences"] >= absence_min]
        if absence_max is not None:
            all_rows = [r for r in all_rows if r["absences"] is not None and r["absences"] <= absence_max]

        if selected_tier:
            if selected_tier == "medium-high":
                all_rows = [r for r in all_rows if r["risk_tier"] in ("Medium", "High")]
            else:
                all_rows = [r for r in all_rows if r["risk_tier"] == selected_tier]
        if search_query:
            all_rows = [r for r in all_rows if search_query in str(r["student_id"])]

        filters_active = (
            selected_class != "all" or selected_year != "all" or selected_semester != "all"
            or selected_subject != "all" or selected_tier != "" or search_query != ""
            or absence_min is not None or absence_max is not None
        )

        with_marks = [r for r in all_rows if r["has_marks"]]
        total_count = len(all_rows)
        at_risk_count = sum(1 for r in with_marks if r["risk_tier"] == "High")
        low_risk_count = sum(1 for r in with_marks if r["risk_tier"] == "Low")
        at_risk_percentage = round((at_risk_count / total_count) * 100, 1) if total_count > 0 else 0
        low_risk_percentage = round((low_risk_count / total_count) * 100, 1) if total_count > 0 else 0
        avg_risk_probability = round(sum(r["risk_probability"] for r in with_marks) / len(with_marks) * 100, 1) if with_marks else 0

        total_pages = max(1, (total_count + per_page - 1) // per_page)
        page = max(1, min(page, total_pages))
        start_idx = (page - 1) * per_page
        end_idx = start_idx + per_page
        paginated_rows = all_rows[start_idx:end_idx]

        return render_template(
            "students_admin.html",
            students=paginated_rows,
            class_names=all_class_names,
            selected_class=selected_class,
            available_years=available_years,
            selected_year=selected_year,
            available_semesters=available_semesters_admin,
            selected_semester=selected_semester,
            available_subjects=available_subjects_admin,
            selected_subject=selected_subject,
            selected_tier=selected_tier,
            search_query=search_query,
            absence_min=absence_min,
            absence_max=absence_max,
            filters_active=filters_active,
            total_count=total_count,
            at_risk_count=at_risk_count,
            at_risk_percentage=at_risk_percentage,
            low_risk_count=low_risk_count,
            low_risk_percentage=low_risk_percentage,
            avg_risk_probability=avg_risk_probability,
            page=page,
            per_page=per_page,
            total_pages=total_pages,
            start_idx=start_idx + 1 if total_count > 0 else 0,
            end_idx=min(end_idx, total_count),
        )

    teacher_id = session["user_id"]
    classes_store = get_teacher_classes(teacher_id)

    class_names = list(classes_store.keys())
    selected_class = request.args.get("class", "all")
    selected_year = request.args.get("year", "all")
    selected_semester = request.args.get("semester", "all")
    selected_tier = request.args.get("tier", "")
    selected_subject = request.args.get("subject", "all")
    selected_status = request.args.get("status", "")
    search_query = request.args.get("search", "").strip()

    def to_int(value, default, low, high):
        try:
            return max(low, min(int(value), high))
        except (TypeError, ValueError):
            return default

    page = to_int(request.args.get("page"), 1, 1, 100000)
    per_page = to_int(request.args.get("per_page"), 25, 1, 100)

    # Each dropdown's options are scoped by every OTHER filter currently selected
    # (but never by itself), so Class/Year/Semester mutually narrow each other.

    def _scoped(exclude):
        """classes_store filtered by every selected filter EXCEPT the one named in exclude."""
        result = classes_store
        if exclude != "class" and selected_class != "all":
            result = {k: v for k, v in result.items() if k == selected_class}
        if exclude != "year" and selected_year != "all":
            result = {k: v for k, v in result.items() if v["semester"].split()[-1] == selected_year}
        if exclude != "semester" and selected_semester != "all":
            result = {k: v for k, v in result.items() if v["semester"] == selected_semester}
        if exclude != "subject" and selected_subject != "all":
            result = {k: v for k, v in result.items() if v.get("subject") == selected_subject}
        return result

    class_names = sorted(_scoped("class").keys())
    available_years = sorted(set(
        info["semester"].split()[-1] for info in _scoped("year").values()
    ), reverse=True)
    available_semesters = sorted(
        set(info["semester"] for info in _scoped("semester").values()),
        key=semester_sort_key, reverse=True
    )

    year_filtered_classes = _scoped("subject")

    all_students = []
    for key, info in classes_store.items():
        if selected_class != "all" and key != selected_class:
            continue
        if selected_year != "all" and info["semester"].split()[-1] != selected_year:
            continue
        if selected_semester != "all" and info["semester"] != selected_semester:
            continue
        if selected_subject != "all" and info.get("subject") != selected_subject:
            continue

        rows = get_class_students_summary(info["id"])
        for row in rows:
            row["student_id"] = int(row["student_id"])
            row["age"] = int(row["age"])
            row["failures"] = int(row["failures"])
            row["absences"] = int(row["absences"])
            row["activities"] = int(row["activities"])
            row["health"] = int(row["health"])
            row["sex"] = "M" if row["sex"] == "1" else "F"
            row["class_name"] = info["class_name"]
            row["class_key"] = key
            row["semester"] = info["semester"]
            row["notified"] = bool(row["notified"])
            row["status"] = compute_student_status(row["risk_tier"], row.get("actual_at_risk"), row.get("risk_probability"), row.get("final_risk_probability"))
        all_students.extend(rows)

    absence_min = request.args.get("absence_min", type=int)
    absence_max = request.args.get("absence_max", type=int)
    if absence_min is not None:
        all_students = [s for s in all_students if s["absences"] >= absence_min]
    if absence_max is not None:
        all_students = [s for s in all_students if s["absences"] <= absence_max]

    # Server-side risk tier filter (works alongside medium-high combined filter)
    if selected_tier:
        if selected_tier == "medium-high":
            all_students = [s for s in all_students if s["risk_tier"] in ("Medium", "High")]
        else:
            all_students = [s for s in all_students if s["risk_tier"] == selected_tier]

    # Server-side status filter (Improved / Stayed At Risk / Worsened / On Track / Awaiting Test 2)
    if selected_status:
        all_students = [s for s in all_students if s["status"] == selected_status]

    # Server-side search by student ID
    if search_query:
        all_students = [s for s in all_students if search_query in str(s["student_id"])]

    filters_active = (
        selected_class != "all" or selected_year != "all" or selected_semester != "all"
        or selected_subject != "all" or selected_tier != "" or selected_status != "" or search_query != ""
        or absence_min is not None or absence_max is not None
    )

    # Total Students: deduplicated (each physical student counted once)
    unique_student_keys = set((s["class_name"], s["student_id"]) for s in all_students)
    unique_student_count = len(unique_student_keys)

    # At-Risk / Low Risk / Average Probability: summed across ALL semester rows,
    # so a student flagged at-risk in 2 out of 3 semesters counts toward both
    total_count = len(all_students)
    at_risk_count = sum(1 for s in all_students if s["risk_tier"] == "High")
    low_risk_count = sum(1 for s in all_students if s["risk_tier"] == "Low")
    avg_risk_probability = round(sum(s["risk_probability"] for s in all_students) / total_count * 100, 1) if total_count > 0 else 0
    at_risk_percentage = round((at_risk_count / total_count) * 100, 1) if total_count > 0 else 0
    low_risk_percentage = round((low_risk_count / total_count) * 100, 1) if total_count > 0 else 0

    # Pagination
    total_pages = max(1, (total_count + per_page - 1) // per_page)
    page = max(1, min(page, total_pages))
    start_idx = (page - 1) * per_page
    end_idx = start_idx + per_page
    paginated_students = all_students[start_idx:end_idx]

    return render_template(
        "students.html",
        class_names=class_names,
        selected_class=selected_class,
        available_years=available_years,
        selected_year=selected_year,
        available_semesters=available_semesters,
        selected_semester=selected_semester,
        selected_tier=selected_tier,
        selected_subject=selected_subject,
        selected_status=selected_status,
        available_subjects=get_available_subjects(year_filtered_classes),
        absence_min=absence_min,
        absence_max=absence_max,
        search_query=search_query,
        filters_active=filters_active,
        students=paginated_students,
        total_count=total_count,
        unique_student_count=unique_student_count,
        at_risk_count=at_risk_count,
        at_risk_percentage=at_risk_percentage,
        low_risk_count=low_risk_count,
        low_risk_percentage=low_risk_percentage,
        avg_risk_probability=avg_risk_probability,
        page=page,
        per_page=per_page,
        total_pages=total_pages,
        start_idx=start_idx + 1 if total_count > 0 else 0,
        end_idx=min(end_idx, total_count),
    )

@app.route("/download-template")
def download_template():
    if is_admin():
        template_columns = ["student id"] + MASTER_FIELDS
        output_path = "master_data_template.xlsx"
        download_name = "EduHelp_Master_Data_Template.xlsx"
    else:
        template_columns = LECTURER_REQUIRED_COLUMNS
        output_path = "student_data_template.xlsx"
        download_name = "EduHelp_Student_Data_Template.xlsx"

    template_df = pd.DataFrame(columns=template_columns)
    template_df.to_excel(output_path, index=False, engine="openpyxl")
    return send_file(output_path, as_attachment=True, download_name=download_name)

@app.route("/dashboard/export-csv/<int:class_id>")
def export_class_csv(class_id):
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    if is_admin():
        cursor.execute(
            "SELECT class_name, semester FROM classes WHERE id = %s",
            (class_id,),
        )
    else:
        teacher_id = session["user_id"]
        cursor.execute(
            "SELECT class_name, semester FROM classes WHERE id = %s AND teacher_id = %s",
            (class_id, teacher_id),
        )
    row = cursor.fetchone()
    cursor.close()
    conn.close()

    if row is None:
        flash("Class not found or you don't have permission to export it.")
        return redirect(url_for("dashboard_page"))

    df = get_class_dataframe(class_id)
    if len(df) == 0:
        flash("This class has no students to export.")
        return redirect(url_for("dashboard_page"))

    output = io_module.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "Student ID", "Sex", "Age", "Failures", "Absences",
        "Quiz Score", "Risk Probability (%)", "Risk Tier",
    ])
    for _, s in df.iterrows():
        writer.writerow([
            int(s["student_id"]),
            excel_safe("M" if s["sex"] == 1 else "F"),
            int(s["age"]),
            int(s["failures"]),
            int(s["absences"]),
            int(s["quiz"]),
            round(float(s["risk_probability"]) * 100, 1),
            excel_safe(s["risk_tier"]),
        ])

    log_event("class_report_exported", detail=f"{row['class_name']} ({row['semester']}), CSV")

    csv_bytes = output.getvalue().encode("utf-8")
    filename = f"{row['class_name']}_{row['semester']}_report.csv".replace(" ", "_")
    return send_file(
        io_module.BytesIO(csv_bytes),
        mimetype="text/csv",
        as_attachment=True,
        download_name=filename,
    )


@app.route("/dashboard/export-excel/<int:class_id>")
def export_class_excel(class_id):
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    if is_admin():
        cursor.execute(
            "SELECT class_name, semester FROM classes WHERE id = %s",
            (class_id,),
        )
    else:
        teacher_id = session["user_id"]
        cursor.execute(
            "SELECT class_name, semester FROM classes WHERE id = %s AND teacher_id = %s",
            (class_id, teacher_id),
        )
    row = cursor.fetchone()
    cursor.close()
    conn.close()

    if row is None:
        flash("Class not found or you don't have permission to export it.")
        return redirect(url_for("dashboard_page"))

    df = get_class_dataframe(class_id)
    if len(df) == 0:
        flash("This class has no students to export.")
        return redirect(url_for("dashboard_page"))

    tier_filter = request.args.get("tier")
    if tier_filter == "High":
        df = df[df["risk_tier"] == "High"]
        if len(df) == 0:
            flash("No High-risk students found for this class.")
            return redirect(url_for("dashboard_page"))

    export_rows = []
    for _, s in df.iterrows():
        export_rows.append({
            "Student ID": int(s["student_id"]),
            "Sex": excel_safe("M" if s["sex"] == 1 else "F"),
            "Age": int(s["age"]),
            "Failures": int(s["failures"]),
            "Absences": int(s["absences"]),
            "Quiz": excel_safe(int(s["quiz"])) if pd.notna(s.get("quiz")) else None,
            "Lab/Tuto": excel_safe(int(s["labtuto"])) if "labtuto" in s.index and pd.notna(s.get("labtuto")) else None,
            "Assignment": excel_safe(int(s["assignment"])) if "assignment" in s.index and pd.notna(s.get("assignment")) else None,
            "Test 1": excel_safe(int(s["test1"])) if "test1" in s.index and pd.notna(s.get("test1")) else None,
            "Test 2": excel_safe(int(s["test2"])) if "test2" in s.index and pd.notna(s.get("test2")) else None,
            "Risk Probability (%)": round(float(s["risk_probability"]) * 100, 1),
            "Risk Tier": excel_safe(s["risk_tier"]),
        })
    export_df = pd.DataFrame(export_rows)

    output = io_module.BytesIO()
    export_df.to_excel(output, index=False, engine="openpyxl", sheet_name="Class Report")
    output.seek(0)

    log_event("class_report_exported", detail=f"{row['class_name']} ({row['semester']}), Excel")

    filename = f"{row['class_name']}_{row['semester']}_report{'_high_risk' if tier_filter == 'High' else ''}.xlsx".replace(" ", "_")
    return send_file(
        output,
        mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        as_attachment=True,
        download_name=filename,
    )


@app.route("/dashboard/export-pdf/<int:class_id>")
def export_class_pdf(class_id):
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.units import mm
    from reportlab.lib import colors
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    if is_admin():
        cursor.execute(
            "SELECT class_name, semester FROM classes WHERE id = %s",
            (class_id,),
        )
    else:
        teacher_id = session["user_id"]
        cursor.execute(
            "SELECT class_name, semester FROM classes WHERE id = %s AND teacher_id = %s",
            (class_id, teacher_id),
        )
    row = cursor.fetchone()
    cursor.close()
    conn.close()

    if row is None:
        flash("Class not found or you don't have permission to export it.")
        return redirect(url_for("dashboard_page"))

    df = get_class_dataframe(class_id)
    if len(df) == 0:
        flash("This class has no students to export.")
        return redirect(url_for("dashboard_page"))

    tier_filter = request.args.get("tier")
    if tier_filter == "High":
        df = df[df["risk_tier"] == "High"]
        if len(df) == 0:
            flash("No High-risk students found for this class.")
            return redirect(url_for("dashboard_page"))

    df = df.sort_values("risk_probability", ascending=False)

    buf = io_module.BytesIO()
    doc = SimpleDocTemplate(
        buf, pagesize=landscape(A4),
        topMargin=15 * mm, bottomMargin=15 * mm,
        leftMargin=12 * mm, rightMargin=12 * mm,
    )
    styles = getSampleStyleSheet()
    elements = []

    elements.append(Paragraph(f"EduHelp â€” Class Risk Report{' (High Risk Only)' if tier_filter == 'High' else ''}", styles["Title"]))
    elements.append(Paragraph(f"Class: {row['class_name']} ({row['semester']})", styles["Normal"]))
    elements.append(Paragraph(f"Generated: {datetime.now().strftime('%d %B %Y')}", styles["Normal"]))
    elements.append(Spacer(1, 8 * mm))

    headers = ["ID", "Sex", "Age", "Fail", "Absence", "Quiz", "Lab/Tuto", "Assign", "Test 1", "Test 2", "Risk %", "Tier"]
    data = [headers]
    for _, s in df.iterrows():
        data.append([
            excel_safe(int(s["student_id"])),
            excel_safe("M" if s["sex"] == 1 else "F"),
            excel_safe(int(s["age"])),
            excel_safe(int(s["failures"])),
            excel_safe(int(s["absences"])),
            excel_safe(int(s["quiz"])) if pd.notna(s.get("quiz")) else excel_safe("—"),
            excel_safe(int(s["labtuto"])) if "labtuto" in s.index and pd.notna(s.get("labtuto")) else excel_safe("—"),
            excel_safe(int(s["assignment"])) if "assignment" in s.index and pd.notna(s.get("assignment")) else excel_safe("—"),
            excel_safe(int(s["test1"])) if "test1" in s.index and pd.notna(s.get("test1")) else excel_safe("—"),
            excel_safe(int(s["test2"])) if "test2" in s.index and pd.notna(s.get("test2")) else excel_safe("—"),
            excel_safe(f"{round(float(s['risk_probability']) * 100, 1)}%"),
            excel_safe(s["risk_tier"]),
        ])

    table = Table(data, repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2f5aa8")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cccccc")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f4f4f4")]),
    ]))
    elements.append(table)

    doc.build(elements)
    buf.seek(0)

    log_event("class_report_exported", detail=f"{row['class_name']} ({row['semester']}), PDF")

    filename = f"{row['class_name']}_{row['semester']}_report{'_high_risk' if tier_filter == 'High' else ''}.pdf".replace(" ", "_")
    return send_file(
        buf,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=filename,
    )


@app.route("/student/<class_name>/<int:student_id>/export-pdf")
def export_student_pdf(class_name, student_id):
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.units import mm
    from reportlab.pdfgen import canvas

    if is_admin():
        classes_store = get_all_classes_admin()
    else:
        teacher_id = session["user_id"]
        classes_store = get_teacher_classes(teacher_id)

    if class_name not in classes_store:
        flash("Class not found or you don't have permission to export it.")
        return redirect(url_for("dashboard_page"))

    class_info = classes_store[class_name]
    df = get_class_dataframe(class_info["id"])
    student_row = df[df["student_id"] == student_id]

    if student_row.empty:
        flash("Student not found.")
        return redirect(url_for("dashboard_page"))

    student = student_row.iloc[0]

    # Staleness check: same logic as Student Detail page — has the master
    # data been edited more recently than this prediction was calculated?
    # See the note in student_detail() regarding TIMESTAMP's one-second
    # resolution limitation.
    actual_class_name = class_info["class_name"]
    is_stale = False
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute(
        "SELECT updated_at FROM students_master WHERE student_id = %s AND class_name = %s",
        (student_id, actual_class_name),
    )
    master_row = cursor.fetchone()
    cursor.execute(
        "SELECT updated_at FROM students WHERE class_id = %s AND student_number = %s",
        (class_info["id"], student_id),
    )
    prediction_row = cursor.fetchone()
    cursor.close()
    conn.close()
    if master_row and prediction_row and master_row["updated_at"] and prediction_row["updated_at"]:
        is_stale = master_row["updated_at"] > prediction_row["updated_at"]

    buf = io_module.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    width, height = A4

    c.setFont("Helvetica-Bold", 18)
    c.drawString(20 * mm, height - 25 * mm, "EduHelp — Student Risk Report")

    c.setFont("Helvetica", 10)
    c.drawString(20 * mm, height - 33 * mm, f"Generated: {datetime.now().strftime('%d %B %Y')}")
    c.drawString(20 * mm, height - 39 * mm, f"Class: {class_name}")

    y = height - 55 * mm

    if is_stale:
        c.setFont("Helvetica-Oblique", 9)
        c.setFillColorRGB(0.72, 0.53, 0.07)
        c.drawString(20 * mm, y, "⚠ Master data for this student was updated after this prediction was calculated.")
        c.setFillColorRGB(0, 0, 0)
        y -= 8 * mm
    c.setFont("Helvetica-Bold", 13)
    c.drawString(20 * mm, y, f"Student ID: S-{student_id:04d}")
    y -= 10 * mm

    c.setFont("Helvetica-Bold", 12)
    tier_color = {"Low": (0.12, 0.62, 0.39), "Medium": (0.72, 0.53, 0.07), "High": (0.82, 0.27, 0.23)}
    r, g, b = tier_color.get(student["risk_tier"], (0, 0, 0))
    c.setFillColorRGB(r, g, b)
    c.drawString(20 * mm, y, f"Risk Tier: {student['risk_tier']}  ({round(float(student['risk_probability']) * 100, 1)}%)")
    c.setFillColorRGB(0, 0, 0)
    y -= 12 * mm

    c.setFont("Helvetica", 11)
    fields = [
        ("Sex", "M" if student["sex"] == 1 else "F"),
        ("Age", int(student["age"])),
        ("Address", "Urban" if student["address"] == 0 else "Rural"),
        ("Failures", int(student["failures"])),
        ("Absences", int(student["absences"])),
        ("Health", int(student["health"])),
        ("Activities", "Yes" if student["activities"] == 1 else "No"),
        ("Quiz Score", int(student["quiz"]) if pd.notna(student.get("quiz")) else "—"),
        ("Lab/Tuto Score", int(student["labtuto"]) if "labtuto" in student.index and pd.notna(student.get("labtuto")) else "—"),
        ("Assignment Score", int(student["assignment"]) if "assignment" in student.index and pd.notna(student.get("assignment")) else "—"),
        ("Test 1 Score", int(student["test1"]) if "test1" in student.index and pd.notna(student.get("test1")) else "—"),
    ]
    for label, value in fields:
        c.drawString(20 * mm, y, f"{label}:")
        c.drawString(70 * mm, y, str(value))
        y -= 8 * mm

    # Test 2 Outcome — display only, not used in the risk prediction model
    actual_at_risk = student["actual_at_risk"] if "actual_at_risk" in student.index and pd.notna(student["actual_at_risk"]) else None
    if actual_at_risk is not None:
        predicted_at_risk = student["risk_tier"] == "High"
        test2_value = int(student["test2"]) if "test2" in student.index and pd.notna(student["test2"]) else "—"
 
        if predicted_at_risk and actual_at_risk == 0:
            comparison_label = "Improving — predicted at risk, but Test 2 shows they're no longer at risk. \nEarly intervention may be working — if this trend continues, they may perform well in the Final Exam."
        elif not predicted_at_risk and actual_at_risk == 1:
            comparison_label = "Declined — predicted not at risk, but Test 2 shows they are now at risk."
        elif predicted_at_risk and actual_at_risk == 1:
            comparison_label = "Prediction matched — student remains at risk."
        else:
            comparison_label = "Prediction matched — student remains on track."

        y -= 4 * mm
        c.setFont("Helvetica-Bold", 12)
        c.drawString(20 * mm, y, "Test 2 Outcome (display only — not used in risk prediction)")
        y -= 8 * mm
        c.setFont("Helvetica", 11)
        c.drawString(20 * mm, y, f"Test 2 Score: {test2_value}/20")
        y -= 8 * mm
        c.drawString(20 * mm, y, f"Predicted: {'At Risk' if predicted_at_risk else 'Not At Risk'}   |   Actual: {'At Risk' if actual_at_risk else 'Not At Risk'}")
        y -= 8 * mm
        c.setFont("Helvetica-Oblique", 10)
        for line in comparison_label.split("\n"):
            c.drawString(20 * mm, y, line)
            y -= 6 * mm
        y -= 4 * mm

    c.setFont("Helvetica-Oblique", 8)
    c.drawString(20 * mm, 15 * mm, "This report is generated by EduHelp's academic risk prediction system and is intended to support, not replace, teacher judgement.")

    c.save()
    buf.seek(0)

    log_event("student_report_exported", detail=f"Student {student_id} in {class_name}, PDF")

    filename = f"student_{student_id}_{class_name}_report.pdf".replace(" ", "_")
    return send_file(buf, mimetype="application/pdf", as_attachment=True, download_name=filename)

@app.route("/upload", methods=["POST"])
def upload():
    uploaded_file = request.files.get("csv_file")

    class_name = re.sub(r"[/\\?#%]", "-", " ".join(request.form.get("class_name", "").split()))[:100]
    if not class_name:
        flash("Please enter a class name.")
        return redirect(url_for("import_page"))

    subject_raw = request.form.get("subject", "").strip()
    subject = normalize_subject_name(subject_raw)
    if not subject or len(subject) > 50:
        flash("Please enter a valid subject name.")
        return redirect(url_for("import_page"))

    teacher_subjects = get_teacher_subjects(session["user_id"])
    if subject not in teacher_subjects:
        try:
            conn = get_db_connection()
            cursor = conn.cursor()
            cursor.execute(
                "INSERT IGNORE INTO subjects (teacher_id, name) VALUES (%s, %s)",
                (session["user_id"], subject),
            )
            conn.commit()
            cursor.close()
            conn.close()
            log_event("subject_added", detail=subject)
        except Exception as e:
            print(f"Inline subject add error: {e}")

    if not request.form.get("consent"):
        flash("Please confirm you are authorised to upload this student data.")
        return redirect(url_for("import_page"))

    semester_month = request.form.get("semester_month", "").strip()
    semester_year = request.form.get("semester_year", "").strip()
    if not semester_month or not semester_year:
        flash("Please select both a month and year for the semester.")
        return redirect(url_for("import_page"))
    if semester_month not in MONTH_ORDER or not (semester_year.isdigit() and len(semester_year) == 4):
        flash("Invalid semester.")
        return redirect(url_for("import_page"))

    semester = f"{semester_month} {semester_year}"

    if uploaded_file is None or uploaded_file.filename == "":
        flash("No file was uploaded.")
        return redirect(url_for("import_page"))

    filename = uploaded_file.filename.lower()
    if not filename.endswith(".xlsx"):
        flash("Invalid file type. Please upload an Excel (.xlsx) file.")
        return redirect(url_for("import_page"))

    header = uploaded_file.stream.read(4)
    uploaded_file.stream.seek(0)
    if header != b"PK\x03\x04":
        flash("Invalid file. This is not a real Excel (.xlsx) workbook.")
        return redirect(url_for("import_page"))

    try:
        df = pd.read_excel(uploaded_file, engine="openpyxl")
    except Exception as e:
        print(f"DEBUG file read error: {e}")
        flash("The uploaded file could not be read. Please check that it is a valid Excel file and try again.")
        return redirect(url_for("import_page"))

    if df.empty:
        flash("The uploaded CSV file is empty. Please upload a file containing student records.")
        return redirect(url_for("import_page"))

    missing_cols = [col for col in LECTURER_REQUIRED_COLUMNS if col not in df.columns]
    if missing_cols:
        flash(f"Invalid dataset. The following required columns are missing: {', '.join(missing_cols)}")
        return redirect(url_for("import_page"))

    if len(df) > 2000:
        flash("Invalid dataset. A class can have at most 2000 students.")
        return redirect(url_for("import_page"))

    validation_errors = []

    ids = pd.to_numeric(df["student id"], errors="coerce")
    if ids.isna().any() or (ids % 1 != 0).any():
        validation_errors.append("Every student id must be a whole number.")
    elif ids.duplicated().any():
        validation_errors.append("Student ids must be unique within a class.")

    numeric_cols = ["absences", "quiz", "assignment", "labtuto", "test1"]
    bad_numeric_details = []
    for c in numeric_cols:
        bad_mask = pd.to_numeric(df[c], errors="coerce").isna()
        if bad_mask.any():
            bad_rows = (df.index[bad_mask] + 2).tolist()
            row_list = ", ".join(str(r) for r in bad_rows[:5])
            more_note = f" (+{len(bad_rows) - 5} more)" if len(bad_rows) > 5 else ""
            bad_numeric_details.append(f"'{c}' (rows: {row_list}{more_note})")

    # test2 is optional: only validate rows where the lecturer actually filled it in
    if "test2" in df.columns:
        test2_filled = df["test2"].notna() & (df["test2"].astype(str).str.strip() != "")
        bad_mask = pd.to_numeric(df.loc[test2_filled, "test2"], errors="coerce").isna()
        if bad_mask.any():
            bad_rows = (df.index[test2_filled][bad_mask] + 2).tolist()
            row_list = ", ".join(str(r) for r in bad_rows[:5])
            more_note = f" (+{len(bad_rows) - 5} more)" if len(bad_rows) > 5 else ""
            bad_numeric_details.append(f"'test2' (rows: {row_list}{more_note})")

    if bad_numeric_details:
        validation_errors.append("These columns must contain numbers only, with no blanks: " + "; ".join(bad_numeric_details))

    if validation_errors:
        flash("Invalid dataset. " + " ".join(validation_errors))
        return redirect(url_for("import_page"))

    df[numeric_cols] = df[numeric_cols].apply(pd.to_numeric)
    df["test2"] = pd.to_numeric(df["test2"], errors="coerce") if "test2" in df.columns else pd.NA
    df["student id"] = ids.astype(int)
    df = df.rename(columns={"student id": "student_id"})

    # Look up each student in the Admin-maintained master database.
    # A lecturer cannot upload data for a student the admin hasn't registered yet.
    student_ids = df["student_id"].tolist()
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    format_strings = ",".join(["%s"] * len(student_ids))
    cursor.execute(
        f"SELECT * FROM students_master WHERE class_name = %s AND student_id IN ({format_strings})",
        tuple([class_name] + student_ids),
    )
    master_rows = {row["student_id"]: row for row in cursor.fetchall()}
    cursor.close()
    conn.close()

    missing_ids = [sid for sid in student_ids if sid not in master_rows]
    if missing_ids:
        shown = ", ".join(str(i) for i in missing_ids[:10])
        more_note = f" (+{len(missing_ids) - 10} more)" if len(missing_ids) > 10 else ""
        flash(
            f"Student ID(s) not found in the master database: {shown}{more_note}. "
            f"Please confirm with the Admin that these students have been registered before uploading."
        )
        return redirect(url_for("import_page"))

    # Merge: admin-held demographic/background fields + this lecturer's
    # absences/quiz/assignment/labtuto/test1 (+ optional test2)
    merged_rows = []
    for _, row in df.iterrows():
        master = master_rows[row["student_id"]]
        merged = {
            "student_id": row["student_id"],
            "absences": row["absences"],
            "quiz": row["quiz"],
            "assignment": row["assignment"],
            "labtuto": row["labtuto"],
            "test1": row["test1"],
            "test2": row["test2"],  # may be NaN if not yet available
            "sex": master["sex"],
            "age": master["age"],
            "address": master["address"],
            "Pstatus": master["Pstatus"],
            "Mjob": master["Mjob"],
            "Fjob": master["Fjob"],
            "guardian": master["guardian"],
            "failures": master["failures"],
            "activities": master["activities"],
            "health": master["health"],
            "student_email": master["student_email"],
            "advisor_email": master["advisor_email"],
        }
        merged_rows.append(merged)
    df = pd.DataFrame(merged_rows)

    # Preserve the original text values for Mjob/Fjob/guardian before one-hot encoding
    # consumes them — needed for human-readable display on Student Detail, since the
    # model only needs the encoded dummy columns.
    raw_categorical = df[["student_id", "Mjob", "Fjob", "guardian"]].copy()

    confirm_replace = request.form.get("confirm_replace") == "1"

    existing = [
        info for info in get_teacher_classes(session["user_id"]).values()
        if info["class_name"] == class_name and info["semester"] == semester and info.get("subject") == subject
    ]
    if existing and not confirm_replace:
        flash(f"{class_name} ({semester}, {subject}) has already been uploaded. Delete it first if you want to replace it.")
        return redirect(url_for("import_page"))

    df_clean, summary = preprocess_dataframe(df)

    # Align columns to exactly what the model expects, filling any gaps with 0
    X_new = df_clean.reindex(columns=feature_cols, fill_value=0)

    # Predict for every student at once
    probabilities = model.predict_proba(X_new)[:, 1]
    df_clean["risk_probability"] = probabilities
    df_clean["risk_tier"] = df_clean["risk_probability"].apply(tier_from_probability)

    total_students = len(df_clean)
    at_risk_count = (df_clean["risk_tier"] == "High").sum()
    not_at_risk_count = total_students - at_risk_count
    at_risk_percentage = round((at_risk_count / total_students) * 100, 1)
    low_count = (df_clean["risk_tier"] == "Low").sum()
    medium_count = (df_clean["risk_tier"] == "Medium").sum()
    high_count = at_risk_count  # "At-Risk" tier renamed to "High" for this display

    import json

    teacher_id = session["user_id"]

    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute(
            "SELECT id FROM classes WHERE teacher_id = %s AND class_name = %s AND semester = %s AND subject = %s",
            (teacher_id, class_name, semester, subject),
        )
        existing_row = cursor.fetchone()

        if existing_row and not confirm_replace:
            cursor.close()
            conn.close()
            flash(f"{class_name} ({semester}, {subject}) has already been uploaded. Delete it first if you want to replace it.")
            return redirect(url_for("import_page"))

        if existing_row:
            class_id = existing_row[0]
            cursor.execute(
                """UPDATE classes SET total_students = %s, at_risk_count = %s, not_at_risk_count = %s,
                   at_risk_percentage = %s, low_count = %s, medium_count = %s, high_count = %s
                   WHERE id = %s""",
                (total_students, int(at_risk_count), int(not_at_risk_count), at_risk_percentage,
                 int(low_count), int(medium_count), int(high_count), class_id)
            )
            cursor.execute("DELETE FROM students WHERE class_id = %s", (class_id,))
            log_event("class_replaced", detail=f"{class_name} ({semester}, {subject})")
        else:
            cursor.execute(
                """INSERT INTO classes
                   (teacher_id, class_name, subject, semester, total_students, at_risk_count,
                    not_at_risk_count, at_risk_percentage, low_count, medium_count, high_count)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                (teacher_id, class_name, subject, semester, total_students, int(at_risk_count),
                 int(not_at_risk_count), at_risk_percentage, int(low_count), int(medium_count), int(high_count))
            )
            class_id = cursor.lastrowid

        raw_lookup = raw_categorical.set_index("student_id").to_dict(orient="index")

        for _, student in df_clean.iterrows():
            student_dict = student.to_dict()
            # Convert any non-JSON-safe types (like numpy numbers) to plain Python types
            student_dict = {k: (v.item() if hasattr(v, "item") else v) for k, v in student_dict.items()}
            # Drop any NaN values entirely (e.g. test2 not yet submitted for this
            # specific student in a mixed-upload class) rather than letting a literal
            # NaN leak into the stored JSON — MySQL's JSON column rejects a bare NaN
            # token as invalid JSON, and "missing" should mean "key absent", consistent
            # with every other place in this code that checks `"test2" in student.index`.
            student_dict = {k: v for k, v in student_dict.items() if not (isinstance(v, float) and v != v)}

            # Re-attach the original text values (lost during one-hot encoding) for display
            raw_vals = raw_lookup.get(int(student["student_id"]), {})
            student_dict["Mjob"] = raw_vals.get("Mjob")
            student_dict["Fjob"] = raw_vals.get("Fjob")
            student_dict["guardian"] = raw_vals.get("guardian")

            # If this upload (or re-upload) already includes test2, record the actual
            # outcome right away so the Test 2 Outcome comparison works immediately,
            # the same way a single-student Test 2 update does.
            if pd.notna(student["test2"]):
                student_dict["actual_at_risk"] = int(student["test2"] < 10)

                if final_model is not None:
                    X_row_final = pd.DataFrame([student_dict]).reindex(columns=final_feature_cols, fill_value=0)
                    final_probability = float(final_model.predict_proba(X_row_final)[0][1])
                    student_dict["final_risk_probability"] = final_probability
                    student_dict["final_risk_tier"] = tier_from_probability_final(final_probability)

            cursor.execute(
                """INSERT INTO students (class_id, student_number, email, risk_probability, risk_tier, full_data)
                   VALUES (%s, %s, %s, %s, %s, %s)""",
                (class_id, int(student["student_id"]), student["student_email"],
                 float(student["risk_probability"]), student["risk_tier"], json.dumps(student_dict))
            )

        conn.commit()
        cursor.close()
        conn.close()
    except Exception as e:
        print(f"Database save error: {e}")
        flash("There was a problem saving your data. Please try again.")
        return redirect(url_for("import_page"))

    class_key = f"{class_name} ({semester})"

    log_event("class_uploaded", detail=f"{class_name} ({semester}), {total_students} students")
    add_notification(f"{class_name} uploaded successfully", category="upload", link_url=url_for("dashboard_page", **{"class": class_key}))
    if at_risk_count > 0:
        add_notification(f"{int(at_risk_count)} at-risk students identified in {class_name}", category="high_risk", link_url=url_for("students_page", **{"class": class_key, "tier": "High"}))


    flash(
        f"{class_key} uploaded successfully. {total_students} students analyzed, "
        f"{int(at_risk_count)} identified as at-risk ({at_risk_percentage}% risk rate).",
        "success"
    )

    return redirect(url_for("dashboard_page", **{"class": class_key}))

RISK_COLORS = {"Low": "#27ae60", "Medium": "#e67e22", "High": "#e74c3c"}

def get_master_class_names():
    """Distinct class names registered in students_master, for the admin's
    Class filter — independent of whether any lecturer has uploaded marks."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT DISTINCT class_name FROM students_master ORDER BY class_name")
    names = [row[0] for row in cursor.fetchall()]
    cursor.close()
    conn.close()
    return names

def get_all_master_classes():
    """All distinct class names registered in the master database, each with its student count."""
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute(
        """SELECT class_name, COUNT(*) as student_count
           FROM students_master
           GROUP BY class_name
           ORDER BY class_name"""
    )
    rows = cursor.fetchall()
    cursor.close()
    conn.close()
    return rows

def get_all_lecturer_submissions(class_name):
    """All (semester, subject, teacher name) combinations any lecturer has submitted for this class name."""
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute(
        """SELECT c.id, c.teacher_id, c.semester, c.subject, c.total_students, u.name as teacher_name
           FROM classes c
           JOIN users u ON c.teacher_id = u.id
           WHERE c.class_name = %s
           ORDER BY c.semester DESC""",
        (class_name,)
    )
    rows = cursor.fetchall()
    cursor.close()
    conn.close()
    return rows

def get_all_students_for_admin(class_name_filter=None):
    """All students from students_master, LEFT JOINed against any lecturer-submitted
    marks. Students with no submitted marks yet show NULL for absences/quiz/risk_tier
    rather than being hidden."""
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    query = """
        SELECT
            sm.student_id,
            sm.class_name,
            sm.sex,
            sm.age,
            sm.failures,
            sm.activities,
            sm.health,
            sm.student_email,
            sm.advisor_email,
            c.id AS class_id,
            s.risk_tier,
            s.risk_probability,
            JSON_UNQUOTE(JSON_EXTRACT(s.full_data, '$.absences')) AS absences,
            JSON_UNQUOTE(JSON_EXTRACT(s.full_data, '$.quiz')) AS quiz,
            c.subject,
            c.semester
        FROM students_master sm
        LEFT JOIN classes c ON c.class_name = sm.class_name
        LEFT JOIN students s ON s.class_id = c.id AND s.student_number = sm.student_id
    """
    params = ()
    if class_name_filter:
        query += " WHERE sm.class_name = %s"
        params = (class_name_filter,)
    query += " ORDER BY sm.class_name, sm.student_id"

    cursor.execute(query, params)
    rows = cursor.fetchall()
    cursor.close()
    conn.close()
    return rows

@app.route("/check-class-exists", methods=["POST"])
def check_class_exists():
    teacher_id = session["user_id"]
    class_name = re.sub(r"[/\\?#%]", "-", " ".join(request.form.get("class_name", "").split()))[:100]
    subject = normalize_subject_name(request.form.get("subject", ""))
    semester_month = request.form.get("semester_month", "").strip()
    semester_year = request.form.get("semester_year", "").strip()

    if not class_name or not subject or not semester_month or not semester_year:
        return jsonify({"exists": False})

    semester = f"{semester_month} {semester_year}"

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute(
        "SELECT id, total_students FROM classes WHERE teacher_id = %s AND class_name = %s AND semester = %s AND subject = %s",
        (teacher_id, class_name, semester, subject),
    )
    row = cursor.fetchone()
    cursor.close()
    conn.close()

    if row:
        return jsonify({"exists": True, "class_id": row["id"], "total_students": row["total_students"]})

    similar = find_similar_class_name(teacher_id, class_name, subject, semester)
    if similar:
        return jsonify({"exists": False, "similar_name": similar})

    return jsonify({"exists": False})

from difflib import SequenceMatcher

def find_similar_class_name(teacher_id, class_name, subject, semester, threshold=0.75):
    """Checks for an existing class with a SIMILAR (not exact) name, for the same
    subject+semester — catches likely typo-fixes without auto-matching unrelated classes."""
    classes_store = get_teacher_classes(teacher_id)
    best_match, best_score = None, 0
    for info in classes_store.values():
        if info.get("subject") != subject or info["semester"] != semester:
            continue
        if info["class_name"] == class_name:
            continue  # exact match is handled separately
        score = SequenceMatcher(None, class_name.lower(), info["class_name"].lower()).ratio()
        if score > best_score:
            best_score, best_match = score, info["class_name"]
    if best_score >= threshold:
        return best_match
    return None

@app.route("/delete-class/<int:class_id>", methods=["POST"])
def delete_class(class_id):
    teacher_id = session["user_id"]

    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        if is_admin():
            cursor.execute("SELECT class_name FROM classes WHERE id = %s", (class_id,))
        else:
            cursor.execute("SELECT class_name FROM classes WHERE id = %s AND teacher_id = %s", (class_id, teacher_id))
        result = cursor.fetchone()

        if result is None:
            cursor.close()
            conn.close()
            flash("Class not found or you don't have permission to delete it.")
            return redirect(url_for("dashboard_page"))

        class_name = result[0]
        cursor.execute("DELETE FROM students WHERE class_id = %s", (class_id,))
        cursor.execute("DELETE FROM classes WHERE id = %s", (class_id,))
        conn.commit()
        cursor.close()
        conn.close()
    except Exception as e:
        print(f"Delete class error: {e}")
        flash("Something went wrong while deleting the class.")
        return redirect(url_for("dashboard_page"))

    add_notification(f"{class_name} was deleted", category="delete")
    log_event("class_deleted", detail=class_name)
    flash(f"{class_name} has been deleted successfully.", "success")
    return redirect(url_for("dashboard_page"))

def send_attendance_reminders(class_id, class_name):
    """Sends attendance-reminder emails to students flagged for low attendance,
    plus one summary email to the teacher about students needing extra support
    (no extracurricular activities). Returns the number of emails sent."""
    safe_class = escape(class_name)
    df_clean = get_class_dataframe(class_id)

    absence_flagged = []
    support_flagged = []

    for _, student in df_clean.iterrows():
        reasons = get_at_risk_reasons(student)
        row = {
            "student_id": student["student_id"],
            "class_name": safe_class,
            "failures": int(student["failures"]),
            "absences": int(student["absences"]),
            "activities": "No" if student["activities"] == 0 else "Yes",
            "risk_tier": student["risk_tier"],
            "email": student["student_email"],
        }
        if "absences" in reasons:
            absence_flagged.append(row)
        if "no_activities" in reasons:
            support_flagged.append(row)

    def build_table_html(rows, title):
        table_rows = "".join(
            f"<tr><td>{r['student_id']}</td><td>{r['class_name']}</td>"
            f"<td>{r['failures']}</td><td>{r['absences']}</td>"
            f"<td>{r['activities']}</td><td>{r['risk_tier']}</td></tr>"
            for r in rows
        )
        return f"""
        <h3>{title}</h3>
        <table border="1" cellpadding="8" cellspacing="0" style="border-collapse:collapse;">
            <tr style="background:#f0f0f0;">
                <th>Student ID</th><th>Class</th><th>Failures</th>
                <th>Absences</th><th>Activities</th><th>Risk Tier</th>
            </tr>
            {table_rows}
        </table>
        """

    emails_sent = 0
    for r in absence_flagged:
        html = f"""
        <p>Hello and good morning, Student {r['student_id']},</p>
        <p>Your attendance is concerning, where in our records show {r['absences']} absences.
        Please make sure to come to class regularly, as consistent attendance is
        important for your academic performance.</p>
        <p>Best regards,<br>EduHelp</p>
        """
        send_email(r["email"], f"Attendance Reminder - {class_name}", html)
        emails_sent += 1

    record_interventions(class_id, [r["student_id"] for r in absence_flagged], "student")

    if support_flagged:
        table_html = build_table_html(support_flagged, f"Students Needing Attention — {safe_class}")
        html = f"""
        <p>Hello,</p>
        <p>The following students in <strong>{safe_class}</strong> have been identified as needing
        additional attention, as they are not currently involved in any extracurricular activities. Please consider
        focusing extra care on these students.</p>
        {table_html}
        <p>Best regards,<br>EduHelp</p>
        """
        send_email(EMAIL_ADDRESS, f"At-Risk Student Alert - {class_name}", html)
        emails_sent += 1

    if emails_sent > 0:
        add_notification(f"{emails_sent} reminder email(s) sent for {class_name}", category="email")

    log_event("reminder_emails_sent", detail=f"{emails_sent} email(s), {class_name}")
    return emails_sent


@app.route("/notify-students/<int:class_id>", methods=["POST"])
@limiter.limit("3 per hour")
def notify_students(class_id):
    teacher_id = session["user_id"]
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT class_name FROM classes WHERE id = %s AND teacher_id = %s", (class_id, teacher_id))
    row = cursor.fetchone()
    cursor.close()
    conn.close()
    if row is None:
        flash("Class not found or you don't have permission to notify for it.")
        return redirect(url_for("dashboard_page"))

    class_name = row["class_name"]
    emails_sent = send_attendance_reminders(class_id, class_name)
    flash(f"{emails_sent} email(s) sent successfully.", "success")
    return redirect(url_for("dashboard_page"))

    df_clean = get_class_dataframe(class_id)
    class_name = class_key.rsplit(" (", 1)[0]
    safe_class = escape(class_name)

    absence_flagged = []
    support_flagged = []

    for _, student in df_clean.iterrows():
        reasons = get_at_risk_reasons(student)
        row = {
            "student_id": student["student_id"],
            "class_name": safe_class,
            "failures": int(student["failures"]),
            "absences": int(student["absences"]),
            "activities": "No" if student["activities"] == 0 else "Yes",
            "risk_tier": student["risk_tier"],
            "email": student["student_email"],
        }
        if "absences" in reasons:
            absence_flagged.append(row)
        if "no_activities" in reasons:
            support_flagged.append(row)

    def build_table_html(rows, title):
        table_rows = "".join(
            f"<tr><td>{r['student_id']}</td><td>{r['class_name']}</td>"
            f"<td>{r['failures']}</td><td>{r['absences']}</td>"
            f"<td>{r['activities']}</td><td>{r['risk_tier']}</td></tr>"
            for r in rows
        )
        return f"""
        <h3>{title}</h3>
        <table border="1" cellpadding="8" cellspacing="0" style="border-collapse:collapse;">
            <tr style="background:#f0f0f0;">
                <th>Student ID</th><th>Class</th><th>Failures</th>
                <th>Absences</th><th>Activities</th><th>Risk Tier</th>
            </tr>
            {table_rows}
        </table>
        """

    emails_sent = 0
    for r in absence_flagged:
        html = f"""
        <p>Hello and good morning, Student {r['student_id']},</p>
        <p>Your attendance is concerning, where in our records show {r['absences']} absences.
        Please make sure to come to class regularly, as consistent attendance is
        important for your academic performance.</p>
        <p>Best regards,<br>EduHelp</p>
        """
        send_email(r["email"], f"Attendance Reminder - {class_name}", html)
        emails_sent += 1

    if support_flagged:
        table_html = build_table_html(support_flagged, f"Students Needing Attention — {safe_class}")
        html = f"""
        <p>Hello,</p>
        <p>The following students in <strong>{safe_class}</strong> have been identified as needing
        additional attention, as they are not currently involved in any extracurricular activities. Please consider
        focusing extra care on these students.</p>
        {table_html}
        <p>Best regards,<br>EduHelp</p>
        """
        send_email(EMAIL_ADDRESS, f"At-Risk Student Alert - {class_name}", html)
        emails_sent += 1

    if emails_sent > 0:
        add_notification(f"{emails_sent} summary alert email(s) sent for {class_name}", category="email", link_url=url_for("dashboard_page", **{"class": class_key}))

    log_event("reminder_emails_sent", detail=f"{emails_sent} email(s), {class_name}")
    flash(f"{emails_sent} email(s) sent successfully.", "success")
    return redirect(url_for("dashboard_page", **{"class": class_key}))

def record_interventions(class_id, student_ids, intervention_type):
    """Logs that each of these students was just sent an intervention email (advisor
    alert or direct student reminder), so their outcome can later be compared against
    students who weren't notified, once Test 2 is available."""
    student_ids = [int(sid) for sid in student_ids]
    if not student_ids:
        return
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.executemany(
            "INSERT INTO interventions (student_id, class_id, type) VALUES (%s, %s, %s)",
            [(sid, class_id, intervention_type) for sid in student_ids],
        )
        conn.commit()
        cursor.close()
        conn.close()
    except Exception as e:
        print(f"Intervention log error: {e}")

def compute_student_status(risk_tier, actual_at_risk_raw, risk_probability=None, final_risk_probability=None, improvement_threshold=0.05):
    """Per-student version of the predicted-vs-Test 2 comparison used in
    get_intervention_outcomes, for the Students page Status column.

    This function has TWO distinct comparison strategies, chosen automatically
    based on what data is available for this student — not a bug, an
    intentional fallback:

    1. PRIMARY PATH (used whenever both risk_probability and
       final_risk_probability exist, i.e. the Stage 2 final-exam model has
       run for this student): compares the ORIGINAL predicted probability
       against the Final Exam model's probability. A drop of at least
       `improvement_threshold` (5 percentage points by default) = Improved, a
       rise of at least that much = Worsened. Anything smaller = unchanged —
       shown as "Stayed At Risk" if still High risk, "On Track" otherwise.
       This is the ONLY path that can correctly catch a case like: predicted
       High risk, Test 2 technically clears the raw <10 cutoff, but the
       final-exam probability actually went UP (a real case this logic was
       built to fix — see tests).

    2. FALLBACK PATH (used only when final_risk_probability is unavailable —
       e.g. the Stage 2 model hasn't been trained/deployed yet for this
       class): falls back to the raw actual_at_risk comparison (test2 < 10).
       This is a coarser signal and can mislabel a case like the one above as
       "Improved" when it isn't — an accepted limitation of this fallback,
       not of the primary path."""
    predicted_high = risk_tier == "High"
    has_test2 = actual_at_risk_raw not in (None, "")

    if not has_test2:
        return "Awaiting Test 2" if predicted_high else "On Track"

    if final_risk_probability not in (None, "") and risk_probability not in (None, ""):
        diff = float(final_risk_probability) - float(risk_probability)
        if diff <= -improvement_threshold:
            return "Improved"
        if diff >= improvement_threshold:
            return "Worsened"
        return "Stayed At Risk" if predicted_high else "On Track"

    # Fallback for when the final-exam model isn't available/trained yet
    actual = int(actual_at_risk_raw)
    if predicted_high:
        return "Improved" if actual == 0 else "Stayed At Risk"
    if actual == 1:
        return "Worsened"
    return "On Track"

@app.route("/notify-advisors/<int:class_id>", methods=["POST"])
@limiter.limit("10 per hour")
def notify_advisors(class_id):
    teacher_id = session["user_id"]
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT class_name FROM classes WHERE id = %s AND teacher_id = %s", (class_id, teacher_id))
    row = cursor.fetchone()
    cursor.close()
    conn.close()
    if row is None:
        flash("Class not found or you don't have permission to notify for it.")
        return redirect(url_for("dashboard_page"))

    class_name = row["class_name"]
    df = get_class_dataframe(class_id)
    high_df = df[df["risk_tier"] == "High"]

    if "advisor_email" not in high_df.columns or high_df.empty:
        flash("No High-risk students found for this class.")
        return redirect(url_for("dashboard_page"))

    sent, skipped = 0, 0
    seen_advisors = {}
    for _, student in high_df.iterrows():
        advisor = str(student.get("advisor_email", "")).strip()
        if not advisor or advisor.lower() == "nan":
            skipped += 1
            continue
        seen_advisors.setdefault(advisor, []).append(student)

    # Safety check: one advisor email covering a large share of High-risk students
    # usually means a data-entry mistake (e.g. the whole column was filled with one email),
    # not one person genuinely advising that many students.
    total_high_risk = len(high_df)
    for advisor_email, students in seen_advisors.items():
        if len(students) > 10 and len(students) / total_high_risk > 0.5:
            flash(
                f"'{advisor_email}' is listed as the advisor for {len(students)} of {total_high_risk} "
                f"High-risk students. If this doesn't look right, please check the advisor_email column "
                f"in your upload before re-sending.",
                "warning"
            )

    for advisor_email, students in seen_advisors.items():
        rows_html = "".join(
            f"<tr><td>{int(s['student_id'])}</td><td>{round(s['risk_probability'] * 100)}%</td>"
            f"<td>{int(s['failures'])}</td><td>{int(s['absences'])}</td></tr>"
            for s in students
        )
        html = f"""
        <p>Hello,</p>
        <p>The following student(s) you advise in <strong>{escape(class_name)}</strong> have been identified as High risk
        by EduHelp's academic monitoring system.</p>
        <table border="1" cellpadding="8" cellspacing="0" style="border-collapse:collapse;">
            <tr style="background:#f0f0f0;"><th>Student ID</th><th>Risk</th><th>Failures</th><th>Absences</th></tr>
            {rows_html}
        </table>
        <p>Please consider reaching out for a check-in.</p>
        <p>Best regards,<br>EduHelp</p>
        """
        send_email_raw(advisor_email, f"High-Risk Student Alert - {class_name}", html)
        sent += 1

    notified_student_ids = [s["student_id"] for group in seen_advisors.values() for s in group]
    record_interventions(class_id, notified_student_ids, "advisor")

    log_event("advisor_notified", detail=f"{class_name}: {sent} advisor(s) emailed, {skipped} student(s) with no advisor on file")

    if skipped > 0 and sent == 0:
        flash(f"No advisor email is on file for the High-risk students in {class_name} yet.")
    else:
        flash(f"Notified {sent} advisor(s) for {class_name}. {skipped} student(s) had no advisor email on file.", "success")
    return redirect(url_for("dashboard_page"))

@app.route("/notify-high-risk/<int:class_id>", methods=["POST"])
@limiter.limit("10 per hour")
def notify_high_risk(class_id):
    teacher_id = session["user_id"]
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT class_name FROM classes WHERE id = %s AND teacher_id = %s", (class_id, teacher_id))
    row = cursor.fetchone()
    cursor.close()
    conn.close()
    if row is None:
        flash("Class not found or you don't have permission to notify for it.")
        return redirect(url_for("dashboard_page"))

    class_name = row["class_name"]
    safe_class = escape(class_name)
    df = get_class_dataframe(class_id)
    high_df = df[df["risk_tier"] == "High"]

    if high_df.empty:
        flash("No High-risk students found for this class.")
        return redirect(url_for("dashboard_page"))

    to_notify = high_df[~high_df.apply(lambda r: "absences" in get_at_risk_reasons(r), axis=1)]

    if to_notify.empty:
        flash(f"Every High-risk student in {class_name} is already covered by the attendance reminder.")
        return redirect(url_for("dashboard_page"))

    emails_sent = 0
    notified_ids = []
    for _, student in to_notify.iterrows():
        email = str(student.get("student_email", "")).strip()
        if not email or email.lower() == "nan":
            continue
        html = f"""
        <p>Hello, Student {int(student['student_id'])},</p>
        <p>We'd like to check in with you — your recent academic performance in
        <strong>{safe_class}</strong> suggests this could be a good time to reach out
        for extra support. Please consider speaking with your teacher or academic advisor
        to go over how things are going and what support is available.</p>
        <p>Best regards,<br>EduHelp</p>
        """
        send_email(email, f"Check-in — {class_name}", html)
        emails_sent += 1
        notified_ids.append(student["student_id"])

    record_interventions(class_id, notified_ids, "student_high_risk")

    if emails_sent > 0:
        add_notification(f"{emails_sent} high-risk check-in email(s) sent for {class_name}", category="email")

    log_event("high_risk_students_notified", detail=f"{class_name}: {emails_sent} email(s)")
    flash(f"{emails_sent} email(s) sent successfully.", "success")
    return redirect(url_for("dashboard_page"))

@app.route("/notify-advisors-attendance/<int:class_id>", methods=["POST"])
@limiter.limit("10 per hour")
def notify_advisors_attendance(class_id):
    teacher_id = session["user_id"]
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT class_name FROM classes WHERE id = %s AND teacher_id = %s", (class_id, teacher_id))
    row = cursor.fetchone()
    cursor.close()
    conn.close()
    if row is None:
        flash("Class not found or you don't have permission to notify for it.")
        return redirect(url_for("home"))

    class_name = row["class_name"]
    df = get_class_dataframe(class_id)
    flagged_df = df[(df["absences"] >= 8) & (df["absences"] <= 10)]

    if "advisor_email" not in flagged_df.columns or flagged_df.empty:
        flash("No students currently in the 8-10 absence range for this class.")
        return redirect(url_for("home"))

    sent, skipped = 0, 0
    seen_advisors = {}
    for _, student in flagged_df.iterrows():
        advisor = str(student.get("advisor_email", "")).strip()
        if not advisor or advisor.lower() == "nan":
            skipped += 1
            continue
        seen_advisors.setdefault(advisor, []).append(student)

    total_flagged = len(flagged_df)
    for advisor_email, students in seen_advisors.items():
        if len(students) > 10 and len(students) / total_flagged > 0.5:
            flash(
                f"'{advisor_email}' is listed as the advisor for {len(students)} of {total_flagged} "
                f"flagged students. If this doesn't look right, please check the advisor_email column "
                f"in your upload before re-sending.",
                "warning"
            )

    for advisor_email, students in seen_advisors.items():
        rows_html = "".join(
            f"<tr><td>{int(s['student_id'])}</td><td>{int(s['absences'])}</td><td>{s['risk_tier']}</td></tr>"
            for s in students
        )
        html = f"""
        <p>Hello,</p>
        <p>The following student(s) you advise in <strong>{escape(class_name)}</strong> currently have between
        8 and 10 absences this semester &mdash; approaching a level where attendance support may help prevent
        further academic risk.</p>
        <table border="1" cellpadding="8" cellspacing="0" style="border-collapse:collapse;">
            <tr style="background:#f0f0f0;"><th>Student ID</th><th>Absences</th><th>Risk Tier</th></tr>
            {rows_html}
        </table>
        <p>An early check-in with these students may help prevent their attendance from affecting their academic standing further.</p>
        <p>Best regards,<br>EduHelp</p>
        """
        send_email_raw(advisor_email, f"Attendance Check-In Needed - {class_name}", html)
        sent += 1

    log_event("advisor_notified_attendance", detail=f"{class_name}: {sent} advisor(s) emailed, {skipped} student(s) with no advisor on file")

    if skipped > 0 and sent == 0:
        flash(f"No advisor email is on file for the flagged students in {class_name} yet.")
    else:
        flash(f"Notified {sent} advisor(s) about attendance concerns in {class_name}. {skipped} student(s) had no advisor email on file.", "success")
    return redirect(url_for("home"))

@app.route("/student/<class_name>/<int:student_id>")
def student_detail(class_name, student_id):
    if is_admin():
        classes_store = get_all_classes_admin()
    else:
        teacher_id = session["user_id"]
        classes_store = get_teacher_classes(teacher_id)

    if class_name not in classes_store:
        return f"Class '{escape(class_name)}' not found."

    class_data = get_class_dataframe(classes_store[class_name]["id"])
    student_row = class_data[class_data["student_id"] == student_id]

    if student_row.empty:
        return f"Student {student_id} not found in {escape(class_name)}."

    student = add_display_columns(student_row).iloc[0]
    risk_color = RISK_COLORS.get(student["risk_tier"], "#999999")
    risk_explanation = get_risk_explanation(student)

    actual_class_name = classes_store[class_name]["class_name"]
    progress = get_student_progress(classes_store, actual_class_name, student_id)

    # Staleness check: has the admin updated this student's master data
    # more recently than this class's prediction was last calculated?
    # NOTE: MySQL TIMESTAMP columns have one-second resolution. If an admin edit
    # and a lecturer re-upload happen within the same second, ordering between
    # them is not guaranteed. This is an accepted limitation — two independent
    # human actions landing in the same second is not a realistic concern for
    # this system's usage pattern, and is not worth the complexity of
    # microsecond-precision timestamps to guard against.
    is_stale = False
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute(
        "SELECT updated_at FROM students_master WHERE student_id = %s AND class_name = %s",
        (student_id, actual_class_name),
    )
    master_row = cursor.fetchone()
    cursor.execute(
        "SELECT updated_at FROM students WHERE class_id = %s AND student_number = %s",
        (classes_store[class_name]["id"], student_id),
    )
    prediction_row = cursor.fetchone()
    cursor.close()
    conn.close()

    if master_row and prediction_row and master_row["updated_at"] and prediction_row["updated_at"]:
        is_stale = master_row["updated_at"] > prediction_row["updated_at"]

    # Build the "performance this semester" checkpoint chart data (quiz -> lab/tuto ->
    # assignment -> test1, in chronological order). Any score not yet available
    # (e.g. class uploaded before this feature, or assignment/labtuto not yet collected)
    # becomes None so the chart line skips that point instead of showing a false 0.
    checkpoint_labels = ["Quiz", "Lab/Tuto", "Assignment", "Test 1", "Test 2"]
    checkpoint_cols = ["quiz", "labtuto", "assignment", "test1", "test2"]
    checkpoint_values = [
        int(student[c]) if c in student.index and pd.notna(student[c]) else None
        for c in checkpoint_cols
    ]
    has_checkpoint_data = any(v is not None for v in checkpoint_values)

    # Predicted-vs-actual comparison (only meaningful once test2 has been recorded)
    actual_at_risk = student["actual_at_risk"] if "actual_at_risk" in student.index and pd.notna(student["actual_at_risk"]) else None
    has_actual_outcome = actual_at_risk is not None
    predicted_at_risk = student["risk_tier"] == "High"
    test2_value = int(student["test2"]) if "test2" in student.index and pd.notna(student["test2"]) else ""

    has_final_prediction = "final_risk_probability" in student.index and pd.notna(student["final_risk_probability"])
    final_risk_tier = student["final_risk_tier"] if has_final_prediction else None
    final_risk_probability_pct = round(float(student["final_risk_probability"]) * 100) if has_final_prediction else None
    final_risk_explanation = get_final_risk_explanation(student) if has_final_prediction else []

    risk_agreement_note = None
    risk_agreement_tone = None
    if has_final_prediction:
        tier_order = {"Low": 0, "Medium": 1, "High": 2}
        tier_phrase = {
            "High": "likely to score below 10/20 on the final exam",
            "Medium": "at some risk of scoring below 10/20 on the final exam",
            "Low": "not expected to score below 10/20 on the final exam",
        }
        if final_risk_tier == student["risk_tier"]:
            risk_agreement_note = f"Both models agree this student is {final_risk_tier} risk — {tier_phrase[final_risk_tier]}."
            risk_agreement_tone = "match"
        elif tier_order[final_risk_tier] < tier_order[student["risk_tier"]]:
            risk_agreement_note = f"The final-exam model now shows a lower risk tier ({final_risk_tier} — {tier_phrase[final_risk_tier]}) than the original early prediction ({student['risk_tier']}) — a positive signal, though still worth watching."
            risk_agreement_tone = "good"
        else:
            risk_agreement_note = f"The final-exam model now shows a higher risk tier ({final_risk_tier} — {tier_phrase[final_risk_tier]}) than the original early prediction ({student['risk_tier']}) — worth a closer look."
            risk_agreement_tone = "warning"

    comparison_label = ""
    comparison_tone = "match"
    if has_actual_outcome:
        if predicted_at_risk and actual_at_risk == 0:
            comparison_label = "Improving — predicted at risk, but Test 2 shows they're no longer at risk.\nEarly intervention may be working — if this trend continues, they may perform well in the Final Exam."
            comparison_tone = "good"
        elif not predicted_at_risk and actual_at_risk == 1:
            comparison_label = "Declined — predicted not at risk, but Test 2 shows they are now at risk. Worth checking in."
            comparison_tone = "warning"
        elif predicted_at_risk and actual_at_risk == 1:
            comparison_label = "Prediction matched — student remains at risk, consistent with the early warning."
        else:
            comparison_label = "Prediction matched — student remains on track, consistent with the early assessment."

    return render_template(
        "student_detail.html", student=student, class_name=class_name, risk_color=risk_color,
        risk_explanation=risk_explanation, progress=progress, is_stale=is_stale,
        checkpoint_labels=checkpoint_labels, checkpoint_values=checkpoint_values,
        has_checkpoint_data=has_checkpoint_data,
        has_actual_outcome=has_actual_outcome, actual_at_risk=actual_at_risk,
        predicted_at_risk=predicted_at_risk, test2_value=test2_value,
        comparison_label=comparison_label, comparison_tone=comparison_tone,
        has_final_prediction=has_final_prediction, final_risk_tier=final_risk_tier,
        final_risk_probability_pct=final_risk_probability_pct, final_risk_explanation=final_risk_explanation,
        risk_agreement_note=risk_agreement_note, risk_agreement_tone=risk_agreement_tone,
    )

EDITABLE_STUDENT_FIELDS = {
    "absences": {"type": "int", "min": 0, "max": 365},
    "quiz": {"type": "int", "min": 0, "max": 20},
    "labtuto": {"type": "int", "min": 0, "max": 20},
    "assignment": {"type": "int", "min": 0, "max": 20},
    "test1": {"type": "int", "min": 0, "max": 20},
    "test2": {"type": "int", "min": 0, "max": 20},
    # failures/activities/health belong to Admin's master data (see MASTER_FIELDS) —
    # a lecturer should only be able to edit the assessments they themselves submitted.
    # test2 is excluded from feature_cols on purpose (see edit_student below) — it's
    # only used to record the actual outcome once available, for predicted-vs-actual
    # comparison, and to feed the Stage 2 final-exam model once it exists.
}

@app.route("/student-master/<class_name>/<int:student_id>")
def student_master_detail(class_name, student_id):
    if not is_admin():
        abort(404)

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute(
        "SELECT * FROM students_master WHERE class_name = %s AND student_id = %s",
        (class_name, student_id),
    )
    student = cursor.fetchone()
    cursor.close()
    conn.close()

    if student is None:
        return f"Student {student_id} not found in {escape(class_name)}."

    return render_template("student_master_detail.html", student=student, class_name=class_name)

@app.route("/admin/student-master/<class_name>/<int:student_id>/edit", methods=["POST"])
def admin_edit_master_student(class_name, student_id):
    if not is_admin():
        abort(404)

    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            """UPDATE students_master SET sex=%s, age=%s, address=%s, Pstatus=%s,
               failures=%s, activities=%s, health=%s, Mjob=%s, Fjob=%s, guardian=%s,
               student_email=%s, advisor_email=%s
               WHERE class_name = %s AND student_id = %s""",
            (
                request.form.get("sex"), int(request.form.get("age")),
                request.form.get("address"), request.form.get("Pstatus"),
                int(request.form.get("failures")), request.form.get("activities"),
                int(request.form.get("health")), request.form.get("Mjob"),
                request.form.get("Fjob"), request.form.get("guardian"),
                request.form.get("student_email"), request.form.get("advisor_email"),
                class_name, student_id,
            ),
        )
        conn.commit()
        cursor.close()
        conn.close()
    except Exception as e:
        print(f"Admin master student edit error: {e}")
        flash("There was a problem saving the changes.")
        return redirect(url_for("student_master_detail", class_name=class_name, student_id=student_id))

    flash("Student record updated.", "success")
    return redirect(url_for("student_master_detail", class_name=class_name, student_id=student_id))

def get_risk_explanation(student):
    """Generate a short, plain-language explanation for why this student's risk
    probability is what it is, based on the model's top-weighted factors."""
    reasons = []

    quiz = student.get("quiz")
    if quiz is not None and quiz < 10:
        reasons.append(f"Quiz score ({quiz}/20) is below the typical passing range, which the model weighs most heavily.")

    absences = student.get("absences")
    if absences is not None and absences > 10:
        reasons.append(f"High absences ({absences} days) this semester.")

    failures = student.get("failures")
    if failures is not None and failures > 0:
        reasons.append(f"Has {failures} previous class failure(s).")

    health = student.get("health")
    if health is not None and health <= 2:
        reasons.append(f"Reported health status is on the lower end ({health}/5).")

    if not reasons:
        reasons.append("Risk is driven by a combination of smaller factors rather than one dominant cause.")

    return reasons

def get_final_risk_explanation(student):
    """Plain-language explanation for the FINAL-EXAM risk prediction, based on
    the Stage 2 model's own top-weighted factors — these can differ from the
    original model's, since it's trained on a different target and includes test2."""
    if not FINAL_TOP_RISK_FACTORS:
        return []
    reasons = []
    for factor in FINAL_TOP_RISK_FACTORS[:3]:
        value = student.get(factor["feature"]) if hasattr(student, "get") else None
        if value is None or (hasattr(pd, "isna") and pd.isna(value)):
            continue
        reasons.append(f"{factor['name']}: {value} — the model's most-weighted factor for final-exam risk is this one ({factor['importance']}% importance)." if factor is FINAL_TOP_RISK_FACTORS[0] else f"{factor['name']}: {value} ({factor['importance']}% importance to this prediction).")
    if not reasons:
        reasons.append("Final-exam risk is driven by a combination of smaller factors rather than one dominant cause.")
    return reasons

def get_class_risk_probabilities(class_id):
    """Fetch ONLY risk_probability for a class — much cheaper than get_class_dataframe()
    when only the probability distribution is needed, since it skips decoding full_data JSON."""
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT risk_probability FROM students WHERE class_id = %s", (class_id,))
    rows = cursor.fetchall()
    cursor.close()
    conn.close()
    return pd.DataFrame(rows)

@app.route("/student/<class_name>/<int:student_id>/edit", methods=["POST"])

# Concurrency note: this route uses last-write-wins. Each edit overwrites the
# student's full_data JSON blob as one unit, so if two tabs/users edit the same
# student at nearly the same time, whichever request's UPDATE runs last silently
# wins and the other edit is lost. Accepted for this system's scale (a single
# lecturer editing their own class, rarely concurrently) — flagged as a known
# limitation rather than solved with locking/versioning.
def edit_student(class_name, student_id):
    teacher_id = session["user_id"]
    classes_store = get_teacher_classes(teacher_id)

    if class_name not in classes_store:
        flash("Class not found or you don't have permission to edit it.")
        return redirect(url_for("dashboard_page"))

    class_info = classes_store[class_name]
    class_id = class_info["id"]

    # Validate every submitted field before touching anything
    new_values = {}
    for field, rules in EDITABLE_STUDENT_FIELDS.items():
        raw = request.form.get(field)
        if raw is None or raw.strip() == "":
            continue
        if rules["type"] == "int":
            try:
                value = int(raw)
            except ValueError:
                flash(f"'{field}' must be a whole number.")
                return redirect(url_for("student_detail", class_name=class_name, student_id=student_id))
            if not (rules["min"] <= value <= rules["max"]):
                flash(f"'{field}' must be between {rules['min']} and {rules['max']}.")
                return redirect(url_for("student_detail", class_name=class_name, student_id=student_id))
            new_values[field] = value
        elif rules["type"] == "yesno":
            new_values[field] = 1 if raw == "yes" else 0

    if not new_values:
        flash("No changes were submitted.")
        return redirect(url_for("student_detail", class_name=class_name, student_id=student_id))

    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        cursor.execute(
            "SELECT id, full_data, risk_tier FROM students WHERE class_id = %s AND student_number = %s",
            (class_id, student_id),
        )
        row = cursor.fetchone()

        if row is None:
            cursor.close()
            conn.close()
            flash("Student not found.")
            return redirect(url_for("dashboard_page"))

        old_tier = row["risk_tier"]
        student_dict = json.loads(row["full_data"])
        student_dict.update(new_values)

        # If test2 was just submitted, record the actual outcome for predicted-vs-actual
        # comparison. This does NOT touch risk_probability/risk_tier below — test2 is
        # excluded from feature_cols on purpose, so the original prediction (made before
        # test2 existed) stays intact; only the actual result is recorded alongside it.
        if "test2" in new_values:
            student_dict["actual_at_risk"] = int(new_values["test2"] < 10)

        # Stage 2: once test2 exists (whether updated just now or already on file) and
        # the final-exam model is available, compute a forward-looking prediction of
        # final exam risk. No actual final exam score is needed for this — it's shown
        # alongside the original early-risk prediction, not instead of it.
        if final_model is not None and student_dict.get("test2") is not None:
            X_row_final = pd.DataFrame([student_dict]).reindex(columns=final_feature_cols, fill_value=0)
            final_probability = float(final_model.predict_proba(X_row_final)[0][1])
            student_dict["final_risk_probability"] = final_probability
            student_dict["final_risk_tier"] = tier_from_probability_final(final_probability)

        # Recompute risk using the updated values
        X_row = pd.DataFrame([student_dict]).reindex(columns=feature_cols, fill_value=0)
        new_probability = float(model.predict_proba(X_row)[0][1])
        new_tier = tier_from_probability(new_probability)

        student_dict["risk_probability"] = new_probability
        student_dict["risk_tier"] = new_tier

        cursor.execute(
            "UPDATE students SET risk_probability = %s, risk_tier = %s, full_data = %s WHERE id = %s",
            (new_probability, new_tier, json.dumps(student_dict), row["id"]),
        )

        # If the tier changed, the class-level aggregate counts are now stale — recompute them
        if new_tier != old_tier:
            cursor.execute(
                "SELECT risk_tier FROM students WHERE class_id = %s",
                (class_id,),
            )
            all_tiers = [r["risk_tier"] for r in cursor.fetchall()]
            total = len(all_tiers)
            low_count = sum(1 for t in all_tiers if t == "Low")
            medium_count = sum(1 for t in all_tiers if t == "Medium")
            high_count = sum(1 for t in all_tiers if t == "High")
            at_risk_percentage = round((high_count / total) * 100, 1) if total > 0 else 0

            cursor.execute(
                """UPDATE classes SET at_risk_count = %s, not_at_risk_count = %s, at_risk_percentage = %s,
                   low_count = %s, medium_count = %s, high_count = %s WHERE id = %s""",
                (high_count, total - high_count, at_risk_percentage, low_count, medium_count, high_count, class_id),
            )

        conn.commit()
        cursor.close()
        conn.close()
    except Exception as e:
        print(f"Student edit error: {e}")
        flash("Something went wrong while saving the changes. Please try again.")
        return redirect(url_for("student_detail", class_name=class_name, student_id=student_id))

    log_event(
        "student_record_edited",
        detail=f"Student {student_id} in {class_name}: {', '.join(f'{k}={v}' for k, v in new_values.items())}"
        + (f" (tier changed {old_tier}->{new_tier})" if new_tier != old_tier else "")
    )

    tier_note = f" Risk tier updated from {old_tier} to {new_tier}." if new_tier != old_tier else ""
    flash(f"Student record updated successfully.{tier_note}", "success")
    return redirect(url_for("student_detail", class_name=class_name, student_id=student_id))

@app.route("/settings", methods=["GET", "POST"])
def settings_page():
    if request.method == "POST":
        notify_at_risk = 1 if request.form.get("notify_at_risk") == "on" else 0
        notify_warnings = 1 if request.form.get("notify_warnings") == "on" else 0
        notify_performance = 1 if request.form.get("notify_performance") == "on" else 0
        view = request.form.get("default_view", "overall")
        if view not in ("overall", "recent"):
            view = "overall"
        try:
            conn = get_db_connection()
            cursor = conn.cursor()
            cursor.execute(
                """UPDATE users SET notify_at_risk = %s, notify_warnings = %s, notify_performance = %s,
                   default_view = %s WHERE id = %s""",
                (notify_at_risk, notify_warnings, notify_performance, view, session["user_id"]),
            )
            conn.commit()
            cursor.close()
            conn.close()
        except Exception as e:
            print(f"Settings save error: {e}")
            flash("Could not save your settings. Please try again.")
            return redirect(url_for("settings_page"))
        log_event("settings_changed")
        flash("Settings updated successfully.", "success")
        return redirect(url_for("settings_page"))
    return render_template("settings.html")

@app.route("/settings/update-name", methods=["POST"])
def update_name():
    new_name = request.form.get("new_name", "").strip()

    if not new_name or len(new_name) > 100:
        flash("Please enter a valid name (1-100 characters).")
        return redirect(url_for("settings_page"))

    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            "UPDATE users SET name = %s WHERE id = %s",
            (new_name, session["user_id"]),
        )
        conn.commit()
        cursor.close()
        conn.close()
    except Exception as e:
        print(f"Name update error: {e}")
        flash("Could not update your name. Please try again.")
        return redirect(url_for("settings_page"))

    session["user_name"] = new_name
    log_event("name_updated", detail=f"Changed to: {new_name}")
    flash("Your name has been updated.", "success")
    return redirect(url_for("settings_page"))

@app.route("/settings/change-password", methods=["POST"])
def change_password():
    current_password = request.form.get("current_password", "")
    new_password = request.form.get("new_password", "")
    confirm_password = request.form.get("confirm_password", "")

    if not current_password or not new_password or not confirm_password:
        flash("Please fill in all password fields.")
        return redirect(url_for("settings_page"))

    if new_password != confirm_password:
        flash("New passwords do not match.")
        return redirect(url_for("settings_page"))

    if len(new_password) > 128:
        flash("Password must be 128 characters or fewer.")
        return redirect(url_for("settings_page"))

    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        cursor.execute(
            "SELECT id, name, email, password_hash FROM users WHERE id = %s",
            (session["user_id"],),
        )
        user = cursor.fetchone()
        cursor.close()
        conn.close()
    except Exception as e:
        print(f"Change password lookup error: {e}")
        flash("Something went wrong. Please try again.")
        return redirect(url_for("settings_page"))

    if user is None or not check_password_hash(user["password_hash"], current_password):
        log_event("password_change_rejected", False, detail="incorrect current password")
        flash("Your current password is incorrect.")
        return redirect(url_for("settings_page"))

    password_errors = validate_password_strength(new_password, name=user["name"], email=user["email"])
    if password_errors:
        flash(" ".join(password_errors))
        return redirect(url_for("settings_page"))

    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            "UPDATE users SET password_hash = %s, failed_attempts = 0, locked_until = NULL WHERE id = %s",
            (generate_password_hash(new_password), user["id"]),
        )
        conn.commit()
        cursor.close()
        conn.close()
    except Exception as e:
        print(f"Change password error: {e}")
        flash("Something went wrong. Please try again.")
        return redirect(url_for("settings_page"))

    log_event("password_changed", user_id=user["id"], email=user["email"])
    flash("Your password has been changed successfully.", "success")
    return redirect(url_for("settings_page"))

@app.route("/help")
def help_page():
    return render_template(
        "help.html",
        high_cut=round(RISK_THRESHOLD * 100),
        low_cut=round(LOW_CUTOFF * 100),
    )

@app.route("/register", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not name or not email or not password or not confirm_password:
            return render_template("register.html", errors=["Please fill in all fields."], name=name, email=email)

        if len(name) > 100 or len(email) > 255 or not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
            return render_template("register.html", errors=["Please enter a valid name and email address."], name=name, email=email)

        if password != confirm_password:
            return render_template("register.html", errors=["Passwords do not match."], name=name, email=email)

        if len(password) > 128:
            return render_template("register.html", errors=["Password must be 128 characters or fewer."], name=name, email=email)

        password_errors = validate_password_strength(password, name=name, email=email)
        if password_errors:
            return render_template("register.html", errors=password_errors, name=name, email=email)

        generic_message = "Account created! Please check your email to verify your account before logging in."

        try:
            conn = get_db_connection()
            cursor = conn.cursor()
            cursor.execute("SELECT id FROM users WHERE email = %s", (email,))
            existing_user = cursor.fetchone()

            if existing_user:
                cursor.close()
                conn.close()
                # Same on-screen answer as a new signup, so attackers can't discover which emails have accounts.
                # The real owner is told by email instead.
                html = f"""
                <p>Hello,</p>
                <p>Someone tried to register an EduHelp account with this email address, but an account already exists.</p>
                <p>If it was you, you can <a href="{external_url('login')}">log in</a> or
                <a href="{external_url('forgot_password')}">reset your password</a>.</p>
                <p>If it wasn't you, you can ignore this email.</p>
                <p>Best regards,<br>EduHelp</p>
                """
                send_email_async(email, "EduHelp account notice", html)
                log_event("register_existing_email", False, email=email)
                flash(generic_message, "success")
                return redirect(url_for("login"))

            verification_token = secrets.token_urlsafe(32)
            password_hash = generate_password_hash(password)
            cursor.execute(
                "INSERT INTO users (name, email, password_hash, verification_token) VALUES (%s, %s, %s, %s)",
                (name, email, password_hash, verification_token)
            )
            new_teacher_id = cursor.lastrowid
            conn.commit()
            cursor.close()
            conn.close()
            seed_default_subjects(new_teacher_id)

        except Exception as e:
            print(f"Registration error: {e}")
            flash("Something went wrong. Please try again.")
            return redirect(url_for("register"))

        verify_link = external_url("verify_email", token=verification_token)
        html = f"""
        <p>Hello {escape(name)},</p>
        <p>Is this your account registering for EduHelp?</p>
        <p>If this is correct, please verify your account by clicking the link below:</p>
        <p><a href="{verify_link}">Verify My Account</a></p>
        <p>If you did not create this account, you can safely ignore this email.</p>
        <p>Best regards,<br>EduHelp</p>
        """
        send_email_async(email, "Verify Your EduHelp Account", html)
        log_event("register", email=email)

        flash(generic_message, "success")
        return redirect(url_for("login"))

    return render_template("register.html")

@app.route("/verify-email/<token>")
def verify_email(token):
    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        cursor.execute("SELECT id, is_verified FROM users WHERE verification_token = %s", (token,))
        user = cursor.fetchone()

        if user is None:
            cursor.close()
            conn.close()
            return render_template("verify_result.html", success=False, message="This verification link is invalid or has already been used.")

        if user["is_verified"]:
            cursor.close()
            conn.close()
            return render_template("verify_result.html", success=True, message="Your account is already verified. You can log in now.")

        cursor.execute("UPDATE users SET is_verified = TRUE WHERE id = %s", (user["id"],))
        conn.commit()
        cursor.close()
        conn.close()
    except Exception as e:
        print(f"Verification error: {e}")
        return render_template("verify_result.html", success=False, message="Something went wrong. Please try again.")
    
    log_event("email_verified", user_id=user["id"])
    return render_template("verify_result.html", success=True, message="Your account has been verified successfully!")

@app.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not email or not password:
            flash("Please enter both email and password.")
            return redirect(url_for("login"))

        try:
            conn = get_db_connection()
            cursor = conn.cursor(dictionary=True)
            cursor.execute("SELECT * FROM users WHERE email = %s", (email,))
            user = cursor.fetchone()
            cursor.close()
            conn.close()
        except Exception as e:
            print(f"Login error: {e}")
            flash("Something went wrong. Please try again.")
            return redirect(url_for("login"))

        generic_error = "Incorrect email or password."

        if user is None:
            check_password_hash(DUMMY_HASH, password)   # same timing as a real check
            log_event("login_failed", False, email=email, detail="unknown email")
            flash("This email is not yet registered. Please sign up.")
            return redirect(url_for("login"))

        if user["locked_until"] and datetime.now() < user["locked_until"]:
            minutes_left = int((user["locked_until"] - datetime.now()).total_seconds() / 60) + 1
            log_event("login_blocked", False, user_id=user["id"], email=email, detail="account locked")
            flash(f"Too many failed attempts. Please try again in {minutes_left} minute(s).")
            return redirect(url_for("login"))

        if user["locked_until"] and datetime.now() >= user["locked_until"]:
            # The lock has expired, so start counting from zero again
            conn = get_db_connection()
            cursor = conn.cursor()
            cursor.execute("UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = %s", (user["id"],))
            conn.commit()
            cursor.close()
            conn.close()
            user["failed_attempts"] = 0
            user["locked_until"] = None

        if not check_password_hash(user["password_hash"], password):
            new_attempts = user["failed_attempts"] + 1

            conn = get_db_connection()
            cursor = conn.cursor()
            if new_attempts >= 5:
                lock_time = datetime.now() + timedelta(minutes=15)
                cursor.execute(
                    "UPDATE users SET failed_attempts = %s, locked_until = %s WHERE id = %s",
                    (new_attempts, lock_time, user["id"])
                )
                conn.commit()
                cursor.close()
                conn.close()
                log_event("account_locked", False, user_id=user["id"], email=email, detail="5 failed attempts")
                flash("Too many failed attempts. Your account is locked for 15 minutes.")
                return redirect(url_for("login"))

            cursor.execute("UPDATE users SET failed_attempts = %s WHERE id = %s", (new_attempts, user["id"]))
            conn.commit()
            cursor.close()
            conn.close()
            log_event("login_failed", False, user_id=user["id"], email=email, detail=f"attempt {new_attempts}")

            remaining = 5 - new_attempts
            flash(f"{generic_error} Warning: this is attempt {new_attempts} of 5 — your account will be locked for 15 minutes after {remaining} more failed attempt{'s' if remaining != 1 else ''}.")
            return redirect(url_for("login"))

        # Correct password: reset the failed-attempts counter
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = %s", (user["id"],))
        conn.commit()
        cursor.close()
        conn.close()

        if not user["is_verified"]:
            log_event("login_blocked", False, user_id=user["id"], email=email, detail="email not verified")
            flash("Please verify your account first. Check your email for the verification link.")
            return redirect(url_for("login"))

        remember_me = "remember_me" in request.form

        if remember_me and user["has_logged_in_before"]:
            session.clear()   # fresh session on login
            session.permanent = True
            session["user_id"] = user["id"]
            session["user_name"] = user["name"]
            session["user_email"] = user["email"]
            session["user_role"] = user["role"]
            log_event("login_success", user_id=user["id"], email=email, detail="remembered device, 2FA skipped")
            flash(f"Welcome back, {user['name']}!", "success")
            return redirect(url_for("home"))

        # First login ever, or not remembered: require a 2FA code by email
        code = f"{secrets.randbelow(1000000):06d}"
        expires = datetime.now() + timedelta(minutes=10)

        try:
            conn = get_db_connection()
            cursor = conn.cursor()
            cursor.execute(
                "UPDATE users SET two_fa_code = %s, two_fa_expires = %s, two_fa_attempts = 0 WHERE id = %s",
                (hash_code(code), expires, user["id"])
            )
            conn.commit()
            cursor.close()
            conn.close()
        except Exception as e:
            print(f"2FA code save error: {e}")
            flash("Something went wrong. Please try again.")
            return redirect(url_for("login"))

        html = f"""
        <p>Hello {escape(user['name'])},</p>
        <p>Your EduHelp login verification code is:</p>
        <h2 style="letter-spacing:4px;">{code}</h2>
        <p>This code expires in 10 minutes. If you did not attempt to log in, please ignore this email.</p>
        <p>Best regards,<br>EduHelp</p>
        """
        send_email_raw(user["email"], "Your EduHelp Login Code", html)
        log_event("2fa_code_sent", user_id=user["id"], email=email)

        session["pending_user_id"] = user["id"]
        session["pending_remember_me"] = remember_me
        return redirect(url_for("verify_login_code"))

    return render_template("login.html")

MAX_2FA_ATTEMPTS = 5

@app.route("/verify-login-code", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def verify_login_code():
    if "pending_user_id" not in session:
        flash("Please log in again.")
        return redirect(url_for("login"))

    if request.method == "POST":
        entered_code = request.form.get("code", "").strip()

        try:
            conn = get_db_connection()
            cursor = conn.cursor(dictionary=True)
            cursor.execute(
                "SELECT id, name, email, role, two_fa_code, two_fa_expires, two_fa_attempts FROM users WHERE id = %s",
                (session["pending_user_id"],)
            )
            user = cursor.fetchone()
            cursor.close()
            conn.close()
        except Exception as e:
            print(f"2FA verify error: {e}")
            flash("Something went wrong. Please try again.")
            return redirect(url_for("verify_login_code"))

        if user is None:
            flash("Something went wrong. Please log in again.")
            return redirect(url_for("login"))

        if user["two_fa_expires"] is None or datetime.now() > user["two_fa_expires"] or not user["two_fa_code"]:
            flash("This code has expired. Please log in again to receive a new one.")
            session.pop("pending_user_id", None)
            return redirect(url_for("login"))

        if user["two_fa_attempts"] >= MAX_2FA_ATTEMPTS:
            conn = get_db_connection()
            cursor = conn.cursor()
            cursor.execute("UPDATE users SET two_fa_code = NULL, two_fa_expires = NULL WHERE id = %s", (user["id"],))
            conn.commit()
            cursor.close()
            conn.close()
            log_event("2fa_locked", False, user_id=user["id"], email=user["email"], detail="too many wrong codes")
            session.pop("pending_user_id", None)
            flash("Too many incorrect codes. Please log in again.")
            return redirect(url_for("login"))

        if not hmac.compare_digest(hash_code(entered_code), user["two_fa_code"]):
            conn = get_db_connection()
            cursor = conn.cursor()
            cursor.execute("UPDATE users SET two_fa_attempts = two_fa_attempts + 1 WHERE id = %s", (user["id"],))
            conn.commit()
            cursor.close()
            conn.close()
            log_event("2fa_failed", False, user_id=user["id"], email=user["email"])
            flash("Incorrect code. Please try again.")
            return redirect(url_for("verify_login_code"))

        # Code correct: clear it so it can't be reused, and mark first login done
        try:
            conn = get_db_connection()
            cursor = conn.cursor()
            cursor.execute(
                """UPDATE users SET two_fa_code = NULL, two_fa_expires = NULL, two_fa_attempts = 0,
                   has_logged_in_before = TRUE WHERE id = %s""",
                (user["id"],)
            )
            conn.commit()
            cursor.close()
            conn.close()
        except Exception as e:
            print(f"2FA clear error: {e}")

        remember_me = session.get("pending_remember_me", False)
        session.clear()   # fresh session on login
        session.permanent = remember_me
        session["user_id"] = user["id"]
        session["user_name"] = user["name"]
        session["user_email"] = user["email"]
        session["user_role"] = user["role"]

        log_event("login_success", user_id=user["id"], email=user["email"], detail="2FA passed")
        flash(f"Welcome back, {user['name']}!", "success")
        return redirect(url_for("home"))

    return render_template("verify_login_code.html")

@app.route("/logout")
def logout():
    log_event("logout")
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("login"))

@app.route("/forgot-password", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def forgot_password():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()

        if not email:
            flash("Please enter your email.")
            return redirect(url_for("forgot_password"))

        try:
            conn = get_db_connection()
            cursor = conn.cursor(dictionary=True)
            cursor.execute("SELECT id, name FROM users WHERE email = %s", (email,))
            user = cursor.fetchone()

            if user:
                token = secrets.token_urlsafe(32)
                token_hash = hashlib.sha256(token.encode()).hexdigest()   # only the hash is stored
                expires = datetime.now() + timedelta(minutes=15)
                cursor.execute(
                    "UPDATE users SET reset_token_hash = %s, reset_expires = %s WHERE id = %s",
                    (token_hash, expires, user["id"])
                )
                conn.commit()

                reset_link = external_url("reset_password", token=token)
                html = f"""
                <p>Hello {escape(user['name'])},</p>
                <p>We received a request to reset your EduHelp password. This link works once and expires in 15 minutes:</p>
                <p><a href="{reset_link}">Reset my password</a></p>
                <p>If you did not ask for this, ignore this email. Your password has not changed.</p>
                <p>Best regards,<br>EduHelp</p>
                """
                send_email_async(email, "Reset your EduHelp password", html)
                log_event("password_reset_requested", user_id=user["id"], email=email)
            else:
                log_event("password_reset_requested", False, email=email, detail="unknown email")

            cursor.close()
            conn.close()
        except Exception as e:
            print(f"Forgot password error: {e}")

        # Same answer whether or not the email exists
        flash("If that email is registered, a reset link has been sent. It expires in 15 minutes.", "success")
        return redirect(url_for("login"))

    return render_template("forgot_password.html")


@app.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):
    token_hash = hashlib.sha256(token.encode()).hexdigest()

    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        cursor.execute(
            "SELECT id, name, email, reset_expires FROM users WHERE reset_token_hash = %s",
            (token_hash,)
        )
        user = cursor.fetchone()
        cursor.close()
        conn.close()
    except Exception as e:
        print(f"Reset lookup error: {e}")
        flash("Something went wrong. Please try again.")
        return redirect(url_for("forgot_password"))

    if user is None or user["reset_expires"] is None or datetime.now() > user["reset_expires"]:
        log_event("password_reset_rejected", False, detail="invalid or expired token")
        flash("This reset link is invalid or has expired. Please request a new one.")
        return redirect(url_for("forgot_password"))

    if request.method == "POST":
        new_password = request.form.get("new_password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not new_password or not confirm_password:
            flash("Please fill in both password fields.")
            return redirect(url_for("reset_password", token=token))

        if new_password != confirm_password:
            flash("Passwords do not match.")
            return redirect(url_for("reset_password", token=token))

        if len(new_password) > 128:
            flash("Password must be 128 characters or fewer.")
            return redirect(url_for("reset_password", token=token))

        password_errors = validate_password_strength(new_password, name=user["name"], email=user["email"])
        if password_errors:
            flash(" ".join(password_errors))
            return redirect(url_for("reset_password", token=token))

        try:
            conn = get_db_connection()
            cursor = conn.cursor()
            cursor.execute(
                """UPDATE users SET password_hash = %s, reset_token_hash = NULL, reset_expires = NULL,
                   failed_attempts = 0, locked_until = NULL WHERE id = %s""",
                (generate_password_hash(new_password), user["id"])
            )
            conn.commit()
            cursor.close()
            conn.close()
        except Exception as e:
            print(f"Reset password error: {e}")
            flash("Something went wrong. Please try again.")
            return redirect(url_for("reset_password", token=token))

        log_event("password_reset_completed", user_id=user["id"], email=user["email"])
        flash("Your password has been changed successfully. Please log in.", "success")
        return redirect(url_for("login"))

    return render_template("reset_password.html")

@app.route("/model-performance")
def model_performance_page():
    return render_template("model_performance.html", metrics=MODEL_METRICS)

@app.route("/security-log")
def security_log():
    if not is_admin():
        abort(404)
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute(
        """SELECT created_at, event, success, email, user_id, ip, detail
           FROM security_events ORDER BY id DESC LIMIT 200"""
    )
    events = cursor.fetchall()
    cursor.close()
    conn.close()
    return render_template("security_log.html", events=events)

#@app.errorhandler(Exception)
#def handle_unexpected_error(e):
#   return "Something went wrong while processing your request. Please check your file and try again, or contact support if the problem continues.", 500

if __name__ == "__main__":
    app.run(debug=os.getenv("FLASK_DEBUG") == "1")
