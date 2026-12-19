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
import time
import logging
from logging.handlers import RotatingFileHandler
from html import escape
from flask import abort, g, has_request_context
import functools
import contextlib
from flask_wtf.csrf import CSRFProtect, CSRFError
from itsdangerous import URLSafeTimedSerializer, BadSignature

from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

app = Flask(__name__)

# Errors and events go to the console AND a rotating file (logs/eduhelp.log, 5 x 1 MB),
# with timestamps and full tracebacks — print() lost both once the terminal closed.
logger = logging.getLogger("eduhelp")
if not logger.handlers:
    os.makedirs("logs", exist_ok=True)
    _log_format = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    for _handler in (logging.StreamHandler(), RotatingFileHandler("logs/eduhelp.log", maxBytes=1_000_000, backupCount=5, encoding="utf-8")):
        _handler.setFormatter(_log_format)
        logger.addHandler(_handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False

EMAIL_SEND_ATTEMPTS = 3

app.secret_key = os.getenv("SECRET_KEY")
if not app.secret_key:
    raise RuntimeError("SECRET_KEY is missing. Add it to your .env file.")

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=(os.getenv("HTTPS_ENABLED") == "1"),
    MAX_CONTENT_LENGTH=5 * 1024 * 1024,
    # A remembered session lasts 7 days; after that the password is needed again
    # (2FA is still skipped on a trusted device — see TRUSTED_DEVICE_DAYS).
    PERMANENT_SESSION_LIFETIME=timedelta(days=7),
    WTF_CSRF_TIME_LIMIT=None,
)
csrf = CSRFProtect(app)

limiter = Limiter(get_remote_address, app=app, default_limits=[], storage_uri="memory://")

def error_page(code, heading, message):
    return render_template("error.html", code=code, heading=heading, message=message), code


@app.errorhandler(404)
def page_not_found(e):
    return error_page(404, "Page not found",
                      "That page doesn't exist, or the class or student it pointed to has been deleted.")


@app.errorhandler(429)
def too_many_requests(e):
    return error_page(429, "Too many requests", "Please wait a minute and try again.")


@app.errorhandler(500)
def internal_error(e):
    # Only unexpected failures reach here (expected ones already show a message on the
    # page they came from). The full error goes to the log, never to the browser.
    original = getattr(e, "original_exception", None) or e
    logger.error("Unhandled error on %s %s", request.method, request.path, exc_info=original)
    if isinstance(original, mysql.connector.Error):
        return error_page(500, "Can't reach the database",
                          "EduHelp can't reach its database right now. Your data is safe. Please try again in a minute.")
    return error_page(500, "Something went wrong",
                      "EduHelp hit an unexpected problem and couldn't finish this. Please try again. "
                      "If it keeps happening, tell the system administrator what you were doing.")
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
    allowed_routes = ["login", "register", "forgot_password", "reset_password", "verify_email", "verify_login_code",
                      "request_unlock", "unlock_account", "static"]
    if request.endpoint not in allowed_routes and "user_id" not in session:
        return redirect(url_for("login"))
    # A session opened before the password was changed or reset is signed out, so a
    # stolen or forgotten signed-in browser stops working once the owner changes it.
    if "user_id" in session and request.endpoint != "static" and not session_password_current():
        session.clear()
        flash("Your password was changed, so you've been signed out. Please sign in again.")
        return redirect(url_for("login"))


def session_password_current():
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT password_hash FROM users WHERE id = %s", (session["user_id"],))
        row = cursor.fetchone()
        cursor.close()
        conn.close()
    except Exception:
        logger.exception("Session check error")
        return True  # don't lock everyone out if the database hiccups
    if row is None:
        return False  # account no longer exists
    return hmac.compare_digest(str(session.get("pw_fp", "")), password_fingerprint(row[0]))

EMAIL_ADDRESS = os.getenv("EMAIL_ADDRESS")
EMAIL_APP_PASSWORD = os.getenv("EMAIL_APP_PASSWORD")
STUDENT_ALERT_EMAIL = os.getenv("STUDENT_ALERT_EMAIL")
EMAILS_ENABLED = True  # Set to True to actually send emails
# Mail server: Gmail by default; point these at the institution's server for real use.
SMTP_HOST = os.getenv("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
# A personal Gmail account can send about 500 emails a day. Bulk notify emails stop
# before the limit, keeping EMAIL_AUTH_RESERVE free so login codes and password
# resets always go out.
EMAIL_DAILY_LIMIT = int(os.getenv("EMAIL_DAILY_LIMIT", "500"))
EMAIL_AUTH_RESERVE = 20
# Security events older than this are deleted automatically (data retention).
SECURITY_EVENT_KEEP_DAYS = 183
# In-app notifications (the bell) older than this are deleted automatically. Unread ones
# are kept longer so a lecturer back from a week away still sees them.
NOTIFICATION_KEEP_DAYS = 7
UNREAD_NOTIFICATION_KEEP_DAYS = 30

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


def ensure_schema():
    """Create tables added after the original schema. IF NOT EXISTS makes this safe to
    run on every startup, against both the real and the test database."""
    conn = get_db_connection()
    cursor = conn.cursor()
    # Snapshot of a deleted class (row + students + intervention history) so the
    # deletion can be undone for DELETED_CLASS_KEEP_DAYS.
    cursor.execute(
        """CREATE TABLE IF NOT EXISTS deleted_classes (
               id INT AUTO_INCREMENT PRIMARY KEY,
               original_class_id INT NOT NULL,
               teacher_id INT NOT NULL,
               deleted_by INT NOT NULL,
               class_name VARCHAR(255) NOT NULL,
               semester VARCHAR(100),
               subject VARCHAR(255),
               snapshot LONGTEXT NOT NULL,
               deleted_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
               INDEX (teacher_id, deleted_at)
           )"""
    )
    # One row per email actually sent, to keep bulk sending under EMAIL_DAILY_LIMIT.
    cursor.execute(
        """CREATE TABLE IF NOT EXISTS email_sends (
               id INT AUTO_INCREMENT PRIMARY KEY,
               sent_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
               INDEX (sent_at)
           )"""
    )
    # Students at risk now per class (see AT_RISK_NOW_STATUSES), stored next to the
    # early-tier counts so the homepage, bell and Overall dashboard can read it cheaply.
    cursor.execute(
        """SELECT COUNT(*) FROM information_schema.columns
           WHERE table_schema = DATABASE() AND table_name = 'classes' AND column_name = 'at_risk_now_count'"""
    )
    if cursor.fetchone()[0] == 0:
        # NULL until counted: backfill_at_risk_now_counts() fills it in once the models load
        cursor.execute("ALTER TABLE classes ADD COLUMN at_risk_now_count INT NULL DEFAULT NULL")
    # New sign-ups wait for an Admin to approve them (see register). DEFAULT 1 keeps every
    # account that existed before this column as approved.
    cursor.execute(
        """SELECT COUNT(*) FROM information_schema.columns
           WHERE table_schema = DATABASE() AND table_name = 'users' AND column_name = 'is_approved'"""
    )
    if cursor.fetchone()[0] == 0:
        cursor.execute("ALTER TABLE users ADD COLUMN is_approved TINYINT(1) NOT NULL DEFAULT 1")
    conn.commit()
    cursor.close()
    conn.close()


_last_purge_date = None

def purge_old_records():
    """Data retention: delete security events older than SECURITY_EVENT_KEEP_DAYS,
    read notifications older than NOTIFICATION_KEEP_DAYS (unread: UNREAD_NOTIFICATION_KEEP_DAYS)
    and email-count rows older than 2 days. Runs at startup and then once a day."""
    global _last_purge_date
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("DELETE FROM security_events WHERE created_at < %s",
                       (datetime.now() - timedelta(days=SECURITY_EVENT_KEEP_DAYS),))
        events_deleted = cursor.rowcount
        cursor.execute("DELETE FROM notifications WHERE is_read = 1 AND created_at < %s",
                       (datetime.now() - timedelta(days=NOTIFICATION_KEEP_DAYS),))
        cursor.execute("DELETE FROM notifications WHERE created_at < %s",
                       (datetime.now() - timedelta(days=UNREAD_NOTIFICATION_KEEP_DAYS),))
        cursor.execute("DELETE FROM email_sends WHERE sent_at < %s", (datetime.now() - timedelta(days=2),))
        conn.commit()
        cursor.close()
        conn.close()
        _last_purge_date = datetime.now().date()
        if events_deleted:
            logger.info("Retention: deleted %d security event(s) older than %d days", events_deleted, SECURITY_EVENT_KEEP_DAYS)
    except Exception:
        logger.exception("Retention purge error")


@app.before_request
def daily_purge():
    if _last_purge_date != datetime.now().date():
        purge_old_records()


ensure_schema()
purge_old_records()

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
            "at_risk_now_count": row.get("at_risk_now_count") or 0,
            "data": None,  # loaded separately, only when actually needed (see below)
        }

    cursor.close()
    conn.close()
    return result

def read_once_per_dashboard(fn):
    """While a dashboard page is being built (build_dashboard_context turns this on),
    each class's data is read from the database once and reused by every chart, count
    and alert, instead of up to four times. Callers get their own copy, so one can't
    change what another sees. Outside a dashboard build it reads as normal."""
    @functools.wraps(fn)
    def wrapper(class_id):
        cache = g.get("class_read_cache") if has_request_context() else None
        if cache is None:
            return fn(class_id)
        key = (fn.__name__, class_id)
        if key not in cache:
            cache[key] = fn(class_id)
        value = cache[key]
        return value.copy() if isinstance(value, pd.DataFrame) else [dict(row) for row in value]
    return wrapper


@read_once_per_dashboard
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

@read_once_per_dashboard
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
             JSON_UNQUOTE(JSON_EXTRACT(s.full_data, '$.final_risk_tier')) AS final_risk_tier,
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

def build_email(to_address, subject, html_body):
    msg = MIMEText(html_body, "html")
    msg["Subject"] = subject
    msg["From"] = EMAIL_ADDRESS
    msg["To"] = to_address
    return msg


def send_email_raw(to_address, subject, html_body):
    """Actually sends an email — always fires, regardless of any setting.
    Used for critical auth emails (login codes, verification, password reset)."""
    msg = build_email(to_address, subject, html_body)

    # Retry brief network/server hiccups (1s, then 2s), but never retry errors that
    # won't fix themselves — wrong credentials or a rejected address.
    permanent_errors = (smtplib.SMTPAuthenticationError, smtplib.SMTPRecipientsRefused, smtplib.SMTPSenderRefused)
    for attempt in range(1, EMAIL_SEND_ATTEMPTS + 1):
        try:
            with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=15) as server:
                server.starttls()
                server.login(EMAIL_ADDRESS, EMAIL_APP_PASSWORD)
                server.send_message(msg)
            record_email_sent()
            return True
        except permanent_errors as e:
            logger.error("Email to %s not sent (permanent error, not retried): %s", to_address, e)
            return False
        except Exception as e:
            if attempt == EMAIL_SEND_ATTEMPTS:
                logger.error("Email to %s failed after %d attempts: %s", to_address, attempt, e)
                return False
            logger.warning("Email to %s failed (attempt %d of %d), retrying: %s", to_address, attempt, EMAIL_SEND_ATTEMPTS, e)
            time.sleep(attempt)
    return False


def record_email_sent():
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("INSERT INTO email_sends () VALUES ()")
        conn.commit()
        cursor.close()
        conn.close()
    except Exception:
        logger.exception("Email count error")


def emails_left_today():
    """How many more emails can go out today before EMAIL_DAILY_LIMIT."""
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM email_sends WHERE sent_at >= %s",
                       (datetime.combine(datetime.now().date(), datetime.min.time()),))
        sent_today = cursor.fetchone()[0]
        cursor.close()
        conn.close()
    except Exception:
        logger.exception("Email count error")
        sent_today = 0
    return max(0, EMAIL_DAILY_LIMIT - sent_today)


def bulk_email_budget():
    """Emails a bulk notify may still send today, leaving room for login codes and resets."""
    return max(0, emails_left_today() - EMAIL_AUTH_RESERVE)


def reserve_bulk_email_slot():
    """Claim one of today's bulk email slots, or return None if they're used up. The
    count-and-claim runs under a MySQL named lock, so two lecturers notifying at the
    same moment can't both spend the same last slots."""
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        cursor.execute("SELECT GET_LOCK('eduhelp_email_budget', 10)")
        if cursor.fetchone()[0] != 1:
            return None
        try:
            cursor.execute("SELECT COUNT(*) FROM email_sends WHERE sent_at >= %s",
                           (datetime.combine(datetime.now().date(), datetime.min.time()),))
            if cursor.fetchone()[0] >= EMAIL_DAILY_LIMIT - EMAIL_AUTH_RESERVE:
                return None
            cursor.execute("INSERT INTO email_sends () VALUES ()")
            conn.commit()
            return cursor.lastrowid
        finally:
            cursor.execute("SELECT RELEASE_LOCK('eduhelp_email_budget')")
            cursor.fetchone()
    finally:
        cursor.close()
        conn.close()


def release_bulk_email_slot(slot):
    """Give back a reserved slot whose email didn't go out."""
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("DELETE FROM email_sends WHERE id = %s", (slot,))
        conn.commit()
        cursor.close()
        conn.close()
    except Exception:
        logger.exception("Email count error")


# A notify batch gives up on the rest after this many emails in a row fail, so a mail
# outage costs the lecturer seconds, not most of a minute per student.
BULK_STOP_AFTER_FAILURES = 3
BULK_RETRY_PAUSE_SECONDS = 1


class BulkMailer:
    """Sends one notify batch over a single connection to the mail server (one login for
    the whole batch, not one per email). It stops trying, and reports every later email
    as "stopped", when the login or sender is refused, the server can't be reached at
    all, or BULK_STOP_AFTER_FAILURES emails fail in a row. Use as `with BulkMailer() as mailer:`."""

    def __init__(self):
        self.server = None
        self.connected_once = False
        self.failures_in_a_row = 0
        self.stopped = False

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    def close(self):
        if self.server is not None:
            try:
                self.server.quit()
            except Exception:
                pass
            self.server = None

    def _transmit(self, msg):
        """Send one message, connecting and logging in first if no connection is open."""
        if self.server is None:
            server = smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=15)
            try:
                server.starttls()
                server.login(EMAIL_ADDRESS, EMAIL_APP_PASSWORD)
            except Exception:
                server.close()
                raise
            self.server = server
            self.connected_once = True
        self.server.send_message(msg)

    def _deliver(self, to_address, msg):
        for attempt in (1, 2):
            try:
                self._transmit(msg)
                self.failures_in_a_row = 0
                return True
            except (smtplib.SMTPAuthenticationError, smtplib.SMTPSenderRefused) as e:
                # Wrong credentials or sender: every later email would fail the same way
                logger.error("Notify emails stopped: the mail server refused the login or sender: %s", e)
                self.stopped = True
                return False
            except smtplib.SMTPRecipientsRefused as e:
                # Only this address is bad; the connection is still fine for the others
                logger.error("Email to %s refused by the mail server: %s", to_address, e)
                return False
            except Exception as e:
                logger.warning("Email to %s failed (attempt %d of 2): %s", to_address, attempt, e)
                self.close()
                if attempt == 1:
                    time.sleep(BULK_RETRY_PAUSE_SECONDS)
        self.failures_in_a_row += 1
        if not self.connected_once or self.failures_in_a_row >= BULK_STOP_AFTER_FAILURES:
            logger.error("Notify emails stopped: the mail server couldn't be reached or kept failing")
            self.stopped = True
        return False

    def send(self, to_address, subject, html_body):
        """Send one notify email within today's limit. Returns "sent", "failed" (the slot
        is given back), "limited" (today's bulk emails are used up) or "stopped" (not
        tried, because this batch has already given up)."""
        if self.stopped:
            return "stopped"
        slot = reserve_bulk_email_slot()
        if slot is None:
            return "limited"
        if self._deliver(to_address, build_email(to_address, subject, html_body)):
            return "sent"
        release_bulk_email_slot(slot)
        return "failed"

def verify_file_hash(path, env_name):
    expected = (os.getenv(env_name) or "").strip().lower()
    if not expected:
        raise RuntimeError(f"{env_name} is missing from .env, so {path} cannot be verified.")
    with open(path, "rb") as f:
        actual = hashlib.sha256(f.read()).hexdigest()
    if not hmac.compare_digest(actual, expected):
        raise RuntimeError(
            f"Integrity check FAILED for {path}. The file was changed. Refusing to load it. "
            f"If you retrained the model on purpose, update {env_name} in .env with the hash the "
            f"training script printed (see README, 'Retraining the models')."
        )

verify_file_hash("models/best_model.joblib", "MODEL_SHA256")
verify_file_hash("models/feature_cols.joblib", "FEATURES_SHA256")

model = joblib.load("models/best_model.joblib")
feature_cols = joblib.load("models/feature_cols.joblib")

# Short ID of the exact model file in use (its verified SHA-256), stamped on every
# stored prediction, so a class scored by an older model after a retrain can be
# spotted instead of silently mixing with new results.
MODEL_VERSION = os.getenv("MODEL_SHA256", "").strip().lower()[:12]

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

def wilson_range_pct(successes, total, z=1.96):
    """95% Wilson score interval for a proportion, as whole percentages (low, high).
    Used to show how uncertain recall/precision are on a small test set."""
    if not total:
        return None
    p = successes / total
    denom = 1 + z * z / total
    centre = (p + z * z / (2 * total)) / denom
    half = z * ((p * (1 - p) / total + z * z / (4 * total * total)) ** 0.5) / denom
    return round(100 * max(0.0, centre - half)), round(100 * min(1.0, centre + half))


def metrics_from_saved(saved):
    """Model Performance figures from a threshold JSON written by a training script."""
    return {
        "recall_range": wilson_range_pct(saved["tp"], saved["tp"] + saved["fn"]),
        "precision_range": wilson_range_pct(saved["tp"], saved["tp"] + saved["fp"]),
        "model_name": "Random Forest",
        "accuracy": round(saved["accuracy"] * 100, 2),
        "precision": round(saved["precision"] * 100, 2),
        "recall": round(saved["recall"] * 100, 2),
        "f1_score": round(saved["f1"] * 100, 2),
        "roc_auc": round(saved["roc_auc"] * 100, 1),
        "confusion_matrix": {
            "true_negative": saved["tn"],
            "false_positive": saved["fp"],
            "false_negative": saved["fn"],
            "true_positive": saved["tp"],
        },
        "test_set_size": saved["tn"] + saved["fp"] + saved["fn"] + saved["tp"],
        "threshold": float(saved["threshold"]),
    }

try:
    with open("models/threshold.json") as f:
        _saved = std_json.load(f)
    RISK_THRESHOLD = float(_saved["threshold"])
    MODEL_METRICS = metrics_from_saved(_saved)
except FileNotFoundError:
    logger.warning("threshold.json not found - using default threshold 0.5")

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
FINAL_MODEL_VERSION = None
FINAL_RISK_THRESHOLD = 0.5
FINAL_LOW_CUTOFF = 0.25
FINAL_MODEL_METRICS = None  # shown on Model Performance when the final-exam model is loaded

if os.path.exists(FINAL_MODEL_PATH) and os.path.exists(FINAL_FEATURES_PATH):
    verify_file_hash(FINAL_MODEL_PATH, "FINAL_MODEL_SHA256")
    verify_file_hash(FINAL_FEATURES_PATH, "FINAL_FEATURES_SHA256")
    final_model = joblib.load(FINAL_MODEL_PATH)
    final_feature_cols = joblib.load(FINAL_FEATURES_PATH)
    FINAL_MODEL_VERSION = os.getenv("FINAL_MODEL_SHA256", "").strip().lower()[:12]
    if os.path.exists(FINAL_THRESHOLD_PATH):
        with open(FINAL_THRESHOLD_PATH) as f:
            _final_saved = std_json.load(f)
        FINAL_RISK_THRESHOLD = float(_final_saved["threshold"])
        FINAL_LOW_CUTOFF = FINAL_RISK_THRESHOLD / 2
        FINAL_MODEL_METRICS = metrics_from_saved(_final_saved)
    logger.info("Final-exam risk model loaded. Threshold: %.3f", FINAL_RISK_THRESHOLD)
else:
    logger.warning("Final-exam risk model not found yet — final risk predictions disabled until trained.")

TRAINING_DATA_PATH = "data/train/student-por-train.xlsx"   # both models train on this file
MIN_STUDENTS_FOR_RATE = 20   # fewer students with that Test 2 mark: too few to quote a rate


def load_test2_final_fail_rates(path=TRAINING_DATA_PATH):
    """{Test 2 mark: (students, % of them who failed the final exam)} from the training data,
    so the student page can say what happened to students with the same Test 2 mark.
    Empty if the file isn't there; the page then just leaves that sentence out."""
    try:
        df = pd.read_excel(path, engine="openpyxl", usecols=["test2", "finalexam"]).dropna()
    except Exception:
        logger.warning("Training data not readable (%s): student pages won't quote Test 2 fail rates", path)
        return {}
    return {
        int(mark): (len(group), round((group["finalexam"] < 10).mean() * 100))
        for mark, group in df.groupby(df["test2"].round().astype(int))
    }


TEST2_FINAL_FAIL_RATES = load_test2_final_fail_rates()


def early_vs_final_note(early_probability, final_probability, test2):
    """The student page's explanation of why the two predictions can differ so much,
    using this student's own numbers and Test 2 mark."""
    note = (f"{round(float(early_probability) * 100)}% and {round(float(final_probability) * 100)}% answer "
            f"different questions (Test 2 vs the final exam), so don't compare them directly.")
    if test2 is None or pd.isna(test2):
        return note
    mark = int(round(float(test2)))
    count, rate = TEST2_FINAL_FAIL_RATES.get(mark, (0, None))
    if count >= MIN_STUDENTS_FOR_RATE:
        scored = f"{mark}/20" if float(test2) == mark else f"about {mark}/20"
        note += (f" This student's Test 2 was {show_mark(test2)}/20; in the training data, {rate}% of the "
                 f"{count} students who scored {scored} on Test 2 failed the final exam.")
    return note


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

logger.info("Risk threshold: %.3f", RISK_THRESHOLD)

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

    EARLY_IMPORTANCES = importances
    TOP_RISK_FACTORS = [
        {
            "feature": feat,
            "name": get_friendly_name(feat),
            "importance": round(score * 100, 1),
            "bar_width": round((score / max_importance) * 100),
        }
        for feat, score in top_5
    ]
else:
    EARLY_IMPORTANCES = []
    TOP_RISK_FACTORS = []

if final_model is not None and hasattr(final_model, "feature_importances_"):
    final_importances = list(zip(final_feature_cols, final_model.feature_importances_))
    final_importances.sort(key=lambda x: x[1], reverse=True)
    final_top_5 = final_importances[:5]
    final_max_importance = final_top_5[0][1] if final_top_5 else 1

    FINAL_IMPORTANCES = final_importances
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
    FINAL_IMPORTANCES = []
    FINAL_TOP_RISK_FACTORS = []

BASE_URL = (os.getenv("BASE_URL") or "http://127.0.0.1:5000").rstrip("/")
DUMMY_HASH = generate_password_hash("eduhelp-dummy-password")
DEFAULT_SETTINGS = {
    "notify_at_risk": True,
    "default_view": "overall",
}


def external_url(endpoint, **values):
    """Build absolute links from BASE_URL, never from the request's Host header."""
    return BASE_URL + url_for(endpoint, **values)


def hash_code(code):
    """Keyed hash so 2FA codes are not stored in plain text."""
    return hmac.new(app.secret_key.encode(), code.encode(), hashlib.sha256).hexdigest()


# "Remember this device" — only a device that has actually passed 2FA gets this
# signed cookie, so ticking "Remember me" on a new device can't skip 2FA. The token
# is bound to the user's current password hash, so a password change or reset
# revokes every trusted device at once.
TRUSTED_DEVICE_DAYS = 30
_trusted_device_signer = URLSafeTimedSerializer(app.secret_key, salt="trusted-device")


def trusted_device_cookie_name(user_id):
    return f"eduhelp_trusted_{user_id}"


def password_fingerprint(password_hash):
    """Short fingerprint of the current password hash. Stored in trusted-device cookies
    and in each signed-in session, so changing the password invalidates both."""
    return hashlib.sha256(password_hash.encode()).hexdigest()[:16]


def make_trusted_device_token(user_id, password_hash):
    return _trusted_device_signer.dumps({"uid": user_id, "pw": password_fingerprint(password_hash)})


def is_trusted_device(user_id, password_hash):
    token = request.cookies.get(trusted_device_cookie_name(user_id))
    if not token:
        return False
    try:
        data = _trusted_device_signer.loads(token, max_age=TRUSTED_DEVICE_DAYS * 86400)
    except BadSignature:
        return False
    return data.get("uid") == user_id and hmac.compare_digest(str(data.get("pw", "")), password_fingerprint(password_hash))


# Lockout without letting an attacker lock the real user out: 5 wrong passwords lock
# the account, but only for browsers that can't prove they belong to the owner. A
# trusted device (already passed 2FA) or a browser that opened the emailed unlock link
# still gets to try its password — it still needs the right password (and 2FA on a
# new device), so brute force from the attacker's own browsers stays blocked.
UNLOCK_LINK_MINUTES = 15
UNLOCK_BROWSER_MINUTES = 60
_unlock_link_signer = URLSafeTimedSerializer(app.secret_key, salt="account-unlock-link")
_unlock_browser_signer = URLSafeTimedSerializer(app.secret_key, salt="account-unlock-browser")


def unlock_cookie_name(user_id):
    return f"eduhelp_unlock_{user_id}"


def is_lockout_exempt(user):
    if is_trusted_device(user["id"], user["password_hash"]):
        return True
    token = request.cookies.get(unlock_cookie_name(user["id"]))
    if not token:
        return False
    try:
        data = _unlock_browser_signer.loads(token, max_age=UNLOCK_BROWSER_MINUTES * 60)
    except BadSignature:
        return False
    return data.get("uid") == user["id"]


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
        logger.exception("Audit log error")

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
            "SELECT notify_at_risk, default_view FROM users WHERE id = %s",
            (user_id,),
        )
        row = cursor.fetchone()
        cursor.close()
        conn.close()
    except Exception as e:
        logger.exception("Settings load error")
        return dict(DEFAULT_SETTINGS)
    if not row:
        return dict(DEFAULT_SETTINGS)
    return {
        "notify_at_risk": bool(row["notify_at_risk"]),
        "default_view": row["default_view"],
    }


# Categories gated by a lecturer notification preference. Categories not listed here
# (upload confirmations, delete confirmations, email-sent confirmations) always fire,
# since they're direct confirmations of the teacher's own action, not proactive alerts.
# (The "Medium risk warnings" and "student improves" options were removed: the first
# never sent anything, the second didn't match its label. The users table still has
# their notify_warnings / notify_performance columns, now unused.)
NOTIFICATION_PREFERENCE_MAP = {
    "high_risk": "notify_at_risk",
}


def add_notification(message, category="info", link_url=None):
    """category: 'high_risk', 'upload', 'warning', 'delete', 'email', 'info'"""
    user_id = session.get("user_id")
    if not user_id:
        return

    preference_key = NOTIFICATION_PREFERENCE_MAP.get(category)
    if preference_key and not get_settings(user_id).get(preference_key, True):
        return  # teacher has opted out of this alert category

    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        # Never add the same message twice within a day, so the bell can't fill with repeats
        cursor.execute(
            "SELECT 1 FROM notifications WHERE user_id = %s AND message = %s AND created_at >= %s LIMIT 1",
            (user_id, message[:255], datetime.now() - timedelta(days=1)),
        )
        if cursor.fetchone():
            cursor.close()
            conn.close()
            return
        cursor.execute(
            "INSERT INTO notifications (user_id, message, icon, link_url) VALUES (%s, %s, %s, %s)",
            (user_id, message[:255], category, link_url),
        )
        conn.commit()
        cursor.close()
        conn.close()
    except Exception as e:
        logger.exception("Notification save error")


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
        logger.exception("Notification load error")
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
        logger.exception("Unread count error")
        return 0


@app.context_processor
def inject_globals():
    user_id = session.get("user_id")
    if not user_id:
        return {"notifications": [], "unread_notification_count": 0, "teacher_settings": dict(DEFAULT_SETTINGS), "is_admin": False, "final_model_loaded": final_model is not None}
    try:
        notifications = get_notifications(user_id)
        unread_count = get_unread_notification_count(user_id)
        teacher_settings = get_settings(user_id)
    except Exception:
        # Database unreachable: still render the page (e.g. the error page) without the bell
        logger.exception("Page context error")
        notifications, unread_count, teacher_settings = [], 0, dict(DEFAULT_SETTINGS)
    return {
        "notifications": notifications,
        "unread_notification_count": unread_count,
        "teacher_settings": teacher_settings,
        "is_admin": is_admin(),
        "final_model_loaded": final_model is not None,
        # Shown once, as an Undo button in the confirmation popup right after a deletion
        "undo_deleted_class": session.pop("undo_deleted_class", None),
        # Shown once, as a "Send again anyway" button after a notify that already went out today
        "resend_prompt": session.pop("resend_prompt", None),
        "job_options": JOB_OPTIONS,
        "guardian_options": GUARDIAN_OPTIONS,
        "briefing_period": briefing_period(),
        "current_year": datetime.now().year,
        # A function, so the count is only queried on pages that show it (the Notify menu)
        "bulk_emails_left": bulk_email_budget,
    }


def briefing_period(now=None):
    """"Morning" / "Afternoon" / "Evening" for the home page's briefing line, from the
    server's clock (the app runs on the institution's own machine, so its local time)."""
    hour = (now or datetime.now()).hour
    if 5 <= hour < 12:
        return "Morning"
    if 12 <= hour < 18:
        return "Afternoon"
    return "Evening"

logger.info("Model loaded. Expecting %d features.", len(feature_cols))

def header_key(name):
    return re.sub(r"[^a-z0-9]", "", str(name).lower())


def match_upload_headers(df, expected):
    """Rename columns spelled differently from the template ("Quiz", "Test 1",
    "Student ID", "Lab/Tuto") to the expected names, ignoring case, spaces and punctuation."""
    wanted = {header_key(c): c for c in expected}
    renames, taken = {}, set(df.columns)
    for col in df.columns:
        target = wanted.get(header_key(col))
        if target and target != col and target not in taken:
            renames[col] = target
            taken.add(target)
    return df.rename(columns=renames)


def missing_columns_message(missing, df):
    found = ", ".join(str(c) for c in list(df.columns)[:15]) + (", ..." if len(df.columns) > 15 else "")
    return (f"Invalid dataset. The following required columns are missing: {', '.join(missing)}. "
            f"Columns found in your file: {found}.")


# How many problems a rejected upload lists before "...and N more"
UPLOAD_PROBLEMS_SHOWN = 10


def rejected_file_message(problems):
    shown = problems[:UPLOAD_PROBLEMS_SHOWN]
    more = len(problems) - len(shown)
    return (f"Invalid dataset. Nothing was saved. Please fix {'this' if len(problems) == 1 else 'these'} "
            f"and upload again: " + "; ".join(shown) + (f"; and {more} more." if more else "."))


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
        logger.exception("Admin master upload read error")
        flash("The uploaded file could not be read. Please check that it is a valid Excel file.")
        return redirect(url_for("import_page"))

    if df.empty:
        flash("The uploaded file is empty.")
        return redirect(url_for("import_page"))

    df = match_upload_headers(df, ADMIN_REQUIRED_COLUMNS)
    missing_cols = [col for col in ADMIN_REQUIRED_COLUMNS if col not in df.columns and col != "class name"]
    if missing_cols:
        flash(missing_columns_message(missing_cols, df))
        return redirect(url_for("import_page"))

    ids = pd.to_numeric(df["student id"], errors="coerce")
    if ids.isna().any() or (ids % 1 != 0).any():
        flash("Invalid dataset. Every student id must be a whole number.")
        return redirect(url_for("import_page"))
    if ids.duplicated().any():
        flash("Invalid dataset. Student ids must be unique within this file.")
        return redirect(url_for("import_page"))

    clean_rows, problems = validate_master_upload(df, ids)
    if problems:
        flash(rejected_file_message(problems))
        return redirect(url_for("import_page"))

    teacher_id = session["user_id"]
    inserted, updated = 0, 0
    changed_ids = []  # existing students whose details actually changed — their predictions get recalculated

    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        for position, row in enumerate(clean_rows):
            sid = int(ids.iloc[position])
            cursor.execute(
                f"SELECT {', '.join(MASTER_FIELDS)} FROM students_master WHERE student_id = %s AND class_name = %s",
                (sid, class_name),
            )
            exists = cursor.fetchone()

            params = (
                row["sex"], row["age"], row["address"], row["Pstatus"],
                row["Mjob"], row["Fjob"], row["guardian"],
                row["failures"], row["activities"], row["health"],
                row["student_email"], row["advisor_email"], teacher_id, sid, class_name,
            )

            if exists:
                updated += 1
                new_master_values = dict(zip(MASTER_FIELDS, (
                    params[0], params[1], params[2], params[3], params[4], params[5], params[6],
                    params[7], params[8], params[9], params[10], params[11],
                )))
                # Only rewrite rows whose details changed. Rewriting an unchanged row (e.g.
                # just uploaded_by, when a different Admin uploads) would bump its updated_at
                # and wrongly mark that student's predictions as out of date.
                if any(str(exists[f]) != str(new_master_values[f]) for f in MASTER_FIELDS):
                    changed_ids.append(sid)
                    cursor.execute(
                        """UPDATE students_master SET sex=%s, age=%s, address=%s, Pstatus=%s,
                           Mjob=%s, Fjob=%s, guardian=%s, failures=%s, activities=%s, health=%s,
                           student_email=%s, advisor_email=%s, uploaded_by=%s
                           WHERE student_id = %s AND class_name = %s""",
                        params,
                    )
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
        logger.exception("Admin master upload save error")
        flash("There was a problem saving the master data. Please try again.")
        return redirect(url_for("import_page"))

    log_event("master_data_uploaded", detail=f"{class_name}: {inserted} new, {updated} updated, {len(changed_ids)} changed")

    # Same as an Admin edit: students whose details changed get their lecturers'
    # predictions recalculated now, so no class sits out of date waiting for a re-upload.
    # Also pick up students left out of date by an earlier recalculation that failed or
    # was interrupted — otherwise re-uploading the same file would find "0 changed" and
    # never repair them.
    recalculated, failed, leftover = 0, False, []
    try:
        leftover = [sid for sid in find_out_of_date_students(class_name).get(class_name, []) if sid not in changed_ids]
        recalculated = len(recalculate_predictions_for_master_students(class_name, changed_ids + leftover))
    except Exception:
        logger.exception("Prediction recalculation error after master upload (%s)", class_name)
        failed = True
    message = f"Master database for '{class_name}' updated: {inserted} new student(s), {updated} updated."
    if changed_ids and not failed:
        message += f" {len(changed_ids)} student(s) had changed details; {recalculated} lecturer prediction(s) recalculated."
    if leftover and not failed:
        message += f" {len(leftover)} out-of-date student(s) from an earlier upload were also brought up to date."
        if not changed_ids:
            message += f" {recalculated} lecturer prediction(s) recalculated."
    if failed:
        flash(message + " Some predictions couldn't be recalculated automatically — their pages show a notice. "
                        "Upload the file again or use \"Recalculate out-of-date predictions\" to retry.", "warning")
    else:
        flash(message, "success")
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
    elif selected_class == "overall":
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
    latest_rows = latest_semester_of_each_class(source)

    total_students = sum(c["total_students"] for c in latest_rows)
    at_risk_count = sum(c["at_risk_count"] for c in latest_rows)
    not_at_risk_count = sum(c["not_at_risk_count"] for c in latest_rows)
    low_count = sum(c["low_count"] for c in latest_rows)
    medium_count = sum(c["medium_count"] for c in latest_rows)
    high_count = sum(c["high_count"] for c in latest_rows)
    at_risk_now_count = sum(c.get("at_risk_now_count") or 0 for c in latest_rows)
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
        "at_risk_now_count": at_risk_now_count,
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

# The values the model was trained on. Anything else would silently fall out of the
# one-hot encoding (e.g. "doctor" or "Teacher" scored as if the mother stays at home).
JOB_OPTIONS = ["at_home", "health", "other", "services", "teacher"]
GUARDIAN_OPTIONS = ["mother", "father", "other"]

ADMIN_EDITABLE_FIELDS = {
    "sex": {"type": "choice", "options": ["F", "M"]},
    "age": {"type": "int", "min": 10, "max": 25},
    "address": {"type": "choice", "options": ["U", "R"]},
    "Pstatus": {"type": "choice", "options": ["T", "A"]},
    "Mjob": {"type": "choice", "options": JOB_OPTIONS},
    "Fjob": {"type": "choice", "options": JOB_OPTIONS},
    "guardian": {"type": "choice", "options": GUARDIAN_OPTIONS},
    "failures": {"type": "int", "min": 0, "max": 10},
    "activities": {"type": "choice", "options": ["yes", "no"]},
    "health": {"type": "int", "min": 1, "max": 5},
}

# The full master-record form also edits the two contact emails.
MASTER_RECORD_FIELDS = {
    **ADMIN_EDITABLE_FIELDS,
    "student_email": {"type": "email"},
    "advisor_email": {"type": "email"},
}
MASTER_EMAIL_PATTERN = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"  # same rule as the master upload


def clean_master_value(raw, rules):
    """(value, problem) for one master field. Harmless differences from hand-made
    spreadsheets are tidied first (spaces, "Yes", "m", "Teacher", "at home", 16.0 from
    Excel); problem is None when the value is fine, else what's wrong with it."""
    text = "" if raw is None else str(raw).strip()
    if text == "" or text.lower() == "nan":
        return None, "cannot be left blank"
    if rules["type"] == "int":
        try:
            number = float(text)
        except ValueError:
            return None, "must be a whole number"
        if not number.is_integer():
            return None, "must be a whole number"
        if not rules["min"] <= number <= rules["max"]:
            return None, f"must be between {rules['min']} and {rules['max']}"
        return int(number), None
    if rules["type"] == "choice":
        wanted = "_".join(text.lower().split())
        for option in rules["options"]:
            if option.lower() == wanted:
                return option, None
        return None, f"has an invalid value (allowed: {', '.join(rules['options'])})"
    if not re.match(MASTER_EMAIL_PATTERN, text):
        return None, "must be a valid email address"
    return text, None


def validate_master_fields(form, rules_by_field, require_all=False):
    """Validate submitted master-record fields against their rules. Shared by both
    Admin edit forms and the master upload, so none of them can accept different values.
    Returns (values, error) — error is a message to show, or None if everything is valid."""
    values = {}
    for field, rules in rules_by_field.items():
        raw = form.get(field)
        if raw is None:
            if require_all:
                return None, f"'{field}' is missing from the form."
            continue
        value, problem = clean_master_value(raw, rules)
        if problem:
            return None, f"'{field}' {problem}."
        values[field] = value
    return values, None


def validate_master_upload(df, ids):
    """Check every row of an Admin master file with the edit forms' rules. Returns
    (rows, problems): rows holds each student's tidied values; problems lists
    "Row N (student ID X): field ..." lines, empty when the whole file is fine."""
    rows, problems = [], []
    for position, (_, row) in enumerate(df.iterrows()):
        values = {}
        for field, rules in MASTER_RECORD_FIELDS.items():
            value, problem = clean_master_value(row.get(field), rules)
            if problem:
                # Row 1 of the spreadsheet is the header
                problems.append(f"Row {position + 2} (student ID {int(ids.iloc[position])}): {field} {problem}")
            values[field] = value
        rows.append(values)
    return rows, problems


def save_master_record_changes(class_name, student_id, new_values):
    """Apply validated master-record changes. Returns the list of human-readable
    "field: old → new" changes (empty if nothing actually changed), or None if the
    student isn't in the master database for this class. Logs field-level changes."""
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    try:
        cursor.execute(
            f"SELECT {', '.join(new_values)} FROM students_master WHERE student_id = %s AND class_name = %s",
            (student_id, class_name),
        )
        old_row = cursor.fetchone()
        if old_row is None:
            return None
        changes = [f"{field}: {old_row[field]} → {new_val}"
                   for field, new_val in new_values.items() if str(old_row[field]) != str(new_val)]
        if changes:
            cursor.execute(
                f"UPDATE students_master SET {', '.join(f'{k} = %s' for k in new_values)} "
                f"WHERE student_id = %s AND class_name = %s",
                (*new_values.values(), student_id, class_name),
            )
            conn.commit()
    finally:
        cursor.close()
        conn.close()
    if changes:
        log_event("master_student_edited", detail=f"Student {student_id} in {class_name}: {'; '.join(changes)}")
    return changes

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

    back = redirect(url_for("student_detail", class_name=class_name, student_id=student_id))
    new_values, error = validate_master_fields(request.form, ADMIN_EDITABLE_FIELDS)
    if error:
        flash(error)
        return back
    if not new_values:
        flash("No changes were submitted.")
        return back

    actual_class_name = class_name.split("(")[0].strip()
    try:
        changes = save_master_record_changes(actual_class_name, student_id, new_values)
    except Exception:
        logger.exception("Admin edit student error")
        flash("There was a problem saving the changes. Please try again.")
        return back
    if changes is None:
        flash("Student not found in the master database for this class.")
        return back
    if not changes:
        flash("No changes were submitted (values are the same as before).")
        return back

    flash_master_edit_result("Master record updated.", actual_class_name, student_id)
    return back

def flash_master_edit_result(saved_message, class_name, student_id):
    """Recalculate this student's predictions after a master-data edit and tell Admin
    what happened. The edit itself is already saved, so a recalculation failure only
    warns — the student page's out-of-date notice stays until the lecturer re-uploads."""
    try:
        results = recalculate_predictions_for_master_student(class_name, student_id)
    except Exception as e:
        logger.exception("Prediction recalculation error")
        log_event("prediction_recalc_failed", success=False, detail=f"Student {student_id} in {class_name}: {e}")
        flash(f"{saved_message} However, the risk prediction couldn't be recalculated automatically — "
              f"it will update when the lecturer re-uploads this class.", "warning")
        return
    log_event("prediction_recalculated", detail=f"Student {student_id} in {class_name}: {results}")
    flash(saved_message + recalculation_note(results), "success")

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
            if s[["absences", "failures", "quiz", "activities", "risk_probability"]].isna().any():
                continue   # can't be plotted; one gap mustn't take down the whole dashboard
            student_scatter_data.append({
                "student_id": int(s["student_id"]),
                "absences": int(s["absences"]),
                "failures": int(s["failures"]),
                "quiz": show_mark(s["quiz"]),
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
        "at_risk_now_count": class_info.get("at_risk_now_count") or 0,
        "checkin_counts": checkin_counts(class_info["id"]) if not is_admin() else None,
        "attendance_count": attendance_reminder_count(class_info["id"]) if not is_admin() else None,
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
        "older_model_count": count_older_model_records(class_info["data"]) if has_data else 0,
        "age_breakdown": get_master_age_breakdown(class_info["class_name"]) if is_admin() else None,
        "address_breakdown": address_breakdown,
        "class_size_comparison": None,
        **({"total_students": master_total_students} if is_admin() else {}),
    }

def latest_semester_of_each_class(source):
    """The most recent upload of each class name in `source` (a classes_store dict)."""
    latest_by_class = {}
    for info in source.values():
        cname = info["class_name"]
        if cname not in latest_by_class or semester_sort_key(info["semester"]) > semester_sort_key(latest_by_class[cname]["semester"]):
            latest_by_class[cname] = info
    return list(latest_by_class.values())


def at_risk_now_students_link(selected_class, selected_subject):
    """Students page link for the Overall "At risk now" card, keeping the dashboard's
    Year / Semester / Subject filter so the list matches the view the card summarises."""
    params = {"status": "At Risk Now"}
    if selected_class.startswith("year:"):
        params["year"] = selected_class.split(":", 1)[1]
    elif selected_class.startswith("semester:"):
        params["semester"] = selected_class.split(":", 1)[1]
    if selected_subject:
        params["subject"] = selected_subject
    return url_for("students_page", **params)


def build_dashboard_context():
    """Assembles every value the Dashboard/Overview templates need, for whichever
    filter view the teacher currently has selected (Overall/Year/Semester/Subject,
    or a specific class+semester drill-down)."""
    # Admins can view any lecturer's dashboard by passing ?teacher_id=X in the URL
    # (used from the Admin Overview page). Regular lecturers always see their own data.

    g.class_read_cache = {}  # building this page only reads, so reuse each class's data (see read_once_per_dashboard)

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
            "at_risk_now_count": 0,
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
        "at_risk_now_link": at_risk_now_students_link(selected_class, selected_subject),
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

    # The lecturer homepage shows a single number, so read it from the stored per-class
    # counts instead of building the whole Overall dashboard (charts, alerts, demographics).
    latest_rows = latest_semester_of_each_class(get_teacher_classes(session["user_id"]))
    return render_template(
        "index.html",
        current_month_year=datetime.now().strftime("%B %Y"),
        at_risk_now_count=sum(c["at_risk_now_count"] for c in latest_rows),
        current_class_id=None, current_class_name=None, selected_class="overall",
    )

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
        logger.exception("Delete master class error")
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
        logger.exception("Mark read error")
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
LECTURER_UPLOAD_COLUMNS = LECTURER_REQUIRED_COLUMNS + ["test2"]


def show_mark(value):
    """A mark as stored and shown: 14 for whole marks, 14.5 for half marks (never 14.0)."""
    value = round(float(value), 1)
    return int(value) if value.is_integer() else value


def check_score(raw, rules):
    """(value, problem) for one lecturer-entered number, using EDITABLE_STUDENT_FIELDS
    rules: "mark" allows one decimal place (half marks), "int" whole numbers only.
    Shared by the marks upload and Edit Record so they accept exactly the same values."""
    try:
        number = float(raw)
    except (TypeError, ValueError):
        return None, "must be a number"
    if pd.isna(number):
        return None, "cannot be left blank"
    if rules["type"] == "int" and not number.is_integer():
        return None, "must be a whole number"
    if rules["type"] == "mark" and abs(number * 10 - round(number * 10)) > 1e-9:
        return None, "can have at most one decimal place (e.g. 14.5)"
    if not rules["min"] <= number <= rules["max"]:
        return None, f"must be between {rules['min']} and {rules['max']}"
    return (int(number) if rules["type"] == "int" else show_mark(number)), None


app.add_template_filter(show_mark, "mark")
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
    # NOT drop_first: that would drop whichever category sorts first among THIS upload's
    # students (e.g. Mjob_health in a class with no "at_home" mothers), silently encoding
    # those students as the baseline. Keeping every column and letting the later
    # reindex(columns=feature_cols) discard the training baseline (at_home / father)
    # gives the same encoding the model was trained on, whatever the class contains.
    df = pd.get_dummies(df, columns=["Mjob", "Fjob", "guardian"])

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

def build_student_record(student, raw_vals, run_final=True):
    """Turn one preprocessed student row (already carrying risk_probability and
    risk_tier) into the dict stored in students.full_data. Shared by upload and by
    recalculation after an Admin edit, so both store exactly the same shape.
    raw_vals holds the original Mjob/Fjob/guardian text, lost during one-hot encoding.
    run_final=False leaves the final-exam prediction to add_final_predictions(), so a
    whole class can be scored in one call."""
    # Convert any non-JSON-safe types (like numpy numbers) to plain Python types
    student_dict = {k: (v.item() if hasattr(v, "item") else v) for k, v in student.to_dict().items()}
    for k in SCORE_FEATURES:
        if student_dict.get(k) is not None and not pd.isna(student_dict[k]):
            student_dict[k] = show_mark(student_dict[k])
    if student_dict.get("absences") is not None and not pd.isna(student_dict["absences"]):
        student_dict["absences"] = int(student_dict["absences"])
    # Drop any NaN values entirely (e.g. test2 not yet submitted for this
    # specific student in a mixed-upload class) rather than letting a literal
    # NaN leak into the stored JSON — MySQL's JSON column rejects a bare NaN
    # token as invalid JSON, and "missing" should mean "key absent", consistent
    # with every other place in this code that checks `"test2" in student.index`.
    student_dict = {k: v for k, v in student_dict.items() if not (isinstance(v, float) and v != v)}

    # Re-attach the original text values for display
    student_dict["Mjob"] = raw_vals.get("Mjob")
    student_dict["Fjob"] = raw_vals.get("Fjob")
    student_dict["guardian"] = raw_vals.get("guardian")
    student_dict["model_version"] = MODEL_VERSION

    # If test2 is already in, record the actual outcome right away so the Test 2
    # Outcome comparison works immediately, and run the final-exam model.
    if pd.notna(student["test2"]):
        student_dict["actual_at_risk"] = int(student["test2"] < 10)
        if run_final:
            add_final_prediction(student_dict)

    return student_dict


def add_final_prediction(student_dict):
    """Run the final-exam model on a stored student record (needs test2), in place."""
    if final_model is None or student_dict.get("test2") is None:
        return
    X_row_final = pd.DataFrame([student_dict]).reindex(columns=final_feature_cols, fill_value=0)
    final_probability = float(final_model.predict_proba(X_row_final)[0][1])
    student_dict["final_risk_probability"] = final_probability
    student_dict["final_risk_tier"] = tier_from_probability_final(final_probability)
    student_dict["final_model_version"] = FINAL_MODEL_VERSION


def add_final_predictions(student_dicts):
    """add_final_prediction() for many stored student records at once, in place.
    Same inputs and same result per student, but one predict_proba call for the whole
    class instead of one per student (seconds become milliseconds for a full class).
    Records without Test 2 are left without final-exam fields, as before."""
    if final_model is None:
        return
    targets = [d for d in student_dicts if d.get("test2") is not None]
    if not targets:
        return
    # A column missing from a record becomes 0, exactly like reindex(fill_value=0) on one row.
    # Records never hold NaN values (build_student_record drops them), so fillna only fills gaps.
    X_final = pd.DataFrame(targets).reindex(columns=final_feature_cols).fillna(0)
    probabilities = final_model.predict_proba(X_final)[:, 1]
    for student_dict, probability in zip(targets, probabilities):
        student_dict["final_risk_probability"] = float(probability)
        student_dict["final_risk_tier"] = tier_from_probability_final(float(probability))
        student_dict["final_model_version"] = FINAL_MODEL_VERSION


def scored_with_older_model(student_dict):
    """True if this stored prediction came from a different model file than the one
    loaded now. Records saved before versions were stamped have no version and are
    NOT flagged — we can't know which model produced them."""
    def version_of(key):
        value = student_dict.get(key)
        return value if isinstance(value, str) and value else None  # NaN/None = unknown

    version = version_of("model_version")
    if version and version != MODEL_VERSION:
        return True
    final_version = version_of("final_model_version")
    return bool(final_version and FINAL_MODEL_VERSION and final_version != FINAL_MODEL_VERSION)


def count_older_model_records(class_df):
    """How many students in this class were scored by an older model than the current one."""
    return sum(1 for _, s in class_df.iterrows() if scored_with_older_model(s))


def recount_class_tiers(cursor, class_id):
    """Recompute a class's stored Low/Medium/High and at-risk-now counts from its students
    (returns the at-risk-now count).
    `cursor` must be a dictionary cursor; the caller commits."""
    cursor.execute("SELECT risk_tier, full_data FROM students WHERE class_id = %s", (class_id,))
    rows = cursor.fetchall()
    all_tiers = [r["risk_tier"] for r in rows]
    total = len(all_tiers)
    at_risk_now = 0
    for r in rows:
        data = json.loads(r["full_data"] or "{}")
        status = compute_student_status(r["risk_tier"], data.get("actual_at_risk"),
                                        data.get("risk_probability"), data.get("final_risk_probability"))
        at_risk_now += status in AT_RISK_NOW_STATUSES
    low_count = sum(1 for t in all_tiers if t == "Low")
    medium_count = sum(1 for t in all_tiers if t == "Medium")
    high_count = sum(1 for t in all_tiers if t == "High")
    at_risk_percentage = round((high_count / total) * 100, 1) if total > 0 else 0
    cursor.execute(
        """UPDATE classes SET at_risk_count = %s, not_at_risk_count = %s, at_risk_percentage = %s,
           low_count = %s, medium_count = %s, high_count = %s, at_risk_now_count = %s WHERE id = %s""",
        (high_count, total - high_count, at_risk_percentage, low_count, medium_count, high_count,
         at_risk_now, class_id),
    )
    return at_risk_now


LECTURER_MARK_FIELDS =["absences", "quiz", "assignment", "labtuto", "test1", "test2"]


def recalculate_predictions_for_master_students(class_name, student_ids):
    """After Admin changes master records, re-run both models for every
    lecturer-submitted record of those students (any lecturer, any semester), using
    the corrected master data plus the marks already on file — so predictions never
    sit stale waiting for a re-upload. Returns a list of (old_tier, new_tier), one
    per record updated.

    Done as one batch (one query, one model call, one recount per class) so a master
    re-upload that changes hundreds of students still finishes in seconds. The
    student rows are locked (SELECT ... FOR UPDATE) until the batch commits, so a
    lecturer edit to the same student waits instead of being overwritten with the
    marks this batch read."""
    student_ids = [int(sid) for sid in student_ids]
    if not student_ids:
        return []
    placeholders = ", ".join(["%s"] * len(student_ids))
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    try:
        cursor.execute(
            f"SELECT * FROM students_master WHERE class_name = %s AND student_id IN ({placeholders})",
            (class_name, *student_ids),
        )
        masters = {row["student_id"]: row for row in cursor.fetchall()}
        if not masters:
            conn.rollback()
            return []

        cursor.execute(
            f"""SELECT s.id, s.class_id, s.student_number, s.risk_tier, s.full_data FROM students s
                JOIN classes c ON s.class_id = c.id
                WHERE c.class_name = %s AND s.student_number IN ({placeholders})
                ORDER BY s.id
                FOR UPDATE""",
            (class_name, *student_ids),
        )
        records = [r for r in cursor.fetchall() if r["student_number"] in masters]
        if not records:
            conn.rollback()
            return []

        rows = []
        for record in records:
            stored = json.loads(record["full_data"])
            master = masters[record["student_number"]]
            # _record_id keeps rows distinct: preprocess_dataframe drops exact duplicates,
            # and the same student can have identical marks in two semesters.
            merged = {"_record_id": record["id"], "student_id": record["student_number"]}
            merged.update({f: stored.get(f) for f in LECTURER_MARK_FIELDS})
            merged.update({f: master[f] for f in MASTER_FIELDS})
            rows.append(merged)
        df = pd.DataFrame(rows)
        df["test2"] = pd.to_numeric(df["test2"], errors="coerce")

        df_clean, _ = preprocess_dataframe(df)
        probabilities = model.predict_proba(df_clean.reindex(columns=feature_cols, fill_value=0))[:, 1]
        df_clean["risk_probability"] = probabilities
        df_clean["risk_tier"] = [tier_from_probability(float(p)) for p in probabilities]

        if len(df_clean) != len(records):
            raise RuntimeError("Recalculation rows don't line up with the stored records.")
        built = []
        for record, (_, student) in zip(records, df_clean.iterrows()):
            master = masters[record["student_number"]]
            student_dict = build_student_record(student, master, run_final=False)
            student_dict.pop("_record_id", None)
            built.append((record, master, student_dict))
        add_final_predictions([student_dict for _, _, student_dict in built])

        updates, results, changed_classes = [], [], set()
        for record, master, student_dict in built:
            new_tier = student_dict["risk_tier"]
            updates.append((master["student_email"], float(student_dict["risk_probability"]), new_tier,
                            json.dumps(student_dict), record["id"]))
            if new_tier != record["risk_tier"]:
                changed_classes.add(record["class_id"])
            results.append((record["risk_tier"], new_tier))

        cursor.executemany(
            # updated_at set explicitly: a recalculation that happens to store identical data
            # must still count as "up to date" for find_out_of_date_students
            """UPDATE students SET email = %s, risk_probability = %s, risk_tier = %s, full_data = %s,
                   updated_at = CURRENT_TIMESTAMP WHERE id = %s""",
            updates,
        )
        for class_id in changed_classes:
            recount_class_tiers(cursor, class_id)
        conn.commit()
        return results
    except Exception:
        conn.rollback()
        raise
    finally:
        cursor.close()
        conn.close()


def recalculate_predictions_for_master_student(class_name, student_id):
    """Single-student version, used after an Admin edit to one record."""
    return recalculate_predictions_for_master_students(class_name, [student_id])


def find_out_of_date_students(class_name=None):
    """Students whose master record changed after their prediction was calculated —
    e.g. a recalculation that failed or was cut off by a restart. Same test as the
    student page's out-of-date notice. Returns {class_name: [student_id, ...]}."""
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    query = """SELECT DISTINCT c.class_name, s.student_number FROM students s
               JOIN classes c ON s.class_id = c.id
               JOIN students_master m ON m.class_name = c.class_name AND m.student_id = s.student_number
               WHERE m.updated_at > s.updated_at"""
    params = ()
    if class_name is not None:
        query += " AND c.class_name = %s"
        params = (class_name,)
    cursor.execute(query, params)
    rows = cursor.fetchall()
    cursor.close()
    conn.close()
    stale = {}
    for row in rows:
        stale.setdefault(row["class_name"], []).append(row["student_number"])
    return stale


def recalculation_note(results):
    """Plain-language summary of recalculate_predictions_for_master_student's result."""
    if not results:
        return " No lecturer has uploaded marks for this student yet, so there was no prediction to update."
    changed = [(old, new) for old, new in results if old != new]
    note = f" Risk prediction recalculated for {len(results)} lecturer record(s)"
    if changed:
        note += "; tier changed: " + ", ".join(f"{old} → {new}" for old, new in changed) + "."
    else:
        note += "; risk tier unchanged."
    return note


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

# More absences than this gets an attendance reminder
HIGH_ABSENCES = 10


def attendance_reminder_count(class_id):
    """For the Notify confirmation: how many students the attendance reminder would email."""
    df = get_class_dataframe(class_id)
    return sum("absences" in get_at_risk_reasons(row) for _, row in df.iterrows())


def get_at_risk_reasons(row):
    """Check specific risk factors for a student and return which alerts apply."""
    reasons = []

    # High absences — a reasonable threshold based on this dataset's typical range
    if row["absences"] > HIGH_ABSENCES:
        reasons.append("absences")

    # Not involved in extracurricular activities
    if row["activities"] == 0:
        reasons.append("no_activities")

    return reasons

def get_available_subjects(classes_store):
    """Distinct subjects actually uploaded by this teacher, for the Dashboard filter."""
    return sorted({info["subject"] for info in classes_store.values() if info.get("subject")})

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
        logger.exception("Subject seeding error")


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
        logger.exception("Subject list error")
        return list(DEFAULT_SUBJECTS)


def add_teacher_subject(teacher_id, name):
    """Add a subject to this lecturer's list (no-op if it's already there)."""
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("INSERT IGNORE INTO subjects (teacher_id, name) VALUES (%s, %s)", (teacher_id, name))
        conn.commit()
        cursor.close()
        conn.close()
        log_event("subject_added", detail=name)
    except Exception:
        logger.exception("Subject add error")


def normalize_subject_name(raw_name, existing_subjects=()):
    """Tidies spacing but keeps the lecturer's capitalisation, so acronyms survive
    ("ICT", "English (SPM)"). If it matches one of `existing_subjects` ignoring case,
    that existing spelling is used, so "mathematics" files under "Mathematics"."""
    cleaned = " ".join(raw_name.strip().split())
    for existing in existing_subjects:
        if existing.casefold() == cleaned.casefold():
            return existing
    return cleaned

ALERT_COMPARE_FIELDS = {"quiz": "Quiz", "labtuto": "Lab/Tuto", "assignment": "Assignment",
                        "test1": "Test 1", "absences": "Absences"}

def biggest_worsening(df, prev_df):
    """The class average that got relatively worse the most since last semester (scores
    down, absences up), as a plain fact — e.g. "Biggest change since last semester:
    average Quiz 14.2 → 10.1." None if nothing got worse or there's no data. Deliberately
    doesn't claim this CAUSED the rise in risk."""
    if prev_df is None or not len(df) or not len(prev_df):
        return None
    worst, worst_change = None, 0.0
    for col, label in ALERT_COMPARE_FIELDS.items():
        if col not in df.columns or col not in prev_df.columns:
            continue
        cur, prev = df[col].mean(), prev_df[col].mean()
        if pd.isna(cur) or pd.isna(prev) or prev == 0:
            continue
        change = (cur - prev) / abs(prev)
        worsening = change if col == "absences" else -change
        if worsening > worst_change:
            worst, worst_change = (label, prev, cur), worsening
    if worst is None:
        return None
    label, prev, cur = worst
    return f"Biggest change since last semester: average {label} {prev:.1f} → {cur:.1f}."


def high_share_pct(info):
    """Whole-number % of a class upload's students in the High tier; None if it has no students."""
    total = info.get("total_students") or 0
    return round(100 * (info.get("high_count") or 0) / total) if total else None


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

        # Compare the SHARE of High-risk students, not the count: class sizes differ
        # between semesters (10 of 40 → 8 of 20 is a rise from 25% to 40%, not an improvement).
        cur_pct = high_share_pct(info)
        prev_pct = high_share_pct(prev) if prev else None

        if prev_pct is not None and cur_pct is not None and cur_pct > prev_pct:
            change_note = biggest_worsening(df, prev_df)
            alerts.append({
                "level": "high", "when": when,
                "message": f"{info['class_name']}: High-risk students {prev_pct}% last semester → {cur_pct}% now ({info['high_count']} of {info['total_students']})",
                "detail": change_note or "Open the class to see which students moved up.",
                "action": "Notify the student's academic advisor",
                "class_id": info["id"],
                "class_name": info["class_name"],
            })

        if prev_pct is not None and cur_pct is not None and info["high_count"] > 0 and cur_pct < prev_pct:
            # Shares per upload, not the same students tracked over time, so say exactly that
            alerts.append({
                "level": "low", "when": when,
                "message": f"{info['class_name']} is improving",
                "detail": (f"High-risk students: {prev_pct}% last semester ({prev['high_count']} of {prev['total_students']}) "
                           f"→ {cur_pct}% now ({info['high_count']} of {info['total_students']})."),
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
    reminder), how many are no longer / still / newly at risk (per
    compute_student_status — the same rule as the Students page Status column,
    so the two stay consistent), and how many are still awaiting Test 2."""
    df = get_class_dataframe(class_id)
    if "student_id" not in df.columns or "risk_tier" not in df.columns:
        return None

    no_longer_at_risk = 0
    still_at_risk = 0
    newly_at_risk = 0
    pending = 0

    has_test2 = False
    for _, s in df.iterrows():
        status = student_status_from_row(s)
        has_test2 = has_test2 or pd.notna(s.get("actual_at_risk"))

        if status == "No Longer At Risk":
            no_longer_at_risk += 1
        elif status == "Still At Risk":
            still_at_risk += 1
        elif status == "Newly At Risk":
            newly_at_risk += 1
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

    if no_longer_at_risk + still_at_risk + newly_at_risk + pending + notified_count == 0:
        return None

    return {
        "notified": notified_count,
        "no_longer_at_risk": no_longer_at_risk,
        "still_at_risk": still_at_risk,
        "newly_at_risk": newly_at_risk,
        "pending": pending,
        "at_risk_now": still_at_risk + newly_at_risk + pending,
        "has_test2": has_test2,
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

@app.route("/import")
def import_page():
    prefill = {
        "class_name": request.args.get("class_name", ""),
        "subject": request.args.get("subject", ""),
        "semester_month": request.args.get("semester_month", ""),
        "semester_year": request.args.get("semester_year", ""),
    }
    if is_admin():
        out_of_date_count = sum(len(ids) for ids in find_out_of_date_students().values())
        return render_template("import.html", prefill=prefill, master_class_names=get_master_class_names(),
                               out_of_date_count=out_of_date_count)
    return render_template("import.html", subject_options=get_teacher_subjects(session["user_id"]), prefill=prefill)

@app.route("/admin/recalculate-out-of-date", methods=["POST"])
def admin_recalculate_out_of_date():
    """Admin's manual retry: recalculate every prediction older than its master record."""
    if not is_admin():
        abort(404)
    stale = find_out_of_date_students()
    recalculated, failed_classes = 0, []
    for class_name, student_ids in stale.items():
        try:
            recalculated += len(recalculate_predictions_for_master_students(class_name, student_ids))
        except Exception:
            logger.exception("Prediction recalculation error (%s)", class_name)
            failed_classes.append(class_name)
    log_event("prediction_recalculated", success=not failed_classes,
              detail=f"Manual retry: {recalculated} record(s) recalculated, failed: {', '.join(failed_classes) or 'none'}")
    if not stale:
        flash("Every prediction is already up to date.", "success")
    elif failed_classes:
        flash(f"{recalculated} prediction(s) recalculated, but {', '.join(failed_classes)} still couldn't be. "
              f"Please try again later.", "warning")
    else:
        flash(f"{recalculated} out-of-date prediction(s) recalculated.", "success")
    return redirect(url_for("import_page"))

@app.route("/subjects/add", methods=["POST"])
def add_subject():
    teacher_id = session["user_id"]
    raw_name = request.form.get("new_subject", "")
    name = normalize_subject_name(raw_name, get_teacher_subjects(teacher_id))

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
        logger.exception("Add subject error")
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
            row["absences"] = int(float(row["absences"])) if row["absences"] is not None else None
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
            row["absences"] = int(float(row["absences"]))   # older uploads stored "14.0"
            row["activities"] = int(row["activities"])
            row["health"] = int(row["health"])
            row["sex"] = "M" if row["sex"] == "1" else "F"
            row["class_name"] = info["class_name"]
            row["class_key"] = key
            row["semester"] = info["semester"]
            row["notified"] = bool(row["notified"])
            row["status"] = compute_student_status(row["risk_tier"], row.get("actual_at_risk"), row.get("risk_probability"), row.get("final_risk_probability"))
            # Shown beside the early-warning risk, so the status reads from the two numbers
            # (e.g. 41% High early, 33% Medium after Test 2 = No Longer At Risk)
            try:
                row["final_risk_probability"] = float(row["final_risk_probability"])
            except (TypeError, ValueError):
                row["final_risk_probability"] = None
            if row["final_risk_probability"] is None or row.get("final_risk_tier") in (None, "null"):
                row["final_risk_probability"], row["final_risk_tier"] = None, None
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

    # Server-side status filter (No Longer / Still / Newly At Risk / On Track / Awaiting Test 2)
    if selected_status == "At Risk Now":
        all_students = [s for s in all_students if s["status"] in AT_RISK_NOW_STATUSES]
    elif selected_status:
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
    at_risk_now_count = sum(1 for s in all_students if s["status"] in AT_RISK_NOW_STATUSES)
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
        at_risk_now_count=at_risk_now_count,
        at_risk_now_percentage=round(at_risk_now_count / total_count * 100, 1) if total_count > 0 else 0,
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
    if is_admin():
        abort(404)  # class exports carry marks and risk predictions — lecturer-only, like the pages that offer them
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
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
        "Quiz Score", "Early-warning Risk (%)", "Early-warning Risk Tier",
        "Final-exam Risk (%)", "Status",
    ])
    for _, s in df.iterrows():
        writer.writerow([
            int(s["student_id"]),
            excel_safe("M" if s["sex"] == 1 else "F"),
            int(s["age"]),
            int(s["failures"]),
            int(s["absences"]),
            show_mark(s["quiz"]),
            round(float(s["risk_probability"]) * 100, 1),
            excel_safe(s["risk_tier"]),
            final_risk_pct(s),
            excel_safe(student_status_from_row(s)),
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
    if is_admin():
        abort(404)  # class exports carry marks and risk predictions — lecturer-only, like the pages that offer them
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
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
        df = at_risk_now_df(df)
        if len(df) == 0:
            flash("No students in this class are at risk now.")
            return redirect(url_for("dashboard_page"))

    export_rows = []
    for _, s in df.iterrows():
        export_rows.append({
            "Student ID": int(s["student_id"]),
            "Sex": excel_safe("M" if s["sex"] == 1 else "F"),
            "Age": int(s["age"]),
            "Failures": int(s["failures"]),
            "Absences": int(s["absences"]),
            "Quiz": excel_safe(show_mark(s["quiz"])) if pd.notna(s.get("quiz")) else None,
            "Lab/Tuto": excel_safe(show_mark(s["labtuto"])) if "labtuto" in s.index and pd.notna(s.get("labtuto")) else None,
            "Assignment": excel_safe(show_mark(s["assignment"])) if "assignment" in s.index and pd.notna(s.get("assignment")) else None,
            "Test 1": excel_safe(show_mark(s["test1"])) if "test1" in s.index and pd.notna(s.get("test1")) else None,
            "Test 2": excel_safe(show_mark(s["test2"])) if "test2" in s.index and pd.notna(s.get("test2")) else None,
            "Early-warning Risk (%)": round(float(s["risk_probability"]) * 100, 1),
            "Early-warning Risk Tier": excel_safe(s["risk_tier"]),
            "Final-exam Risk (%)": final_risk_pct(s),
            "Status": excel_safe(student_status_from_row(s)),
        })
    export_df = pd.DataFrame(export_rows)

    output = io_module.BytesIO()
    export_df.to_excel(output, index=False, engine="openpyxl", sheet_name="Class Report")
    output.seek(0)

    log_event("class_report_exported", detail=f"{row['class_name']} ({row['semester']}), Excel")

    filename = f"{row['class_name']}_{row['semester']}_report{'_at_risk_now' if tier_filter == 'High' else ''}.xlsx".replace(" ", "_")
    return send_file(
        output,
        mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        as_attachment=True,
        download_name=filename,
    )


@app.route("/dashboard/export-pdf/<int:class_id>")
def export_class_pdf(class_id):
    if is_admin():
        abort(404)  # class exports carry marks and risk predictions — lecturer-only, like the pages that offer them
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.units import mm
    from reportlab.lib import colors
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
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
        df = at_risk_now_df(df)
        if len(df) == 0:
            flash("No students in this class are at risk now.")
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

    elements.append(Paragraph(f"EduHelp — Class Risk Report{' (At Risk Now)' if tier_filter == 'High' else ''}", styles["Title"]))
    elements.append(Paragraph(f"Class: {row['class_name']} ({row['semester']})", styles["Normal"]))
    elements.append(Paragraph(f"Generated: {datetime.now().strftime('%d %B %Y')}", styles["Normal"]))
    elements.append(Spacer(1, 8 * mm))

    headers = ["ID", "Sex", "Age", "Fail", "Absence", "Quiz", "Lab/Tuto", "Assign", "Test 1", "Test 2",
               "Early %", "Early Tier", "Final %", "Status"]
    data = [headers]
    for _, s in df.iterrows():
        data.append([
            excel_safe(int(s["student_id"])),
            excel_safe("M" if s["sex"] == 1 else "F"),
            excel_safe(int(s["age"])),
            excel_safe(int(s["failures"])),
            excel_safe(int(s["absences"])),
            excel_safe(show_mark(s["quiz"])) if pd.notna(s.get("quiz")) else excel_safe("—"),
            excel_safe(show_mark(s["labtuto"])) if "labtuto" in s.index and pd.notna(s.get("labtuto")) else excel_safe("—"),
            excel_safe(show_mark(s["assignment"])) if "assignment" in s.index and pd.notna(s.get("assignment")) else excel_safe("—"),
            excel_safe(show_mark(s["test1"])) if "test1" in s.index and pd.notna(s.get("test1")) else excel_safe("—"),
            excel_safe(show_mark(s["test2"])) if "test2" in s.index and pd.notna(s.get("test2")) else excel_safe("—"),
            excel_safe(f"{round(float(s['risk_probability']) * 100, 1)}%"),
            excel_safe(s["risk_tier"]),
            excel_safe(f"{final_risk_pct(s)}%") if final_risk_pct(s) is not None else excel_safe("—"),
            excel_safe(student_status_from_row(s)),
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

    filename = f"{row['class_name']}_{row['semester']}_report{'_at_risk_now' if tier_filter == 'High' else ''}.pdf".replace(" ", "_")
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

    # Admin gets the same view as their Student Detail page: the master record
    # (profile, academic and family background) only — never the lecturer's
    # semester marks, risk predictions or Test 2 outcome.
    admin_view = is_admin()

    c.setFont("Helvetica-Bold", 18)
    c.drawString(20 * mm, height - 25 * mm, "EduHelp — Student Record" if admin_view else "EduHelp — Student Risk Report")

    c.setFont("Helvetica", 10)
    c.drawString(20 * mm, height - 33 * mm, f"Generated: {datetime.now().strftime('%d %B %Y')}")
    c.drawString(20 * mm, height - 39 * mm, f"Class: {class_name}")

    y = height - 55 * mm

    if admin_view:
        c.setFont("Helvetica-Bold", 13)
        c.drawString(20 * mm, y, f"Student ID: S-{student_id:04d}")
        y -= 12 * mm
        sections = [
            ("Student Profile", [
                ("Sex", "M" if student["sex"] == 1 else "F"),
                ("Age", int(student["age"])),
                ("Address", "Urban" if student["address"] == 0 else "Rural"),
            ]),
            ("Academic Background", [
                ("Past Class Failures", int(student["failures"])),
                ("Absences", int(student["absences"])),
                ("Activities", "Yes" if student["activities"] == 1 else "No"),
                ("Health (1-5)", int(student["health"])),
            ]),
            ("Family Background", [
                ("Mother's Job", student.get("Mjob") or "—"),
                ("Father's Job", student.get("Fjob") or "—"),
                ("Guardian", student.get("guardian") or "—"),
            ]),
        ]
        for title, fields in sections:
            c.setFont("Helvetica-Bold", 12)
            c.drawString(20 * mm, y, title)
            y -= 8 * mm
            c.setFont("Helvetica", 11)
            for label, value in fields:
                c.drawString(20 * mm, y, f"{label}:")
                c.drawString(70 * mm, y, str(value))
                y -= 8 * mm
            y -= 4 * mm

        c.setFont("Helvetica-Oblique", 8)
        c.drawString(20 * mm, 15 * mm, "Master student record from EduHelp. Semester marks and risk predictions are held by the class lecturer.")
        c.save()
        buf.seek(0)
        log_event("student_record_exported", detail=f"Student {student_id} in {class_name}, PDF (admin master record)")
        filename = f"student_{student_id}_{class_name}_record.pdf".replace(" ", "_")
        return send_file(buf, mimetype="application/pdf", as_attachment=True, download_name=filename)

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
    c.setFont("Helvetica", 9)
    for line in get_risk_explanation(student):
        y -= 5 * mm
        c.drawString(24 * mm, y, f"- {line}")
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
        ("Quiz Score", show_mark(student["quiz"]) if pd.notna(student.get("quiz")) else "—"),
        ("Lab/Tuto Score", show_mark(student["labtuto"]) if "labtuto" in student.index and pd.notna(student.get("labtuto")) else "—"),
        ("Assignment Score", show_mark(student["assignment"]) if "assignment" in student.index and pd.notna(student.get("assignment")) else "—"),
        ("Test 1 Score", show_mark(student["test1"]) if "test1" in student.index and pd.notna(student.get("test1")) else "—"),
    ]
    for label, value in fields:
        c.drawString(20 * mm, y, f"{label}:")
        c.drawString(70 * mm, y, str(value))
        y -= 8 * mm

    # Test 2 Outcome — uses compute_student_status so the PDF's verdict always
    # matches the Students page Status column and the dashboard outcome counts.
    actual_at_risk = student["actual_at_risk"] if "actual_at_risk" in student.index and pd.notna(student["actual_at_risk"]) else None
    if actual_at_risk is not None:
        predicted_at_risk = student["risk_tier"] == "High"
        test2_value = show_mark(student["test2"]) if "test2" in student.index and pd.notna(student["test2"]) else "—"
        final_prob = student["final_risk_probability"] if "final_risk_probability" in student.index and pd.notna(student["final_risk_probability"]) else None
        status = compute_student_status(student["risk_tier"], actual_at_risk, student.get("risk_probability"), final_prob)
        comparison_label = f"Status: {status} — {STATUS_DESCRIPTIONS[status]}"

        y -= 4 * mm
        c.setFont("Helvetica-Bold", 12)
        c.drawString(20 * mm, y, "Test 2 Outcome")
        y -= 8 * mm
        c.setFont("Helvetica", 11)
        c.drawString(20 * mm, y, f"Test 2 Score: {test2_value}/20")
        y -= 8 * mm
        if final_prob is not None:
            c.drawString(20 * mm, y, f"Final Exam Risk: {round(float(final_prob) * 100, 1)}%   (separate model, trained once Test 2 is available)")
        else:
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

    teacher_subjects = get_teacher_subjects(session["user_id"])
    subject = normalize_subject_name(request.form.get("subject", ""), teacher_subjects)
    if not subject or len(subject) > 50:
        flash("Please enter a valid subject name.")
        return redirect(url_for("import_page"))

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
        logger.exception("Upload file read error")
        flash("The uploaded file could not be read. Please check that it is a valid Excel file and try again.")
        return redirect(url_for("import_page"))

    if df.empty:
        flash("The uploaded CSV file is empty. Please upload a file containing student records.")
        return redirect(url_for("import_page"))

    df = match_upload_headers(df, LECTURER_UPLOAD_COLUMNS)
    missing_cols = [col for col in LECTURER_REQUIRED_COLUMNS if col not in df.columns]
    if missing_cols:
        flash(missing_columns_message(missing_cols, df))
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

    # Same limits as Edit Record: a typo like 52 for 5 would otherwise score as an
    # excellent mark and hide an at-risk student
    range_problems = []
    for position, (_, row) in enumerate(df.iterrows()):
        for c in numeric_cols + ["test2"]:
            if c == "test2" and pd.isna(row[c]):
                continue   # Test 2 is optional
            _, problem = check_score(row[c], EDITABLE_STUDENT_FIELDS[c])
            if problem:
                range_problems.append(f"Row {position + 2} (student ID {int(row['student id'])}): {c} {problem}")
    if range_problems:
        flash(rejected_file_message(range_problems))
        return redirect(url_for("import_page"))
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
            # iterrows() turns the whole row into floats once any mark is a half mark
            "absences": int(row["absences"]),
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

    try:
        df_clean, summary = preprocess_dataframe(df)

        # Align columns to exactly what the model expects, filling any gaps with 0
        X_new = df_clean.reindex(columns=feature_cols, fill_value=0)

        # Predict for every student at once
        probabilities = model.predict_proba(X_new)[:, 1]
        df_clean["risk_probability"] = probabilities
        df_clean["risk_tier"] = df_clean["risk_probability"].apply(tier_from_probability)
    except Exception:
        # Nothing has been written yet, so the lecturer can simply try again
        logger.exception("Upload prediction error")
        flash("Something went wrong while predicting risk for this file. Nothing was saved. "
              "Please try again, and tell the system administrator if it keeps happening.")
        return redirect(url_for("import_page"))

    total_students = len(df_clean)
    at_risk_count = (df_clean["risk_tier"] == "High").sum()
    not_at_risk_count = total_students - at_risk_count
    at_risk_percentage = round((at_risk_count / total_students) * 100, 1)
    low_count = (df_clean["risk_tier"] == "Low").sum()
    medium_count = (df_clean["risk_tier"] == "Medium").sum()
    high_count = at_risk_count  # "At-Risk" tier renamed to "High" for this display

    import json

    teacher_id = session["user_id"]
    test2_kept = 0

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

        previous_test2 = {}
        if existing_row:
            class_id = existing_row[0]
            # The file updates what it contains and never erases what it doesn't: Test 2
            # scores entered in EduHelp are kept for students the file has no Test 2 for.
            previous_test2, _ = stored_test2_scores(class_id)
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
        at_risk_now_count = 0

        built = []
        for _, student in df_clean.iterrows():
            student_dict = build_student_record(student, raw_lookup.get(int(student["student_id"]), {}),
                                                run_final=False)
            kept = previous_test2.get(int(student["student_id"]))
            file_test2 = student_dict.get("test2")
            if kept is not None and (file_test2 is None or pd.isna(file_test2)):
                student_dict["test2"] = kept
                student_dict["actual_at_risk"] = int(kept < 10)
                test2_kept += 1
            built.append((student, student_dict))

        # Final-exam model for the whole class in one call (same result as one student at a time)
        add_final_predictions([student_dict for _, student_dict in built])

        cursor.executemany(
            """INSERT INTO students (class_id, student_number, email, risk_probability, risk_tier, full_data)
               VALUES (%s, %s, %s, %s, %s, %s)""",
            [(class_id, int(student["student_id"]), student["student_email"],
              float(student["risk_probability"]), student["risk_tier"], json.dumps(student_dict))
             for student, student_dict in built]
        )

        count_cursor = conn.cursor(dictionary=True)
        at_risk_now_count = recount_class_tiers(count_cursor, class_id)
        count_cursor.close()
        conn.commit()
        cursor.close()
        conn.close()
    except Exception as e:
        logger.exception("Database save error")
        flash("There was a problem saving your data. Please try again.")
        return redirect(url_for("import_page"))

    class_key = f"{class_name} ({semester})"

    log_event("class_uploaded", detail=f"{class_name} ({semester}), {total_students} students")
    # Added only now, so a rejected upload (no consent, bad file) doesn't leave a typo'd subject behind
    if subject not in teacher_subjects:
        add_teacher_subject(session["user_id"], subject)
    add_notification(f"{class_name} uploaded successfully", category="upload", link_url=url_for("dashboard_page", **{"class": class_key}))
    if at_risk_now_count > 0:
        add_notification(f"{at_risk_now_count} student(s) at risk now in {class_name}", category="high_risk",
                         link_url=url_for("students_page", **{"class": class_key, "status": "At Risk Now"}))


    flash(
        f"{class_key} uploaded successfully. {total_students} students analyzed, "
        f"{at_risk_now_count} at risk now."
        + (f" {test2_kept} Test 2 score(s) entered earlier were kept, since this file didn't include them." if test2_kept else ""),
        "success"
    )

    # A score column that is 0 for EVERY student almost always means "not assessed
    # yet" typed as 0 — the model reads it as a real zero and inflates everyone's risk.
    score_labels = {"quiz": "Quiz", "labtuto": "Lab/Tuto", "assignment": "Assignment", "test1": "Test 1"}
    all_zero = [label for col, label in score_labels.items()
                if col in df_clean.columns and len(df_clean) > 1 and (df_clean[col] == 0).all()]
    if all_zero:
        flash(
            f"Every student has 0 for {', '.join(all_zero)}. EduHelp treats 0 as a real score, so "
            f"risk will be higher than it should be if this hasn't been assessed yet. Re-upload "
            f"once those scores are in.",
            "warning",
        )

    # The same mistake for individual students: 0 in two or more assessments usually
    # means their work wasn't marked yet (a single 0 can be a genuine score).
    other_cols = [col for col, label in score_labels.items() if col in df_clean.columns and label not in all_zero]
    if other_cols:
        zero_counts = (df_clean[other_cols] == 0).sum(axis=1)
        zero_ids = [int(sid) for sid in df_clean.loc[zero_counts >= 2, "student_id"]]
        if zero_ids:
            shown = ", ".join(str(sid) for sid in zero_ids[:10]) + (f" and {len(zero_ids) - 10} more" if len(zero_ids) > 10 else "")
            flash(
                f"{len(zero_ids)} student(s) have 0 in two or more assessments (Student ID {shown}). "
                f"If their work isn't marked yet, their risk will be too high: correct it from their "
                f"page once the scores are in.",
                "warning",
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

def stored_test2_scores(class_id):
    """{student_number: test2} for students in this class who have a Test 2 score."""
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT student_number, full_data FROM students WHERE class_id = %s", (class_id,))
    rows = cursor.fetchall()
    cursor.close()
    conn.close()
    scores = {}
    for row in rows:
        value = json.loads(row["full_data"]).get("test2")
        if value is not None and not pd.isna(value):
            scores[row["student_number"]] = value
    return scores, {row["student_number"] for row in rows}


def replace_preview(class_id, upload_file):
    """For the re-upload popup: how many current students are missing from the new
    file (they'll be removed), and how many stored Test 2 scores the file doesn't
    provide (they'll be kept). (None, None) if the file can't be read here; the upload
    itself reports file problems properly."""
    if upload_file is None:
        return None, None
    try:
        df = pd.read_excel(upload_file, engine="openpyxl")
        upload_file.seek(0)
        df = match_upload_headers(df, LECTURER_UPLOAD_COLUMNS)
        if "student id" not in df.columns:
            return None, None
        file_ids = {int(v) for v in pd.to_numeric(df["student id"], errors="coerce").dropna()}
        file_test2 = {}
        if "test2" in df.columns:
            for sid, value in zip(df["student id"], pd.to_numeric(df["test2"], errors="coerce")):
                if pd.notna(sid) and pd.notna(value):
                    file_test2[int(sid)] = value
    except Exception:
        return None, None
    stored_test2, stored_ids = stored_test2_scores(class_id)
    removed = len(stored_ids - file_ids)
    test2_kept = sum(1 for sid in stored_test2 if sid in file_ids and sid not in file_test2)
    return removed, test2_kept


@app.route("/check-class-exists", methods=["POST"])
def check_class_exists():
    teacher_id = session["user_id"]
    class_name = re.sub(r"[/\\?#%]", "-", " ".join(request.form.get("class_name", "").split()))[:100]
    subject = normalize_subject_name(request.form.get("subject", ""), get_teacher_subjects(teacher_id))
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
        removed, test2_kept = replace_preview(row["id"], request.files.get("csv_file"))
        return jsonify({"exists": True, "class_id": row["id"], "total_students": row["total_students"],
                        "removed_count": removed, "test2_kept_count": test2_kept})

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
        cursor.close()
        cursor = conn.cursor(dictionary=True)
        deleted_id = snapshot_class_for_undo(cursor, class_id, teacher_id)
        cursor.execute("DELETE FROM students WHERE class_id = %s", (class_id,))
        cursor.execute("DELETE FROM classes WHERE id = %s", (class_id,))  # interventions cascade
        conn.commit()
        cursor.close()
        conn.close()
    except Exception as e:
        logger.exception("Delete class error")
        flash("Something went wrong while deleting the class.")
        return redirect(url_for("dashboard_page"))

    add_notification(f"{class_name} was deleted", category="delete")
    log_event("class_deleted", detail=class_name)
    session["undo_deleted_class"] = {"id": deleted_id, "name": class_name}
    flash(f"{class_name} has been deleted. You can undo this now, or restore it from "
          f"Settings → Recently Deleted for the next {DELETED_CLASS_KEEP_DAYS} days.", "success")
    return redirect(url_for("dashboard_page"))


DELETED_CLASS_KEEP_DAYS = 7


def _json_default(value):
    if isinstance(value, (bytes, bytearray)):
        return value.decode("utf-8")  # JSON/TEXT columns can come back as bytes
    return str(value)  # datetimes / Decimals -> strings MySQL accepts back on restore


def snapshot_class_for_undo(cursor, class_id, deleted_by):
    """Save the class row, its students and its intervention history before deletion,
    and purge snapshots past the undo window. Returns the snapshot's id."""
    cursor.execute("DELETE FROM deleted_classes WHERE deleted_at < %s",
                   (datetime.now() - timedelta(days=DELETED_CLASS_KEEP_DAYS),))
    cursor.execute("SELECT * FROM classes WHERE id = %s", (class_id,))
    class_row = cursor.fetchone()
    cursor.execute("SELECT * FROM students WHERE class_id = %s", (class_id,))
    student_rows = cursor.fetchall()
    cursor.execute("SELECT * FROM interventions WHERE class_id = %s", (class_id,))
    intervention_rows = cursor.fetchall()
    snapshot = json.dumps({"class": class_row, "students": student_rows, "interventions": intervention_rows},
                          default=_json_default)
    cursor.execute(
        """INSERT INTO deleted_classes (original_class_id, teacher_id, deleted_by, class_name, semester, subject, snapshot)
           VALUES (%s, %s, %s, %s, %s, %s, %s)""",
        (class_id, class_row["teacher_id"], deleted_by, class_row["class_name"],
         class_row["semester"], class_row.get("subject"), snapshot),
    )
    return cursor.lastrowid


def _insert_row(cursor, table, row):
    columns = list(row.keys())
    cursor.execute(
        f"INSERT INTO {table} ({', '.join(columns)}) VALUES ({', '.join(['%s'] * len(columns))})",
        tuple(row[c] for c in columns),
    )


def get_recently_deleted_classes(user_id):
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute(
        """SELECT id, class_name, semester, subject, deleted_at FROM deleted_classes
           WHERE teacher_id = %s AND deleted_at >= %s ORDER BY deleted_at DESC""",
        (user_id, datetime.now() - timedelta(days=DELETED_CLASS_KEEP_DAYS)),
    )
    rows = cursor.fetchall()
    cursor.close()
    conn.close()
    for row in rows:
        row["expires_on"] = (row["deleted_at"] + timedelta(days=DELETED_CLASS_KEEP_DAYS)).strftime("%d %b %Y")
    return rows


@app.route("/restore-class/<int:deleted_id>", methods=["POST"])
def restore_class(deleted_id):
    """Undo a class deletion: re-create the class, its students and their intervention
    history under their ORIGINAL ids, so links and Notified counts come back intact."""
    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        cursor.execute(
            "SELECT * FROM deleted_classes WHERE id = %s AND deleted_at >= %s",
            (deleted_id, datetime.now() - timedelta(days=DELETED_CLASS_KEEP_DAYS)),
        )
        record = cursor.fetchone()
        if record is None or (record["teacher_id"] != session["user_id"] and not is_admin()):
            cursor.close()
            conn.close()
            flash("That deleted class can't be restored — it may have passed the undo window.")
            return redirect(url_for("settings_page"))

        snapshot = json.loads(record["snapshot"])
        class_row = snapshot["class"]
        cursor.execute(
            "SELECT id FROM classes WHERE teacher_id = %s AND class_name = %s AND semester = %s AND subject <=> %s",
            (class_row["teacher_id"], class_row["class_name"], class_row["semester"], class_row.get("subject")),
        )
        if cursor.fetchone():
            cursor.close()
            conn.close()
            flash(f"{class_row['class_name']} ({class_row['semester']}) has been uploaded again since it was "
                  f"deleted. Delete the new upload first if you want the old one back.")
            return redirect(url_for("settings_page"))

        _insert_row(cursor, "classes", class_row)
        for student in snapshot["students"]:
            _insert_row(cursor, "students", student)
        for intervention in snapshot["interventions"]:
            _insert_row(cursor, "interventions", intervention)
        recount_class_tiers(cursor, class_row["id"])
        cursor.execute("DELETE FROM deleted_classes WHERE id = %s", (deleted_id,))
        conn.commit()
        cursor.close()
        conn.close()
    except Exception:
        logger.exception("Restore class error")
        flash("Something went wrong while restoring the class. Nothing was changed.")
        return redirect(url_for("settings_page"))

    class_key = f"{class_row['class_name']} ({class_row['semester']})"
    log_event("class_restored", detail=class_key)
    add_notification(f"{class_row['class_name']} was restored", category="upload",
                     link_url=url_for("dashboard_page", **{"class": class_key}))
    flash(f"{class_key} has been restored with all {len(snapshot['students'])} students.", "success")
    return redirect(url_for("dashboard_page", **{"class": class_key}))

def send_attendance_reminders(class_id, class_name, lecturer_email):
    """Sends attendance-reminder emails to students flagged for low attendance,
    plus one summary email to the lecturer who asked, about students at risk now with
    no extracurricular activities. Returns a count per outcome ("sent", "failed",
    "limited", "stopped"); only students whose email actually went out are recorded as notified."""
    safe_class = escape(class_name)
    df_clean = get_class_dataframe(class_id)

    absence_flagged = []
    support_flagged = []

    for _, student in df_clean.iterrows():
        reasons = get_at_risk_reasons(student)
        status = student_status_from_row(student)
        row = {
            "student_id": student["student_id"],
            "class_name": safe_class,
            "failures": int(student["failures"]),
            "absences": int(student["absences"]),
            "activities": "No" if student["activities"] == 0 else "Yes",
            "status": status,
            "email": student["student_email"],
        }
        if "absences" in reasons:
            absence_flagged.append(row)
        # No activities alone covers about half of any class, so the summary only lists
        # students who are also at risk now: a list short enough to act on.
        if "no_activities" in reasons and status in AT_RISK_NOW_STATUSES:
            support_flagged.append(row)

    def build_table_html(rows, title):
        table_rows = "".join(
            f"<tr><td>{r['student_id']}</td><td>{r['class_name']}</td>"
            f"<td>{r['failures']}</td><td>{r['absences']}</td>"
            f"<td>{r['activities']}</td><td>{escape(r['status'])}</td></tr>"
            for r in rows
        )
        return f"""
        <h3>{title}</h3>
        <table border="1" cellpadding="8" cellspacing="0" style="border-collapse:collapse;">
            <tr style="background:#f0f0f0;">
                <th>Student ID</th><th>Class</th><th>Failures</th>
                <th>Absences</th><th>Activities</th><th>Status</th>
            </tr>
            {table_rows}
        </table>
        """

    outcomes = {"sent": 0, "failed": 0, "limited": 0, "stopped": 0}
    mailer = BulkMailer()
    for r in absence_flagged:
        html = f"""
        <p>Hello, Student {r['student_id']},</p>
        <p>Your attendance is concerning, where in our records show {r['absences']} absences.
        Please make sure to come to class regularly, as consistent attendance is
        important for your academic performance.</p>
        <p>Best regards,<br>EduHelp</p>
        """
        # Student ID in the subject: otherwise Gmail threads same-subject emails to one inbox
        # (as in the demo data) and hides the repeated text behind "Show trimmed content"
        outcome = mailer.send(r["email"], f"Attendance Reminder - {class_name} (Student {r['student_id']})", html)
        outcomes[outcome] += 1
        if outcome == "sent":
            # Recorded straight away, so a crash partway through can't lose who was emailed
            record_interventions(class_id, [r["student_id"]], "student")

    # The summary goes to the lecturer who pressed Notify (it used to go to EduHelp's own mailbox)
    if support_flagged and lecturer_email:
        table_html = build_table_html(support_flagged, f"Students Needing Attention — {safe_class}")
        html = f"""
        <p>Hello,</p>
        <p>The following students in <strong>{safe_class}</strong> are at risk now and are not
        involved in any extracurricular activities. Please consider focusing extra care on these students.</p>
        {table_html}
        <p>Best regards,<br>EduHelp</p>
        """
        outcomes[mailer.send(lecturer_email, f"Students Needing Attention - {class_name}", html)] += 1
    mailer.close()

    if outcomes["sent"] > 0:
        add_notification(f"{outcomes['sent']} reminder email(s) sent for {class_name}", category="email")

    log_event("reminder_emails_sent", success=outcomes["failed"] + outcomes["stopped"] == 0,
              detail=f"{outcomes['sent']} email(s) sent, {outcomes['failed']} failed, {outcomes['stopped']} not tried "
                     f"(sending stopped), {outcomes['limited']} held back by the daily limit, {class_name}")
    return outcomes


@contextlib.contextmanager
def notify_lock(class_id, intervention_type):
    """Yields True if this request may send this notify for this class, False while another
    request is still sending it (a second click while the first is working). It's a MySQL
    named lock, so it's released even if the server stops partway through."""
    name = f"eduhelp_notify_{DB_NAME}_{class_id}_{intervention_type}"[:64]
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        cursor.execute("SELECT GET_LOCK(%s, 0)", (name,))
        got_it = cursor.fetchone()[0] == 1
        try:
            yield got_it
        finally:
            if got_it:
                cursor.execute("SELECT RELEASE_LOCK(%s)", (name,))
                cursor.fetchone()
    finally:
        cursor.close()
        conn.close()


def one_send_at_a_time(intervention_type):
    """Notify route decorator: a second click while these emails are still going out is
    turned away instead of emailing the same students twice."""
    def decorator(view):
        @functools.wraps(view)
        def wrapper(class_id):
            with notify_lock(class_id, intervention_type) as free:
                if not free:
                    flash("These emails are already being sent for this class from an earlier click, "
                          "so nothing more was sent. The result will appear in your notifications "
                          "(the bell) when it finishes.", "warning")
                    return redirect(url_for("dashboard_page"))
                return view(class_id)
        return wrapper
    return decorator


def flash_send_result(sent, failed, success_message, limited=0, stopped=0):
    """Flash the outcome of a batch of notification emails honestly: success only for
    what actually went out, and a clear error for anything that failed to send, was
    held back by the daily email limit, or wasn't tried because sending stopped early."""
    limit_note = (f" {limited} email(s) weren't sent because today's email limit was reached; "
                  f"those students weren't marked as notified. Send again tomorrow." if limited else "")
    if stopped:
        limit_note += (f" Sending stopped early because the email server couldn't be reached or refused "
                       f"the login, so {stopped} more email(s) weren't tried; those students weren't "
                       f"marked as notified.")
        failed += stopped
    if limited and not sent and not failed:
        flash(f"Nothing was sent: today's email limit ({EMAIL_DAILY_LIMIT}) has been reached. "
              f"Please send again tomorrow.", "warning")
    elif failed and not sent:
        flash(f"None of the {failed} email(s) could be sent. Nobody was marked as notified — "
              f"please check the email settings and try again." + limit_note)
    elif failed:
        flash(f"{success_message} However, {failed} email(s) failed to send, and those "
              f"students were not marked as notified." + limit_note, "warning")
    elif limited:
        flash(success_message + limit_note, "warning")
    else:
        flash(success_message, "success")


@app.route("/notify-students/<int:class_id>", methods=["POST"])
@limiter.limit("3 per hour")
@one_send_at_a_time("student")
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
    if ask_before_resending(class_id, "student", "Attendance reminders"):
        return redirect(url_for("dashboard_page"))
    outcomes = send_attendance_reminders(class_id, class_name, session.get("user_email"))
    flash_send_result(outcomes["sent"], outcomes["failed"], f"{outcomes['sent']} email(s) sent successfully.",
                      outcomes["limited"], outcomes["stopped"])
    return redirect(url_for("dashboard_page"))

# A check-in email skips students who got an attendance reminder this recently (they've
# just been contacted); everyone else at risk now gets one.
CHECKIN_SKIP_AFTER_REMINDER_DAYS = 7


def students_reminded_recently(class_id, days=CHECKIN_SKIP_AFTER_REMINDER_DAYS):
    """Student IDs in this class sent an attendance reminder in the last `days` days."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        "SELECT DISTINCT student_id FROM interventions WHERE class_id = %s AND type = 'student' AND created_at >= %s",
        (class_id, datetime.now() - timedelta(days=days)),
    )
    ids = {int(r[0]) for r in cursor.fetchall()}
    cursor.close()
    conn.close()
    return ids


def checkin_recipients(class_id, df=None):
    """(students to send a check-in to, how many at-risk students are skipped because they
    got an attendance reminder in the last CHECKIN_SKIP_AFTER_REMINDER_DAYS days).
    Used by both the Notify confirmation and the send, so the two counts always match."""
    if df is None:
        df = get_class_dataframe(class_id)
    at_risk = at_risk_now_df(df)
    if at_risk.empty:
        return at_risk, 0
    reminded = students_reminded_recently(class_id)
    to_notify = at_risk[~at_risk["student_id"].astype(int).isin(reminded)]
    return to_notify, len(at_risk) - len(to_notify)


def checkin_counts(class_id):
    """For the Notify confirmation: how many check-ins would go out, and how many skipped."""
    to_notify, skipped = checkin_recipients(class_id)
    return {"to_send": len(to_notify), "skipped": skipped}


def students_notified_today(class_id, intervention_type):
    """How many students in this class already got this kind of notify email today."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        "SELECT COUNT(DISTINCT student_id) FROM interventions WHERE class_id = %s AND type = %s AND created_at >= %s",
        (class_id, intervention_type, datetime.combine(datetime.now().date(), datetime.min.time())),
    )
    count = cursor.fetchone()[0]
    cursor.close()
    conn.close()
    return count


def ask_before_resending(class_id, intervention_type, who):
    """If this notify already went out for this class today, don't send it again
    straight away: explain, and offer a "Send again anyway" button (resend=1) in the
    message popup. Returns True when the caller should stop and redirect."""
    if request.form.get("resend") == "1":
        return False
    already = students_notified_today(class_id, intervention_type)
    if not already:
        return False
    session["resend_prompt"] = {"action": request.path, "label": "Send again anyway"}
    flash(f"{who} about {already} student(s) in this class were already emailed today. "
          f"Sending again will email them a second time.", "warning")
    return True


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
        logger.exception("Intervention log error")

# One-line meaning of each compute_student_status value, for places that print the
# status as text (e.g. the student PDF report).
STATUS_DESCRIPTIONS = {
    "No Longer At Risk": "flagged High before Test 2, and not High risk for the final exam.",
    "Still At Risk": "High risk before Test 2 and High risk for the final exam.",
    "Newly At Risk": "not flagged before Test 2, but High risk for the final exam. Worth checking in.",
    "On Track": "not High risk before Test 2 or for the final exam.",
    "Awaiting Test 2": "flagged High risk, Test 2 not recorded yet.",
}

def compute_student_status(risk_tier, actual_at_risk_raw, risk_probability=None, final_risk_probability=None):
    """Per-student status for the Students page, dashboard strip and PDF.

    Says where the student stands NOW (final-exam risk once Test 2 is in), with the
    early warning as context. It deliberately doesn't claim the student improved or
    got worse: the two models predict different events (failing Test 2 vs failing
    the final exam, which is about twice as common in the training data, where the
    final-exam score is simulated), so the
    final-exam model puts far more students in High. A "tier went up = Worsened"
    rule mostly measured that difference, not any change in the student.

    1. PRIMARY PATH (final_risk_probability exists): High on the final-exam
       model's own cut-off = at risk now. Combined with whether the early warning
       was High: Still / Newly / No Longer At Risk, or On Track.
    2. FALLBACK PATH (final-exam model unavailable): "at risk now" = Test 2
       itself below 10/20. Coarser — a student who scraped past Test 2 can still
       be at risk for the final — an accepted limitation of the fallback."""
    predicted_high = risk_tier == "High"
    has_test2 = actual_at_risk_raw not in (None, "")

    if not has_test2:
        return "Awaiting Test 2" if predicted_high else "On Track"

    if final_risk_probability not in (None, ""):
        at_risk_now = tier_from_probability_final(float(final_risk_probability)) == "High"
    else:
        at_risk_now = int(actual_at_risk_raw) == 1

    if predicted_high:
        return "Still At Risk" if at_risk_now else "No Longer At Risk"
    return "Newly At Risk" if at_risk_now else "On Track"

# "At risk now": flagged High by the early warning with no Test 2 yet, or High for the
# final exam once Test 2 is in. The one rule behind every action (Notify emails, the
# "At risk now" export) and the dashboard's "At risk now" card.
AT_RISK_NOW_STATUSES = ("Awaiting Test 2", "Still At Risk", "Newly At Risk")

def student_status_from_row(s):
    """compute_student_status for one row of get_class_dataframe."""
    actual = s.get("actual_at_risk")
    final_prob = s.get("final_risk_probability")
    return compute_student_status(
        s["risk_tier"],
        actual if pd.notna(actual) else None,
        s.get("risk_probability"),
        final_prob if pd.notna(final_prob) else None,
    )

def final_risk_pct(s):
    """Final-exam risk as a % rounded to 1 decimal, or None before Test 2."""
    p = s.get("final_risk_probability")
    return round(float(p) * 100, 1) if pd.notna(p) else None

def at_risk_now_df(df):
    """The rows of a class DataFrame whose students are at risk now."""
    if df.empty or "risk_tier" not in df.columns:
        return df.iloc[0:0]
    return df[df.apply(lambda s: student_status_from_row(s) in AT_RISK_NOW_STATUSES, axis=1)]

@app.route("/notify-advisors/<int:class_id>", methods=["POST"])
@limiter.limit("10 per hour")
@one_send_at_a_time("advisor")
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
    if ask_before_resending(class_id, "advisor", "Advisors"):
        return redirect(url_for("dashboard_page"))
    df = get_class_dataframe(class_id)
    high_df = at_risk_now_df(df)

    if "advisor_email" not in high_df.columns or high_df.empty:
        flash("No students in this class are at risk now.")
        return redirect(url_for("dashboard_page"))

    sent, skipped = 0, 0
    seen_advisors = {}
    for _, student in high_df.iterrows():
        advisor = str(student.get("advisor_email", "")).strip()
        if not advisor or advisor.lower() == "nan":
            skipped += 1
            continue
        seen_advisors.setdefault(advisor, []).append(student)

    # Safety check: one advisor email covering a large share of at-risk students
    # usually means a data-entry mistake (e.g. the whole column was filled with one email),
    # not one person genuinely advising that many students.
    total_high_risk = len(high_df)
    for advisor_email, students in seen_advisors.items():
        if len(students) > 10 and len(students) / total_high_risk > 0.5:
            flash(
                f"'{advisor_email}' is listed as the advisor for {len(students)} of {total_high_risk} "
                f"at-risk students. If this doesn't look right, please check the advisor_email column "
                f"in your upload before re-sending.",
                "warning"
            )

    outcomes = {"sent": 0, "failed": 0, "limited": 0, "stopped": 0}
    mailer = BulkMailer()
    for advisor_email, students in seen_advisors.items():
        # Student IDs only: no risk percentages, failures or absences, so as little
        # personal data as possible sits in advisors' mailboxes (PDPA data minimisation).
        id_list = "".join(f"<li>{int(s['student_id'])}</li>" for s in students)
        html = f"""
        <p>Hello,</p>
        <p>EduHelp has flagged the following student(s) you advise in <strong>{escape(class_name)}</strong>
        for a check-in:</p>
        <ul>{id_list}</ul>
        <p>Please consider reaching out to them. Their lecturer can share more detail if needed.</p>
        <p>Best regards,<br>EduHelp</p>
        """
        outcome = mailer.send(advisor_email, f"Student Check-In Needed - {class_name}", html)
        outcomes[outcome] += 1
        if outcome == "sent":
            # Recorded straight away, so a crash partway through can't lose who was emailed
            record_interventions(class_id, [s["student_id"] for s in students], "advisor")
    mailer.close()
    sent = outcomes["sent"]

    log_event("advisor_notified", success=outcomes["failed"] + outcomes["stopped"] == 0,
              detail=f"{class_name}: {sent} advisor(s) emailed, {outcomes['failed']} failed, {outcomes['stopped']} not tried "
                     f"(sending stopped), {skipped} student(s) with no advisor on file")

    if skipped > 0 and not seen_advisors:
        flash(f"No advisor email is on file for the at-risk students in {class_name} yet.")
    else:
        flash_send_result(sent, outcomes["failed"], f"Notified {sent} advisor(s) for {class_name}. {skipped} student(s) had no advisor email on file.",
                          outcomes["limited"], outcomes["stopped"])
    return redirect(url_for("dashboard_page"))

@app.route("/notify-high-risk/<int:class_id>", methods=["POST"])
@limiter.limit("10 per hour")
@one_send_at_a_time("student_high_risk")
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
    if ask_before_resending(class_id, "student_high_risk", "Check-in emails"):
        return redirect(url_for("dashboard_page"))
    safe_class = escape(class_name)
    df = get_class_dataframe(class_id)
    high_df = at_risk_now_df(df)

    if high_df.empty:
        flash("No students in this class are at risk now.")
        return redirect(url_for("dashboard_page"))

    to_notify, skipped_reminded = checkin_recipients(class_id, df)
    skip_note = (f" {skipped_reminded} student(s) were skipped: they got an attendance reminder in the "
                 f"last {CHECKIN_SKIP_AFTER_REMINDER_DAYS} days." if skipped_reminded else "")

    if to_notify.empty:
        flash(f"Every student at risk now in {class_name} got an attendance reminder in the last "
              f"{CHECKIN_SKIP_AFTER_REMINDER_DAYS} days, so no check-in emails were sent.")
        return redirect(url_for("dashboard_page"))

    outcomes = {"sent": 0, "failed": 0, "limited": 0, "stopped": 0}
    mailer = BulkMailer()
    no_email = 0
    for _, student in to_notify.iterrows():
        email = str(student.get("student_email", "")).strip()
        if not email or email.lower() == "nan":
            no_email += 1
            continue
        html = f"""
        <p>Hello, Student {int(student['student_id'])},</p>
        <p>We'd like to check in with you — your recent academic performance in
        <strong>{safe_class}</strong> suggests this could be a good time to reach out
        for extra support. Please consider speaking with your teacher or academic advisor
        to go over how things are going and what support is available.</p>
        <p>Best regards,<br>EduHelp</p>
        """
        # Student ID in the subject so Gmail doesn't thread and trim them (see attendance reminders)
        outcome = mailer.send(email, f"Check-in — {class_name} (Student {int(student['student_id'])})", html)
        outcomes[outcome] += 1
        if outcome == "sent":
            # Recorded straight away, so a crash partway through can't lose who was emailed
            record_interventions(class_id, [student["student_id"]], "student_high_risk")
    mailer.close()
    emails_sent, emails_failed, emails_limited = outcomes["sent"], outcomes["failed"], outcomes["limited"]

    if emails_sent > 0:
        add_notification(f"{emails_sent} check-in email(s) sent to at-risk students in {class_name}", category="email")

    log_event("high_risk_students_notified", success=emails_failed + outcomes["stopped"] == 0,
              detail=f"{class_name}: {emails_sent} email(s) sent, {emails_failed} failed, {outcomes['stopped']} not tried "
                     f"(sending stopped), {emails_limited} held back by the daily limit")
    no_email_note = f" {no_email} student(s) have no email on file." if no_email else ""
    flash_send_result(emails_sent, emails_failed, f"{emails_sent} check-in email(s) sent.{skip_note}{no_email_note}",
                      emails_limited, outcomes["stopped"])
    return redirect(url_for("dashboard_page"))

@app.route("/student/<class_name>/<int:student_id>")
def student_detail(class_name, student_id):
    if is_admin():
        classes_store = get_all_classes_admin()
    else:
        teacher_id = session["user_id"]
        classes_store = get_teacher_classes(teacher_id)

    if class_name not in classes_store:
        return error_page(404, "Class not found",
                          f"There's no class called {class_name} in your account. It may have been deleted.")

    class_data = get_class_dataframe(classes_store[class_name]["id"])
    student_row = class_data[class_data["student_id"] == student_id]

    if student_row.empty:
        return error_page(404, "Student not found", f"Student {student_id} isn't in {class_name}.")

    student = add_display_columns(student_row).iloc[0]
    risk_color = RISK_COLORS.get(student["risk_tier"], "#999999")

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
        "SELECT updated_at, student_email, advisor_email FROM students_master WHERE student_id = %s AND class_name = %s",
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
        show_mark(student[c]) if c in student.index and pd.notna(student[c]) else None
        for c in checkpoint_cols
    ]
    has_checkpoint_data = any(v is not None for v in checkpoint_values)

    actual_at_risk = student["actual_at_risk"] if "actual_at_risk" in student.index and pd.notna(student["actual_at_risk"]) else None
    test2_value = show_mark(student["test2"]) if "test2" in student.index and pd.notna(student["test2"]) else ""

    has_final_prediction = "final_risk_probability" in student.index and pd.notna(student["final_risk_probability"])
    final_risk_tier = student["final_risk_tier"] if has_final_prediction else None
    final_risk_probability_pct = round(float(student["final_risk_probability"]) * 100) if has_final_prediction else None
    raw_student = student_row.iloc[0]   # model inputs as stored, before the display labels
    risk_reasons = get_risk_reasons(raw_student) if student["risk_tier"] != "Low" else not_flagged_reasons(raw_student)
    final_risk_reasons = get_final_risk_reasons(raw_student) if has_final_prediction else []
    final_vs_early_note = early_vs_final_note(
        student["risk_probability"], student["final_risk_probability"], student.get("test2"),
    ) if has_final_prediction else None

    # Same rule and wording as the Students page Status column and the PDF
    status = compute_student_status(
        student["risk_tier"], actual_at_risk, student.get("risk_probability"),
        student["final_risk_probability"] if has_final_prediction else None,
    )

    return render_template(
        "student_detail.html", student=student, class_name=class_name, risk_color=risk_color,
        progress=progress, is_stale=is_stale,
        risk_reasons=risk_reasons, final_risk_reasons=final_risk_reasons,
        older_model=scored_with_older_model(student),
        checkpoint_labels=checkpoint_labels, checkpoint_values=checkpoint_values,
        has_checkpoint_data=has_checkpoint_data,
        test2_value=test2_value,
        has_final_prediction=has_final_prediction, final_risk_tier=final_risk_tier,
        final_risk_probability_pct=final_risk_probability_pct,
        final_vs_early_note=final_vs_early_note, status=status, status_description=STATUS_DESCRIPTIONS[status],
        # From the admin's master record, so an email the admin corrects shows here right away
        contact=master_row or {},
    )

EDITABLE_STUDENT_FIELDS = {
    "absences": {"type": "int", "min": 0, "max": 365},
    "quiz": {"type": "mark", "min": 0, "max": 20},
    "labtuto": {"type": "mark", "min": 0, "max": 20},
    "assignment": {"type": "mark", "min": 0, "max": 20},
    "test1": {"type": "mark", "min": 0, "max": 20},
    "test2": {"type": "mark", "min": 0, "max": 20},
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

    # Same validation and field-level audit logging as the quick edit on the student
    # page — this form submits every field, so all of them must be present and valid.
    back = redirect(url_for("student_master_detail", class_name=class_name, student_id=student_id))
    new_values, error = validate_master_fields(request.form, MASTER_RECORD_FIELDS, require_all=True)
    if error:
        flash(error)
        return back

    try:
        changes = save_master_record_changes(class_name, student_id, new_values)
    except Exception:
        logger.exception("Admin master student edit error")
        flash("There was a problem saving the changes.")
        return back
    if changes is None:
        flash("Student not found in the master database for this class.")
        return back
    if not changes:
        flash("No changes were submitted (values are the same as before).")
        return back

    flash_master_edit_result("Student record updated.", class_name, student_id)
    return back


# Scores out of 20, so a value below 10 can be flagged as below the pass mark
SCORE_FEATURES = {"quiz", "labtuto", "assignment", "test1", "test2"}
# Never singled out to a lecturer as "a factor": a teacher can't act on them, and health is
# sensitive personal data (both carry ~1% of the model's weight anyway)
NOT_EXPLAINED = {"sex", "age", "address", "Pstatus", "health"}


def factor_explanation(student, ranked_importances, n=3):
    """This student's values for the n factors the model relies on most overall (from the
    model's own importances, so it stays right after a retrain). Each line says how much
    the model relies on that factor across all students; it isn't this student's reasons."""
    lines = []
    for feature, score in ranked_importances:
        if feature in NOT_EXPLAINED:
            continue
        value = student.get(feature) if hasattr(student, "get") else None
        if value is None or pd.isna(value):
            continue        # one-hot columns (e.g. Mjob_teacher) and missing values
        name = get_friendly_name(feature)
        if feature in SCORE_FEATURES:
            shown = f"{show_mark(value)}/20" + (" (below 10)" if value < 10 else "")
        elif feature == "absences":
            shown = f"{int(value)} absences"
        else:
            shown = str(value)
        lines.append(f"{name}: {shown}, {round(score * 100, 1)}% of the model's weight"
                     + (" (the factor it relies on most)" if not lines else ""))
        if len(lines) == n:
            break
    return lines


def get_risk_explanation(student):
    """Early-warning model: this student's values for its most-relied-on factors."""
    return factor_explanation(student, EARLY_IMPORTANCES)


# What-if reasons compare a student with the typical (median) student who passed in the
# training data, one factor at a time. Only things a lecturer can act on are tried.
WHAT_IF_FACTORS = ["quiz", "labtuto", "assignment", "test1", "test2", "absences", "failures"]
MIN_WHAT_IF_DROP = 0.03   # smaller changes than 3 percentage points aren't worth a line


def load_typical_passing_values(path=TRAINING_DATA_PATH):
    """{factor: (median for students who passed Test 2, median for those who passed the final)}.
    Empty if the training file isn't there; the pages then just leave the reasons out."""
    try:
        df = pd.read_excel(path, engine="openpyxl", usecols=WHAT_IF_FACTORS + ["finalexam"]).dropna()
    except Exception:
        logger.warning("Training data not readable (%s): student pages won't show what-if reasons", path)
        return {}
    passed_test2 = df[df["test2"] >= 10].median()
    passed_final = df[df["finalexam"] >= 10].median()
    return {f: (float(passed_test2[f]), float(passed_final[f])) for f in WHAT_IF_FACTORS}


TYPICAL_PASSING_VALUES = load_typical_passing_values()


def what_if_reasons(student, which_model, cols, typical_index, outcome, n=3):
    """This student's own reasons: for each factor where they're worse than the typical
    student who passed, rerun the model with just that factor set to the typical value and
    report how far the risk falls. Biggest drops first; nothing if no factor matters much."""
    if which_model is None or not TYPICAL_PASSING_VALUES:
        return []
    record = {k: v for k, v in (student.to_dict() if hasattr(student, "to_dict") else dict(student)).items()
              if not (v is None or (isinstance(v, float) and v != v))}
    tried = []
    for feature in WHAT_IF_FACTORS:
        if feature not in cols or feature not in record:
            continue
        value, typical = float(record[feature]), TYPICAL_PASSING_VALUES[feature][typical_index]
        lower_is_better = feature in ("absences", "failures")
        if (value <= typical) if lower_is_better else (value >= typical):
            continue
        tried.append((feature, value, typical))
    if not tried:
        return []

    rows = [record] + [dict(record, **{feature: typical}) for feature, _, typical in tried]
    probabilities = which_model.predict_proba(pd.DataFrame(rows).reindex(columns=cols, fill_value=0))[:, 1]
    now = probabilities[0]
    drops = sorted(zip(tried, probabilities[1:]), key=lambda t: t[1])

    lines = []
    for (feature, value, typical), p in drops:
        if now - p < MIN_WHAT_IF_DROP:
            break
        if feature in SCORE_FEATURES:
            current = f"{get_friendly_name(feature)} is {show_mark(value)}/20" + (" (below 10)" if value < 10 else "")
            change = f"at {show_mark(typical)}/20"
        elif feature == "absences":
            current, change = f"{int(value)} absences", f"with {int(typical)} absences"
        else:
            current, change = f"{int(value)} past class failure(s)", "with none"
        lines.append(f"{current}. {change[:1].upper()}{change[1:]}, typical for students who passed "
                     f"{outcome}, the risk would be {round(p * 100)}% instead of {round(now * 100)}%.")
        if len(lines) == n:
            break
    return lines


def get_risk_reasons(student):
    """Early-warning model: what is raising THIS student's chance of failing Test 2."""
    return what_if_reasons(student, model, feature_cols, 0, "Test 2")


def not_flagged_reasons(student):
    """Low before Test 2: the marks the early model saw, and (if Test 2 then came in below
    the pass mark) why the After Test 2 prediction can still be High."""
    marks = [(f, student.get(f)) for f in ["quiz", "labtuto", "assignment", "test1"]]
    marks = [(f, v) for f, v in marks if v is not None and not pd.isna(v)]
    if not marks:
        return []
    listed = ", ".join(f"{get_friendly_name(f).replace(' Score', '')} {show_mark(v)}/20" for f, v in marks)
    below = [f for f, v in marks if v < 10]
    if below:
        lines = [f"Marks before Test 2: {listed}. Only {len(below)} of {len(marks)} were below 10/20, "
                 f"so the model gave a low chance of failing Test 2."]
    else:
        lines = [f"Every mark before Test 2 was at or above the pass mark ({listed}), "
                 f"so the model gave a low chance of failing Test 2."]
    absences = student.get("absences")
    if absences is not None and not pd.isna(absences) and absences > 10:
        lines.append(f"{int(absences)} absences is high, but not enough on its own to raise the risk.")
    test2 = student.get("test2")
    if test2 is not None and not pd.isna(test2) and test2 < 10:
        lines.append(f"Test 2 then came in at {show_mark(test2)}/20, below the pass mark, which the earlier "
                     f"marks didn't predict. That's why the After Test 2 prediction is higher.")
    return lines


def get_final_risk_reasons(student):
    """Final-exam model: what is raising THIS student's chance of failing the final exam."""
    return what_if_reasons(student, final_model, final_feature_cols, 1, "the final exam")

@read_once_per_dashboard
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

# Concurrency note: the student row is locked (SELECT ... FOR UPDATE) from read to
# commit, so overlapping saves to the same student — two tabs, or this edit and an
# Admin recalculation — run one after the other, each on top of the other's result.
# Only the fields a request actually submitted are changed; if two tabs change the
# SAME field, the later save wins.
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
        value, problem = check_score(raw.strip(), rules)
        if problem:
            flash(f"'{field}' {problem}.")
            return redirect(url_for("student_detail", class_name=class_name, student_id=student_id))
        new_values[field] = value

    # "Clear Test 2" removes a score entered by mistake (a blank field alone means "no change")
    clear_test2 = request.form.get("clear_test2") == "1"
    if clear_test2:
        new_values.pop("test2", None)

    if not new_values and not clear_test2:
        flash("No changes were submitted.")
        return redirect(url_for("student_detail", class_name=class_name, student_id=student_id))

    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        # FOR UPDATE: if Admin's recalculation is updating this student right now, wait
        # for it and read its result, rather than saving over it (or being saved over).
        cursor.execute(
            "SELECT id, full_data, risk_tier FROM students WHERE class_id = %s AND student_number = %s FOR UPDATE",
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

        # Without Test 2 there's no actual outcome and no final-exam prediction either
        cleared = clear_test2 and student_dict.get("test2") is not None
        if clear_test2:
            for key in ("test2", "actual_at_risk", "final_risk_probability", "final_risk_tier", "final_model_version"):
                student_dict.pop(key, None)
        if not new_values and not cleared:
            cursor.close()
            conn.close()
            flash("No changes were submitted (this student has no Test 2 score to clear).")
            return redirect(url_for("student_detail", class_name=class_name, student_id=student_id))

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
        add_final_prediction(student_dict)

        # Recompute risk using the updated values
        X_row = pd.DataFrame([student_dict]).reindex(columns=feature_cols, fill_value=0)
        new_probability = float(model.predict_proba(X_row)[0][1])
        new_tier = tier_from_probability(new_probability)

        student_dict["risk_probability"] = new_probability
        student_dict["risk_tier"] = new_tier
        student_dict["model_version"] = MODEL_VERSION

        cursor.execute(
            "UPDATE students SET risk_probability = %s, risk_tier = %s, full_data = %s WHERE id = %s",
            (new_probability, new_tier, json.dumps(student_dict), row["id"]),
        )

        # Marks (Test 2 especially) can change the tier or "at risk now": refresh the class counts
        recount_class_tiers(cursor, class_id)

        conn.commit()
        cursor.close()
        conn.close()
    except Exception as e:
        logger.exception("Student edit error")
        flash("Something went wrong while saving the changes. Please try again.")
        return redirect(url_for("student_detail", class_name=class_name, student_id=student_id))

    log_event(
        "student_record_edited",
        detail=f"Student {student_id} in {class_name}: {', '.join([f'{k}={v}' for k, v in new_values.items()] + (['test2 cleared'] if cleared else []))}"
        + (f" (tier changed {old_tier}->{new_tier})" if new_tier != old_tier else "")
    )

    tier_note = f" Risk tier updated from {old_tier} to {new_tier}." if new_tier != old_tier else ""
    flash(f"Student record updated successfully.{tier_note}", "success")
    return redirect(url_for("student_detail", class_name=class_name, student_id=student_id))

@app.route("/settings", methods=["GET", "POST"])
def settings_page():
    if request.method == "POST":
        notify_at_risk = 1 if request.form.get("notify_at_risk") == "on" else 0
        view = request.form.get("default_view", "overall")
        if view not in ("overall", "recent"):
            view = "overall"
        try:
            conn = get_db_connection()
            cursor = conn.cursor()
            cursor.execute(
                "UPDATE users SET notify_at_risk = %s, default_view = %s WHERE id = %s",
                (notify_at_risk, view, session["user_id"]),
            )
            conn.commit()
            cursor.close()
            conn.close()
        except Exception as e:
            logger.exception("Settings save error")
            flash("Could not save your settings. Please try again.")
            return redirect(url_for("settings_page"))
        log_event("settings_changed")
        flash("Settings updated successfully.", "success")
        return redirect(url_for("settings_page"))
    return render_template(
        "settings.html", recently_deleted=get_recently_deleted_classes(session["user_id"]),
        subjects=subjects_with_usage(session["user_id"]) if not is_admin() else [],
        pending_signups=get_pending_signups() if is_admin() else [],
    )

@app.route("/subjects/remove", methods=["POST"])
def remove_subject():
    if is_admin():
        abort(404)
    teacher_id = session["user_id"]
    name = request.form.get("name", "")
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) FROM classes WHERE teacher_id = %s AND subject = %s", (teacher_id, name))
    in_use = cursor.fetchone()[0]
    if in_use:
        cursor.close()
        conn.close()
        flash(f"'{name}' is used by {in_use} class(es), so it can't be removed. Delete those classes first.", "warning")
        return redirect(url_for("settings_page") + "#subjects")
    cursor.execute("DELETE FROM subjects WHERE teacher_id = %s AND name = %s", (teacher_id, name))
    removed = cursor.rowcount
    conn.commit()
    cursor.close()
    conn.close()
    if removed:
        log_event("subject_removed", detail=name)
        flash(f"'{name}' was removed from your subject list.", "success")
    return redirect(url_for("settings_page") + "#subjects")


def subjects_with_usage(teacher_id):
    """This lecturer's subjects, each with how many of their classes use it."""
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT subject, COUNT(*) AS n FROM classes WHERE teacher_id = %s GROUP BY subject", (teacher_id,))
    usage = {r["subject"]: r["n"] for r in cursor.fetchall()}
    cursor.close()
    conn.close()
    return [{"name": name, "classes": usage.get(name, 0)} for name in get_teacher_subjects(teacher_id)]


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
        logger.exception("Name update error")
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
        logger.exception("Change password lookup error")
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

    new_hash = generate_password_hash(new_password)
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            "UPDATE users SET password_hash = %s, failed_attempts = 0, locked_until = NULL WHERE id = %s",
            (new_hash, user["id"]),
        )
        conn.commit()
        cursor.close()
        conn.close()
    except Exception as e:
        logger.exception("Change password error")
        flash("Something went wrong. Please try again.")
        return redirect(url_for("settings_page"))

    # Keep THIS browser signed in; every other signed-in browser is signed out on its next request
    session["pw_fp"] = password_fingerprint(new_hash)
    log_event("password_changed", user_id=user["id"], email=user["email"])
    flash("Your password has been changed successfully. Any other browser signed in to your account has been signed out.", "success")
    return redirect(url_for("settings_page"))

@app.route("/help")
def help_page():
    return render_template(
        "help.html",
        high_cut=round(RISK_THRESHOLD * 100),
        low_cut=round(LOW_CUTOFF * 100),
    )

AWAITING_APPROVAL_NOTE = "An admin now needs to approve it; you'll get an email when you can sign in."


def notify_admins(message):
    """Bell notification for every Admin (add_notification only reaches the signed-in user)."""
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO notifications (user_id, message, icon, link_url) "
            "SELECT id, %s, 'info', %s FROM users WHERE role = 'admin'",
            (message[:255], "/settings#signups"),
        )
        conn.commit()
        cursor.close()
        conn.close()
    except Exception:
        logger.exception("Admin notification error")


def get_pending_signups():
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute(
        "SELECT id, name, email, is_verified, created_at FROM users WHERE is_approved = 0 ORDER BY created_at"
    )
    rows = cursor.fetchall()
    cursor.close()
    conn.close()
    return rows


def pending_signup(user_id):
    """The unapproved account with this id, or None (already handled, or not a sign-up)."""
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT id, name, email FROM users WHERE id = %s AND is_approved = 0 AND role = 'lecturer'", (user_id,))
    row = cursor.fetchone()
    cursor.close()
    conn.close()
    return row


@app.route("/admin/signups/<int:user_id>/approve", methods=["POST"])
def approve_signup(user_id):
    if not is_admin():
        abort(404)
    user = pending_signup(user_id)
    if user is None:
        flash("That sign-up was already approved or rejected.")
        return redirect(url_for("settings_page", _anchor="signups"))
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE users SET is_approved = 1 WHERE id = %s", (user_id,))
    conn.commit()
    cursor.close()
    conn.close()
    html = f"""
    <p>Hello {escape(user['name'])},</p>
    <p>Your EduHelp account has been approved. You can <a href="{external_url('login')}">sign in</a> now
    (if you haven't yet, please verify your email first using the link we sent when you signed up).</p>
    <p>Best regards,<br>EduHelp</p>
    """
    send_email_async(user["email"], "Your EduHelp account is approved", html)
    log_event("signup_approved", detail=f"{user['name']} ({user['email']})")
    flash(f"Approved {user['name']} ({user['email']}). They've been emailed that they can sign in.", "success")
    return redirect(url_for("settings_page", _anchor="signups"))


@app.route("/admin/signups/<int:user_id>/reject", methods=["POST"])
def reject_signup(user_id):
    """Removes the sign-up. It has never been able to sign in, so it owns no classes."""
    if not is_admin():
        abort(404)
    user = pending_signup(user_id)
    if user is None:
        flash("That sign-up was already approved or rejected.")
        return redirect(url_for("settings_page", _anchor="signups"))
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM users WHERE id = %s AND is_approved = 0", (user_id,))
    conn.commit()
    cursor.close()
    conn.close()
    html = f"""
    <p>Hello {escape(user['name'])},</p>
    <p>Your request for an EduHelp account was not approved. If you think this is a mistake,
    please contact your EduHelp administrator.</p>
    <p>Best regards,<br>EduHelp</p>
    """
    send_email_async(user["email"], "Your EduHelp sign-up", html)
    log_event("signup_rejected", detail=f"{user['name']} ({user['email']})")
    flash(f"Rejected the sign-up from {user['name']} ({user['email']}). They've been emailed.", "success")
    return redirect(url_for("settings_page", _anchor="signups"))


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

        generic_message = ("Account created! Please check your email to verify your account. An admin will "
                           "then approve it, and you'll get an email when you can sign in.")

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
                <p>If it was you, you can <a href="{external_url('login')}">sign in</a> or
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
                "INSERT INTO users (name, email, password_hash, verification_token, is_approved) VALUES (%s, %s, %s, %s, 0)",
                (name, email, password_hash, verification_token)
            )
            new_teacher_id = cursor.lastrowid
            conn.commit()
            cursor.close()
            conn.close()
            seed_default_subjects(new_teacher_id)

        except Exception as e:
            logger.exception("Registration error")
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
        notify_admins(f"New sign-up waiting for approval: {name} ({email}). See Settings → Lecturer Sign-ups.")

        flash(generic_message, "success")
        return redirect(url_for("login"))

    return render_template("register.html")

@app.route("/verify-email/<token>")
def verify_email(token):
    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        cursor.execute("SELECT id, is_verified, is_approved FROM users WHERE verification_token = %s", (token,))
        user = cursor.fetchone()

        if user is None:
            cursor.close()
            conn.close()
            return render_template("verify_result.html", success=False, message="This verification link is invalid or has already been used.")

        if user["is_verified"]:
            cursor.close()
            conn.close()
            return render_template("verify_result.html", success=True, message="Your account is already verified. "
                                   + ("You can sign in now." if user["is_approved"] else AWAITING_APPROVAL_NOTE))

        cursor.execute("UPDATE users SET is_verified = TRUE WHERE id = %s", (user["id"],))
        conn.commit()
        cursor.close()
        conn.close()
    except Exception as e:
        logger.exception("Verification error")
        return render_template("verify_result.html", success=False, message="Something went wrong. Please try again.")
    
    log_event("email_verified", user_id=user["id"])
    return render_template("verify_result.html", success=True, message="Your account has been verified successfully! "
                           + ("" if user["is_approved"] else AWAITING_APPROVAL_NOTE))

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
            logger.exception("Login error")
            flash("Something went wrong. Please try again.")
            return redirect(url_for("login"))

        generic_error = "Incorrect email or password."

        if user is None:
            check_password_hash(DUMMY_HASH, password)   # same timing as a real check
            log_event("login_failed", False, email=email, detail="unknown email")
            flash("This email is not yet registered. Please sign up.")
            return redirect(url_for("login"))

        account_locked = bool(user["locked_until"] and datetime.now() < user["locked_until"])
        if account_locked and not is_lockout_exempt(user):
            minutes_left = int((user["locked_until"] - datetime.now()).total_seconds() / 60) + 1
            log_event("login_blocked", False, user_id=user["id"], email=email, detail="account locked")
            flash(f"Too many failed attempts. Please try again in {minutes_left} minute(s), "
                  f"or use \"Locked out? Email me an unlock link\" below.")
            return redirect(url_for("login"))

        if account_locked and not check_password_hash(user["password_hash"], password):
            # Exempt browser, wrong password: keep the lock, don't extend or reveal anything new
            log_event("login_failed", False, user_id=user["id"], email=email, detail="wrong password during lock (exempt browser)")
            flash(generic_error)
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

        if not user["is_approved"]:
            log_event("login_blocked", False, user_id=user["id"], email=email, detail="awaiting admin approval")
            flash("Your account is waiting for an admin to approve it. You'll get an email when you can sign in.")
            return redirect(url_for("login"))

        remember_me = "remember_me" in request.form

        if user["has_logged_in_before"] and is_trusted_device(user["id"], user["password_hash"]):
            session.clear()   # fresh session on login
            session.permanent = remember_me
            session["user_id"] = user["id"]
            session["user_name"] = user["name"]
            session["user_email"] = user["email"]
            session["user_role"] = user["role"]
            session["pw_fp"] = password_fingerprint(user["password_hash"])
            log_event("login_success", user_id=user["id"], email=email, detail="trusted device, 2FA skipped")
            return redirect(url_for("home"))

        # First login ever, or a device that hasn't passed 2FA yet: require a code by email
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
            logger.exception("2FA code save error")
            flash("Something went wrong. Please try again.")
            return redirect(url_for("login"))

        html = f"""
        <p>Hello {escape(user['name'])},</p>
        <p>Your EduHelp login verification code is:</p>
        <h2 style="letter-spacing:4px;">{code}</h2>
        <p>This code expires in 10 minutes. If you did not try to sign in, please ignore this email.</p>
        <p>Best regards,<br>EduHelp</p>
        """
        # The password was already correct here, so saying the email failed reveals
        # nothing about which accounts exist — it just stops the user waiting for a
        # code that will never arrive.
        if not send_email_raw(user["email"], "Your EduHelp Login Code", html):
            log_event("2fa_code_send_failed", False, user_id=user["id"], email=email)
            flash("We couldn't send your login code right now. Please try again in a few minutes.")
            return redirect(url_for("login"))
        log_event("2fa_code_sent", user_id=user["id"], email=email)

        session["pending_user_id"] = user["id"]
        session["pending_remember_me"] = remember_me
        return redirect(url_for("verify_login_code"))

    return render_template("login.html")

@app.route("/request-unlock", methods=["GET", "POST"])
@limiter.limit("3 per hour", methods=["POST"])
def request_unlock():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        try:
            conn = get_db_connection()
            cursor = conn.cursor(dictionary=True)
            cursor.execute("SELECT id, name, email, locked_until FROM users WHERE email = %s", (email,))
            user = cursor.fetchone()
            cursor.close()
            conn.close()
        except Exception:
            logger.exception("Unlock request lookup error")
            user = None

        # Same response whether or not the account exists or is locked (no enumeration)
        if user and user["locked_until"] and datetime.now() < user["locked_until"]:
            token = _unlock_link_signer.dumps({"uid": user["id"]})
            link = external_url("unlock_account", token=token)
            html = f"""
            <p>Hello {escape(user['name'])},</p>
            <p>Your EduHelp account was locked after several wrong passwords. If that was you,
            open this link on the browser you want to sign in from:</p>
            <p><a href="{link}">{link}</a></p>
            <p>It works for {UNLOCK_LINK_MINUTES} minutes and lets only that browser try again &mdash;
            you'll still need your password. If it wasn't you, someone may be guessing your
            password: consider changing it once you're signed in.</p>
            <p>Best regards,<br>EduHelp</p>
            """
            send_email_async(user["email"], "Unlock your EduHelp sign-in", html)
            log_event("unlock_link_sent", user_id=user["id"], email=email)
        flash("If that account is locked, we've emailed it an unlock link. It works for 15 minutes.", "success")
        return redirect(url_for("login"))

    return render_template("request_unlock.html")


@app.route("/unlock/<token>")
def unlock_account(token):
    try:
        data = _unlock_link_signer.loads(token, max_age=UNLOCK_LINK_MINUTES * 60)
    except BadSignature:
        flash("This unlock link is invalid or has expired. Please request a new one.")
        return redirect(url_for("request_unlock"))

    log_event("unlock_link_used", user_id=data["uid"])
    flash("This browser can now sign in. Enter your password to continue.", "success")
    response = redirect(url_for("login"))
    response.set_cookie(
        unlock_cookie_name(data["uid"]),
        _unlock_browser_signer.dumps({"uid": data["uid"]}),
        max_age=UNLOCK_BROWSER_MINUTES * 60,
        httponly=True,
        samesite="Lax",
        secure=app.config["SESSION_COOKIE_SECURE"],
    )
    return response

MAX_2FA_ATTEMPTS = 5

@app.route("/verify-login-code", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def verify_login_code():
    if "pending_user_id" not in session:
        flash("Please sign in again.")
        return redirect(url_for("login"))

    if request.method == "POST":
        entered_code = request.form.get("code", "").strip()

        try:
            conn = get_db_connection()
            cursor = conn.cursor(dictionary=True)
            cursor.execute(
                "SELECT id, name, email, role, password_hash, two_fa_code, two_fa_expires, two_fa_attempts FROM users WHERE id = %s",
                (session["pending_user_id"],)
            )
            user = cursor.fetchone()
            cursor.close()
            conn.close()
        except Exception as e:
            logger.exception("2FA verify error")
            flash("Something went wrong. Please try again.")
            return redirect(url_for("verify_login_code"))

        if user is None:
            flash("Something went wrong. Please sign in again.")
            return redirect(url_for("login"))

        if user["two_fa_expires"] is None or datetime.now() > user["two_fa_expires"] or not user["two_fa_code"]:
            flash("This code has expired. Please sign in again to get a new one.")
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
            flash("Too many incorrect codes. Please sign in again.")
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
            logger.exception("2FA clear error")

        remember_me = session.get("pending_remember_me", False)
        session.clear()   # fresh session on login
        session.permanent = remember_me
        session["user_id"] = user["id"]
        session["user_name"] = user["name"]
        session["user_email"] = user["email"]
        session["user_role"] = user["role"]
        session["pw_fp"] = password_fingerprint(user["password_hash"])

        log_event("login_success", user_id=user["id"], email=user["email"], detail="2FA passed")
        response = redirect(url_for("home"))
        if remember_me:
            response.set_cookie(
                trusted_device_cookie_name(user["id"]),
                make_trusted_device_token(user["id"], user["password_hash"]),
                max_age=TRUSTED_DEVICE_DAYS * 86400,
                httponly=True,
                samesite="Lax",
                secure=app.config["SESSION_COOKIE_SECURE"],
            )
        return response

    return render_template("verify_login_code.html")

@app.route("/logout", methods=["GET", "POST"])
def logout():
    # Only a POST (the CSRF-protected form in the logout dialog) logs out. A plain GET
    # — e.g. a link or image on another site — just goes home, so nobody can be logged
    # out without their action.
    if request.method == "GET":
        return redirect(url_for("home"))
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
            logger.exception("Forgot password error")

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
        logger.exception("Reset lookup error")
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
            logger.exception("Reset password error")
            flash("Something went wrong. Please try again.")
            return redirect(url_for("reset_password", token=token))

        log_event("password_reset_completed", user_id=user["id"], email=user["email"])
        flash("Your password has been changed successfully. Please sign in.", "success")
        return redirect(url_for("login"))

    return render_template("reset_password.html")

@app.route("/model-performance")
def model_performance_page():
    return render_template(
        "model_performance.html", metrics=MODEL_METRICS,
        final_metrics=FINAL_MODEL_METRICS if final_model is not None else None,
        early_factors=TOP_RISK_FACTORS, final_factors=FINAL_TOP_RISK_FACTORS,
    )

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

def backfill_at_risk_now_counts():
    """Fill at_risk_now_count for classes that don't have one yet (uploaded before the
    column existed). Runs at every startup and only touches NULL rows, so a failed run is
    simply retried next time. Placed here because it needs the models and status rules."""
    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        cursor.execute("SELECT id FROM classes WHERE at_risk_now_count IS NULL")
        for row in cursor.fetchall():
            recount_class_tiers(cursor, row["id"])
        conn.commit()
        cursor.close()
        conn.close()
    except Exception:
        logger.exception("At-risk-now backfill error")

backfill_at_risk_now_counts()

if __name__ == "__main__":
    app.run(debug=os.getenv("FLASK_DEBUG") == "1")
