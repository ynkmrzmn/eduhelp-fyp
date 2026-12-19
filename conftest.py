import os
import sys
import pytest

# Point the app at the TEST database before importing it, so get_db_connection()
# never touches the real eduhelp_db during tests.
os.environ["DB_NAME"] = "eduhelp_test_db"

sys.path.insert(0, os.path.dirname(__file__))
from app import app as flask_app, get_db_connection


@pytest.fixture
def app():
    flask_app.config.update(
        TESTING=True,
        WTF_CSRF_ENABLED=False,
        RATELIMIT_ENABLED=False,
    )
    from app import limiter
    limiter.reset()   # clears the in-memory hit counters so tests don't inherit limits from earlier tests
    yield flask_app


@pytest.fixture
def client(app):
    return app.test_client()


class Outbox(list):
    """Emails the app tried to send during a test. Set .fail = True to simulate the
    mail server being down (send_email_raw then returns False, as it does in real life)."""
    fail = False


@pytest.fixture(autouse=True)
def outbox(monkeypatch):
    """Never send real email from tests — capture it instead."""
    import app as app_module
    box = Outbox()
    box.real_send_email_raw = app_module.send_email_raw  # for tests of the SMTP logic itself

    def fake_send_email_raw(to_address, subject, html_body):
        if box.fail:
            return False
        box.append({"to": to_address, "subject": subject, "html": html_body})
        return True

    monkeypatch.setattr(app_module, "send_email_raw", fake_send_email_raw)

    # Notify batches send through BulkMailer's own connection; capture those the same way
    box.real_transmit = app_module.BulkMailer._transmit

    def fake_transmit(mailer, msg):
        if box.fail:
            raise ConnectionError("mail server down (test)")
        mailer.connected_once = True
        box.append({"to": msg["To"], "subject": msg["Subject"],
                    "html": msg.get_payload(decode=True).decode(msg.get_content_charset() or "utf-8")})

    monkeypatch.setattr(app_module.BulkMailer, "_transmit", fake_transmit)
    monkeypatch.setattr(app_module, "BULK_RETRY_PAUSE_SECONDS", 0)
    return box


@pytest.fixture(autouse=True)
def clean_database():
    """Wipe all test data before every single test, so tests never see leftovers from each other."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SET FOREIGN_KEY_CHECKS = 0")
    for table in ["students", "classes", "notifications", "security_events", "students_master", "deleted_classes", "email_sends", "users"]:
        cursor.execute(f"DELETE FROM {table}")
    cursor.execute("SET FOREIGN_KEY_CHECKS = 1")
    conn.commit()
    cursor.close()
    conn.close()
    yield


@pytest.fixture
def test_user(app):
    """Creates one verified teacher account directly in the DB, bypassing email verification,
    and returns its id/email/password for tests that need to log in."""
    from werkzeug.security import generate_password_hash
    from app import seed_default_subjects

    email = "testteacher@example.com"
    password = "TestPass123!"
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO users (name, email, password_hash, is_verified, has_logged_in_before) "
        "VALUES (%s, %s, %s, 1, 1)",
        ("Test Teacher", email, generate_password_hash(password)),
    )
    conn.commit()
    user_id = cursor.lastrowid
    cursor.close()
    conn.close()
    seed_default_subjects(user_id)
    return {"id": user_id, "email": email, "password": password}


def trust_device(client, user_id):
    """Give this test client the signed trusted-device cookie a real browser gets after
    passing 2FA with "Remember this device" ticked, so logins skip the emailed code."""
    from app import make_trusted_device_token, trusted_device_cookie_name
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT password_hash FROM users WHERE id = %s", (user_id,))
    password_hash = cursor.fetchone()[0]
    cursor.close()
    conn.close()
    client.set_cookie(trusted_device_cookie_name(user_id), make_trusted_device_token(user_id, password_hash))


@pytest.fixture
def logged_in_client(client, test_user):
    """A test client that's already logged in — a returning user on a trusted device,
    so the real skip-2FA path is used."""
    trust_device(client, test_user["id"])
    client.post(
        "/login",
        data={"email": test_user["email"], "password": test_user["password"], "remember_me": "on"},
        follow_redirects=True,
    )
    return client

@pytest.fixture
def admin_user(app, client):
    """Creates one verified ADMIN account directly in the DB, on a trusted device for
    this test's client so tests can log in as Admin without the emailed code."""
    from werkzeug.security import generate_password_hash
    from app import seed_default_subjects

    email = "testadmin@example.com"
    password = "AdminPass123!"
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO users (name, email, password_hash, is_verified, has_logged_in_before, role) "
        "VALUES (%s, %s, %s, 1, 1, 'admin')",
        ("Test Admin", email, generate_password_hash(password)),
    )
    conn.commit()
    user_id = cursor.lastrowid
    cursor.close()
    conn.close()
    seed_default_subjects(user_id)
    trust_device(client, user_id)
    return {"id": user_id, "email": email, "password": password}


@pytest.fixture
def seed_students_master(test_user):
    """Seeds students_master with 10 students registered under class_name 'Test Class',
    so lecturer uploads referencing these IDs for that class will succeed."""
    conn = get_db_connection()
    cursor = conn.cursor()
    for sid in range(1, 11):
        cursor.execute(
            """INSERT INTO students_master
               (student_id, class_name, sex, age, address, Pstatus, Mjob, Fjob, guardian,
                failures, activities, health, student_email, advisor_email, uploaded_by)
               VALUES (%s, 'Test Class', 'F', 16, 'U', 'T', 'other', 'other', 'mother', 0, 'yes', 4, %s, %s, %s)""",
            (sid, f"student{sid}@example.com", "advisor@example.com", test_user["id"]),
        )
    conn.commit()
    cursor.close()
    conn.close()