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


@pytest.fixture(autouse=True)
def clean_database():
    """Wipe all test data before every single test, so tests never see leftovers from each other."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SET FOREIGN_KEY_CHECKS = 0")
    for table in ["students", "classes", "notifications", "security_events", "students_master", "users"]:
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


@pytest.fixture
def logged_in_client(client, test_user):
    """A test client that's already logged in — skips 2FA by marking has_logged_in_before
    and ticking remember_me, matching your app's real skip-2FA logic."""
    client.post(
        "/login",
        data={"email": test_user["email"], "password": test_user["password"], "remember_me": "on"},
        follow_redirects=True,
    )
    return client

@pytest.fixture
def admin_user(app):
    """Creates one verified ADMIN account directly in the DB."""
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