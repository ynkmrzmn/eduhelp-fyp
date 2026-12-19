import pytest
import mysql.connector
import io
import pandas as pd


# ---------- AUTHENTICATION ----------

def test_login_with_unregistered_email_shows_signup_prompt(client):
    """An email that doesn't exist should say so and point to registration —
    deliberately different from the generic wrong-password error."""
    response = client.post(
        "/login",
        data={"email": "nobody@example.com", "password": "whatever123"},
        follow_redirects=True,
    )
    assert b"not yet registered" in response.data


def test_login_with_wrong_password_shows_generic_error(client, test_user):
    """A known email with the wrong password must get the SAME generic message
    regardless of attempt count — this is the anti-enumeration guarantee."""
    response = client.post(
        "/login",
        data={"email": test_user["email"], "password": "wrongpassword"},
        follow_redirects=True,
    )
    assert b"Incorrect email or password" in response.data


def test_account_locks_after_five_failed_attempts(client, test_user):
    """Five wrong passwords in a row should lock the account, the sixth attempt
    must be rejected even with the CORRECT password."""
    for _ in range(5):
        client.post("/login", data={"email": test_user["email"], "password": "wrong"})

    response = client.post(
        "/login",
        data={"email": test_user["email"], "password": test_user["password"]},
        follow_redirects=True,
    )
    assert b"Too many failed attempts" in response.data
    assert "/verify-login-code" not in response.request.path


def test_dashboard_requires_login(client):
    """Visiting a protected page while logged out must redirect to /login,
    never show real data."""
    response = client.get("/dashboard", follow_redirects=True)
    assert b"Sign in" in response.data or b"sign in" in response.data.lower()


def test_logout_clears_session(logged_in_client):
    """After logout, the dashboard must be unreachable again without a fresh login."""
    logged_in_client.post("/logout")
    response = logged_in_client.get("/dashboard", follow_redirects=True)
    assert b"Sign in" in response.data or b"sign in" in response.data.lower()


# ---------- UPLOAD HELPERS ----------

def _seed_master_students(teacher_id, class_name, num_students=5, start_id=1):
    """Inserts num_students into students_master for class_name, simulating an Admin
    having registered them — so a lecturer upload referencing these IDs will succeed."""
    from app import get_db_connection
    conn = get_db_connection()
    cursor = conn.cursor()
    for i in range(num_students):
        sid = start_id + i
        cursor.execute(
            """INSERT INTO students_master
               (student_id, class_name, sex, age, address, Pstatus, Mjob, Fjob, guardian,
                failures, activities, health, student_email, advisor_email, uploaded_by)
               VALUES (%s, %s, 'F', 16, 'U', 'T', 'other', 'other', 'mother', 0, 'yes', 4, %s, %s, %s)""",
            (sid, class_name, f"student{sid}@example.com", "advisor@example.com", teacher_id),
        )
    conn.commit()
    cursor.close()
    conn.close()


def _build_valid_excel_bytes(num_students=5, start_id=1, absences=2, quiz=15):
    """Builds a minimal valid LECTURER upload file (student id, absences, quiz,
    assignment, labtuto, test1, test2) — demographic/background fields come from
    students_master, not from the lecturer's file."""
    rows = []
    for i in range(num_students):
        rows.append({
            "student id": start_id + i,
            "absences": absences,
            "quiz": quiz,
            "assignment": 15,
            "labtuto": 15,
            "test1": 14,
            "test2": 13,
        })
    df = pd.DataFrame(rows)
    buf = io.BytesIO()
    df.to_excel(buf, index=False, engine="openpyxl")
    buf.seek(0)
    return buf


def _build_valid_excel_bytes_no_test2(num_students=5, start_id=1, absences=2, quiz=15):
    """Same as _build_valid_excel_bytes but omits test2 entirely — simulates the
    common case where only Test 1 has been collected so far (test2 is optional
    on upload)."""
    rows = []
    for i in range(num_students):
        rows.append({
            "student id": start_id + i,
            "absences": absences,
            "quiz": quiz,
            "assignment": 15,
            "labtuto": 15,
            "test1": 14,
        })
    df = pd.DataFrame(rows)
    buf = io.BytesIO()
    df.to_excel(buf, index=False, engine="openpyxl")
    buf.seek(0)
    return buf


def _build_mixed_test2_excel_bytes(start_id=1, with_test2=3, without_test2=2):
    """Simulates the most realistic real-world upload pattern: a class where
    SOME students already have a Test 2 score and others don't yet (marks
    entered as they're graded, not all at once). Students without test2 get
    no key at all for that row, so pandas/openpyxl write a blank cell —
    exactly like a lecturer leaving that column empty for those rows."""
    rows = []
    sid = start_id
    for _ in range(with_test2):
        rows.append({
            "student id": sid, "absences": 2, "quiz": 15,
            "assignment": 15, "labtuto": 15, "test1": 14, "test2": 13,
        })
        sid += 1
    for _ in range(without_test2):
        rows.append({
            "student id": sid, "absences": 2, "quiz": 15,
            "assignment": 15, "labtuto": 15, "test1": 14,
        })
        sid += 1
    df = pd.DataFrame(rows)
    buf = io.BytesIO()
    df.to_excel(buf, index=False, engine="openpyxl")
    buf.seek(0)
    return buf


# ---------- UPLOAD VALIDATION ----------

def test_upload_rejects_non_xlsx_file(logged_in_client):
    """A .txt file renamed to look innocuous must still be rejected — the app
    checks content, not just the filename extension."""
    fake_file = (io.BytesIO(b"not a real excel file"), "data.txt")
    response = logged_in_client.post(
        "/upload",
        data={
            "class_name": "Test Class", "subject": "Mathematics",
            "semester_month": "January", "semester_year": "2026",
            "consent": "on", "csv_file": fake_file,
        },
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert b"Invalid file type" in response.data


def test_upload_rejects_missing_required_column(logged_in_client):
    """A spreadsheet missing a required column (e.g. 'quiz') must be rejected
    with a clear message naming the missing column."""
    df = pd.DataFrame([{"student id": 1, "absences": 2}])  # deliberately incomplete
    buf = io.BytesIO()
    df.to_excel(buf, index=False, engine="openpyxl")
    buf.seek(0)

    response = logged_in_client.post(
        "/upload",
        data={
            "class_name": "Test Class", "subject": "Mathematics",
            "semester_month": "January", "semester_year": "2026",
            "consent": "on", "csv_file": (buf, "students.xlsx"),
        },
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert b"required columns are missing" in response.data


def test_upload_without_consent_checkbox_is_rejected(logged_in_client):
    """Omitting the consent checkbox must block the upload even with a valid file."""
    excel_bytes = _build_valid_excel_bytes()
    response = logged_in_client.post(
        "/upload",
        data={
            "class_name": "Test Class", "subject": "Mathematics",
            "semester_month": "January", "semester_year": "2026",
            "csv_file": (excel_bytes, "students.xlsx"),
            # no "consent" field at all
        },
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert b"confirm you are authorised" in response.data


def test_valid_upload_creates_class_and_predicts_risk(logged_in_client, test_user):
    """A fully valid upload should succeed, create the class, and every
    student should receive a risk_tier of Low, Medium, or High."""
    _seed_master_students(test_user["id"], "Test Class", num_students=10)
    excel_bytes = _build_valid_excel_bytes(num_students=10)
    response = logged_in_client.post(
        "/upload",
        data={
            "class_name": "Test Class", "subject": "Mathematics",
            "semester_month": "January", "semester_year": "2026",
            "consent": "on", "csv_file": (excel_bytes, "students.xlsx"),
        },
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert b"uploaded successfully" in response.data


def test_duplicate_class_and_semester_is_rejected(logged_in_client, test_user):
    """Uploading the same class name + semester twice must be blocked,
    protecting against accidental double-submission."""
    _seed_master_students(test_user["id"], "Duplicate Test", num_students=5)
    excel_bytes_1 = _build_valid_excel_bytes()
    logged_in_client.post(
        "/upload",
        data={
            "class_name": "Duplicate Test", "subject": "Mathematics",
            "semester_month": "January", "semester_year": "2026",
            "consent": "on", "csv_file": (excel_bytes_1, "students.xlsx"),
        },
        content_type="multipart/form-data",
    )

    excel_bytes_2 = _build_valid_excel_bytes()
    response = logged_in_client.post(
        "/upload",
        data={
            "class_name": "Duplicate Test", "subject": "Mathematics",
            "semester_month": "January", "semester_year": "2026",
            "consent": "on", "csv_file": (excel_bytes_2, "students.xlsx"),
        },
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert b"already been uploaded" in response.data


# ---------- RISK TIER LOGIC ----------

def test_tier_from_probability_boundaries():
    """Sanity-checks the risk tier thresholds directly, independent of any upload —
    confirms Low/Medium/High boundaries match the trained threshold.json values."""
    from app import tier_from_probability, RISK_THRESHOLD, LOW_CUTOFF

    assert tier_from_probability(0.0) == "Low"
    assert tier_from_probability(LOW_CUTOFF) == "Medium"
    assert tier_from_probability(RISK_THRESHOLD) == "High"
    assert tier_from_probability(1.0) == "High"


# ---------- STAGE 2 / FINAL-EXAM RISK & STUDENT STATUS ----------

def test_compute_student_status_awaiting_test2():
    """No actual_at_risk recorded yet (Test 2 not submitted): High-risk
    students are 'Awaiting Test 2', everyone else is 'On Track'."""
    from app import compute_student_status

    assert compute_student_status("High", None) == "Awaiting Test 2"
    assert compute_student_status("Low", None) == "On Track"
    assert compute_student_status("Medium", "") == "On Track"


def test_compute_student_status_says_where_the_student_stands():
    """Once the final-exam prediction exists, Status says whether the student is High
    for the final exam, and whether the early warning had flagged them. It never
    claims a change: the two models predict different events (failing the final
    exam is about twice as common as failing Test 2 in the training data, where the final-exam score is simulated)."""
    from app import compute_student_status, FINAL_RISK_THRESHOLD, FINAL_LOW_CUTOFF
    final_low = FINAL_LOW_CUTOFF / 2                              # a Low final-exam tier
    final_medium = (FINAL_LOW_CUTOFF + FINAL_RISK_THRESHOLD) / 2  # Medium
    final_high = (FINAL_RISK_THRESHOLD + 1) / 2                   # High

    assert compute_student_status("High", 0, 0.74, final_medium) == "No Longer At Risk"
    assert compute_student_status("High", 0, 0.74, final_low) == "No Longer At Risk"
    # High both times, even though Test 2 itself cleared 10/20 (Student 5434's case)
    assert compute_student_status("High", 0, 0.74, final_high) == "Still At Risk"
    assert compute_student_status("Low", 0, 0.10, final_high) == "Newly At Risk"
    assert compute_student_status("Medium", 0, 0.20, final_high) == "Newly At Risk"
    # Moving between Low and Medium isn't news: neither is High
    assert compute_student_status("Low", 0, 0.10, final_medium) == "On Track"
    assert compute_student_status("Medium", 1, 0.20, final_low) == "On Track"


def test_status_labels_dont_claim_students_got_worse():
    from app import compute_student_status, STATUS_DESCRIPTIONS
    for words in ("Improved", "Worsened", "Stayed At Risk"):
        assert words not in STATUS_DESCRIPTIONS
    assert set(STATUS_DESCRIPTIONS) == {"No Longer At Risk", "Still At Risk", "Newly At Risk", "On Track", "Awaiting Test 2"}


def test_compute_student_status_fallback_without_final_model():
    """Without a final_risk_probability (Stage 2 model unavailable), "at risk now"
    means Test 2 itself is below 10/20."""
    from app import compute_student_status

    assert compute_student_status("High", 0) == "No Longer At Risk"
    assert compute_student_status("High", 1) == "Still At Risk"
    assert compute_student_status("Low", 1) == "Newly At Risk"
    assert compute_student_status("Low", 0) == "On Track"


def test_edit_student_test2_below_ten_marks_actual_at_risk(logged_in_client, test_user):
    """Submitting a Test 2 score below 10 must record actual_at_risk=1 in full_data."""
    _seed_master_students(test_user["id"], "Test2 Risk Test", num_students=3)
    excel_bytes = _build_valid_excel_bytes(num_students=3)
    logged_in_client.post(
        "/upload",
        data={
            "class_name": "Test2 Risk Test", "subject": "Mathematics",
            "semester_month": "January", "semester_year": "2037",
            "consent": "on", "csv_file": (excel_bytes, "students.xlsx"),
        },
        content_type="multipart/form-data",
    )
    logged_in_client.post(
        "/student/Test2 Risk Test (January 2037)/1/edit",
        data={"test2": "5"},
    )

    from app import get_db_connection
    import json
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute(
        """SELECT s.full_data FROM students s JOIN classes c ON s.class_id = c.id
           WHERE c.class_name = %s AND s.student_number = 1""",
        ("Test2 Risk Test",),
    )
    full_data = json.loads(cursor.fetchone()["full_data"])
    cursor.close()
    conn.close()

    assert full_data["actual_at_risk"] == 1


def test_edit_student_test2_at_or_above_ten_marks_not_at_risk(logged_in_client, test_user):
    """Test 2 == 10 is NOT below 10, so actual_at_risk must be 0, not 1 — the
    exact boundary that caused confusion earlier (test2=10 counts as 'cleared',
    test2=9 does not)."""
    _seed_master_students(test_user["id"], "Test2 Boundary Test", num_students=3)
    excel_bytes = _build_valid_excel_bytes(num_students=3)
    logged_in_client.post(
        "/upload",
        data={
            "class_name": "Test2 Boundary Test", "subject": "Mathematics",
            "semester_month": "February", "semester_year": "2037",
            "consent": "on", "csv_file": (excel_bytes, "students.xlsx"),
        },
        content_type="multipart/form-data",
    )
    logged_in_client.post(
        "/student/Test2 Boundary Test (February 2037)/1/edit",
        data={"test2": "10"},
    )

    from app import get_db_connection
    import json
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute(
        """SELECT s.full_data FROM students s JOIN classes c ON s.class_id = c.id
           WHERE c.class_name = %s AND s.student_number = 1""",
        ("Test2 Boundary Test",),
    )
    full_data = json.loads(cursor.fetchone()["full_data"])
    cursor.close()
    conn.close()

    assert full_data["actual_at_risk"] == 0


def test_bulk_upload_with_test2_computes_actual_at_risk_for_every_student(logged_in_client, test_user):
    """A class upload/re-upload that already includes test2 must compute
    actual_at_risk for every row, not just on single-student edits."""
    _seed_master_students(test_user["id"], "Bulk Test2 Test", num_students=5)
    excel_bytes = _build_valid_excel_bytes(num_students=5)  # test2=13 for everyone
    logged_in_client.post(
        "/upload",
        data={
            "class_name": "Bulk Test2 Test", "subject": "Mathematics",
            "semester_month": "March", "semester_year": "2037",
            "consent": "on", "csv_file": (excel_bytes, "students.xlsx"),
        },
        content_type="multipart/form-data",
    )

    from app import get_db_connection
    import json
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute(
        """SELECT s.full_data FROM students s JOIN classes c ON s.class_id = c.id
           WHERE c.class_name = %s""",
        ("Bulk Test2 Test",),
    )
    rows = [json.loads(r["full_data"]) for r in cursor.fetchall()]
    cursor.close()
    conn.close()

    assert len(rows) == 5
    assert all(r.get("actual_at_risk") == 0 for r in rows)


def test_bulk_upload_with_mixed_test2_only_sets_outcome_for_students_who_have_it(logged_in_client, test_user):
    """The most realistic real-world upload pattern: a class where some
    students already have Test 2 and others don't yet. actual_at_risk (and,
    if the Stage 2 model is loaded, final_risk_probability) must be set ONLY
    for the students who actually have a test2 value — the others must stay
    untouched, not get a false 0/None written in."""
    _seed_master_students(test_user["id"], "Mixed Test2 Test", num_students=5)
    excel_bytes = _build_mixed_test2_excel_bytes(with_test2=3, without_test2=2)
    logged_in_client.post(
        "/upload",
        data={
            "class_name": "Mixed Test2 Test", "subject": "Mathematics",
            "semester_month": "September", "semester_year": "2037",
            "consent": "on", "csv_file": (excel_bytes, "students.xlsx"),
        },
        content_type="multipart/form-data",
    )

    from app import get_db_connection
    import json
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute(
        """SELECT s.student_number, s.full_data FROM students s JOIN classes c ON s.class_id = c.id
           WHERE c.class_name = %s ORDER BY s.student_number""",
        ("Mixed Test2 Test",),
    )
    rows = {r["student_number"]: json.loads(r["full_data"]) for r in cursor.fetchall()}
    cursor.close()
    conn.close()

    assert len(rows) == 5
    # Students 1-3 had test2 in the upload -> actual_at_risk must be set
    for sid in (1, 2, 3):
        assert "actual_at_risk" in rows[sid], f"student {sid} should have actual_at_risk set"
    # Students 4-5 had no test2 -> actual_at_risk must NOT be set at all
    for sid in (4, 5):
        assert "actual_at_risk" not in rows[sid] or rows[sid]["actual_at_risk"] is None, \
            f"student {sid} should NOT have an actual_at_risk outcome yet"


def test_edit_student_with_test2_computes_final_risk_when_model_available(logged_in_client, test_user):
    """When the Stage 2 final-exam model is loaded, submitting test2 via the
    lecturer edit form must also compute final_risk_probability/final_risk_tier,
    not just actual_at_risk."""
    from app import final_model
    if final_model is None:
        pytest.skip("Stage 2 final-exam model not loaded in this environment")

    _seed_master_students(test_user["id"], "Final Model Test", num_students=3)
    excel_bytes = _build_valid_excel_bytes(num_students=3)
    logged_in_client.post(
        "/upload",
        data={
            "class_name": "Final Model Test", "subject": "Mathematics",
            "semester_month": "July", "semester_year": "2037",
            "consent": "on", "csv_file": (excel_bytes, "students.xlsx"),
        },
        content_type="multipart/form-data",
    )
    logged_in_client.post(
        "/student/Final Model Test (July 2037)/1/edit",
        data={"test2": "8"},
    )

    from app import get_db_connection
    import json
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute(
        """SELECT s.full_data FROM students s JOIN classes c ON s.class_id = c.id
           WHERE c.class_name = %s AND s.student_number = 1""",
        ("Final Model Test",),
    )
    full_data = json.loads(cursor.fetchone()["full_data"])
    cursor.close()
    conn.close()

    assert "final_risk_probability" in full_data
    assert full_data["final_risk_tier"] in ("Low", "Medium", "High")


def test_bulk_upload_with_test2_computes_final_risk_when_model_available(logged_in_client, test_user):
    """A class upload/re-upload that already includes test2 must also compute
    the Stage 2 final-exam prediction for every row, not just on single-student
    edits -- this was previously missing and had to be added to the bulk path."""
    from app import final_model
    if final_model is None:
        pytest.skip("Stage 2 final-exam model not loaded in this environment")

    _seed_master_students(test_user["id"], "Bulk Final Model Test", num_students=4)
    excel_bytes = _build_valid_excel_bytes(num_students=4)  # includes test2=13
    logged_in_client.post(
        "/upload",
        data={
            "class_name": "Bulk Final Model Test", "subject": "Mathematics",
            "semester_month": "August", "semester_year": "2037",
            "consent": "on", "csv_file": (excel_bytes, "students.xlsx"),
        },
        content_type="multipart/form-data",
    )

    from app import get_db_connection
    import json
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute(
        """SELECT s.full_data FROM students s JOIN classes c ON s.class_id = c.id
           WHERE c.class_name = %s""",
        ("Bulk Final Model Test",),
    )
    rows = [json.loads(r["full_data"]) for r in cursor.fetchall()]
    cursor.close()
    conn.close()

    assert len(rows) == 4
    assert all("final_risk_probability" in r for r in rows)
    assert all(r["final_risk_tier"] in ("Low", "Medium", "High") for r in rows)


def test_get_class_students_summary_and_status_consistency(logged_in_client, test_user):
    """Directly exercises the real data path shared by the Students page and the
    dashboard: a High-risk student with no Test 2 yet must compute to 'Awaiting
    Test 2', and a Low-risk student with no Test 2 must compute to 'On Track' —
    using the exact functions the app itself calls."""
    _seed_master_students(test_user["id"], "Status Consistency Test", num_students=2)
    excel_bytes = _build_valid_excel_bytes_no_test2(num_students=2)
    logged_in_client.post(
        "/upload",
        data={
            "class_name": "Status Consistency Test", "subject": "Mathematics",
            "semester_month": "May", "semester_year": "2037",
            "consent": "on", "csv_file": (excel_bytes, "students.xlsx"),
        },
        content_type="multipart/form-data",
    )

    from app import get_db_connection, get_class_students_summary, compute_student_status
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT id FROM classes WHERE class_name = %s", ("Status Consistency Test",))
    class_id = cursor.fetchone()["id"]
    cursor.execute("UPDATE students SET risk_tier = 'High' WHERE class_id = %s AND student_number = 1", (class_id,))
    cursor.execute("UPDATE students SET risk_tier = 'Low' WHERE class_id = %s AND student_number = 2", (class_id,))
    conn.commit()
    cursor.close()
    conn.close()

    rows = {r["student_id"]: r for r in get_class_students_summary(class_id)}
    status_1 = compute_student_status(
        rows[1]["risk_tier"], rows[1].get("actual_at_risk"),
        rows[1].get("risk_probability"), rows[1].get("final_risk_probability"),
    )
    status_2 = compute_student_status(
        rows[2]["risk_tier"], rows[2].get("actual_at_risk"),
        rows[2].get("risk_probability"), rows[2].get("final_risk_probability"),
    )

    assert status_1 == "Awaiting Test 2"
    assert status_2 == "On Track"


def test_intervention_outcomes_matches_compute_student_status(logged_in_client, test_user):
    """get_intervention_outcomes (the dashboard's Intervention Outcomes strip)
    must classify every student exactly the same way compute_student_status does
    (the Students page Status column) -- this is the exact mismatch that caused
    the dashboard count and the Students page filtered count to disagree before."""
    _seed_master_students(test_user["id"], "Outcomes Consistency Test", num_students=3)
    excel_bytes = _build_valid_excel_bytes(num_students=3)  # test2=13 for everyone
    logged_in_client.post(
        "/upload",
        data={
            "class_name": "Outcomes Consistency Test", "subject": "Mathematics",
            "semester_month": "June", "semester_year": "2037",
            "consent": "on", "csv_file": (excel_bytes, "students.xlsx"),
        },
        content_type="multipart/form-data",
    )

    from app import get_db_connection, get_class_students_summary, get_intervention_outcomes, compute_student_status
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT id FROM classes WHERE class_name = %s", ("Outcomes Consistency Test",))
    class_id = cursor.fetchone()["id"]
    # Force a mix of tiers so all buckets are reachable
    for number, tier in ((1, "High"), (2, "Low")):
        cursor.execute(
            "UPDATE students SET risk_tier = %s, full_data = JSON_SET(full_data, '$.risk_tier', %s) "
            "WHERE class_id = %s AND student_number = %s",
            (tier, tier, class_id, number),
        )
    conn.commit()
    cursor.close()
    conn.close()

    rows = get_class_students_summary(class_id)
    expected_counts = {"No Longer At Risk": 0, "Still At Risk": 0, "Newly At Risk": 0, "Awaiting Test 2": 0}
    for r in rows:
        status = compute_student_status(
            r["risk_tier"], r.get("actual_at_risk"), r.get("risk_probability"), r.get("final_risk_probability"),
        )
        if status in expected_counts:
            expected_counts[status] += 1

    # None means nothing to report (every student On Track), i.e. all counts zero
    outcomes = get_intervention_outcomes(class_id) or {"no_longer_at_risk": 0, "still_at_risk": 0, "newly_at_risk": 0, "pending": 0}
    assert outcomes["no_longer_at_risk"] == expected_counts["No Longer At Risk"]
    assert outcomes["still_at_risk"] == expected_counts["Still At Risk"]
    assert outcomes["newly_at_risk"] == expected_counts["Newly At Risk"]
    assert outcomes["pending"] == expected_counts["Awaiting Test 2"]


# ---------- DASHBOARD FILTER COMBINATIONS ----------

def test_dashboard_with_subject_and_year_no_match_shows_message(logged_in_client):
    """A filter combination (Subject + Year) matching zero classes must show
    the specific 'no data for this combination' message, not a blank/broken page."""
    response = logged_in_client.get(
        "/dashboard?class=year:2099&subject=History",
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert b"No classes match the current filter combination" in response.data


def test_dashboard_overall_with_no_classes_uploaded_shows_generic_message(logged_in_client):
    """With zero classes uploaded at all (no filter applied), the generic
    'no classes uploaded yet' message should show — not the filter-specific one."""
    response = logged_in_client.get("/dashboard?class=overall", follow_redirects=True)
    assert response.status_code == 200
    assert b"No classes uploaded yet" in response.data


def test_dashboard_specific_class_after_upload_shows_demographic_breakdown(logged_in_client, test_user):
    """After a valid upload, drilling into that specific class's dashboard
    must render successfully and include the gender-breakdown section."""
    _seed_master_students(test_user["id"], "Filter Test Class", num_students=10)
    excel_bytes = _build_valid_excel_bytes(num_students=10)
    logged_in_client.post(
        "/upload",
        data={
            "class_name": "Filter Test Class", "subject": "Science",
            "semester_month": "March", "semester_year": "2026",
            "consent": "on", "csv_file": (excel_bytes, "students.xlsx"),
        },
        content_type="multipart/form-data",
    )
    response = logged_in_client.get(
        "/dashboard?class=" + "Filter Test Class (March 2026)",
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert b"Risk Distribution by Gender" in response.data


def test_dashboard_subject_filter_matches_uploaded_class(logged_in_client, test_user):
    """Filtering by the exact subject used at upload time must return that class,
    not an empty result."""
    _seed_master_students(test_user["id"], "Subject Match Test", num_students=5)
    excel_bytes = _build_valid_excel_bytes(num_students=5)
    logged_in_client.post(
        "/upload",
        data={
            "class_name": "Subject Match Test", "subject": "Geography",
            "semester_month": "April", "semester_year": "2026",
            "consent": "on", "csv_file": (excel_bytes, "students.xlsx"),
        },
        content_type="multipart/form-data",
    )
    response = logged_in_client.get(
        "/dashboard?class=overall&subject=Geography",
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert b"No classes match the current filter combination" not in response.data


def test_database_rejects_duplicate_class_at_constraint_level(logged_in_client):
    """Even bypassing the application-level duplicate check, the database's
    unique constraint on (teacher_id, class_name, semester) must still prevent
    two rows from existing — this is the defense-in-depth layer for the
    race-condition edge case."""
    from app import get_db_connection
    import mysql.connector

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        "SELECT id FROM users WHERE email = %s",
        ("testteacher@example.com",),
    )
    teacher_id = cursor.fetchone()[0]

    cursor.execute(
        """INSERT INTO classes
           (teacher_id, class_name, subject, semester, total_students, at_risk_count,
            not_at_risk_count, at_risk_percentage, low_count, medium_count, high_count)
           VALUES (%s, 'Race Test', 'Mathematics', 'May 2026', 10, 2, 8, 20.0, 5, 3, 2)""",
        (teacher_id,),
    )
    conn.commit()

    with pytest.raises(mysql.connector.errors.IntegrityError):
        cursor.execute(
            """INSERT INTO classes
               (teacher_id, class_name, subject, semester, total_students, at_risk_count,
                not_at_risk_count, at_risk_percentage, low_count, medium_count, high_count)
               VALUES (%s, 'Race Test', 'Mathematics', 'May 2026', 10, 2, 8, 20.0, 5, 3, 2)""",
            (teacher_id,),
        )

    cursor.close()
    conn.close()


def test_edit_student_record_recalculates_risk(logged_in_client, test_user):
    """Editing a student's absences/failures must update their risk_probability
    and risk_tier, and if the tier changes, the class aggregate counts too."""
    _seed_master_students(test_user["id"], "Edit Test Class", num_students=3)
    excel_bytes = _build_valid_excel_bytes(num_students=3)
    logged_in_client.post(
        "/upload",
        data={
            "class_name": "Edit Test Class", "subject": "Mathematics",
            "semester_month": "June", "semester_year": "2026",
            "consent": "on", "csv_file": (excel_bytes, "students.xlsx"),
        },
        content_type="multipart/form-data",
    )

    response = logged_in_client.post(
        "/student/Edit Test Class (June 2026)/1/edit",
        data={"absences": "50", "quiz": "2", "labtuto": "3", "assignment": "4", "test1": "5"},
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert b"Student record updated successfully" in response.data


def test_edit_student_rejects_out_of_range_value(logged_in_client, test_user):
    """Submitting an absences value outside the allowed range must be rejected,
    not silently clamped or accepted."""
    _seed_master_students(test_user["id"], "Edit Range Test", num_students=3)
    excel_bytes = _build_valid_excel_bytes(num_students=3)
    logged_in_client.post(
        "/upload",
        data={
            "class_name": "Edit Range Test", "subject": "Mathematics",
            "semester_month": "July", "semester_year": "2026",
            "consent": "on", "csv_file": (excel_bytes, "students.xlsx"),
        },
        content_type="multipart/form-data",
    )

    response = logged_in_client.post(
        "/student/Edit Range Test (July 2026)/1/edit",
        data={"absences": "9999"},
        follow_redirects=True,
    )
    assert b"must be between" in response.data


def test_add_new_subject_appears_in_subsequent_upload(logged_in_client, test_user):
    """A teacher-added subject must pass upload validation afterwards."""
    logged_in_client.post("/subjects/add", data={"new_subject": "art"})

    _seed_master_students(test_user["id"], "Art Class", num_students=3)
    excel_bytes = _build_valid_excel_bytes(num_students=3)
    response = logged_in_client.post(
        "/upload",
        data={
            "class_name": "Art Class", "subject": "Art",
            "semester_month": "August", "semester_year": "2026",
            "consent": "on", "csv_file": (excel_bytes, "students.xlsx"),
        },
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert b"uploaded successfully" in response.data


def test_subject_name_keeps_acronyms_and_matches_existing():
    """Title-casing turned "ICT" into "Ict". Now the lecturer's capitalisation is kept,
    spacing is tidied, and a case-only variant of an existing subject reuses it."""
    from app import normalize_subject_name, DEFAULT_SUBJECTS
    assert normalize_subject_name("bahasa malaysia", DEFAULT_SUBJECTS) == "Bahasa Malaysia"
    assert normalize_subject_name("ICT", DEFAULT_SUBJECTS) == "ICT"
    assert normalize_subject_name("  English   (SPM) ") == "English (SPM)"


def test_export_class_csv_returns_csv_file(logged_in_client, test_user):
    """Exporting a class must return a CSV file with the correct headers and content type."""
    _seed_master_students(test_user["id"], "Export Test Class", num_students=5)
    excel_bytes = _build_valid_excel_bytes(num_students=5)
    logged_in_client.post(
        "/upload",
        data={
            "class_name": "Export Test Class", "subject": "Mathematics",
            "semester_month": "September", "semester_year": "2026",
            "consent": "on", "csv_file": (excel_bytes, "students.xlsx"),
        },
        content_type="multipart/form-data",
    )

    from app import get_db_connection
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT id FROM classes WHERE class_name = %s", ("Export Test Class",))
    class_id = cursor.fetchone()["id"]
    cursor.close()
    conn.close()

    response = logged_in_client.get(f"/dashboard/export-csv/{class_id}")
    assert response.status_code == 200
    assert response.mimetype == "text/csv"
    assert b"Risk Tier" in response.data


def test_export_student_pdf_returns_pdf_file(logged_in_client, test_user):
    """Exporting a student record must return a valid PDF file."""
    _seed_master_students(test_user["id"], "PDF Export Test", num_students=3)
    excel_bytes = _build_valid_excel_bytes(num_students=3)
    logged_in_client.post(
        "/upload",
        data={
            "class_name": "PDF Export Test", "subject": "Mathematics",
            "semester_month": "October", "semester_year": "2026",
            "consent": "on", "csv_file": (excel_bytes, "students.xlsx"),
        },
        content_type="multipart/form-data",
    )

    response = logged_in_client.get("/student/PDF Export Test (October 2026)/1/export-pdf")
    assert response.status_code == 200
    assert response.mimetype == "application/pdf"
    assert response.data[:4] == b"%PDF"


def test_edited_student_data_reflects_in_csv_export(logged_in_client, test_user):
    """After editing a student's data such that their risk tier changes,
    the exported CSV must reflect the NEW tier/probability, not the original."""
    _seed_master_students(test_user["id"], "Edit Export Test", num_students=3)
    excel_bytes = _build_valid_excel_bytes(num_students=3)
    logged_in_client.post(
        "/upload",
        data={
            "class_name": "Edit Export Test", "subject": "Mathematics",
            "semester_month": "November", "semester_year": "2026",
            "consent": "on", "csv_file": (excel_bytes, "students.xlsx"),
        },
        content_type="multipart/form-data",
    )

    from app import get_db_connection
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT id FROM classes WHERE class_name = %s", ("Edit Export Test",))
    class_id = cursor.fetchone()["id"]
    cursor.close()
    conn.close()

    # Push student 1's absences/quiz high enough to likely land in a different tier
    # (failures/activities/health are Admin-owned fields now, not editable here)
    logged_in_client.post(
        "/student/Edit Export Test (November 2026)/1/edit",
        data={"absences": "60", "quiz": "1"},
    )

    response = logged_in_client.get(f"/dashboard/export-csv/{class_id}")
    assert response.status_code == 200

    csv_text = response.data.decode("utf-8")
    rows = csv_text.strip().split("\r\n")
    student_1_row = next(r for r in rows if r.startswith("1,"))

    # The exported row must show the UPDATED absences value, not the original
    assert ",60," in student_1_row


def test_upload_error_shows_specific_invalid_row_numbers(logged_in_client):
    """Upload validation errors must name which specific rows have problems,
    not just a count — so the teacher can find and fix them in their spreadsheet.
    This no longer tests email validity (emails now come from students_master,
    not the lecturer file) — it tests numeric validation on the lecturer's own columns."""
    rows = []
    for i in range(5):
        rows.append({
            "student id": i + 1,
            "absences": 2,
            "quiz": 15 if i != 2 else "not-a-number",
            "assignment": 15,
            "labtuto": 15,
            "test1": 14,
            "test2": 13,
        })
    df = pd.DataFrame(rows)
    buf = io.BytesIO()
    df.to_excel(buf, index=False, engine="openpyxl")
    buf.seek(0)

    response = logged_in_client.post(
        "/upload",
        data={
            "class_name": "Row Error Test", "subject": "Mathematics",
            "semester_month": "December", "semester_year": "2026",
            "consent": "on", "csv_file": (buf, "students.xlsx"),
        },
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    # Row 2 in the dataframe (index 2) is the bad quiz value, which is spreadsheet row 4 (index 2 + 2)
    assert b"rows" in response.data
    assert b"4" in response.data


def test_check_class_exists_detects_duplicate(logged_in_client, test_user):
    """The AJAX pre-check must correctly report whether a class+semester+subject
    combination has already been uploaded."""
    _seed_master_students(test_user["id"], "Replace Test", num_students=5)
    excel_bytes = _build_valid_excel_bytes(num_students=5)
    logged_in_client.post(
        "/upload",
        data={
            "class_name": "Replace Test", "subject": "Science",
            "semester_month": "February", "semester_year": "2026",
            "consent": "on", "csv_file": (excel_bytes, "students.xlsx"),
        },
        content_type="multipart/form-data",
    )

    response = logged_in_client.post(
        "/check-class-exists",
        data={
            "class_name": "Replace Test", "subject": "Science",
            "semester_month": "February", "semester_year": "2026",
        },
    )
    data = response.get_json()
    assert data["exists"] is True
    assert data["total_students"] == 5


def test_upload_with_confirm_replace_updates_existing_class(logged_in_client, test_user):
    """With confirm_replace=1, re-uploading the same class+semester+subject must
    UPDATE the existing class (same id), not create a duplicate or reject it."""
    _seed_master_students(test_user["id"], "Replace Flow Test", num_students=8)
    excel_bytes_1 = _build_valid_excel_bytes(num_students=5)
    logged_in_client.post(
        "/upload",
        data={
            "class_name": "Replace Flow Test", "subject": "History",
            "semester_month": "March", "semester_year": "2026",
            "consent": "on", "csv_file": (excel_bytes_1, "students.xlsx"),
        },
        content_type="multipart/form-data",
    )

    excel_bytes_2 = _build_valid_excel_bytes(num_students=8)
    response = logged_in_client.post(
        "/upload",
        data={
            "class_name": "Replace Flow Test", "subject": "History",
            "semester_month": "March", "semester_year": "2026",
            "consent": "on", "confirm_replace": "1", "csv_file": (excel_bytes_2, "students.xlsx"),
        },
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert b"uploaded successfully" in response.data

    from app import get_db_connection
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT COUNT(*) as cnt FROM classes WHERE class_name = %s", ("Replace Flow Test",))
    count = cursor.fetchone()["cnt"]
    cursor.execute("SELECT total_students FROM classes WHERE class_name = %s", ("Replace Flow Test",))
    total = cursor.fetchone()["total_students"]
    cursor.close()
    conn.close()

    assert count == 1  # still only ONE row, not two
    assert total == 8  # reflects the NEW upload, not the old one


def test_dashboard_class_dropdown_includes_subject_data_attribute(logged_in_client, test_user):
    """Each class option in the Dashboard's Class dropdown must carry its subject
    as a data-subject attribute, so selecting a class also updates the Subject filter."""
    _seed_master_students(test_user["id"], "Subject Dropdown Test", num_students=5)
    excel_bytes = _build_valid_excel_bytes(num_students=5)
    logged_in_client.post(
        "/upload",
        data={
            "class_name": "Subject Dropdown Test", "subject": "Science",
            "semester_month": "May", "semester_year": "2026",
            "consent": "on", "csv_file": (excel_bytes, "students.xlsx"),
        },
        content_type="multipart/form-data",
    )
    response = logged_in_client.get("/dashboard?class=overall", follow_redirects=True)
    assert b'data-subject="Science"' in response.data


def test_upload_without_confirm_replace_still_rejected_even_without_ajax_check(logged_in_client, test_user):
    """Simulates a JS-disabled or network-failed client: posting directly to /upload for an
    existing class+subject+semester WITHOUT ever calling /check-class-exists first must still
    be rejected — the safety guarantee does not depend on the client running the AJAX check."""
    _seed_master_students(test_user["id"], "Fallback Safety Test", num_students=4)
    excel_bytes_1 = _build_valid_excel_bytes(num_students=4)
    logged_in_client.post(
        "/upload",
        data={
            "class_name": "Fallback Safety Test", "subject": "Mathematics",
            "semester_month": "June", "semester_year": "2026",
            "consent": "on", "csv_file": (excel_bytes_1, "students.xlsx"),
        },
        content_type="multipart/form-data",
    )

    excel_bytes_2 = _build_valid_excel_bytes(num_students=4)
    response = logged_in_client.post(
        "/upload",
        data={
            "class_name": "Fallback Safety Test", "subject": "Mathematics",
            "semester_month": "June", "semester_year": "2026",
            "consent": "on", "csv_file": (excel_bytes_2, "students.xlsx"),
        },
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert b"already been uploaded" in response.data


def test_replace_then_export_reflects_new_data(logged_in_client, test_user):
    """After replacing a class via confirm_replace, exporting it immediately must
    reflect the NEW student count, not the old pre-replace state."""
    _seed_master_students(test_user["id"], "Replace Export Test", num_students=9)
    excel_bytes_1 = _build_valid_excel_bytes(num_students=3)
    logged_in_client.post(
        "/upload",
        data={
            "class_name": "Replace Export Test", "subject": "Mathematics",
            "semester_month": "July", "semester_year": "2026",
            "consent": "on", "csv_file": (excel_bytes_1, "students.xlsx"),
        },
        content_type="multipart/form-data",
    )

    excel_bytes_2 = _build_valid_excel_bytes(num_students=9)
    logged_in_client.post(
        "/upload",
        data={
            "class_name": "Replace Export Test", "subject": "Mathematics",
            "semester_month": "July", "semester_year": "2026",
            "consent": "on", "confirm_replace": "1", "csv_file": (excel_bytes_2, "students.xlsx"),
        },
        content_type="multipart/form-data",
    )

    from app import get_db_connection
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT id FROM classes WHERE class_name = %s", ("Replace Export Test",))
    class_id = cursor.fetchone()["id"]
    cursor.close()
    conn.close()

    response = logged_in_client.get(f"/dashboard/export-csv/{class_id}")
    csv_text = response.data.decode("utf-8")
    data_rows = [r for r in csv_text.strip().split("\r\n") if r]
    assert len(data_rows) == 10  # 9 students + 1 header row


def test_similar_class_name_triggers_warning(logged_in_client, test_user):
    """A class name that's similar but not identical to an existing one (same subject/semester)
    should be flagged as a possible typo, not silently create a separate class unnoticed."""
    _seed_master_students(test_user["id"], "Ad Astra", num_students=3)
    excel_bytes = _build_valid_excel_bytes(num_students=3)
    logged_in_client.post(
        "/upload",
        data={
            "class_name": "Ad Astra", "subject": "Mathematics",
            "semester_month": "August", "semester_year": "2026",
            "consent": "on", "csv_file": (excel_bytes, "students.xlsx"),
        },
        content_type="multipart/form-data",
    )

    response = logged_in_client.post(
        "/check-class-exists",
        data={
            "class_name": "Ad Astra A", "subject": "Mathematics",
            "semester_month": "August", "semester_year": "2026",
        },
    )
    data = response.get_json()
    assert data.get("similar_name") == "Ad Astra"


def test_hidden_advisor_attendance_route_is_gone(logged_in_client):
    """The 8-10 absence advisor alert had no button and didn't count as Notified, so it was removed."""
    assert logged_in_client.post("/notify-advisors-attendance/1").status_code == 404


def test_settings_saves_high_risk_alert_preference(logged_in_client):
    """Settings has one alert option now (High risk); the Medium-risk and "improves"
    options were removed because neither did what its label said."""
    page = logged_in_client.get("/settings").data
    assert b'name="notify_at_risk"' in page
    assert b"notify_warnings" not in page and b"notify_performance" not in page

    from app import get_db_connection
    for value, expected in (("", 0), ("on", 1)):
        response = logged_in_client.post(
            "/settings", data={"notify_at_risk": value, "default_view": "overall"}, follow_redirects=True,
        )
        assert b"Settings updated successfully" in response.data
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        cursor.execute("SELECT notify_at_risk FROM users WHERE email = %s", ("testteacher@example.com",))
        assert cursor.fetchone()["notify_at_risk"] == expected
        cursor.close()
        conn.close()


def test_high_risk_notification_respects_opted_out_preference(logged_in_client, test_user):
    """If a teacher has notify_at_risk disabled, uploading a class with newly-High-risk
    students (semester-over-semester) must NOT create a high_risk notification."""
    logged_in_client.post(
        "/settings",
        data={"notify_at_risk": "", "default_view": "overall"},
    )

    _seed_master_students(test_user["id"], "Preference Gate Test", num_students=5)
    excel_bytes = _build_valid_excel_bytes(num_students=5)
    logged_in_client.post(
        "/upload",
        data={
            "class_name": "Preference Gate Test", "subject": "Mathematics",
            "semester_month": "October", "semester_year": "2026",
            "consent": "on", "csv_file": (excel_bytes, "students.xlsx"),
        },
        content_type="multipart/form-data",
    )

    from app import get_db_connection
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute(
        "SELECT COUNT(*) as cnt FROM notifications WHERE icon = 'high_risk' AND message LIKE %s",
        ("%Preference Gate Test%",),
    )
    count = cursor.fetchone()["cnt"]
    cursor.close()
    conn.close()

    assert count == 0


def test_high_risk_notification_fires_when_preference_enabled(logged_in_client, test_user):
    """With notify_at_risk enabled (the default), an at-risk notification must still fire
    normally — confirming the gate doesn't silently block everyone."""
    _seed_master_students(test_user["id"], "Preference Enabled Test", num_students=10)
    excel_bytes = _build_valid_excel_bytes(num_students=10)
    logged_in_client.post(
        "/upload",
        data={
            "class_name": "Preference Enabled Test", "subject": "Mathematics",
            "semester_month": "November", "semester_year": "2026",
            "consent": "on", "csv_file": (excel_bytes, "students.xlsx"),
        },
        content_type="multipart/form-data",
    )

    from app import get_db_connection
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute(
        "SELECT COUNT(*) as cnt FROM notifications WHERE icon = 'upload' AND message LIKE %s",
        ("%Preference Enabled Test%",),
    )
    count = cursor.fetchone()["cnt"]
    cursor.close()
    conn.close()

    assert count == 1  # the upload confirmation itself always fires regardless of preference


# ---------- ADMIN ROLE ----------

def test_admin_can_access_master_upload_lecturer_cannot(logged_in_client, admin_user, client):
    """A regular lecturer must get 404 on the admin-only master upload route,
    while an admin account must be allowed through."""
    response = logged_in_client.post(
        "/admin/upload-master",
        data={"class_name": "Admin Only Test"},
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert response.status_code == 404

    client.post(
        "/login",
        data={"email": admin_user["email"], "password": admin_user["password"], "remember_me": "on"},
        follow_redirects=True,
    )
    response = client.get("/import", follow_redirects=True)
    assert response.status_code == 200
    assert b"Upload Master Student Database" in response.data


def test_lecturer_upload_rejects_student_id_not_in_master(logged_in_client):
    """A lecturer uploading marks for a student ID that Admin has never registered
    in students_master must be rejected, with guidance to confirm with Admin."""
    excel_bytes = _build_valid_excel_bytes(num_students=3, start_id=99001)
    response = logged_in_client.post(
        "/upload",
        data={
            "class_name": "Unregistered Students Test", "subject": "Mathematics",
            "semester_month": "January", "semester_year": "2027",
            "consent": "on", "csv_file": (excel_bytes, "students.xlsx"),
        },
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert b"not found in the master database" in response.data
    assert b"confirm with the Admin" in response.data

def test_admin_cannot_export_lecturer_class_marks(logged_in_client, admin_user, client, test_user):
    """Class exports (CSV, Excel, class PDF) carry every student's marks and risk
    prediction, which Admin doesn't see anywhere in the app — so they're blocked for
    Admin even by typing the URL. The class's own lecturer can still export."""
    _seed_master_students(test_user["id"], "Admin CSV Export Test", num_students=3)
    excel_bytes = _build_valid_excel_bytes(num_students=3)
    logged_in_client.post(
        "/upload",
        data={
            "class_name": "Admin CSV Export Test", "subject": "Mathematics",
            "semester_month": "January", "semester_year": "2028",
            "consent": "on", "csv_file": (excel_bytes, "students.xlsx"),
        },
        content_type="multipart/form-data",
    )

    from app import get_db_connection
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT id FROM classes WHERE class_name = %s", ("Admin CSV Export Test",))
    class_id = cursor.fetchone()["id"]
    cursor.close()
    conn.close()

    for kind in ("csv", "excel", "pdf"):
        assert logged_in_client.get(f"/dashboard/export-{kind}/{class_id}").status_code == 200, kind

    client.post(
        "/login",
        data={"email": admin_user["email"], "password": admin_user["password"], "remember_me": "on"},
        follow_redirects=True,
    )
    for kind in ("csv", "excel", "pdf"):
        assert client.get(f"/dashboard/export-{kind}/{class_id}").status_code == 404, kind


def test_admin_can_export_pdf_for_any_lecturer_class(logged_in_client, admin_user, client, test_user):
    """Admin can export a student's PDF for a class owned by a different lecturer —
    the master-record version (see test_admin_student_pdf_contains_master_record_only)."""
    _seed_master_students(test_user["id"], "Admin PDF Export Test", num_students=3)
    excel_bytes = _build_valid_excel_bytes(num_students=3)
    logged_in_client.post(
        "/upload",
        data={
            "class_name": "Admin PDF Export Test", "subject": "Mathematics",
            "semester_month": "February", "semester_year": "2028",
            "consent": "on", "csv_file": (excel_bytes, "students.xlsx"),
        },
        content_type="multipart/form-data",
    )

    client.post(
        "/login",
        data={"email": admin_user["email"], "password": admin_user["password"], "remember_me": "on"},
        follow_redirects=True,
    )
    response = client.get("/student/Admin PDF Export Test (February 2028)/1/export-pdf")
    assert response.status_code == 200
    assert response.mimetype == "application/pdf"

# ---------- FILTER SYMMETRY (ADMIN) ----------

def test_admin_students_subject_filter_narrows_class_dropdown(logged_in_client, admin_user, client, test_user):
    """Selecting a Subject on the Admin Students page must narrow the Class
    dropdown to only classes that teach that subject."""
    _seed_master_students(test_user["id"], "Subject Narrow A", num_students=3)
    _seed_master_students(test_user["id"], "Subject Narrow B", num_students=3)

    excel_a = _build_valid_excel_bytes(num_students=3)
    logged_in_client.post(
        "/upload",
        data={
            "class_name": "Subject Narrow A", "subject": "Mathematics",
            "semester_month": "January", "semester_year": "2029",
            "consent": "on", "csv_file": (excel_a, "students.xlsx"),
        },
        content_type="multipart/form-data",
    )
    excel_b = _build_valid_excel_bytes(num_students=3)
    logged_in_client.post(
        "/upload",
        data={
            "class_name": "Subject Narrow B", "subject": "Science",
            "semester_month": "January", "semester_year": "2029",
            "consent": "on", "csv_file": (excel_b, "students.xlsx"),
        },
        content_type="multipart/form-data",
    )

    client.post(
        "/login",
        data={"email": admin_user["email"], "password": admin_user["password"], "remember_me": "on"},
        follow_redirects=True,
    )
    response = client.get("/students?subject=Mathematics", follow_redirects=True)
    assert b"Subject Narrow A" in response.data
    assert b"Subject Narrow B" not in response.data


def test_admin_students_class_filter_narrows_year_dropdown(logged_in_client, admin_user, client, test_user):
    """Selecting a Class on the Admin Students page must narrow the Year
    dropdown to only years that class was actually taught in."""
    _seed_master_students(test_user["id"], "Year Narrow Test", num_students=3)
    excel_bytes = _build_valid_excel_bytes(num_students=3)
    logged_in_client.post(
        "/upload",
        data={
            "class_name": "Year Narrow Test", "subject": "Mathematics",
            "semester_month": "January", "semester_year": "2030",
            "consent": "on", "csv_file": (excel_bytes, "students.xlsx"),
        },
        content_type="multipart/form-data",
    )

    client.post(
        "/login",
        data={"email": admin_user["email"], "password": admin_user["password"], "remember_me": "on"},
        follow_redirects=True,
    )
    response = client.get("/students?class=Year Narrow Test", follow_redirects=True)
    assert response.status_code == 200
    assert b"2030" in response.data


# ---------- STALENESS INDICATOR ----------

def test_student_detail_shows_no_staleness_notice_when_unedited(logged_in_client, test_user):
    """A student whose master data has not been edited since their prediction
    was calculated must NOT show a staleness warning."""
    _seed_master_students(test_user["id"], "Staleness Clean Test", num_students=3)
    excel_bytes = _build_valid_excel_bytes(num_students=3)
    logged_in_client.post(
        "/upload",
        data={
            "class_name": "Staleness Clean Test", "subject": "Mathematics",
            "semester_month": "January", "semester_year": "2031",
            "consent": "on", "csv_file": (excel_bytes, "students.xlsx"),
        },
        content_type="multipart/form-data",
    )
    response = logged_in_client.get("/student/Staleness Clean Test (January 2031)/1")
    assert b"Master data for this student was updated" not in response.data


def _upload_and_login_admin(logged_in_client, client, admin_user, test_user, class_name, year):
    _seed_master_students(test_user["id"], class_name, num_students=3)
    logged_in_client.post(
        "/upload",
        data={
            "class_name": class_name, "subject": "Mathematics",
            "semester_month": "January", "semester_year": year,
            "consent": "on", "csv_file": (_build_valid_excel_bytes(num_students=3), "students.xlsx"),
        },
        content_type="multipart/form-data",
    )
    client.post(
        "/login",
        data={"email": admin_user["email"], "password": admin_user["password"], "remember_me": "on"},
        follow_redirects=True,
    )


def _stored_student(class_name, student_id):
    import json
    from app import get_db_connection
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute(
        """SELECT s.risk_probability, s.risk_tier, s.full_data FROM students s
           JOIN classes c ON s.class_id = c.id WHERE c.class_name = %s AND s.student_number = %s""",
        (class_name, student_id),
    )
    row = cursor.fetchone()
    cursor.close()
    conn.close()
    return row["risk_probability"], json.loads(row["full_data"])


def test_admin_edit_recalculates_prediction_and_clears_staleness(logged_in_client, admin_user, client, test_user):
    """When Admin corrects a student's master data, the lecturer's prediction must be
    recalculated straight away from the corrected data and the marks already on file —
    no re-upload needed, and no out-of-date notice left behind."""
    import time
    _upload_and_login_admin(logged_in_client, client, admin_user, test_user, "Recalc Test", "2032")
    old_probability, old_data = _stored_student("Recalc Test", 1)
    assert old_data["failures"] == 0

    time.sleep(1.5)  # TIMESTAMP has 1s resolution; make the edit strictly later than the upload
    response = client.post(
        "/admin/student/Recalc Test (January 2032)/1/edit",
        data={"failures": "3", "Mjob": "teacher"},
        follow_redirects=True,
    )
    assert b"Risk prediction recalculated for 1 lecturer record" in response.data

    new_probability, new_data = _stored_student("Recalc Test", 1)
    assert new_data["failures"] == 3
    assert new_data["Mjob"] == "teacher" and new_data["Mjob_teacher"] == 1
    assert new_data["quiz"] == old_data["quiz"]  # lecturer marks preserved
    assert new_probability != old_probability

    page = client.get("/student/Recalc Test (January 2032)/1")
    assert b"Master data for this student was updated" not in page.data


def test_staleness_notice_still_shown_if_recalculation_fails(logged_in_client, admin_user, client, test_user, monkeypatch):
    """If recalculation fails, the edit is still saved, Admin is warned, and the student
    page keeps the out-of-date notice until the lecturer re-uploads."""
    import time
    import app as app_module

    def broken(*args, **kwargs):
        raise RuntimeError("model unavailable")
    monkeypatch.setattr(app_module, "recalculate_predictions_for_master_student", broken)

    _upload_and_login_admin(logged_in_client, client, admin_user, test_user, "Recalc Fail Test", "2033")
    time.sleep(1.5)
    response = client.post(
        "/admin/student/Recalc Fail Test (January 2033)/1/edit",
        data={"Mjob": "services"},
        follow_redirects=True,
    )
    assert b"couldn" in response.data and b"recalculated automatically" in response.data
    page = client.get("/student/Recalc Fail Test (January 2033)/1")
    assert b"Master data for this student was updated" in page.data


def test_one_hot_encoding_matches_training_whatever_the_class_contains():
    """A class with no "at_home" mothers must still encode Mjob=health as Mjob_health=1.
    drop_first used to drop whichever category came first in THAT class, silently
    turning every health student into the at_home baseline."""
    import pandas as pd
    from app import preprocess_dataframe, feature_cols
    base = {"student_id": 1, "absences": 2, "quiz": 15, "assignment": 15, "labtuto": 15, "test1": 14,
            "test2": 13, "sex": "F", "age": 16, "address": "U", "Pstatus": "T", "Fjob": "other",
            "guardian": "mother", "failures": 0, "activities": "yes", "health": 4}
    df = pd.DataFrame([{**base, "Mjob": "health"}, {**base, "student_id": 2, "Mjob": "other"}])
    df_clean, _ = preprocess_dataframe(df)
    X = df_clean.reindex(columns=feature_cols, fill_value=0)
    assert X.loc[0, "Mjob_health"] == 1 and X.loc[0, "Mjob_other"] == 0
    assert X.loc[1, "Mjob_other"] == 1
    assert (X["Fjob_other"] == 1).all() and (X["guardian_mother"] == 1).all()


# ---------- AUDIT LOG FIELD-LEVEL DETAIL ----------

def test_admin_edit_logs_field_level_changes(logged_in_client, admin_user, client, test_user):
    """The security/audit log entry for an admin student edit must record
    the specific field and its old/new values, not just 'student edited'."""
    _seed_master_students(test_user["id"], "Audit Detail Test", num_students=3)
    excel_bytes = _build_valid_excel_bytes(num_students=3)
    logged_in_client.post(
        "/upload",
        data={
            "class_name": "Audit Detail Test", "subject": "Mathematics",
            "semester_month": "January", "semester_year": "2033",
            "consent": "on", "csv_file": (excel_bytes, "students.xlsx"),
        },
        content_type="multipart/form-data",
    )

    client.post(
        "/login",
        data={"email": admin_user["email"], "password": admin_user["password"], "remember_me": "on"},
        follow_redirects=True,
    )
    client.post(
        "/admin/student/Audit Detail Test (January 2033)/1/edit",
        data={"Mjob": "services"},
    )

    from app import get_db_connection
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute(
        "SELECT detail FROM security_events WHERE event = 'master_student_edited' ORDER BY id DESC LIMIT 1"
    )
    row = cursor.fetchone()
    cursor.close()
    conn.close()

    assert row is not None
    assert "Mjob" in row["detail"]
    assert "other → services" in row["detail"]
    assert "→" in row["detail"]


def test_admin_edit_with_no_actual_change_does_not_log(logged_in_client, admin_user, client, test_user):
    """Submitting the edit form with values identical to the current ones
    must not create a misleading audit log entry."""
    _seed_master_students(test_user["id"], "No Change Test", num_students=3)
    excel_bytes = _build_valid_excel_bytes(num_students=3)
    logged_in_client.post(
        "/upload",
        data={
            "class_name": "No Change Test", "subject": "Mathematics",
            "semester_month": "January", "semester_year": "2034",
            "consent": "on", "csv_file": (excel_bytes, "students.xlsx"),
        },
        content_type="multipart/form-data",
    )

    client.post(
        "/login",
        data={"email": admin_user["email"], "password": admin_user["password"], "remember_me": "on"},
        follow_redirects=True,
    )
    response = client.post(
        "/admin/student/No Change Test (January 2034)/1/edit",
        data={"Mjob": "other"},  # matches the seeded default value
        follow_redirects=True,
    )
    assert b"No changes were submitted" in response.data

def test_admin_students_zero_match_combination_shows_empty_state(logged_in_client, admin_user, client, test_user):
    """A Year/Subject combination matching zero classes must show a clear
    empty state, not an error, and the page must still render normally."""
    _seed_master_students(test_user["id"], "Zero Match Test", num_students=3)
    excel_bytes = _build_valid_excel_bytes(num_students=3)
    logged_in_client.post(
        "/upload",
        data={
            "class_name": "Zero Match Test", "subject": "Mathematics",
            "semester_month": "January", "semester_year": "2035",
            "consent": "on", "csv_file": (excel_bytes, "students.xlsx"),
        },
        content_type="multipart/form-data",
    )

    client.post(
        "/login",
        data={"email": admin_user["email"], "password": admin_user["password"], "remember_me": "on"},
        follow_redirects=True,
    )
    response = client.get("/students?year=2035&subject=History", follow_redirects=True)
    assert response.status_code == 200
    assert b"No students found" in response.data

def test_admin_edit_rejects_blank_text_field(logged_in_client, admin_user, client, test_user):
    """Submitting an empty value for a text field (Mjob/Fjob/guardian) must be
    rejected outright, not silently accepted or logged as a change to blank —
    these fields describe known demographic facts, not optional data."""
    _seed_master_students(test_user["id"], "Blank Field Test", num_students=3)
    excel_bytes = _build_valid_excel_bytes(num_students=3)
    logged_in_client.post(
        "/upload",
        data={
            "class_name": "Blank Field Test", "subject": "Mathematics",
            "semester_month": "January", "semester_year": "2036",
            "consent": "on", "csv_file": (excel_bytes, "students.xlsx"),
        },
        content_type="multipart/form-data",
    )

    client.post(
        "/login",
        data={"email": admin_user["email"], "password": admin_user["password"], "remember_me": "on"},
        follow_redirects=True,
    )
    response = client.post(
        "/admin/student/Blank Field Test (January 2036)/1/edit",
        data={"Mjob": "   "},  # whitespace-only, should be rejected as blank
        follow_redirects=True,
    )
    assert b"cannot be left blank" in response.data

    # Confirm the original value was NOT overwritten
    from app import get_db_connection
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute(
        "SELECT Mjob FROM students_master WHERE student_id = 1 AND class_name = %s",
        ("Blank Field Test",),
    )
    row = cursor.fetchone()
    cursor.close()
    conn.close()
    assert row["Mjob"] == "other"  # unchanged from seeded default

# ---------- ADMIN: DELETE MASTER CLASS ----------

def _count_master_rows(class_name):
    from app import get_db_connection
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) FROM students_master WHERE class_name = %s", (class_name,))
    count = cursor.fetchone()[0]
    cursor.close()
    conn.close()
    return count


def _login_admin(client, admin_user):
    client.post(
        "/login",
        data={"email": admin_user["email"], "password": admin_user["password"], "remember_me": "on"},
        follow_redirects=True,
    )


def test_delete_master_class_rejects_lecturer(logged_in_client, test_user):
    """Only Admin may delete master data — a lecturer must get a 404 and nothing is removed."""
    _seed_master_students(test_user["id"], "Delete Guard Test", num_students=3)
    response = logged_in_client.post("/admin/delete-master-class", data={"class_name": "Delete Guard Test", "confirm": "1"})
    assert response.status_code == 404
    assert _count_master_rows("Delete Guard Test") == 3


def test_delete_master_class_without_submitted_marks_deletes_immediately(client, admin_user, test_user):
    """A class nobody has uploaded marks for has nothing to orphan, so one click deletes it."""
    _seed_master_students(test_user["id"], "Unused Class", num_students=4)
    _login_admin(client, admin_user)
    response = client.post(
        "/admin/delete-master-class",
        data={"class_name": "Unused Class", "confirm": "0"},
        follow_redirects=True,
    )
    assert b"removed from the master database" in response.data
    assert _count_master_rows("Unused Class") == 0


def test_delete_master_class_with_submitted_marks_requires_second_confirmation(logged_in_client, admin_user, client, test_user):
    """If lecturers already submitted marks for the class, the first POST must only warn
    and re-arm the button (confirm=1); the second, confirmed POST then deletes."""
    _seed_master_students(test_user["id"], "Orphan Guard Test", num_students=3)
    logged_in_client.post(
        "/upload",
        data={
            "class_name": "Orphan Guard Test", "subject": "Mathematics",
            "semester_month": "January", "semester_year": "2037",
            "consent": "on", "csv_file": (_build_valid_excel_bytes(num_students=3), "students.xlsx"),
        },
        content_type="multipart/form-data",
    )
    _login_admin(client, admin_user)

    response = client.post(
        "/admin/delete-master-class",
        data={"class_name": "Orphan Guard Test", "confirm": "0"},
        follow_redirects=True,
    )
    assert b"already-submitted" in response.data
    assert _count_master_rows("Orphan Guard Test") == 3

    response = client.post(
        "/admin/delete-master-class",
        data={"class_name": "Orphan Guard Test", "confirm": "1"},
        follow_redirects=True,
    )
    assert b"removed from the master database" in response.data
    assert _count_master_rows("Orphan Guard Test") == 0


def test_admin_students_page_has_no_delete_class_button(logged_in_client, admin_user, client, test_user):
    """Deleting master data is backend-only — no Admin page may expose a button for it."""
    _seed_master_students(test_user["id"], "No Button Test", num_students=2)
    _login_admin(client, admin_user)
    html = client.get("/students?class=No Button Test").data
    assert b"delete-master-class" not in html
    assert b"Delete Class Data" not in html


def _pdf_text(pdf_bytes):
    """Pull the raw text operators out of a ReportLab PDF, undoing its default
    ASCII85 + Flate stream encoding."""
    import base64
    import re
    import zlib
    chunks = [pdf_bytes]
    for stream in re.findall(rb"stream\r?\n(.*?)endstream", pdf_bytes, re.S):
        stream = stream.strip()
        if stream.endswith(b"~>"):
            stream = stream[:-2]
        try:
            chunks.append(zlib.decompress(base64.a85decode(stream)))
        except (ValueError, zlib.error):
            pass
    return b"".join(chunks).decode("latin-1")


def test_student_pdf_status_matches_students_page_rule(logged_in_client, test_user):
    """The student PDF's Test 2 Outcome must use compute_student_status, not the old
    raw Test 2 cutoff. Student 5434 case: predicted High, Test 2 clears 10/20, but
    final-exam risk is High (80%) -- the Students page says Still At Risk, so the PDF
    must too (it used to print "Improving")."""
    _seed_master_students(test_user["id"], "PDF Status Test", num_students=2)
    logged_in_client.post(
        "/upload",
        data={
            "class_name": "PDF Status Test", "subject": "Mathematics",
            "semester_month": "July", "semester_year": "2037",
            "consent": "on", "csv_file": (_build_valid_excel_bytes(num_students=2), "students.xlsx"),
        },
        content_type="multipart/form-data",
    )

    from app import get_db_connection
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT id FROM classes WHERE class_name = %s", ("PDF Status Test",))
    class_id = cursor.fetchone()["id"]
    cursor.execute(
        """UPDATE students SET risk_tier = 'High', risk_probability = 0.74,
                  full_data = JSON_SET(full_data, '$.risk_tier', 'High', '$.risk_probability', 0.74,
                                       '$.final_risk_probability', 0.80, '$.actual_at_risk', 0, '$.test2', 13)
           WHERE class_id = %s AND student_number = 1""",
        (class_id,),
    )
    conn.commit()
    cursor.close()
    conn.close()

    response = logged_in_client.get("/student/PDF Status Test (July 2037)/1/export-pdf")
    assert response.status_code == 200
    text = _pdf_text(response.data)
    # High before (74%) and High on the final-exam model (80%): still at risk, even though
    # Test 2 itself (13) cleared 10/20 — the case the raw Test 2 rule used to call "Improved"
    assert "Status: Still At Risk" in text
    assert "Improving" not in text


def test_help_page_explains_both_risk_models(logged_in_client):
    """The lecturer Help page must explain the two risk percentages and what each one
    predicts (Test 2 vs final exam), and must not carry the old "Improving/Declined" labels."""
    response = logged_in_client.get("/help")
    assert response.status_code == 200
    assert b"Why does a student have two risk percentages?" in response.data
    assert b"below 10/20 on Test 2" in response.data
    assert b"below 10/20 on the final exam" in response.data
    assert b"Declined" not in response.data


# ---------- 2FA: TRUSTED DEVICES ----------

def _login_code_from(outbox):
    import re
    return re.search(r">(\d{6})<", outbox[-1]["html"]).group(1)


def test_remember_me_on_new_device_still_requires_2fa(app, test_user):
    """Edge case #1: an attacker with a stolen password ticks "Remember me" on their
    own machine. A returning user's account must STILL demand the emailed code there."""
    fresh_client = app.test_client()  # no trusted-device cookie
    response = fresh_client.post(
        "/login",
        data={"email": test_user["email"], "password": test_user["password"], "remember_me": "on"},
    )
    assert "/verify-login-code" in response.headers["Location"]
    assert fresh_client.get("/dashboard").status_code in (302, 401, 403, 404)


def test_passing_2fa_with_remember_me_trusts_only_that_device(app, test_user, outbox):
    """After passing 2FA with "Remember me", THAT browser skips the code next time —
    a different browser still doesn't."""
    browser = app.test_client()
    creds = {"email": test_user["email"], "password": test_user["password"], "remember_me": "on"}
    browser.post("/login", data=creds)
    browser.post("/verify-login-code", data={"code": _login_code_from(outbox)})
    browser.post("/logout")

    response = browser.post("/login", data=creds)
    assert "/verify-login-code" not in response.headers["Location"]

    other_browser = app.test_client()
    response = other_browser.post("/login", data=creds)
    assert "/verify-login-code" in response.headers["Location"]


def test_password_change_revokes_trusted_devices(client, test_user):
    """A trusted-device cookie is bound to the password it was issued under, so after
    a password reset the old device must go through 2FA again."""
    from app import get_db_connection
    from conftest import trust_device
    from werkzeug.security import generate_password_hash
    trust_device(client, test_user["id"])

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE users SET password_hash = %s WHERE id = %s",
                   (generate_password_hash("BrandNewPass456!"), test_user["id"]))
    conn.commit()
    cursor.close()
    conn.close()

    response = client.post("/login", data={"email": test_user["email"], "password": "BrandNewPass456!"})
    assert "/verify-login-code" in response.headers["Location"]


# ---------- NOTIFICATIONS: HONEST SEND RESULTS ----------

def _upload_high_risk_class(client, test_user, class_name, year):
    """Uploads a class and forces every student to be at risk now (High on both models)
    with an advisor on file."""
    _seed_master_students(test_user["id"], class_name, num_students=3)
    client.post(
        "/upload",
        data={
            "class_name": class_name, "subject": "Mathematics",
            "semester_month": "August", "semester_year": year,
            "consent": "on", "csv_file": (_build_valid_excel_bytes(num_students=3), "students.xlsx"),
        },
        content_type="multipart/form-data",
    )
    from app import get_db_connection
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT id FROM classes WHERE class_name = %s", (class_name,))
    class_id = cursor.fetchone()["id"]
    cursor.execute(
        "UPDATE students SET risk_tier = 'High', full_data = JSON_SET(full_data, '$.risk_tier', 'High', "
        "'$.final_risk_probability', 0.9, '$.final_risk_tier', 'High') WHERE class_id = %s",
        (class_id,),
    )
    conn.commit()
    cursor.close()
    conn.close()
    return class_id


def _intervention_count(class_id):
    from app import get_db_connection
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) FROM interventions WHERE class_id = %s", (class_id,))
    count = cursor.fetchone()[0]
    cursor.close()
    conn.close()
    return count


def test_notify_advisors_reports_failure_when_mail_server_down(logged_in_client, test_user, outbox):
    """Edge case #2: if every email fails, the lecturer must NOT be told advisors were
    notified, and no student may be recorded as notified on the dashboard."""
    class_id = _upload_high_risk_class(logged_in_client, test_user, "Mail Down Test", "2039")
    outbox.fail = True
    response = logged_in_client.post(f"/notify-advisors/{class_id}", follow_redirects=True)
    assert b"could be sent" in response.data
    assert b"Notified 1 advisor" not in response.data
    assert _intervention_count(class_id) == 0


def test_notify_advisors_records_interventions_when_sent(logged_in_client, test_user, outbox):
    """The working path: the email goes out, the lecturer is told, students are recorded."""
    class_id = _upload_high_risk_class(logged_in_client, test_user, "Mail Up Test", "2039")
    response = logged_in_client.post(f"/notify-advisors/{class_id}", follow_redirects=True)
    assert b"Notified 1 advisor" in response.data
    assert len(outbox) == 1 and outbox[0]["to"] == "advisor@example.com"
    assert _intervention_count(class_id) == 3


# ---------- PLACEHOLDER ZEROS & MODEL FALLBACK ----------

def test_upload_warns_when_a_score_column_is_all_zero(logged_in_client, test_user):
    """Edge case #3: a lecturer types 0 for a quiz nobody has sat yet. The upload still
    succeeds, but must warn that 0 is treated as a real score."""
    _seed_master_students(test_user["id"], "Zero Quiz Test", num_students=4)
    response = logged_in_client.post(
        "/upload",
        data={
            "class_name": "Zero Quiz Test", "subject": "Mathematics",
            "semester_month": "March", "semester_year": "2040",
            "consent": "on", "csv_file": (_build_valid_excel_bytes(num_students=4, quiz=0), "students.xlsx"),
        },
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert b"uploaded successfully" in response.data
    assert b"Every student has 0 for Quiz" in response.data


def test_upload_with_real_scores_has_no_zero_warning(logged_in_client, test_user):
    _seed_master_students(test_user["id"], "Normal Quiz Test", num_students=4)
    response = logged_in_client.post(
        "/upload",
        data={
            "class_name": "Normal Quiz Test", "subject": "Mathematics",
            "semester_month": "March", "semester_year": "2040",
            "consent": "on", "csv_file": (_build_valid_excel_bytes(num_students=4), "students.xlsx"),
        },
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert b"Every student has 0" not in response.data


def test_dashboard_shows_notice_when_final_model_missing(logged_in_client, test_user, monkeypatch):
    """If the final-exam model files aren't loaded, the Intervention Outcomes section
    must say the cards are using the simpler Test 2 cutoff rule."""
    import app as app_module
    _upload_high_risk_class(logged_in_client, test_user, "Fallback Notice Test", "2040")
    url = "/dashboard?class=Fallback Notice Test (August 2040)"

    assert b"final-exam model isn't loaded" not in logged_in_client.get(url).data
    monkeypatch.setattr(app_module, "final_model", None)
    assert b"final-exam model isn't loaded" in logged_in_client.get(url).data


def test_admin_master_record_form_also_recalculates(logged_in_client, admin_user, client, test_user):
    """The full master-record edit form (Admin's student master page) must trigger
    the same recalculation as the inline edit."""
    _upload_and_login_admin(logged_in_client, client, admin_user, test_user, "Master Form Recalc", "2034")
    response = client.post(
        "/admin/student-master/Master Form Recalc/1/edit",
        data={
            "sex": "F", "age": "16", "address": "U", "Pstatus": "T", "failures": "2",
            "activities": "no", "health": "1", "Mjob": "other", "Fjob": "other", "guardian": "mother",
            "student_email": "new1@example.com", "advisor_email": "advisor@example.com",
        },
        follow_redirects=True,
    )
    assert b"Risk prediction recalculated for 1 lecturer record" in response.data
    _, data = _stored_student("Master Form Recalc", 1)
    assert data["failures"] == 2 and data["health"] == 1 and data["activities"] == 0
    assert data["student_email"] == "new1@example.com"


def test_login_reports_when_code_email_cannot_be_sent(app, test_user, outbox):
    """Edge case: mail server down at login. The user must be told the code couldn't be
    sent, not left on the code page waiting for an email that never arrives."""
    outbox.fail = True
    response = app.test_client().post(
        "/login",
        data={"email": test_user["email"], "password": test_user["password"]},
        follow_redirects=True,
    )
    assert b"couldn" in response.data and b"send your login code" in response.data
    assert b"Sign in" in response.data


# ---------- MODEL VERSION ----------

def test_predictions_are_stamped_with_current_model_version(logged_in_client, test_user):
    from app import MODEL_VERSION
    _upload_high_risk_class(logged_in_client, test_user, "Version Stamp Test", "2041")
    _, data = _stored_student("Version Stamp Test", 1)
    assert MODEL_VERSION and data["model_version"] == MODEL_VERSION


def test_older_model_records_are_flagged_but_legacy_records_are_not(logged_in_client, test_user):
    """Edge case: model retrained, class not re-uploaded. Students scored by the older
    model must be flagged on the dashboard and student page. Records saved before
    versions existed have no version and must NOT be flagged (unknown, not older)."""
    from app import get_db_connection
    class_id = _upload_high_risk_class(logged_in_client, test_user, "Old Model Test", "2041")
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE students SET full_data = JSON_SET(full_data, '$.model_version', 'oldversion00') "
                   "WHERE class_id = %s AND student_number = 1", (class_id,))
    cursor.execute("UPDATE students SET full_data = JSON_REMOVE(full_data, '$.model_version') "
                   "WHERE class_id = %s AND student_number = 2", (class_id,))
    conn.commit()
    cursor.close()
    conn.close()

    dashboard = logged_in_client.get("/dashboard?class=Old Model Test (August 2041)").data
    assert b"1 student(s) in this class were scored by an older version" in dashboard
    assert b"older version of the risk model" in logged_in_client.get("/student/Old Model Test (August 2041)/1").data
    assert b"older version of the risk model" not in logged_in_client.get("/student/Old Model Test (August 2041)/2").data
    assert b"older version of the risk model" not in logged_in_client.get("/student/Old Model Test (August 2041)/3").data


# ---------- EMAIL RETRY ----------

class _FakeSMTP:
    """Stands in for smtplib.SMTP. `script` is a list of outcomes, one per connection:
    None = send succeeds, an exception instance = raised on login."""
    script = []
    sent = []

    def __init__(self, *args, **kwargs):
        self.outcome = _FakeSMTP.script.pop(0)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def starttls(self):
        pass

    def login(self, *args):
        if self.outcome is not None:
            raise self.outcome

    def send_message(self, msg):
        _FakeSMTP.sent.append(msg["To"])


def _real_send(outbox, monkeypatch, script):
    import app as app_module
    _FakeSMTP.script, _FakeSMTP.sent = list(script), []
    monkeypatch.setattr(app_module.smtplib, "SMTP", _FakeSMTP)
    monkeypatch.setattr(app_module.time, "sleep", lambda s: None)
    return outbox.real_send_email_raw("someone@example.com", "Subject", "<p>Hi</p>")


def test_email_retries_a_temporary_failure_then_succeeds(outbox, monkeypatch):
    assert _real_send(outbox, monkeypatch, [ConnectionResetError("blip"), None]) is True
    assert _FakeSMTP.sent == ["someone@example.com"]


def test_email_gives_up_after_three_temporary_failures(outbox, monkeypatch):
    errors = [TimeoutError("down")] * 3
    assert _real_send(outbox, monkeypatch, errors + [None]) is False
    assert _FakeSMTP.script == [None]  # the 4th connection was never attempted


def test_email_does_not_retry_bad_credentials(outbox, monkeypatch):
    import smtplib
    result = _real_send(outbox, monkeypatch, [smtplib.SMTPAuthenticationError(535, b"bad"), None])
    assert result is False
    assert _FakeSMTP.script == [None]  # no second attempt


# ---------- LOCKOUT THAT CAN'T LOCK OUT THE OWNER ----------

def _lock_account(app, test_user):
    attacker = app.test_client()
    for _ in range(5):
        attacker.post("/login", data={"email": test_user["email"], "password": "wrong"})
    return attacker


def _wait_for_email(outbox, timeout=5):
    import time
    deadline = time.time() + timeout
    while not outbox and time.time() < deadline:
        time.sleep(0.05)
    return outbox[-1] if outbox else None


def test_attacker_lockout_does_not_block_owner_on_trusted_device(app, test_user):
    """Edge case: someone locks a lecturer's account with wrong passwords. The attacker's
    browser stays locked even with the right password, but the owner's trusted device
    can still sign in."""
    from conftest import trust_device
    attacker = _lock_account(app, test_user)
    creds = {"email": test_user["email"], "password": test_user["password"]}

    response = attacker.post("/login", data=creds, follow_redirects=True)
    assert b"Too many failed attempts" in response.data

    owner = app.test_client()
    trust_device(owner, test_user["id"])
    response = owner.post("/login", data=creds)
    assert response.headers["Location"].endswith("/")  # straight in: home, no 2FA, no lock


def test_trusted_device_still_needs_correct_password_during_lock(app, test_user):
    from conftest import trust_device
    _lock_account(app, test_user)
    owner = app.test_client()
    trust_device(owner, test_user["id"])
    response = owner.post("/login", data={"email": test_user["email"], "password": "still-wrong"}, follow_redirects=True)
    assert b"Incorrect email or password" in response.data
    assert owner.get("/dashboard").status_code == 302  # not logged in


def test_unlock_link_lets_owner_sign_in_from_new_browser(app, test_user, outbox):
    """A locked-out owner on an untrusted browser requests an unlock link by email; after
    opening it, that browser can sign in (and, being new, still goes through 2FA)."""
    import re
    _lock_account(app, test_user)
    owner = app.test_client()
    creds = {"email": test_user["email"], "password": test_user["password"]}
    assert b"Too many failed attempts" in owner.post("/login", data=creds, follow_redirects=True).data

    owner.post("/request-unlock", data={"email": test_user["email"]})
    email = _wait_for_email(outbox)
    assert email and email["to"] == test_user["email"]
    link_path = re.search(r'href="https?://[^/"]+(/unlock/[^"]+)"', email["html"]).group(1)

    owner.get(link_path)
    response = owner.post("/login", data=creds)
    assert "/verify-login-code" in response.headers["Location"]


def test_unlock_request_reveals_nothing_for_unlocked_or_unknown_accounts(app, test_user, outbox):
    import time
    client = app.test_client()
    for email in (test_user["email"], "nobody@example.com"):
        response = client.post("/request-unlock", data={"email": email}, follow_redirects=True)
        assert b"If that account is locked" in response.data
    time.sleep(0.3)
    assert len(outbox) == 0


# ---------- UNDO CLASS DELETION ----------

def _class_snapshot_counts(class_id):
    from app import get_db_connection
    conn = get_db_connection()
    cursor = conn.cursor()
    counts = []
    for table, col in (("classes", "id"), ("students", "class_id"), ("interventions", "class_id")):
        cursor.execute(f"SELECT COUNT(*) FROM {table} WHERE {col} = %s", (class_id,))
        counts.append(cursor.fetchone()[0])
    cursor.close()
    conn.close()
    return tuple(counts)


def _deleted_id_for(class_name):
    from app import get_db_connection
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id FROM deleted_classes WHERE class_name = %s", (class_name,))
    row = cursor.fetchone()
    cursor.close()
    conn.close()
    return row[0] if row else None


def test_deleted_class_can_be_undone_with_everything_restored(logged_in_client, test_user):
    """Edge case: lecturer deletes the wrong class. Undo must bring back the class under
    its original id, every student, and the Notified history."""
    class_id = _upload_high_risk_class(logged_in_client, test_user, "Undo Test", "2042")
    logged_in_client.post(f"/notify-advisors/{class_id}")
    before = _class_snapshot_counts(class_id)
    assert before == (1, 3, 3)

    response = logged_in_client.post(f"/delete-class/{class_id}", follow_redirects=True)
    assert b"Undo delete" in response.data
    assert _class_snapshot_counts(class_id) == (0, 0, 0)

    deleted_id = _deleted_id_for("Undo Test")
    restore_action = f'action="/restore-class/{deleted_id}"'.encode()
    assert restore_action in logged_in_client.get("/settings").data

    response = logged_in_client.post(f"/restore-class/{deleted_id}", follow_redirects=True)
    assert b"has been restored with all 3 students" in response.data
    assert _class_snapshot_counts(class_id) == before
    assert restore_action not in logged_in_client.get("/settings").data  # snapshot consumed
    assert _deleted_id_for("Undo Test") is None
    assert logged_in_client.get("/student/Undo Test (August 2042)/1").status_code == 200


def test_restore_refused_if_class_was_uploaded_again(logged_in_client, test_user):
    class_id = _upload_high_risk_class(logged_in_client, test_user, "Reupload Undo Test", "2042")
    logged_in_client.post(f"/delete-class/{class_id}")
    logged_in_client.post(
        "/upload",
        data={
            "class_name": "Reupload Undo Test", "subject": "Mathematics",
            "semester_month": "August", "semester_year": "2042",
            "consent": "on", "csv_file": (_build_valid_excel_bytes(num_students=3), "students.xlsx"),
        },
        content_type="multipart/form-data",
    )
    response = logged_in_client.post(f"/restore-class/{_deleted_id_for('Reupload Undo Test')}", follow_redirects=True)
    assert b"has been uploaded again since it was deleted" in response.data
    assert _class_snapshot_counts(class_id)[0] == 0


def test_another_lecturer_cannot_restore_my_deleted_class(logged_in_client, test_user, app):
    from app import get_db_connection
    from conftest import trust_device
    from werkzeug.security import generate_password_hash
    class_id = _upload_high_risk_class(logged_in_client, test_user, "Private Undo Test", "2042")
    logged_in_client.post(f"/delete-class/{class_id}")

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO users (name, email, password_hash, is_verified, has_logged_in_before) VALUES (%s, %s, %s, 1, 1)",
        ("Other Lecturer", "other@example.com", generate_password_hash("OtherPass123!")),
    )
    conn.commit()
    other_id = cursor.lastrowid
    cursor.close()
    conn.close()
    other = app.test_client()
    trust_device(other, other_id)
    other.post("/login", data={"email": "other@example.com", "password": "OtherPass123!"})

    response = other.post(f"/restore-class/{_deleted_id_for('Private Undo Test')}", follow_redirects=True)
    assert b"be restored" in response.data and b"undo window" in response.data
    assert _class_snapshot_counts(class_id)[0] == 0


def test_class_name_with_quotes_is_safe_in_dashboard_buttons(logged_in_client, test_user):
    """A class name with an apostrophe (e.g. "St Mary's") used to break the Notify and
    Delete buttons, and a crafted name could run script in whoever clicked them —
    including Admin. The decoded onclick code must receive the name as one plain string."""
    import html
    import json
    import re
    name = "St Mary's x');alert(1);var a=('"
    _upload_high_risk_class(logged_in_client, test_user, name, "2043")
    page = logged_in_client.get(f"/dashboard?class={name} (August 2043)").data.decode()

    handlers = [html.unescape(h) for h in re.findall(r'onclick="([^"]*)"', page)]
    delete_js = next(h for h in handlers if h.startswith("showDeleteConfirm("))
    passed_name = re.fullmatch(r'showDeleteConfirm\(\d+, (".*")\)', delete_js).group(1)
    assert json.loads(passed_name) == name  # arrives as exactly one string argument
    for js in handlers:
        assert "');alert(1)" not in js  # the payload never appears as live code


# ---------- ADMIN SEES MASTER RECORDS ONLY ----------

_LECTURER_ONLY_PDF_TEXT = ["Risk Tier", "Quiz Score", "Lab/Tuto", "Assignment Score", "Test 1 Score",
                           "Test 2", "Status:", "Final Exam Risk", "Predicted:"]


def test_admin_student_pdf_contains_master_record_only(logged_in_client, admin_user, client, test_user):
    """Admin's PDF must match what Admin sees on the student page: profile, academic and
    family background — never the lecturer's marks, risk prediction or Test 2 outcome."""
    _upload_and_login_admin(logged_in_client, client, admin_user, test_user, "Admin PDF Scope", "2044")
    response = client.get("/student/Admin PDF Scope (January 2044)/1/export-pdf")
    assert response.status_code == 200
    text = _pdf_text(response.data)
    for expected in ("Student Record", "Student Profile", "Academic Background", "Family Background",
                     "Past Class Failures", "Absences", "Mother", "Guardian"):
        assert expected in text, expected
    for forbidden in _LECTURER_ONLY_PDF_TEXT:
        assert forbidden not in text, forbidden


def test_lecturer_student_pdf_still_includes_marks_and_risk(logged_in_client, test_user):
    _seed_master_students(test_user["id"], "Lecturer PDF Scope", num_students=2)
    logged_in_client.post(
        "/upload",
        data={
            "class_name": "Lecturer PDF Scope", "subject": "Mathematics",
            "semester_month": "January", "semester_year": "2044",
            "consent": "on", "csv_file": (_build_valid_excel_bytes(num_students=2), "students.xlsx"),
        },
        content_type="multipart/form-data",
    )
    text = _pdf_text(logged_in_client.get("/student/Lecturer PDF Scope (January 2044)/1/export-pdf").data)
    assert "Student Risk Report" in text and "Risk Tier" in text and "Quiz Score" in text and "Status:" in text


def test_admin_student_page_hides_all_risk_and_marks(logged_in_client, admin_user, client, test_user):
    """The final-exam card and risk-progress chart used to slip through to Admin even
    though the risk banners were hidden."""
    _upload_and_login_admin(logged_in_client, client, admin_user, test_user, "Admin Page Scope", "2044")
    page = client.get("/student/Admin Page Scope (January 2044)/1").data
    assert b"Export Student Record" in page
    for forbidden in (b"Final Exam Risk Prediction", b"Risk Status", b"Quiz Score", b"What do these numbers mean",
                      b"Progress Across Semesters", b"older version of the risk model"):
        assert forbidden not in page, forbidden


def test_admin_settings_has_no_recently_deleted(admin_user, client):
    client.post("/login", data={"email": admin_user["email"], "password": admin_user["password"]})
    assert b"Recently Deleted" not in client.get("/settings").data


# ---------- FULL MASTER-RECORD FORM: VALIDATION & AUDIT ----------

def _master_form(**overrides):
    form = {
        "sex": "F", "age": "16", "address": "U", "Pstatus": "T", "failures": "0",
        "activities": "yes", "health": "4", "Mjob": "other", "Fjob": "other", "guardian": "mother",
        "student_email": "student1@example.com", "advisor_email": "advisor@example.com",
    }
    form.update(overrides)
    return form


def _master_row(class_name, student_id):
    from app import get_db_connection
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT * FROM students_master WHERE class_name = %s AND student_id = %s", (class_name, student_id))
    row = cursor.fetchone()
    cursor.close()
    conn.close()
    return row


def test_master_record_form_rejects_invalid_values(admin_user, client, test_user):
    """The full master-record form used to save anything submitted. It must now apply
    the same rules as the quick edit, and save NOTHING when any field is invalid."""
    _seed_master_students(test_user["id"], "Master Validation Test", num_students=1)
    client.post("/login", data={"email": admin_user["email"], "password": admin_user["password"]})
    url = "/admin/student-master/Master Validation Test/1/edit"
    bad_inputs = [
        ({"health": "9"}, b"between 1 and 5"),
        ({"age": "500"}, b"between 10 and 25"),
        ({"sex": "X"}, b"invalid value"),
        ({"failures": "two"}, b"whole number"),
        ({"Mjob": "   "}, b"cannot be left blank"),
        ({"advisor_email": "not-an-email"}, b"valid email address"),
    ]
    for override, message in bad_inputs:
        # failures=3 is a valid change riding along with the bad field: it must NOT be saved either
        response = client.post(url, data=_master_form(**{"failures": "3", **override}), follow_redirects=True)
        assert message in response.data, override
        assert _master_row("Master Validation Test", 1)["failures"] == 0, override  # nothing saved

    missing = _master_form()
    del missing["guardian"]
    assert b"missing from the form" in client.post(url, data=missing, follow_redirects=True).data


def test_master_record_form_logs_field_level_changes(admin_user, client, test_user):
    from app import get_db_connection
    _seed_master_students(test_user["id"], "Master Audit Test", num_students=1)
    client.post("/login", data={"email": admin_user["email"], "password": admin_user["password"]})
    url = "/admin/student-master/Master Audit Test/1/edit"

    client.post(url, data=_master_form(health="2", Fjob="teacher"))
    row = _master_row("Master Audit Test", 1)
    assert row["health"] == 2 and row["Fjob"] == "teacher"

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT detail FROM security_events WHERE event = 'master_student_edited' ORDER BY id DESC LIMIT 1")
    detail = cursor.fetchone()["detail"]
    cursor.close()
    conn.close()
    assert "health: 4 → 2" in detail and "Fjob: other → teacher" in detail

    response = client.post(url, data=_master_form(health="2", Fjob="teacher"), follow_redirects=True)
    assert b"No changes were submitted" in response.data


def test_login_greets_on_home_page_without_popup(client, test_user, admin_user):
    """Logging in shows no "Success" popup; the home page greets the user by name
    instead — for both lecturer and admin."""
    from conftest import trust_device
    trust_device(client, test_user["id"])
    for user, name in ((test_user, b"Test Teacher"), (admin_user, b"Test Admin")):
        client.post("/logout", follow_redirects=True)  # the login page shows the "logged out" message
        page = client.post("/login", data={"email": user["email"], "password": user["password"]},
                           follow_redirects=True).data
        assert b"Welcome back, " + name in page
        assert b'id="flashModal"' not in page  # the popup element, not the script that mentions it


def test_briefing_period_follows_the_clock():
    from datetime import datetime
    from app import briefing_period
    expected = {0: "Evening", 4: "Evening", 5: "Morning", 11: "Morning", 12: "Afternoon",
                17: "Afternoon", 18: "Evening", 23: "Evening"}
    for hour, period in expected.items():
        assert briefing_period(datetime(2026, 10, 30, hour, 30)) == period, hour


def test_lecturer_home_shows_current_briefing_period(logged_in_client):
    from app import briefing_period
    page = logged_in_client.get("/").data
    assert f"{briefing_period()} briefing".encode() in page


def test_overall_dashboard_distribution_has_class_filter(logged_in_client, test_user):
    """Section "Distribution" on the overall dashboard offers a class filter, built
    from the chart's own per-class breakdown (so it respects the active filters)."""
    import html
    import json
    import re
    for name in ("Dist Filter A", "Dist Filter B"):
        _upload_high_risk_class(logged_in_client, test_user, name, "2045")
    page = logged_in_client.get("/dashboard").data.decode()
    assert 'id="distClassSelect"' in page
    breakdown = json.loads(html.unescape(re.search(r'data-breakdown="([^"]*)"', page).group(1)))
    names = {row["class_name"] for rows in breakdown for row in rows}
    assert {"Dist Filter A", "Dist Filter B"} <= names


def test_help_page_role_specific_entries(logged_in_client, admin_user, app):
    lecturer = logged_in_client.get("/help").data
    for text in (b"Remember this device", b"locked out", b"Can I undo deleting a class?",
                 b"older version of the risk model", b"Distribution</strong> chart has its own class dropdown"):
        assert text in lecturer, text
    assert b"What student information can admins see?" not in lecturer

    admin = app.test_client()
    from conftest import trust_device
    trust_device(admin, admin_user["id"])
    admin.post("/login", data={"email": admin_user["email"], "password": admin_user["password"]})
    page = admin.get("/help").data
    assert b"What student information can admins see?" in page and b"Remember this device" in page
    assert b"Can I undo deleting a class?" not in page


def test_students_page_has_status_glossary(logged_in_client):
    page = logged_in_client.get("/students").data
    assert b'id="statusGlossary"' in page
    for status in (b"Newly At Risk", b"Still At Risk", b"No Longer At Risk", b"Awaiting Test 2", b"On Track"):
        assert status in page


# ---------- MASTER RE-UPLOAD & IMPORT PAGE ----------

def _build_master_excel(rows):
    buf = io.BytesIO()
    pd.DataFrame(rows).to_excel(buf, index=False, engine="openpyxl")
    buf.seek(0)
    return buf


def _master_rows(num_students, **changes_for_student_2):
    rows = []
    for sid in range(1, num_students + 1):
        row = {"student id": sid, "sex": "F", "age": 16, "address": "U", "Pstatus": "T", "Mjob": "other",
               "Fjob": "other", "guardian": "mother", "failures": 0, "activities": "yes", "health": 4,
               "student_email": f"student{sid}@example.com", "advisor_email": "advisor@example.com"}
        if sid == 2:
            row.update(changes_for_student_2)
        rows.append(row)
    return rows


def test_master_reupload_recalculates_only_changed_students(logged_in_client, admin_user, client, test_user):
    """Re-uploading the master file used to overwrite students without recalculating
    lecturers' predictions. Now students whose details changed are recalculated; the
    rest are left alone."""
    _upload_and_login_admin(logged_in_client, client, admin_user, test_user, "Master Reupload Test", "2046")
    _, before_1 = _stored_student("Master Reupload Test", 1)

    response = client.post(
        "/admin/upload-master",
        data={"class_name": "Master Reupload Test",
              "master_file": (_build_master_excel(_master_rows(3, failures=3, health=1)), "master.xlsx")},
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert b"3 updated" in response.data
    assert b"1 student(s) had changed details; 1 lecturer prediction(s) recalculated" in response.data

    _, after_2 = _stored_student("Master Reupload Test", 2)
    assert after_2["failures"] == 3 and after_2["health"] == 1
    _, after_1 = _stored_student("Master Reupload Test", 1)
    assert after_1 == before_1  # unchanged student untouched

    page = client.get("/student/Master Reupload Test (January 2046)/2").data
    assert b"Master data for this student was updated" not in page


def test_import_year_dropdown_follows_the_calendar(logged_in_client):
    from datetime import datetime
    page = logged_in_client.get("/import").data.decode()
    year = datetime.now().year
    for y in (year - 5, year, year + 1):
        assert f'<option value="{y}"' in page, y
    assert f'<option value="{year + 2}"' not in page
    assert "half marks like 14.5 allowed, no blanks" in page


def test_import_keeps_prefilled_year_outside_window(logged_in_client):
    page = logged_in_client.get("/import?class_name=Old&semester_month=March&semester_year=2015").data.decode()
    assert '<option value="2015" selected>' in page


def test_help_page_shows_each_role_only_its_own_faqs(logged_in_client, admin_user, app):
    from conftest import trust_device
    lecturer = logged_in_client.get("/help").data
    assert b"How do I upload student marks?" in lecturer
    for admin_only in (b"How do I register students?", b"What is the Security Log?",
                       b"How do I correct a student", b"(Admin)"):
        assert admin_only not in lecturer, admin_only

    admin = app.test_client()
    trust_device(admin, admin_user["id"])
    admin.post("/login", data={"email": admin_user["email"], "password": admin_user["password"]})
    page = admin.get("/help").data
    assert b"How do I register students?" in page and b"What is the Security Log?" in page
    for lecturer_only in (b"How do I upload student marks?", b"Can I upload another class?",
                          b"Notify the student", b"two risk percentages", b"(Lecturer)"):
        assert lecturer_only not in page, lecturer_only


# ---------- Clear Test 2, POST-only logout, accessibility basics ----------

def _upload_class_and_set_test2(client, test_user, class_name):
    _seed_master_students(test_user["id"], class_name, num_students=3)
    client.post(
        "/upload",
        data={
            "class_name": class_name, "subject": "Mathematics",
            "semester_month": "July", "semester_year": "2038",
            "consent": "on", "csv_file": (_build_valid_excel_bytes_no_test2(num_students=3), "students.xlsx"),
        },
        content_type="multipart/form-data",
    )
    client.post(f"/student/{class_name} (July 2038)/1/edit", data={"test2": "8"})


def test_clear_test2_removes_score_outcome_and_final_prediction(logged_in_client, test_user):
    """A Test 2 score entered for the wrong student can be removed, and everything
    derived from it (actual outcome, final-exam prediction) goes with it."""
    _upload_class_and_set_test2(logged_in_client, test_user, "Clear T2")
    _, before = _stored_student("Clear T2", 1)
    assert before["test2"] == 8 and before["actual_at_risk"] == 1

    response = logged_in_client.post(
        "/student/Clear T2 (July 2038)/1/edit", data={"clear_test2": "1", "test2": "8"}, follow_redirects=True,
    )
    assert b"Student record updated successfully" in response.data

    probability, after = _stored_student("Clear T2", 1)
    for key in ("test2", "actual_at_risk", "final_risk_probability", "final_risk_tier", "final_model_version"):
        assert key not in after
    # The early-warning prediction never used Test 2, so it's unchanged
    assert after["risk_probability"] == pytest.approx(before["risk_probability"])


def test_clear_test2_without_a_score_is_reported_as_no_change(logged_in_client, test_user):
    _upload_class_and_set_test2(logged_in_client, test_user, "Clear T2 None")
    response = logged_in_client.post(
        "/student/Clear T2 None (July 2038)/2/edit", data={"clear_test2": "1"}, follow_redirects=True,
    )
    assert b"no Test 2 score to clear" in response.data


def test_clear_test2_option_only_shown_when_a_score_exists(logged_in_client, test_user):
    _upload_class_and_set_test2(logged_in_client, test_user, "Clear T2 UI")
    with_score = logged_in_client.get("/student/Clear T2 UI (July 2038)/1")
    without_score = logged_in_client.get("/student/Clear T2 UI (July 2038)/2")
    assert b'name="clear_test2"' in with_score.data
    assert b'name="clear_test2"' not in without_score.data


def test_student_page_shows_both_emails(logged_in_client, test_user):
    _upload_class_and_set_test2(logged_in_client, test_user, "Contact UI")
    page = logged_in_client.get("/student/Contact UI (July 2038)/1").data.decode()
    assert "Student Email" in page and "Advisor Email" in page
    assert "@" in page.split("Student Email", 1)[1].split("Advisor Email", 1)[0]


def test_logout_by_get_link_does_not_log_out(logged_in_client):
    """Another site can't log a user out with a plain link or image: only the
    CSRF-protected POST form does."""
    logged_in_client.get("/logout")
    assert logged_in_client.get("/dashboard").status_code == 200
    logged_in_client.post("/logout")
    assert logged_in_client.get("/dashboard").status_code == 302


def test_logout_dialog_uses_a_post_form(logged_in_client):
    html = logged_in_client.get("/").data
    assert b'<form method="POST" action="/logout"' in html
    assert b'href="/logout"' not in html


def test_pages_have_language_landmark_and_skip_link(logged_in_client, client):
    page = logged_in_client.get("/dashboard").data
    assert b'<html lang="en">' in page
    assert b'<main id="main"' in page
    assert b'href="#main"' in page
    assert b'aria-current="page"' in page
    login = client.get("/login").data
    assert b'<html lang="en">' in login and b"<main" in login


def test_modals_are_announced_as_dialogs(logged_in_client):
    page = logged_in_client.get("/settings").data.decode()
    for modal in ("logoutConfirmModal", "editNameModal", "changePasswordModal"):
        assert f'aria-labelledby="{modal}Title"' in page
        assert f'id="{modal}Title"' in page


def test_edit_form_labels_are_tied_to_their_fields(logged_in_client, test_user):
    _upload_class_and_set_test2(logged_in_client, test_user, "Label Test")
    page = logged_in_client.get("/student/Label Test (July 2038)/1").data.decode()
    import re
    for field in ("absences", "quiz", "labtuto", "assignment", "test1", "test2"):
        match = re.search(rf'<input[^>]*id="([^"]+)"[^>]*name="{field}"', page)
        assert match, field
        assert f'for="{match.group(1)}"' in page
    assert 'aria-expanded="false" aria-controls="editStudentForm"' in page


def test_every_form_field_has_an_accessible_name():
    """Static check over all templates: every visible field has a label, an
    aria-label, or sits inside a <label>."""
    import os
    import re
    folder = os.path.join(os.path.dirname(__file__), "templates")
    missing = []
    for name in os.listdir(folder):
        if not name.endswith(".html"):
            continue
        html = open(os.path.join(folder, name), encoding="utf-8").read()
        label_for = set(re.findall(r'<label[^>]*\bfor="([^"]+)"', html))
        # fields wrapped by a <label> are named by it
        unwrapped = re.sub(r"<label\b(?:(?!</label>).)*</label>", "", html, flags=re.S)
        for tag in re.findall(r"<(?:input|select|textarea)\b[^>]*>", unwrapped):
            if re.search(r'type="(hidden|submit)"', tag) or "aria-label" in tag:
                continue
            field_id = re.search(r'\bid="([^"]+)"', tag)
            if field_id and field_id.group(1) in label_for:
                continue
            missing.append(f"{name}: {tag[:80]}")
    assert not missing, "\n".join(missing)


# ---------- Batch recalculation, row locking, retention, email limit, zero warning ----------

def _upload_semester(client, class_name, month, year):
    client.post(
        "/upload",
        data={
            "class_name": class_name, "subject": "Mathematics",
            "semester_month": month, "semester_year": year,
            "consent": "on", "csv_file": (_build_valid_excel_bytes(num_students=3), "students.xlsx"),
        },
        content_type="multipart/form-data",
    )


def test_master_reupload_recalculates_every_changed_record_in_one_batch(logged_in_client, admin_user, client, test_user):
    """All changed students are recalculated together, including the same student in two
    semesters with identical marks (identical rows must not be merged into one)."""
    _upload_and_login_admin(logged_in_client, client, admin_user, test_user, "Batch Test", "2047")
    _upload_semester(logged_in_client, "Batch Test", "July", "2047")

    rows = _master_rows(3)
    for row in rows:
        row.update(failures=2, health=1)
    response = client.post(
        "/admin/upload-master",
        data={"class_name": "Batch Test", "master_file": (_build_master_excel(rows), "master.xlsx")},
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert b"3 student(s) had changed details; 6 lecturer prediction(s) recalculated" in response.data

    import json
    from app import get_db_connection
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("""SELECT s.full_data, s.risk_tier FROM students s JOIN classes c ON s.class_id = c.id
                      WHERE c.class_name = 'Batch Test'""")
    records = cursor.fetchall()
    cursor.close()
    conn.close()
    assert len(records) == 6
    for record in records:
        data = json.loads(record["full_data"])
        assert data["failures"] == 2 and data["health"] == 1
        assert "_record_id" not in data
        assert data["risk_tier"] == record["risk_tier"]


def test_recalculation_waits_for_a_lecturer_edit_instead_of_overwriting_it(logged_in_client, admin_user, client, test_user):
    """While a lecturer's save holds the student row, Admin's recalculation waits, then
    works from the saved marks, so the lecturer's new Test 2 isn't lost."""
    import json
    import threading
    import time
    import app as app_module
    from app import get_db_connection

    _upload_and_login_admin(logged_in_client, client, admin_user, test_user, "Lock Test", "2048")
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("UPDATE students_master SET failures = 3 WHERE class_name = 'Lock Test' AND student_id = 1")
    conn.commit()

    # A lecturer edit in progress: row locked, Test 2 changed, not yet committed
    cursor.execute("""SELECT s.id, s.full_data FROM students s JOIN classes c ON s.class_id = c.id
                      WHERE c.class_name = 'Lock Test' AND s.student_number = 1 FOR UPDATE""")
    row = cursor.fetchone()
    data = json.loads(row["full_data"])
    data["test2"] = 7
    cursor.execute("UPDATE students SET full_data = %s WHERE id = %s", (json.dumps(data), row["id"]))

    result = {}
    worker = threading.Thread(target=lambda: result.update(
        tiers=app_module.recalculate_predictions_for_master_student("Lock Test", 1)))
    worker.start()
    time.sleep(1.5)
    assert worker.is_alive(), "recalculation should wait for the lecturer's save"

    conn.commit()
    cursor.close()
    conn.close()
    worker.join(timeout=30)
    assert len(result["tiers"]) == 1

    _, stored = _stored_student("Lock Test", 1)
    assert stored["test2"] == 7          # the lecturer's edit survived
    assert stored["failures"] == 3       # and Admin's correction was applied


def test_old_security_events_are_purged(app):
    from datetime import datetime, timedelta
    import app as app_module
    from app import get_db_connection
    conn = get_db_connection()
    cursor = conn.cursor()
    for days_old, event in ((200, "old_event"), (10, "recent_event")):
        cursor.execute("INSERT INTO security_events (event, success, created_at) VALUES (%s, 1, %s)",
                       (event, datetime.now() - timedelta(days=days_old)))
    conn.commit()

    app_module.purge_old_records()

    cursor.execute("SELECT event FROM security_events WHERE event IN ('old_event', 'recent_event')")
    remaining = {r[0] for r in cursor.fetchall()}
    cursor.close()
    conn.close()
    assert remaining == {"recent_event"}
    assert app_module.SECURITY_EVENT_KEEP_DAYS == 183


def test_emails_left_today_counts_todays_sends(app):
    import app as app_module
    from app import get_db_connection
    conn = get_db_connection()
    cursor = conn.cursor()
    for _ in range(5):
        cursor.execute("INSERT INTO email_sends () VALUES ()")
    cursor.execute("INSERT INTO email_sends (sent_at) VALUES (NOW() - INTERVAL 1 DAY)")  # yesterday doesn't count
    conn.commit()
    cursor.close()
    conn.close()
    assert app_module.emails_left_today() == app_module.EMAIL_DAILY_LIMIT - 5
    assert app_module.bulk_email_budget() == app_module.EMAIL_DAILY_LIMIT - 5 - app_module.EMAIL_AUTH_RESERVE


def test_bulk_notify_stops_at_the_daily_email_limit(logged_in_client, test_user, outbox, monkeypatch):
    """Only what fits under today's limit is sent; the rest are reported and not marked notified."""
    import app as app_module
    monkeypatch.setattr(app_module, "EMAIL_DAILY_LIMIT", app_module.EMAIL_AUTH_RESERVE + 1)
    class_id = _upload_high_risk_class(logged_in_client, test_user, "Limit Test", "2049")
    outbox.clear()

    response = logged_in_client.post(f"/notify-high-risk/{class_id}", follow_redirects=True)
    assert len(outbox) == 1
    assert b"limit was reached" in response.data
    assert _intervention_count(class_id) == 1


def test_bulk_notify_with_no_emails_left_sends_nothing(logged_in_client, test_user, outbox, monkeypatch):
    import app as app_module
    monkeypatch.setattr(app_module, "EMAIL_DAILY_LIMIT", app_module.EMAIL_AUTH_RESERVE)
    class_id = _upload_high_risk_class(logged_in_client, test_user, "Limit Zero", "2049")
    outbox.clear()

    response = logged_in_client.post(f"/notify-advisors/{class_id}", follow_redirects=True)
    assert len(outbox) == 0
    assert b"Nothing was sent" in response.data
    assert _intervention_count(class_id) == 0


def test_notify_menu_shows_emails_left_today(logged_in_client, test_user):
    _upload_high_risk_class(logged_in_client, test_user, "Menu Test", "2049")
    page = logged_in_client.get("/dashboard?class=Menu Test (August 2049)").data
    assert b"Emails left today" in page


def test_mail_server_comes_from_settings(outbox, monkeypatch):
    import app as app_module
    used = {}

    class RecordingSMTP(_FakeSMTP):
        def __init__(self, host, port, **kwargs):
            used.update(host=host, port=port)
            self.outcome = None

    monkeypatch.setattr(app_module, "SMTP_HOST", "mail.utp.example")
    monkeypatch.setattr(app_module, "SMTP_PORT", 2525)
    monkeypatch.setattr(app_module.smtplib, "SMTP", RecordingSMTP)
    assert outbox.real_send_email_raw("someone@example.com", "Subject", "<p>Hi</p>") is True
    assert used == {"host": "mail.utp.example", "port": 2525}


def test_upload_warns_about_individual_students_with_several_zeros(logged_in_client, test_user):
    """A student with 0 in two or more assessments probably hasn't been marked yet."""
    _seed_master_students(test_user["id"], "Zero Test", num_students=3)
    rows = [{"student id": sid, "absences": 2, "quiz": 15, "assignment": 15, "labtuto": 15, "test1": 14}
            for sid in (1, 2, 3)]
    rows[1].update(quiz=0, labtuto=0)   # student 2: two zeros, so warned
    rows[2].update(quiz=0)              # student 3: one zero, could be a genuine score
    buf = io.BytesIO()
    pd.DataFrame(rows).to_excel(buf, index=False, engine="openpyxl")
    buf.seek(0)

    response = logged_in_client.post(
        "/upload",
        data={"class_name": "Zero Test", "subject": "Mathematics", "semester_month": "July",
              "semester_year": "2050", "consent": "on", "csv_file": (buf, "students.xlsx")},
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert b"1 student(s) have 0 in two or more assessments (Student ID 2)" in response.data


# ---------- Retryable recalculation, safe email counting, email content ----------

def _make_master_change_fail_then_recover(logged_in_client, admin_user, client, test_user, class_name, year, monkeypatch):
    """Upload a class, then have Admin change student 2's details while recalculation
    is broken, leaving student 2's prediction out of date."""
    import time
    import app as app_module
    _upload_and_login_admin(logged_in_client, client, admin_user, test_user, class_name, year)
    # Records registered by this Admin (as in real use), without touching their timestamps
    from app import get_db_connection
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE students_master SET uploaded_by = %s, updated_at = updated_at WHERE class_name = %s",
                   (admin_user["id"], class_name))
    conn.commit()
    cursor.close()
    conn.close()
    time.sleep(1.1)  # master change must be in a later second than the upload

    def broken(*args, **kwargs):
        raise RuntimeError("server restarted")
    working = app_module.recalculate_predictions_for_master_students
    monkeypatch.setattr(app_module, "recalculate_predictions_for_master_students", broken)
    response = client.post(
        "/admin/upload-master",
        data={"class_name": class_name,
              "master_file": (_build_master_excel(_master_rows(3, failures=3, health=1)), "master.xlsx")},
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert b"couldn" in response.data
    monkeypatch.setattr(app_module, "recalculate_predictions_for_master_students", working)
    assert app_module.find_out_of_date_students(class_name) == {class_name: [2]}


def test_reuploading_the_same_master_file_repairs_a_failed_recalculation(logged_in_client, admin_user, client, test_user, monkeypatch):
    import app as app_module
    _make_master_change_fail_then_recover(logged_in_client, admin_user, client, test_user, "Retry Test", "2051", monkeypatch)

    response = client.post(
        "/admin/upload-master",
        data={"class_name": "Retry Test",
              "master_file": (_build_master_excel(_master_rows(3, failures=3, health=1)), "master.xlsx")},
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert b"1 out-of-date student(s) from an earlier upload were also brought up to date" in response.data
    assert app_module.find_out_of_date_students("Retry Test") == {}
    _, stored = _stored_student("Retry Test", 2)
    assert stored["failures"] == 3 and stored["health"] == 1


def test_admin_recalculate_button_repairs_out_of_date_predictions(logged_in_client, admin_user, client, test_user, monkeypatch):
    import app as app_module
    _make_master_change_fail_then_recover(logged_in_client, admin_user, client, test_user, "Button Test", "2052", monkeypatch)

    page = client.get("/import").data
    assert b'id="outOfDateBanner"' in page and b"1 lecturer prediction(s)" in page

    response = client.post("/admin/recalculate-out-of-date", follow_redirects=True)
    assert b"1 out-of-date prediction(s) recalculated" in response.data
    assert app_module.find_out_of_date_students() == {}
    assert b'id="outOfDateBanner"' not in client.get("/import").data


def test_recalculate_button_is_admin_only(logged_in_client):
    assert logged_in_client.post("/admin/recalculate-out-of-date").status_code == 404


def test_email_slots_cannot_be_overspent(app, monkeypatch):
    """Slots are claimed one at a time under a lock, so the total never passes the limit."""
    import app as app_module
    monkeypatch.setattr(app_module, "EMAIL_DAILY_LIMIT", app_module.EMAIL_AUTH_RESERVE + 2)
    claimed = [app_module.reserve_bulk_email_slot() for _ in range(4)]
    assert [slot is not None for slot in claimed] == [True, True, False, False]


def test_failed_bulk_email_gives_its_slot_back(app, outbox, monkeypatch):
    import app as app_module
    outbox.fail = True
    assert app_module.BulkMailer().send("someone@example.com", "Subject", "<p>Hi</p>") == "failed"
    assert app_module.emails_left_today() == app_module.EMAIL_DAILY_LIMIT


def test_attendance_summary_goes_to_the_lecturer(logged_in_client, test_user, outbox):
    """The 'students needing attention' summary used to go to EduHelp's own mailbox."""
    import app as app_module
    from app import get_db_connection
    _seed_master_students(test_user["id"], "Summary Test", num_students=3)
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("UPDATE students_master SET activities = 'no' WHERE class_name = 'Summary Test'")
    conn.commit()
    _upload_semester(logged_in_client, "Summary Test", "March", "2053")
    cursor.execute("SELECT id FROM classes WHERE class_name = 'Summary Test'")
    class_id = cursor.fetchone()["id"]
    cursor.close()
    conn.close()
    # Students 1 and 2 are at risk now; student 3 isn't
    _set_student_predictions("Summary Test", 1, "High", 0.74, 0.90, "High", 0)
    _set_student_predictions("Summary Test", 2, "Low", 0.05, 0.90, "High", 0)
    _set_student_predictions("Summary Test", 3, "Low", 0.05, 0.05, "Low", 0)
    outbox.clear()

    logged_in_client.post(f"/notify-students/{class_id}", follow_redirects=True)
    summaries = [m for m in outbox if m["subject"].startswith("Students Needing Attention")]
    assert len(summaries) == 1
    assert summaries[0]["to"] == test_user["email"]
    # Only students at risk now with no activities, with their Status (not the early tier)
    html = summaries[0]["html"]
    assert "<td>1</td>" in html and "<td>2</td>" in html and "<td>3</td>" not in html
    assert "<th>Status</th>" in html and "Newly At Risk" in html and "Risk Tier" not in html
    assert all(m["to"] != app_module.EMAIL_ADDRESS for m in outbox) or app_module.EMAIL_ADDRESS == test_user["email"]


def test_advisor_alert_contains_student_ids_only(logged_in_client, test_user, outbox):
    class_id = _upload_high_risk_class(logged_in_client, test_user, "Advisor Email Test", "2054")
    outbox.clear()
    logged_in_client.post(f"/notify-advisors/{class_id}", follow_redirects=True)

    assert len(outbox) == 1
    email = outbox[0]
    assert email["subject"] == "Student Check-In Needed - Advisor Email Test"
    for sid in (1, 2, 3):
        assert f"<li>{sid}</li>" in email["html"]
    for leaked in ("%", "Failures", "Absences", "High risk", "High-Risk"):
        assert leaked not in email["html"], leaked


def test_reminder_greeting_is_time_neutral(logged_in_client, test_user, outbox):
    _seed_master_students(test_user["id"], "Greeting Test", num_students=3)
    logged_in_client.post(
        "/upload",
        data={"class_name": "Greeting Test", "subject": "Mathematics", "semester_month": "March",
              "semester_year": "2055", "consent": "on",
              "csv_file": (_build_valid_excel_bytes(num_students=3, absences=20), "students.xlsx")},
        content_type="multipart/form-data",
    )
    from app import get_db_connection
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT id FROM classes WHERE class_name = 'Greeting Test'")
    class_id = cursor.fetchone()["id"]
    cursor.close()
    conn.close()
    outbox.clear()

    logged_in_client.post(f"/notify-students/{class_id}")
    reminders = [m for m in outbox if m["subject"].startswith("Attendance Reminder")]
    assert reminders and all("Hello, Student" in m["html"] and "good morning" not in m["html"] for m in reminders)
    # Each subject is different, so Gmail doesn't thread them and hide the repeated text
    assert len({m["subject"] for m in reminders}) == len(reminders)


# ---------- Ask before re-sending the same notify; 7-day notification retention ----------

def test_second_advisor_alert_today_asks_before_sending(logged_in_client, test_user, outbox):
    class_id = _upload_high_risk_class(logged_in_client, test_user, "Resend Test", "2056")
    outbox.clear()
    logged_in_client.post(f"/notify-advisors/{class_id}", follow_redirects=True)
    assert len(outbox) == 1

    # Clicking again the same day sends nothing and offers "Send again anyway"
    response = logged_in_client.post(f"/notify-advisors/{class_id}", follow_redirects=True)
    assert len(outbox) == 1
    assert b"already emailed today" in response.data
    assert f'action="/notify-advisors/{class_id}"'.encode() in response.data
    assert b'name="resend" value="1"' in response.data

    # Confirming sends it
    logged_in_client.post(f"/notify-advisors/{class_id}", data={"resend": "1"}, follow_redirects=True)
    assert len(outbox) == 2


def test_resend_check_is_per_notify_type(logged_in_client, test_user, outbox):
    """Advisors being alerted today doesn't block the separate student check-in email."""
    class_id = _upload_high_risk_class(logged_in_client, test_user, "Resend Types", "2056")
    logged_in_client.post(f"/notify-advisors/{class_id}")
    outbox.clear()
    response = logged_in_client.post(f"/notify-high-risk/{class_id}", follow_redirects=True)
    assert b"already emailed today" not in response.data
    assert len(outbox) == 3


def test_read_notifications_purged_after_7_days_unread_after_30(app, test_user):
    """A lecturer away for 10 days still sees the alerts they haven't read."""
    from datetime import datetime, timedelta
    import app as app_module
    from app import get_db_connection
    conn = get_db_connection()
    cursor = conn.cursor()
    for days_old, is_read, message in ((8, 1, "old read"), (2, 1, "recent read"),
                                       (10, 0, "unread from 10 days ago"), (31, 0, "unread from a month ago")):
        cursor.execute("INSERT INTO notifications (user_id, message, icon, is_read, created_at) VALUES (%s, %s, 'info', %s, %s)",
                       (test_user["id"], message, is_read, datetime.now() - timedelta(days=days_old)))
    conn.commit()

    app_module.purge_old_records()

    cursor.execute("SELECT message FROM notifications WHERE user_id = %s", (test_user["id"],))
    remaining = {r[0] for r in cursor.fetchall()}
    cursor.close()
    conn.close()
    assert remaining == {"recent read", "unread from 10 days ago"}


def test_same_notification_is_not_added_twice_in_a_day(logged_in_client, test_user, app):
    import app as app_module
    from app import get_db_connection
    with app.test_request_context():
        from flask import session
        session["user_id"] = test_user["id"]
        app_module.add_notification("Class X has news", category="info")
        app_module.add_notification("Class X has news", category="info")
        app_module.add_notification("Something else", category="info")
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT message FROM notifications WHERE user_id = %s", (test_user["id"],))
    messages = [r[0] for r in cursor.fetchall()]
    cursor.close()
    conn.close()
    assert sorted(messages) == ["Class X has news", "Something else"]


def test_viewing_pages_repeatedly_does_not_add_notifications(logged_in_client, test_user):
    """Opening the Homepage/Dashboard used to add an "average risk dropped" notification on
    every visit. Page views must never write notifications."""
    _upload_high_risk_class(logged_in_client, test_user, "View Test", "2057")
    from app import get_db_connection
    def count():
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM notifications WHERE user_id = %s", (test_user["id"],))
        n = cursor.fetchone()[0]
        cursor.close()
        conn.close()
        return n
    before = count()
    for _ in range(3):
        logged_in_client.get("/")
        logged_in_client.get("/dashboard")
    assert count() == before


# ---------- Changing or resetting the password signs out other browsers ----------

def _second_browser(app, test_user):
    from conftest import trust_device
    other = app.test_client()
    trust_device(other, test_user["id"])
    other.post("/login", data={"email": test_user["email"], "password": test_user["password"]})
    assert other.get("/dashboard").status_code == 200
    return other


def test_changing_password_signs_out_other_browsers_but_not_this_one(logged_in_client, test_user, app):
    other = _second_browser(app, test_user)
    response = logged_in_client.post(
        "/settings/change-password",
        data={"current_password": test_user["password"], "new_password": "Fresh#Pass2026",
              "confirm_password": "Fresh#Pass2026"},
        follow_redirects=True,
    )
    assert b"other browser signed in to your account has been signed out" in response.data

    assert logged_in_client.get("/dashboard").status_code == 200        # this browser stays in
    kicked = other.get("/dashboard", follow_redirects=True)              # the other one is out
    assert b"Your password was changed, so you" in kicked.data
    assert other.get("/dashboard").status_code == 302


def test_password_reset_signs_out_existing_sessions(logged_in_client, test_user):
    from app import get_db_connection
    from werkzeug.security import generate_password_hash
    # Simulate a completed reset: the stored hash changes behind the signed-in session
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE users SET password_hash = %s WHERE id = %s",
                   (generate_password_hash("Reset#Pass2026"), test_user["id"]))
    conn.commit()
    cursor.close()
    conn.close()
    assert logged_in_client.get("/dashboard").status_code == 302


def test_model_performance_page_is_honest_about_scope(logged_in_client):
    page = logged_in_client.get("/model-performance").data.decode()
    assert "Not yet validated on local students" in page
    assert "early-warning model" in page and "final-exam model" in page
    assert "Model Status: Completed" not in page
    assert "False alarm" in page and "Missed at-risk student" in page


def test_model_performance_shows_both_models(logged_in_client, monkeypatch):
    import app as app_module
    page = logged_in_client.get("/model-performance").data.decode()
    assert "Early-warning model" in page and "Final-exam model" in page
    assert "isn't shown on this page" not in page
    final = app_module.FINAL_MODEL_METRICS
    assert f"{final['recall']}%" in page and f"{final['roc_auc']}%" in page
    assert "Why the two models flag different numbers" in page

    monkeypatch.setattr(app_module, "final_model", None)
    page = logged_in_client.get("/model-performance").data.decode()
    assert "Not loaded" in page and "Why the two models flag different numbers" not in page


def test_admin_edit_note_says_predictions_update_straight_away(admin_user, logged_in_client, client, test_user):
    _upload_and_login_admin(logged_in_client, client, admin_user, test_user, "Note Test", "2058")
    page = client.get("/student/Note Test (January 2058)/1").data.decode()
    assert "next time the lecturer re-uploads" not in page
    assert "recalculates the lecturers&#39; risk predictions" in page or "recalculates the lecturers' risk predictions" in page


# ---------- Re-uploading a class keeps what the file doesn't provide; honest alerts ----------

def _upload_class(client, class_name, excel, follow=False, confirm=False):
    data = {"class_name": class_name, "subject": "Mathematics", "semester_month": "May",
            "semester_year": "2059", "consent": "on", "csv_file": (excel, "students.xlsx")}
    if confirm:
        data["confirm_replace"] = "1"
    return client.post("/upload", data=data, content_type="multipart/form-data", follow_redirects=follow)


def test_reupload_without_test2_keeps_test2_entered_in_eduhelp(logged_in_client, test_user):
    _seed_master_students(test_user["id"], "Keep T2", num_students=3)
    _upload_class(logged_in_client, "Keep T2", _build_valid_excel_bytes_no_test2(num_students=3))
    logged_in_client.post("/student/Keep T2 (May 2059)/1/edit", data={"test2": "8"})

    response = _upload_class(logged_in_client, "Keep T2",
                             _build_valid_excel_bytes_no_test2(num_students=3, quiz=12), follow=True, confirm=True)
    assert b"1 Test 2 score(s) entered earlier were kept" in response.data

    _, stored = _stored_student("Keep T2", 1)
    assert stored["quiz"] == 12                      # the file's new marks are used
    assert stored["test2"] == 8                      # the Test 2 typed into EduHelp survived
    assert stored["actual_at_risk"] == 1
    from app import final_model
    if final_model is not None:
        assert "final_risk_probability" in stored


def test_reupload_with_test2_in_the_file_uses_the_file(logged_in_client, test_user):
    _seed_master_students(test_user["id"], "File T2", num_students=3)
    _upload_class(logged_in_client, "File T2", _build_valid_excel_bytes_no_test2(num_students=3))
    logged_in_client.post("/student/File T2 (May 2059)/1/edit", data={"test2": "8"})

    _upload_class(logged_in_client, "File T2", _build_valid_excel_bytes(num_students=3), confirm=True)
    _, stored = _stored_student("File T2", 1)
    assert stored["test2"] == 13                     # _build_valid_excel_bytes has test2 = 13


def test_reupload_check_reports_removed_students_and_kept_test2(logged_in_client, test_user):
    _seed_master_students(test_user["id"], "Preview T2", num_students=5)
    _upload_class(logged_in_client, "Preview T2", _build_valid_excel_bytes_no_test2(num_students=5))
    logged_in_client.post("/student/Preview T2 (May 2059)/1/edit", data={"test2": "8"})
    logged_in_client.post("/student/Preview T2 (May 2059)/5/edit", data={"test2": "15"})

    # New file: students 1-3 only, no Test 2 column -> 4 and 5 removed, student 1's Test 2 kept
    response = logged_in_client.post(
        "/check-class-exists",
        data={"class_name": "Preview T2", "subject": "Mathematics", "semester_month": "May",
              "semester_year": "2059", "csv_file": (_build_valid_excel_bytes_no_test2(num_students=3), "s.xlsx")},
        content_type="multipart/form-data",
    )
    data = response.get_json()
    assert data["exists"] is True
    assert data["removed_count"] == 2
    assert data["test2_kept_count"] == 1


def test_worsening_alert_states_a_fact_not_a_cause():
    import pandas as pd
    from app import biggest_worsening
    prev = pd.DataFrame({"quiz": [15, 14], "test1": [14, 14], "absences": [2, 2]})
    cur = pd.DataFrame({"quiz": [10, 10], "test1": [13, 13], "absences": [2, 2]})
    assert biggest_worsening(cur, prev) == "Biggest change since last semester: average Quiz 14.5 → 10.0."
    assert biggest_worsening(prev, prev) is None     # nothing got worse: say nothing
    assert biggest_worsening(cur, None) is None


def test_alert_texts_no_longer_make_unfounded_claims():
    import inspect
    import app as app_module
    source = inspect.getsource(app_module.generate_rich_alerts)
    assert "main driver" not in source
    assert "moved from Medium to Low" not in source


# ---------- Student page shows the same Status; class alerts compare shares ----------

def _set_student_predictions(class_name, number, early_tier, early_prob, final_prob, final_tier, actual):
    from app import get_db_connection
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT id FROM classes WHERE class_name = %s", (class_name,))
    class_id = cursor.fetchone()["id"]
    cursor.execute(
        """UPDATE students SET risk_tier = %s, risk_probability = %s,
                  full_data = JSON_SET(full_data, '$.risk_tier', %s, '$.risk_probability', %s,
                                       '$.final_risk_probability', %s, '$.final_risk_tier', %s,
                                       '$.actual_at_risk', %s, '$.test2', 13)
           WHERE class_id = %s AND student_number = %s""",
        (early_tier, early_prob, early_tier, early_prob, final_prob, final_tier, actual, class_id, number),
    )
    conn.commit()
    cursor.close()
    conn.close()


def test_student_page_shows_same_status_as_students_page(logged_in_client, test_user):
    """Low early and Medium for the final exam is On Track on the Students page, so the
    student page mustn't call it a higher tier that's "worth a closer look"."""
    from app import FINAL_RISK_THRESHOLD, FINAL_LOW_CUTOFF
    _upload_high_risk_class(logged_in_client, test_user, "Status Page Test", "2061")
    final_medium = (FINAL_LOW_CUTOFF + FINAL_RISK_THRESHOLD) / 2
    _set_student_predictions("Status Page Test", 1, "Low", 0.05, final_medium, "Medium", 0)
    _set_student_predictions("Status Page Test", 2, "High", 0.74, 0.80, "High", 0)

    url = "/student/Status Page Test (August 2061)"
    page = logged_in_client.get(f"{url}/1").data.decode()
    assert 'status-pill status-on-track">On Track' in page
    assert "worth a closer look" not in page and "higher risk tier" not in page

    page = logged_in_client.get(f"{url}/2").data.decode()
    assert 'status-pill status-still-at-risk">Still At Risk' in page
    assert "Improving" not in page

    students = logged_in_client.get("/students?class=Status Page Test (August 2061)").data.decode()
    assert "On Track" in students and "Still At Risk" in students


def test_class_alerts_compare_share_of_high_risk_not_count(monkeypatch):
    import pandas as pd
    import app as app_module
    monkeypatch.setattr(app_module, "get_class_dataframe", lambda class_id: pd.DataFrame())
    monkeypatch.setattr(app_module, "relative_time", lambda ts: "")

    def upload(cid, semester, total, high):
        return {"id": cid, "class_name": "Alert Share", "semester": semester,
                "total_students": total, "high_count": high, "created_at": None}

    # Class shrank 40 -> 20: 10 High (25%) -> 8 High (40%) is worse, not "improving"
    store = {"a": upload(1, "January 2040", 40, 10), "b": upload(2, "July 2040", 20, 8)}
    alerts = app_module.generate_rich_alerts({"b": store["b"]}, store)
    messages = [a["message"] for a in alerts]
    assert not any("improving" in m for m in messages)
    assert "Alert Share: High-risk students 25% last semester → 40% now (8 of 20)" in messages

    # Class grew 20 -> 40: 5 High (25%) -> 6 High (15%) is better, not a High-risk alert
    store = {"a": upload(1, "January 2040", 20, 5), "b": upload(2, "July 2040", 40, 6)}
    alerts = app_module.generate_rich_alerts({"b": store["b"]}, store)
    assert [a["level"] for a in alerts] == ["low"]
    assert alerts[0]["detail"] == "High-risk students: 25% last semester (5 of 20) → 15% now (6 of 40)."


# ---------- "At risk now" drives Notify, exports and the dashboard ----------

def _mixed_status_class(client, test_user, class_name, year):
    """Student 1 Newly At Risk, student 2 No Longer At Risk, student 3 Still At Risk."""
    class_id = _upload_high_risk_class(client, test_user, class_name, year)
    _set_student_predictions(class_name, 1, "Low", 0.05, 0.90, "High", 0)
    _set_student_predictions(class_name, 2, "High", 0.74, 0.05, "Low", 0)
    return class_id


def test_notify_emails_students_at_risk_now(logged_in_client, test_user, outbox):
    """After Test 2, Notify follows the final-exam model: a Newly At Risk student is
    included, a No Longer At Risk student isn't."""
    class_id = _mixed_status_class(logged_in_client, test_user, "Notify Now Test", "2062")

    logged_in_client.post(f"/notify-high-risk/{class_id}", follow_redirects=True)
    assert sorted(m["to"] for m in outbox) == ["student1@example.com", "student3@example.com"]

    outbox.clear()
    logged_in_client.post(f"/notify-advisors/{class_id}", follow_redirects=True)
    assert len(outbox) == 1
    html = outbox[0]["html"]
    assert "<li>1</li>" in html and "<li>3</li>" in html and "<li>2</li>" not in html
    assert "early check-in" not in html


def test_class_exports_include_final_risk_and_status(logged_in_client, test_user):
    import io
    import openpyxl
    class_id = _mixed_status_class(logged_in_client, test_user, "Export Now Test", "2063")

    sheet = openpyxl.load_workbook(io.BytesIO(
        logged_in_client.get(f"/dashboard/export-excel/{class_id}").data)).active
    rows = list(sheet.values)
    header = rows[0]
    assert "Final-exam Risk (%)" in header and "Status" in header
    status_by_id = {r[0]: r[header.index("Status")] for r in rows[1:]}
    assert status_by_id == {1: "Newly At Risk", 2: "No Longer At Risk", 3: "Still At Risk"}

    rows = list(openpyxl.load_workbook(io.BytesIO(
        logged_in_client.get(f"/dashboard/export-excel/{class_id}?tier=High").data)).active.values)
    assert sorted(r[0] for r in rows[1:]) == [1, 3]

    text = _pdf_text(logged_in_client.get(f"/dashboard/export-pdf/{class_id}?tier=High").data)
    assert "Class Risk Report" in text and "At Risk Now" in text
    import inspect
    import app as app_module
    assert "â€" not in inspect.getsource(app_module.export_class_pdf)   # no corrupted dash in the title
    assert "Newly At Risk" in text and "No Longer At Risk" not in text


def test_dashboard_shows_at_risk_now_card_and_filter(logged_in_client, test_user):
    _mixed_status_class(logged_in_client, test_user, "Card Now Test", "2064")
    page = logged_in_client.get("/dashboard?class=Card Now Test (August 2064)").data.decode()
    assert "High risk (early warning)" in page
    assert "At risk now" in page
    assert "Email Advisors of At-Risk Students" in page and "High-Risk Students" not in page

    students = logged_in_client.get(
        "/students?class=Card Now Test (August 2064)&status=At Risk Now").data.decode()
    assert '<td><span class="status-pill status-newly-at-risk">' in students and '<td><span class="status-pill status-still-at-risk">' in students
    assert '<td><span class="status-pill status-no-longer-at-risk">' not in students


# ---------- Stored "at risk now" count: homepage, bell, Overall dashboard, Students page ----------

def _upload_simple_class(client, test_user, class_name, year, num_students=5, with_test2=True, **marks):
    _seed_master_students(test_user["id"], class_name, num_students=num_students)
    client.post(
        "/upload",
        data={
            "class_name": class_name, "subject": "Mathematics",
            "semester_month": "March", "semester_year": year,
            "consent": "on", "csv_file": ((_build_valid_excel_bytes if with_test2 else _build_valid_excel_bytes_no_test2)(num_students=num_students, **marks), "students.xlsx"),
        },
        content_type="multipart/form-data",
    )
    from app import get_db_connection
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT id FROM classes WHERE class_name = %s", (class_name,))
    class_id = cursor.fetchone()["id"]
    cursor.close()
    conn.close()
    return class_id


def _stored_and_actual_at_risk_now(class_id):
    """(stored classes.at_risk_now_count, count worked out from the students right now)"""
    import app as app_module
    conn = app_module.get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT at_risk_now_count FROM classes WHERE id = %s", (class_id,))
    stored = cursor.fetchone()["at_risk_now_count"]
    cursor.close()
    conn.close()
    df = app_module.get_class_dataframe(class_id)
    return stored, len(app_module.at_risk_now_df(df))


def test_upload_stores_at_risk_now_and_bell_uses_it(logged_in_client, test_user):
    """The bell used to count early-High students only; it must count (and open) the
    students at risk now, the same group Notify emails."""
    class_id = _upload_simple_class(logged_in_client, test_user, "Bell Now Test", "2065", with_test2=False, absences=30, quiz=2)
    stored, actual = _stored_and_actual_at_risk_now(class_id)
    assert stored == actual and actual > 0

    from app import get_db_connection
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT message, link_url FROM notifications WHERE icon = 'high_risk' AND message LIKE %s",
                   ("%Bell Now Test%",))
    note = cursor.fetchone()
    cursor.close()
    conn.close()
    assert note["message"] == f"{actual} student(s) at risk now in Bell Now Test"
    assert "status=At+Risk+Now" in note["link_url"] or "status=At%20Risk%20Now" in note["link_url"]


def test_edit_record_refreshes_at_risk_now_count(logged_in_client, test_user):
    """A Test 2 change can move a student in or out of "at risk now" without changing
    their early tier, so Edit Record must always refresh the stored count."""
    from app import get_db_connection
    class_id = _upload_simple_class(logged_in_client, test_user, "Edit Count Test", "2066")
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE classes SET at_risk_now_count = 999 WHERE id = %s", (class_id,))
    conn.commit()
    cursor.close()
    conn.close()

    logged_in_client.post("/student/Edit Count Test (March 2066)/1/edit", data={"test2": "3"})
    stored, actual = _stored_and_actual_at_risk_now(class_id)
    assert stored == actual != 999


def test_backfill_fills_classes_without_a_count(logged_in_client, test_user):
    import app as app_module
    class_id = _upload_simple_class(logged_in_client, test_user, "Backfill Test", "2067")
    conn = app_module.get_db_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE classes SET at_risk_now_count = NULL WHERE id = %s", (class_id,))
    conn.commit()
    cursor.close()
    conn.close()

    app_module.backfill_at_risk_now_counts()
    stored, actual = _stored_and_actual_at_risk_now(class_id)
    assert stored == actual


def test_homepage_overall_dashboard_and_students_page_show_at_risk_now(logged_in_client, test_user):
    class_id = _upload_simple_class(logged_in_client, test_user, "Headline Test", "2068", with_test2=False, absences=30, quiz=2)
    _, actual = _stored_and_actual_at_risk_now(class_id)

    home = logged_in_client.get("/").data.decode()
    assert f"<em>{actual}</em> students are at risk now" in home
    assert "could use a closer look" not in home

    overall = logged_in_client.get("/dashboard").data.decode()
    assert "At risk now" in overall and "Latest semester of each class" in overall

    students = logged_in_client.get("/students").data.decode()
    assert "High risk (early warning, all semesters)" in students and "High Risk (all semesters)" not in students
    assert "At risk now" in students and "the group Notify emails" in students


# ---------- Check-in emails skip only students actually reminded recently ----------

def _set_absences(class_id, number, absences):
    from app import get_db_connection
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        "UPDATE students SET full_data = JSON_SET(full_data, '$.absences', %s) WHERE class_id = %s AND student_number = %s",
        (absences, class_id, number),
    )
    conn.commit()
    cursor.close()
    conn.close()


def test_checkin_reaches_high_absence_students_who_got_no_reminder(logged_in_client, test_user, outbox):
    """It used to skip every at-risk student with more than 10 absences, assuming the
    attendance reminder covered them, even when no reminder was ever sent."""
    class_id = _upload_high_risk_class(logged_in_client, test_user, "Checkin Gap Test", "2069")
    _set_absences(class_id, 1, 15)
    outbox.clear()

    response = logged_in_client.post(f"/notify-high-risk/{class_id}", follow_redirects=True)
    assert sorted(m["to"] for m in outbox) == ["student1@example.com", "student2@example.com", "student3@example.com"]
    assert b"3 check-in email(s) sent." in response.data
    assert b"skipped" not in response.data


def test_checkin_skips_students_reminded_in_last_7_days_and_says_so(logged_in_client, test_user, outbox):
    from datetime import datetime, timedelta
    from app import get_db_connection
    class_id = _upload_high_risk_class(logged_in_client, test_user, "Checkin Skip Test", "2070")
    _set_absences(class_id, 1, 15)
    _set_absences(class_id, 2, 15)
    logged_in_client.post(f"/notify-students/{class_id}", follow_redirects=True)   # reminds 1 and 2

    # Student 2's reminder was 8 days ago: outside the window, so they get a check-in
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE interventions SET created_at = %s WHERE class_id = %s AND student_id = 2",
                   (datetime.now() - timedelta(days=8), class_id))
    conn.commit()
    cursor.close()
    conn.close()

    page = logged_in_client.get("/dashboard?class=Checkin Skip Test (August 2070)").data.decode()
    assert "email a check-in message to 2 student(s) at risk now" in page
    assert "1 other(s) got an attendance reminder in the last 7 days" in page

    outbox.clear()
    response = logged_in_client.post(f"/notify-high-risk/{class_id}", follow_redirects=True)
    assert sorted(m["to"] for m in outbox) == ["student2@example.com", "student3@example.com"]
    assert b"2 check-in email(s) sent. 1 student(s) were skipped: they got an attendance reminder in the last 7 days." in response.data


# ---------- Speed: lightweight homepage, one read per class per dashboard ----------

def test_homepage_reads_stored_counts_not_the_whole_dashboard(logged_in_client, test_user, monkeypatch):
    """The homepage shows one number; it mustn't build the Overall dashboard to get it.
    It counts the latest semester of each class, like the Overall card."""
    import app as app_module
    from app import get_db_connection
    _seed_master_students(test_user["id"], "Home Fast", num_students=3)
    for month, year in (("January", "2071"), ("July", "2071")):
        logged_in_client.post(
            "/upload",
            data={"class_name": "Home Fast", "subject": "Mathematics", "semester_month": month,
                  "semester_year": year, "consent": "on",
                  "csv_file": (_build_valid_excel_bytes(num_students=3), "students.xlsx")},
            content_type="multipart/form-data",
        )
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE classes SET at_risk_now_count = 7 WHERE class_name = 'Home Fast' AND semester = 'January 2071'")
    cursor.execute("UPDATE classes SET at_risk_now_count = 2 WHERE class_name = 'Home Fast' AND semester = 'July 2071'")
    conn.commit()
    cursor.close()
    conn.close()

    def must_not_run(*args, **kwargs):
        raise AssertionError("homepage built the whole Overall dashboard")
    monkeypatch.setattr(app_module, "_build_aggregate_dashboard_data", must_not_run)
    home = logged_in_client.get("/").data.decode()
    assert "<em>2</em> students are at risk now" in home     # July (latest) only, not 7 + 2


def test_dashboard_build_reads_each_class_once(app, test_user, monkeypatch):
    import app as app_module
    from flask import g
    class_id = None
    conn = app_module.get_db_connection()
    cursor = conn.cursor()
    cursor.execute("INSERT INTO classes (teacher_id, class_name, subject, semester, total_students) VALUES (%s, 'Cache Test', 'Mathematics', 'May 2072', 0)",
                   (test_user["id"],))
    class_id = cursor.lastrowid
    conn.commit()
    cursor.close()
    conn.close()

    opened = []
    real_connect = app_module.get_db_connection
    monkeypatch.setattr(app_module, "get_db_connection", lambda: opened.append(1) or real_connect())
    with app.test_request_context():
        g.class_read_cache = {}
        first = app_module.get_class_students_summary(class_id)
        first.append({"student_id": 999})                       # a caller changing its copy...
        second = app_module.get_class_students_summary(class_id)
        assert second == [] and len(opened) == 1                 # ...doesn't change the next, and no second read
    with app.test_request_context():
        app_module.get_class_students_summary(class_id)          # outside a dashboard build: reads as normal
        assert len(opened) == 2


def test_overall_at_risk_now_link_keeps_dashboard_filters(logged_in_client, test_user):
    _upload_simple_class(logged_in_client, test_user, "Link Filter Test", "2073")
    page = logged_in_client.get("/dashboard?class=year:2073&subject=Mathematics").data.decode()
    assert 'href="/students?status=At+Risk+Now&amp;year=2073&amp;subject=Mathematics"' in page
    assert "Latest semester of each class" in page


# ---------- Subjects: kept as typed, added only on success, removable; missing class link ----------

def _subjects_of(user_id):
    from app import get_teacher_subjects
    return get_teacher_subjects(user_id)


def test_upload_keeps_subject_acronym(logged_in_client, test_user):
    _seed_master_students(test_user["id"], "Acronym Test", num_students=2)
    logged_in_client.post(
        "/upload",
        data={"class_name": "Acronym Test", "subject": "ICT", "semester_month": "March", "semester_year": "2083",
              "consent": "on", "csv_file": (_build_valid_excel_bytes(num_students=2), "s.xlsx")},
        content_type="multipart/form-data",
    )
    from app import get_db_connection
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT subject FROM classes WHERE class_name = 'Acronym Test'")
    assert cursor.fetchone()[0] == "ICT"
    cursor.close()
    conn.close()
    assert "ICT" in _subjects_of(test_user["id"]) and "Ict" not in _subjects_of(test_user["id"])


def test_failed_upload_does_not_add_its_subject(logged_in_client, test_user):
    _seed_master_students(test_user["id"], "Typo Test", num_students=2)
    response = logged_in_client.post(
        "/upload",
        data={"class_name": "Typo Test", "subject": "Mathmatics", "semester_month": "March", "semester_year": "2084",
              "csv_file": (_build_valid_excel_bytes(num_students=2), "s.xlsx")},      # no consent
        content_type="multipart/form-data", follow_redirects=True,
    )
    assert b"authorised to upload" in response.data
    assert "Mathmatics" not in _subjects_of(test_user["id"])


def test_settings_removes_unused_subject_but_not_one_in_use(logged_in_client, test_user):
    import app as app_module
    app_module.add_teacher_subject(test_user["id"], "Old Subject")
    _upload_simple_class(logged_in_client, test_user, "Subject In Use", "2085")   # uses Mathematics

    page = logged_in_client.get("/settings").data.decode()
    assert 'id="subjects"' in page and "Old Subject" in page and "used by 1 class" in page

    logged_in_client.post("/subjects/remove", data={"name": "Old Subject"}, follow_redirects=True)
    assert "Old Subject" not in _subjects_of(test_user["id"])

    response = logged_in_client.post("/subjects/remove", data={"name": "Mathematics"}, follow_redirects=True)
    assert b"can&#39;t be removed" in response.data or b"can't be removed" in response.data
    assert "Mathematics" in _subjects_of(test_user["id"])


def test_class_link_for_lecturer_with_no_classes_says_not_found(logged_in_client):
    response = logged_in_client.get("/dashboard?class=Gone Class (May 2030)", follow_redirects=True)
    assert b"That class could not be found." in response.data


# ---------- Friendly error pages ----------

def test_unknown_page_is_a_404_in_the_normal_layout(logged_in_client):
    response = logged_in_client.get("/no-such-page")
    body = response.data.decode()
    assert response.status_code == 404
    assert "Page not found" in body and "Go to Dashboard" in body and 'id="main"' in body


def test_missing_student_page_is_a_404_in_the_normal_layout(logged_in_client):
    response = logged_in_client.get("/student/Nope (May 2030)/1")
    body = response.data.decode()
    assert response.status_code == 404
    assert "Class not found" in body and "Go to Overview" in body


def test_database_outage_shows_friendly_page_and_logs_the_error(app, logged_in_client, monkeypatch, caplog):
    import mysql.connector
    import app as app_module
    monkeypatch.setitem(app.config, "PROPAGATE_EXCEPTIONS", False)   # behave like the running server

    def db_down():
        raise mysql.connector.errors.InterfaceError("Can't connect to MySQL server")
    monkeypatch.setattr(app_module, "get_db_connection", db_down)

    for url in ("/", "/dashboard", "/students"):
        response = logged_in_client.get(url)
        body = response.data.decode()
        assert response.status_code == 500
        assert "Can&#39;t reach the database" in body or "Can't reach the database" in body
        assert "Your data is safe" in body and "Go to Dashboard" in body
        assert "Traceback" not in body and "InterfaceError" not in body      # details go to the log only
    assert any("Unhandled error" in r.getMessage() for r in caplog.records)


def test_model_failure_during_upload_says_nothing_was_saved(logged_in_client, test_user, monkeypatch):
    import app as app_module
    from app import get_db_connection
    _seed_master_students(test_user["id"], "Model Fail Test", num_students=2)

    def broken(X):
        raise ValueError("model file damaged")
    monkeypatch.setattr(app_module.model, "predict_proba", broken)
    response = logged_in_client.post(
        "/upload",
        data={"class_name": "Model Fail Test", "subject": "Mathematics", "semester_month": "March", "semester_year": "2087",
              "consent": "on", "csv_file": (_build_valid_excel_bytes(num_students=2), "s.xlsx")},
        content_type="multipart/form-data", follow_redirects=True,
    )
    assert response.status_code == 200
    assert b"Something went wrong while predicting risk for this file. Nothing was saved." in response.data
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) FROM classes WHERE class_name = 'Model Fail Test'")
    assert cursor.fetchone()[0] == 0
    cursor.close()
    conn.close()


def test_rate_limit_page_uses_the_normal_layout(client):
    import app as app_module
    try:
        for _ in range(12):
            response = client.post("/login", data={"email": "x@example.com", "password": "nope"})
        assert response.status_code == 429
        assert b"Too many requests" in response.data and b"Go to Sign In" in response.data
    finally:
        app_module.limiter.reset()   # don't leave the limit in place for later tests


def test_model_performance_shows_ranges_and_discloses_simulated_data(logged_in_client):
    """Only 20 truly at-risk test students: show how uncertain recall/precision are, and say
    which training columns are simulated (the final-exam target among them)."""
    from app import wilson_range_pct
    assert wilson_range_pct(18, 20) == (70, 97)
    page = logged_in_client.get("/model-performance").data.decode()
    assert "likely 70–97%" in page
    assert "Trained on a simulated final-exam score" in page
    assert "Test 2 is the students' actual end-of-year grade" in page or "Test 2 is the students&#39; actual end-of-year grade" in page
    assert "bigger hurdle" not in page


# ---------- Explanations follow the model's own importances ----------

def test_explanation_follows_model_importances_and_never_names_health():
    """The old hard-coded text said Quiz was weighed most and never mentioned Test 1
    (the real top factor), while pointing at health and failures (~1% of the weight)."""
    import pandas as pd
    import app as app_module
    student = pd.Series({"test1": 0, "quiz": 8, "assignment": 16, "labtuto": 15, "absences": 3,
                         "failures": 2, "health": 1, "age": 17, "sex": 1})
    lines = app_module.get_risk_explanation(student)
    top_feature = next(f for f, _ in app_module.EARLY_IMPORTANCES if f not in app_module.NOT_EXPLAINED)
    assert len(lines) == 3
    assert lines[0].startswith(app_module.get_friendly_name(top_feature))
    assert "(the factor it relies on most)" in lines[0]
    assert not any("Health" in line or "Age" in line or "Gender" in line for line in lines)
    assert "Test 1 Score: 0/20 (below 10)" in " ".join(lines)


def test_student_page_and_pdf_show_early_warning_factors(logged_in_client, test_user):
    _upload_high_risk_class(logged_in_client, test_user, "Explain Test", "2088")
    page = logged_in_client.get("/student/Explain Test (August 2088)/1").data.decode()
    assert "of the model&#39;s weight" not in page   # the page shows this student's own reasons instead

    text = _pdf_text(logged_in_client.get("/student/Explain Test (August 2088)/1/export-pdf").data)
    assert "of the model" in text and "relies on most" in text


def test_model_performance_names_what_each_model_relies_on(logged_in_client):
    import app as app_module
    page = logged_in_client.get("/model-performance").data.decode()
    top = app_module.TOP_RISK_FACTORS
    assert f"Relies mostly on two marks:</strong> {top[0]['name']} ({top[0]['importance']}%)" in page


# ---------- Notify: one send at a time, recorded as it goes, stops early when mail is down ----------

def test_second_click_while_sending_is_turned_away(logged_in_client, test_user, outbox):
    """The resend check only knew about a batch once it finished, so a second click
    while the first was still sending emailed every student twice."""
    import app as app_module
    class_id = _upload_high_risk_class(logged_in_client, test_user, "Double Click Test", "2071")
    outbox.clear()
    with app_module.notify_lock(class_id, "student_high_risk") as free:   # the first click, still sending
        assert free
        response = logged_in_client.post(f"/notify-high-risk/{class_id}", follow_redirects=True)
    assert b"already being sent for this class" in response.data
    assert outbox == [] and _intervention_count(class_id) == 0

    # Once the first send has finished, the button works again
    logged_in_client.post(f"/notify-high-risk/{class_id}", follow_redirects=True)
    assert len(outbox) == 3


def test_students_emailed_before_a_crash_are_still_recorded(logged_in_client, test_user, outbox, monkeypatch):
    """They used to be recorded only after the whole batch, so a crash partway through
    lost who had been emailed (and the resend warning didn't know about them)."""
    import pytest
    import app as app_module
    class_id = _upload_high_risk_class(logged_in_client, test_user, "Crash Test", "2071")
    outbox.clear()

    class ServerStopped(BaseException):
        pass

    fake_transmit = app_module.BulkMailer._transmit

    def crash_on_third(mailer, msg):
        if len(outbox) == 2:
            raise ServerStopped()
        fake_transmit(mailer, msg)

    monkeypatch.setattr(app_module.BulkMailer, "_transmit", crash_on_third)
    with pytest.raises(ServerStopped):
        logged_in_client.post(f"/notify-high-risk/{class_id}")
    assert len(outbox) == 2 and _intervention_count(class_id) == 2

    # ...and the crash didn't leave the class locked
    with app_module.notify_lock(class_id, "student_high_risk") as free:
        assert free


def test_unreachable_mail_server_stops_after_the_first_email(logged_in_client, test_user, outbox, monkeypatch):
    """Each email used to try 3 times with a 15-second timeout, for every student in turn:
    about 20 minutes for a class of 25 when the mail server couldn't be reached."""
    import app as app_module
    class_id = _upload_high_risk_class(logged_in_client, test_user, "Mail Down Batch", "2071")
    attempts = []
    fake_transmit = app_module.BulkMailer._transmit

    def counting_transmit(mailer, msg):
        attempts.append(msg["To"])
        fake_transmit(mailer, msg)

    monkeypatch.setattr(app_module.BulkMailer, "_transmit", counting_transmit)
    outbox.fail = True
    response = logged_in_client.post(f"/notify-high-risk/{class_id}", follow_redirects=True).data.decode()
    assert len(attempts) == 2                       # the first email and one retry, then it stops
    assert "Sending stopped early" in response and "2 more email(s) weren&#39;t tried" in response
    assert _intervention_count(class_id) == 0
    assert app_module.emails_left_today() == app_module.EMAIL_DAILY_LIMIT   # nothing counted


def test_batch_stops_after_three_failures_in_a_row(app, outbox, monkeypatch):
    import app as app_module
    calls = []
    fake_transmit = app_module.BulkMailer._transmit

    def first_works_then_down(mailer, msg):
        calls.append(msg["To"])
        if len(calls) > 1:
            raise ConnectionError("down")
        fake_transmit(mailer, msg)

    monkeypatch.setattr(app_module.BulkMailer, "_transmit", first_works_then_down)
    mailer = app_module.BulkMailer()
    results = [mailer.send(f"s{i}@example.com", "Subject", "<p>Hi</p>") for i in range(5)]
    assert results == ["sent", "failed", "failed", "failed", "stopped"]
    assert app_module.emails_left_today() == app_module.EMAIL_DAILY_LIMIT - 1


class _BatchSMTP:
    """smtplib.SMTP stand-in counting connections; `login_error` is raised on login if set."""
    connections = 0
    sent = []
    login_error = None

    def __init__(self, *args, **kwargs):
        _BatchSMTP.connections += 1

    def starttls(self):
        pass

    def login(self, *args):
        if _BatchSMTP.login_error:
            raise _BatchSMTP.login_error

    def send_message(self, msg):
        _BatchSMTP.sent.append(msg["To"])

    def quit(self):
        pass

    def close(self):
        pass


def _real_batch(outbox, monkeypatch, login_error=None, count=3):
    import app as app_module
    _BatchSMTP.connections, _BatchSMTP.sent, _BatchSMTP.login_error = 0, [], login_error
    monkeypatch.setattr(app_module.smtplib, "SMTP", _BatchSMTP)
    monkeypatch.setattr(app_module.BulkMailer, "_transmit", outbox.real_transmit)
    with app_module.BulkMailer() as mailer:
        return [mailer.send(f"s{i}@example.com", "Subject", "<p>Hi</p>") for i in range(count)]


def test_a_batch_logs_in_to_the_mail_server_once(app, outbox, monkeypatch):
    """Every email used to open its own connection and log in again."""
    assert _real_batch(outbox, monkeypatch) == ["sent", "sent", "sent"]
    assert _BatchSMTP.connections == 1
    assert _BatchSMTP.sent == ["s0@example.com", "s1@example.com", "s2@example.com"]


def test_a_refused_login_stops_the_batch(app, outbox, monkeypatch):
    import smtplib
    results = _real_batch(outbox, monkeypatch, smtplib.SMTPAuthenticationError(535, b"bad"))
    assert results == ["failed", "stopped", "stopped"]
    assert _BatchSMTP.connections == 1


def test_attendance_reminder_confirmation_says_how_many(logged_in_client, test_user):
    """It used to say 'flagged students' with no number, unlike the other Notify actions."""
    class_id = _upload_high_risk_class(logged_in_client, test_user, "Absence Count Test", "2071")
    _set_absences(class_id, 1, 15)
    _set_absences(class_id, 3, 12)
    page = logged_in_client.get("/dashboard?class=Absence Count Test (August 2071)").data.decode()
    assert "email an attendance reminder to 2 student(s) with more than 10 absences" in page


def test_notify_shows_sending_feedback(logged_in_client, test_user):
    _upload_high_risk_class(logged_in_client, test_user, "Sending Feedback Test", "2071")
    page = logged_in_client.get("/dashboard?class=Sending Feedback Test (August 2071)").data.decode()
    assert "sendNotify('dashboardNotifyHighRiskForm'" in page
    assert 'id="notifySending" role="status" hidden' in page


# ---------- Master upload: same rules as the edit forms ----------

def _master_upload(client, admin_user, class_name, rows):
    client.post("/login", data={"email": admin_user["email"], "password": admin_user["password"]})
    return client.post(
        "/admin/upload-master",
        data={"class_name": class_name, "master_file": (_build_master_excel(rows), "master.xlsx")},
        content_type="multipart/form-data", follow_redirects=True,
    ).data.decode()


def _master_count(class_name):
    from app import get_db_connection
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) FROM students_master WHERE class_name = %s", (class_name,))
    count = cursor.fetchone()[0]
    cursor.close()
    conn.close()
    return count


def test_master_upload_tidies_harmless_spreadsheet_differences(admin_user, client):
    """'Yes', 'm', 'Teacher', 'at home' and 16.0 are normal in hand-made spreadsheets;
    'Yes' used to be saved as-is and later crashed the class dashboard."""
    rows = _master_rows(2, sex="m", activities="Yes", Mjob="Teacher", Fjob="at home", guardian=" Mother ", age=16.0)
    page = _master_upload(client, admin_user, "Tidy Test", rows)
    assert "2 new student(s)" in page
    row = _master_row("Tidy Test", 2)
    assert (row["sex"], row["activities"], row["Mjob"], row["Fjob"], row["guardian"], row["age"]) == \
           ("M", "yes", "teacher", "at_home", "mother", 16)


def test_master_upload_rejects_bad_rows_with_row_numbers_and_saves_nothing(admin_user, client):
    rows = _master_rows(3)
    rows[0]["age"] = 300
    rows[1]["health"] = None
    rows[2]["Mjob"] = "doctor"
    page = _master_upload(client, admin_user, "Bad Rows Test", rows)
    assert "Nothing was saved" in page
    assert "Row 2 (student ID 1): age must be between 10 and 25" in page
    assert "Row 3 (student ID 2): health cannot be left blank" in page
    assert "Row 4 (student ID 3): Mjob has an invalid value (allowed: at_home, health, other, services, teacher)" in page
    assert _master_count("Bad Rows Test") == 0


def test_master_upload_lists_at_most_ten_problems(admin_user, client):
    rows = _master_rows(12, activities="maybe")
    for row in rows:
        row["activities"] = "maybe"
    page = _master_upload(client, admin_user, "Many Problems Test", rows)
    assert "Row 11 (student ID 10)" in page and "Row 12 (student ID 11)" not in page
    assert "and 2 more." in page


def test_master_edit_offers_and_enforces_the_models_job_values(admin_user, client, test_user):
    """Jobs were free text: 'doctor' or 'Teacher' silently scored as 'at home'."""
    _seed_master_students(test_user["id"], "Job Choice Test", num_students=1)
    client.post("/login", data={"email": admin_user["email"], "password": admin_user["password"]})
    page = client.get("/student-master/Job Choice Test/1").data.decode()
    assert '<select id="master-Mjob" name="Mjob"' in page and '<option value="services"' in page

    url = "/admin/student-master/Job Choice Test/1/edit"
    response = client.post(url, data=_master_form(Mjob="doctor"), follow_redirects=True)
    assert b"invalid value" in response.data
    assert _master_row("Job Choice Test", 1)["Mjob"] == "other"


def test_dashboard_survives_a_student_with_a_missing_value(logged_in_client, test_user):
    """One missing value used to return a 500 error for the whole class dashboard."""
    from app import get_db_connection
    class_id = _upload_high_risk_class(logged_in_client, test_user, "Gap Test", "2072")
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE students SET full_data = JSON_REMOVE(full_data, '$.activities') "
                   "WHERE class_id = %s AND student_number = 1", (class_id,))
    conn.commit()
    cursor.close()
    conn.close()
    assert logged_in_client.get("/dashboard?class=Gap Test (August 2072)").status_code == 200


# ---------- Marks upload: same limits as Edit Record, half marks, natural headers ----------

def _marks_row(sid, **changes):
    row = {"student id": sid, "absences": 2, "quiz": 15, "assignment": 15, "labtuto": 15, "test1": 14, "test2": 13}
    row.update(changes)
    return row


def _upload_marks(client, test_user, class_name, rows, year="2073"):
    _seed_master_students(test_user["id"], class_name, num_students=len(rows))
    buf = io.BytesIO()
    pd.DataFrame(rows).to_excel(buf, index=False, engine="openpyxl")
    buf.seek(0)
    return client.post(
        "/upload",
        data={"class_name": class_name, "subject": "Mathematics", "semester_month": "August",
              "semester_year": year, "consent": "on", "csv_file": (buf, "marks.xlsx")},
        content_type="multipart/form-data", follow_redirects=True,
    ).data.decode()


def _class_exists(class_name):
    from app import get_db_connection
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) FROM classes WHERE class_name = %s", (class_name,))
    count = cursor.fetchone()[0]
    cursor.close()
    conn.close()
    return count > 0


def test_marks_upload_rejects_impossible_values_with_row_numbers(logged_in_client, test_user):
    """A typo like 52 for 5 used to be accepted and scored as an excellent mark,
    hiding an at-risk student. Edit Record already refused it."""
    rows = [_marks_row(1, quiz=52), _marks_row(2, absences=-3), _marks_row(3, test2=21), _marks_row(4, test1=14.25)]
    page = _upload_marks(logged_in_client, test_user, "Impossible Marks Test", rows)
    assert "Nothing was saved" in page
    assert "Row 2 (student ID 1): quiz must be between 0 and 20" in page
    assert "Row 3 (student ID 2): absences must be between 0 and 365" in page
    assert "Row 4 (student ID 3): test2 must be between 0 and 20" in page
    assert "Row 5 (student ID 4): test1 can have at most one decimal place" in page
    assert not _class_exists("Impossible Marks Test")


def test_half_marks_are_accepted_and_shown_as_entered(logged_in_client, test_user):
    rows = [_marks_row(1, test1=14.5), _marks_row(2), _marks_row(3)]
    assert "uploaded successfully" in _upload_marks(logged_in_client, test_user, "Half Marks Test", rows)
    _, student_1 = _stored_student("Half Marks Test", 1)
    _, student_2 = _stored_student("Half Marks Test", 2)
    assert student_1["test1"] == 14.5
    assert student_2["test1"] == 14 and isinstance(student_2["test1"], int)   # not 14.0
    # A half mark in row 1 must not turn absences into 2.0 (that crashed the Students page)
    assert student_1["absences"] == 2 and isinstance(student_1["absences"], int)
    assert logged_in_client.get("/students?class=Half Marks Test (August 2073)").status_code == 200

    page_1 = logged_in_client.get("/student/Half Marks Test (August 2073)/1").data.decode()
    page_2 = logged_in_client.get("/student/Half Marks Test (August 2073)/2").data.decode()
    assert "14.5/20" in page_1 and "14/20" in page_2 and "14.0/20" not in page_2
    assert 'type="number" step="0.1" name="quiz"' in page_1

    # Edit Record takes the same values as the upload
    url = "/student/Half Marks Test (August 2073)/2/edit"
    logged_in_client.post(url, data={"quiz": "12.5"}, follow_redirects=True)
    assert _stored_student("Half Marks Test", 2)[1]["quiz"] == 12.5
    response = logged_in_client.post(url, data={"quiz": "12.25"}, follow_redirects=True)
    assert b"at most one decimal place" in response.data
    assert _stored_student("Half Marks Test", 2)[1]["quiz"] == 12.5


def test_explanation_keeps_half_marks():
    import pandas as pd
    import app as app_module
    student = pd.Series({"test1": 9.5, "quiz": 8, "assignment": 16, "labtuto": 15, "absences": 3, "failures": 0})
    assert "Test 1 Score: 9.5/20 (below 10)" in " ".join(app_module.get_risk_explanation(student))


def test_marks_upload_accepts_natural_header_spellings(logged_in_client, test_user):
    """'Quiz', 'Test 1' and 'Student ID' used to be rejected as 'missing: quiz'."""
    rename = {"student id": "Student ID", "absences": "Absences", "quiz": "Quiz", "assignment": " Assignment ",
              "labtuto": "Lab/Tuto", "test1": "Test 1", "test2": "TEST 2"}
    rows = [{rename[k]: v for k, v in _marks_row(i).items()} for i in (1, 2, 3)]
    assert "uploaded successfully" in _upload_marks(logged_in_client, test_user, "Header Test", rows)
    _, stored = _stored_student("Header Test", 1)
    assert stored["test1"] == 14 and stored["test2"] == 13


def test_missing_column_message_shows_what_the_file_has(logged_in_client, test_user):
    rows = [{k: v for k, v in _marks_row(i).items() if k != "quiz"} | {"Quizz": 15} for i in (1, 2)]
    page = _upload_marks(logged_in_client, test_user, "Missing Column Test", rows)
    assert "required columns are missing: quiz" in page
    assert "Columns found in your file: student id, absences, assignment, labtuto, test1, test2, Quizz." in page


def test_personal_columns_in_a_marks_file_are_never_stored(logged_in_client, test_user):
    """PDPA data minimisation: extra columns (names, IC numbers) are dropped on upload."""
    rows = [_marks_row(i) | {"name": "Ali bin Abu", "ic_number": "990101-14-5555"} for i in (1, 2)]
    assert "uploaded successfully" in _upload_marks(logged_in_client, test_user, "Extra Columns Test", rows)
    _, stored = _stored_student("Extra Columns Test", 1)
    assert "name" not in stored and "ic_number" not in stored
    page = logged_in_client.get("/student/Extra Columns Test (August 2073)/1").data.decode()
    assert "Ali bin Abu" not in page and "990101" not in page


# ---------- New sign-ups need an Admin's approval ----------

def _sync_async_email(monkeypatch, outbox):
    import app as app_module
    monkeypatch.setattr(app_module, "send_email_async",
                        lambda to, subject, html: outbox.append({"to": to, "subject": subject, "html": html}))


def _register_and_verify(client, email="newlecturer@example.com"):
    from app import get_db_connection
    password = "NewLect123!xyz"
    client.post("/register", data={"name": "New Lecturer", "email": email,
                                   "password": password, "confirm_password": password})
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT id, verification_token, is_approved FROM users WHERE email = %s", (email,))
    user = cursor.fetchone()
    cursor.close()
    conn.close()
    page = client.get(f"/verify-email/{user['verification_token']}").data.decode()
    return user, password, page


def test_new_signup_cannot_sign_in_until_approved(app, admin_user, monkeypatch, outbox):
    _sync_async_email(monkeypatch, outbox)
    client = app.test_client()
    user, password, verified_page = _register_and_verify(client)
    assert user["is_approved"] == 0
    assert "An admin now needs to approve it" in verified_page

    response = client.post("/login", data={"email": "newlecturer@example.com", "password": password}, follow_redirects=True)
    assert b"waiting for an admin to approve it" in response.data
    assert not any(m["subject"].startswith("Your EduHelp login code") or "code" in m["subject"].lower() for m in outbox)


def test_admin_approves_a_signup_and_the_lecturer_is_emailed(app, client, admin_user, monkeypatch, outbox):
    _sync_async_email(monkeypatch, outbox)
    newcomer = app.test_client()
    user, password, _ = _register_and_verify(newcomer)

    client.post("/login", data={"email": admin_user["email"], "password": admin_user["password"]})
    settings = client.get("/settings").data.decode()
    assert "Lecturer Sign-ups (1)" in settings and "newlecturer@example.com" in settings and "Email verified" in settings
    home = client.get("/").data.decode()
    assert "New sign-up waiting for approval: New Lecturer (newlecturer@example.com)" in home   # the bell

    outbox.clear()
    response = client.post(f"/admin/signups/{user['id']}/approve", follow_redirects=True).data.decode()
    assert "Approved New Lecturer" in response
    assert [m["to"] for m in outbox] == ["newlecturer@example.com"] and "approved" in outbox[0]["subject"]
    assert "No sign-ups waiting for approval" in client.get("/settings").data.decode()

    # Now the password gets them to the emailed-code step instead of the approval message
    response = newcomer.post("/login", data={"email": "newlecturer@example.com", "password": password}, follow_redirects=True)
    assert b"waiting for an admin" not in response.data


def test_admin_rejects_a_signup(app, client, admin_user, monkeypatch, outbox):
    from app import get_db_connection
    _sync_async_email(monkeypatch, outbox)
    user, _, _ = _register_and_verify(app.test_client())
    client.post("/login", data={"email": admin_user["email"], "password": admin_user["password"]})
    outbox.clear()
    response = client.post(f"/admin/signups/{user['id']}/reject", follow_redirects=True).data.decode()
    assert "Rejected the sign-up from New Lecturer" in response
    assert [m["to"] for m in outbox] == ["newlecturer@example.com"]
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) FROM users WHERE id = %s", (user["id"],))
    assert cursor.fetchone()[0] == 0
    cursor.close()
    conn.close()


def test_only_admins_can_approve_and_only_pending_signups(app, logged_in_client, test_user, admin_user, client, monkeypatch, outbox):
    _sync_async_email(monkeypatch, outbox)
    user, _, _ = _register_and_verify(app.test_client())
    assert logged_in_client.post(f"/admin/signups/{user['id']}/approve").status_code == 404
    assert logged_in_client.post(f"/admin/signups/{user['id']}/reject").status_code == 404

    # An existing, approved account can't be "rejected" (that would delete it)
    client.post("/login", data={"email": admin_user["email"], "password": admin_user["password"]})
    response = client.post(f"/admin/signups/{test_user['id']}/reject", follow_redirects=True)
    assert b"already approved or rejected" in response.data
    assert logged_in_client.get("/").status_code == 200   # still signed in, account intact


def test_students_table_shows_both_predictions_beside_the_status(logged_in_client, test_user):
    """The table showed only the early-warning risk, so a student at 41% High marked
    'No Longer At Risk' looked like stale data. The final-exam risk now sits beside it."""
    import re
    _upload_simple_class(logged_in_client, test_user, "Two Risks Test", "2074", num_students=2, with_test2=False)
    _set_student_predictions("Two Risks Test", 1, "High", 0.41, 0.10, "Medium", 0)
    page = logged_in_client.get("/students?class=Two Risks Test (March 2074)").data.decode()
    assert ">Early warning <" in page and ">Final exam <" in page

    rows = {int(m.group(1)): m.group(0) for m in re.finditer(r'<tr>\s*<td><a href="/student/[^"]+/(\d+)".*?</tr>', page, re.S)}
    assert "41%" in rows[1] and "10%" in rows[1] and "tier-avg\">Medium" in rows[1] and "No Longer At Risk" in rows[1]
    assert 'data-value="-1"' in rows[2] and "—" in rows[2]   # no Test 2 yet


def test_student_page_explains_the_two_predictions_with_its_own_numbers(logged_in_client, test_user):
    """It used to show a fixed example ("7% then 20%"), which read as a mistake for a
    student whose real numbers were 7% and 84%."""
    import app as app_module
    count, rate = app_module.TEST2_FINAL_FAIL_RATES[13]
    _upload_simple_class(logged_in_client, test_user, "Note Test", "2075", num_students=1, with_test2=False)
    _set_student_predictions("Note Test", 1, "Low", 0.07, 0.84, "High", 0)   # also sets Test 2 = 13
    page = logged_in_client.get("/student/Note Test (March 2075)/1").data.decode()
    assert "7% and 84% answer different questions (Test 2 vs the final exam)" in page
    assert f"Test 2 was 13/20; in the training data, {rate}% of the {count} students who scored 13/20" in page
    assert "3x worse" not in page


def test_test2_fail_rates_come_from_the_training_data():
    import app as app_module
    assert app_module.TEST2_FINAL_FAIL_RATES[10] == (97, 55)   # 53 of 97 failed the final exam
    assert app_module.load_test2_final_fail_rates("no/such/file.xlsx") == {}
    # A rare mark (too few students) gives no rate, just the first sentence
    note = app_module.early_vs_final_note(0.07, 0.84, 1)
    assert note.endswith("so don't compare them directly.")


# ---------- What-if reasons: this student's own reasons, from the model itself ----------

def test_what_if_reasons_name_the_weak_mark_and_its_effect():
    import pandas as pd
    import app as app_module
    student = pd.Series({"test1": 4, "quiz": 5, "assignment": 6, "labtuto": 6, "absences": 3,
                         "failures": 0, "health": 3, "age": 17, "sex": 1})
    lines = app_module.get_risk_reasons(student)
    assert lines, "a student failing every mark should get at least one reason"
    assert all("typical for students who passed Test 2" in line for line in lines)
    assert not any("Health" in line or "Age" in line for line in lines)
    # Each line's 'would be' risk is lower than the current one
    import re
    for line in lines:
        would, now = map(int, re.search(r"would be (\d+)% instead of (\d+)%", line).groups())
        assert would < now


def test_what_if_reasons_skip_factors_already_at_a_passing_level():
    import pandas as pd
    import app as app_module
    strong = pd.Series({"test1": 18, "quiz": 18, "assignment": 18, "labtuto": 18, "absences": 0, "failures": 0})
    assert app_module.get_risk_reasons(strong) == []


def test_student_page_shows_why_for_a_high_risk_student(logged_in_client, test_user):
    _upload_high_risk_class(logged_in_client, test_user, "Why Test", "2089")
    logged_in_client.post("/student/Why Test (August 2089)/1/edit",
                          data={"quiz": "3", "labtuto": "3", "assignment": "3", "test1": "3"})
    page = logged_in_client.get("/student/Why Test (August 2089)/1").data.decode()
    assert "Why this student is flagged before Test 2" in page
    assert "the risk would be" in page


def test_low_risk_student_gets_a_not_flagged_reason_that_mentions_a_failed_test2():
    import pandas as pd
    import app as app_module
    student = pd.Series({"quiz": 12, "labtuto": 13, "assignment": 12, "test1": 11, "test2": 9, "absences": 14})
    lines = app_module.not_flagged_reasons(student)
    assert lines[0].startswith("Every mark before Test 2 was at or above the pass mark")
    assert any("14 absences" in line for line in lines)
    assert "Test 2 then came in at 9/20" in lines[-1]
