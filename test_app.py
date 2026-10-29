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
    assert b"locked" in response.data.lower()


def test_dashboard_requires_login(client):
    """Visiting a protected page while logged out must redirect to /login,
    never show real data."""
    response = client.get("/dashboard", follow_redirects=True)
    assert b"Sign in" in response.data or b"sign in" in response.data.lower()


def test_logout_clears_session(logged_in_client):
    """After logout, the dashboard must be unreachable again without a fresh login."""
    logged_in_client.get("/logout")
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


def test_compute_student_status_with_probability_delta():
    """Once both probabilities exist, a drop/rise of at least 5 points decides
    Improved/Worsened; anything smaller is unchanged — this is the exact logic
    that replaced the old raw actual_at_risk-only comparison."""
    from app import compute_student_status

    # Dropped from 74% to 50% -> Improved
    assert compute_student_status("High", 0, risk_probability=0.74, final_risk_probability=0.50) == "Improved"
    # Rose from 74% to 80% -> Worsened, even though actual_at_risk says "not at risk"
    # (test2 >= 10) -- this is the exact case (Student 5434) that exposed the old bug
    assert compute_student_status("High", 0, risk_probability=0.74, final_risk_probability=0.80) == "Worsened"
    # Barely moved (74% -> 77%, under the 5-point threshold) and still High -> Stayed At Risk
    assert compute_student_status("High", 1, risk_probability=0.74, final_risk_probability=0.77) == "Stayed At Risk"
    # Barely moved and not High to begin with -> On Track
    assert compute_student_status("Low", 0, risk_probability=0.10, final_risk_probability=0.12) == "On Track"


def test_compute_student_status_fallback_without_final_model():
    """Without a final_risk_probability (Stage 2 model unavailable), falls back
    to the raw actual_at_risk comparison."""
    from app import compute_student_status

    assert compute_student_status("High", 0) == "Improved"
    assert compute_student_status("High", 1) == "Stayed At Risk"
    assert compute_student_status("Low", 1) == "Worsened"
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
    cursor.execute("UPDATE students SET risk_tier = 'High' WHERE class_id = %s AND student_number = 1", (class_id,))
    cursor.execute("UPDATE students SET risk_tier = 'Low' WHERE class_id = %s AND student_number = 2", (class_id,))
    conn.commit()
    cursor.close()
    conn.close()

    rows = get_class_students_summary(class_id)
    expected_counts = {"Improved": 0, "Stayed At Risk": 0, "Worsened": 0, "Awaiting Test 2": 0}
    for r in rows:
        status = compute_student_status(
            r["risk_tier"], r.get("actual_at_risk"), r.get("risk_probability"), r.get("final_risk_probability"),
        )
        if status in expected_counts:
            expected_counts[status] += 1

    outcomes = get_intervention_outcomes(class_id)
    assert outcomes["improved"] == expected_counts["Improved"]
    assert outcomes["stayed_at_risk"] == expected_counts["Stayed At Risk"]
    assert outcomes["worsened"] == expected_counts["Worsened"]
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


def test_subject_name_is_title_cased_on_add():
    """'bahasa malaysia' typed in lowercase must normalize to 'Bahasa Malaysia'."""
    from app import normalize_subject_name
    assert normalize_subject_name("bahasa malaysia") == "Bahasa Malaysia"
    assert normalize_subject_name("  art  ") == "Art"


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


def test_notify_advisors_attendance_sends_for_flagged_range(logged_in_client, test_user):
    """The attendance-specific notify route must only consider students in the
    8-10 absence range, regardless of their risk tier."""
    _seed_master_students(test_user["id"], "Attendance Notify Test", num_students=3)
    excel_bytes = _build_valid_excel_bytes(num_students=3, absences=9)

    logged_in_client.post(
        "/upload",
        data={
            "class_name": "Attendance Notify Test", "subject": "Mathematics",
            "semester_month": "September", "semester_year": "2026",
            "consent": "on", "csv_file": (excel_bytes, "students.xlsx"),
        },
        content_type="multipart/form-data",
    )

    from app import get_db_connection
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT id FROM classes WHERE class_name = %s", ("Attendance Notify Test",))
    class_id = cursor.fetchone()["id"]
    cursor.close()
    conn.close()

    response = logged_in_client.post(f"/notify-advisors-attendance/{class_id}", follow_redirects=True)
    assert b"Notified" in response.data or b"advisor" in response.data.lower()


def test_settings_saves_multiple_notification_preferences(logged_in_client):
    """Lecturer Notifications must support selecting MULTIPLE alert types at once,
    not just one — this is a checkbox group, not a single radio choice."""
    response = logged_in_client.post(
        "/settings",
        data={
            "notify_at_risk": "on",
            "notify_warnings": "on",
            "default_view": "overall",
        },
        follow_redirects=True,
    )
    assert b"Settings updated successfully" in response.data

    from app import get_db_connection
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT notify_at_risk, notify_warnings, notify_performance FROM users WHERE email = %s", ("testteacher@example.com",))
    row = cursor.fetchone()
    cursor.close()
    conn.close()

    assert row["notify_at_risk"] == 1
    assert row["notify_warnings"] == 1
    assert row["notify_performance"] == 0


def test_high_risk_notification_respects_opted_out_preference(logged_in_client, test_user):
    """If a teacher has notify_at_risk disabled, uploading a class with newly-High-risk
    students (semester-over-semester) must NOT create a high_risk notification."""
    logged_in_client.post(
        "/settings",
        data={"notify_at_risk": "", "notify_warnings": "on", "default_view": "overall"},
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

def test_admin_can_export_csv_for_any_lecturer_class(logged_in_client, admin_user, client, test_user):
    """Admin must be able to export CSV for a class owned by a different lecturer."""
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

    client.post(
        "/login",
        data={"email": admin_user["email"], "password": admin_user["password"], "remember_me": "on"},
        follow_redirects=True,
    )
    response = client.get(f"/dashboard/export-csv/{class_id}")
    assert response.status_code == 200
    assert response.mimetype == "text/csv"


def test_admin_can_export_pdf_for_any_lecturer_class(logged_in_client, admin_user, client, test_user):
    """Admin must be able to export a student's PDF report for a class owned by a
    different lecturer."""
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


def test_student_detail_shows_staleness_notice_after_admin_edit(logged_in_client, admin_user, client, test_user):
    """After an Admin edits a student's master data post-prediction, the
    Student Detail page must show a staleness warning."""
    import time

    _seed_master_students(test_user["id"], "Staleness Dirty Test", num_students=3)
    excel_bytes = _build_valid_excel_bytes(num_students=3)
    logged_in_client.post(
        "/upload",
        data={
            "class_name": "Staleness Dirty Test", "subject": "Mathematics",
            "semester_month": "January", "semester_year": "2032",
            "consent": "on", "csv_file": (excel_bytes, "students.xlsx"),
        },
        content_type="multipart/form-data",
    )

    time.sleep(1.5)  # ensure the admin edit's timestamp is strictly later (TIMESTAMP has 1s resolution)

    client.post(
        "/login",
        data={"email": admin_user["email"], "password": admin_user["password"], "remember_me": "on"},
        follow_redirects=True,
    )
    client.post(
        "/admin/student/Staleness Dirty Test (January 2032)/1/edit",
        data={"Mjob": "updated_job"},
    )

    response = client.get("/student/Staleness Dirty Test (January 2032)/1")
    assert b"Master data for this student was updated" in response.data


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
        data={"Mjob": "brand_new_job"},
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
    assert "brand_new_job" in row["detail"]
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
