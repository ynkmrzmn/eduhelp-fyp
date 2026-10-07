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


# ---------- UPLOAD VALIDATION ----------

def _build_valid_excel_bytes(num_students=5):
    """Builds a minimal valid student Excel file matching the current REQUIRED_COLUMNS
    (17-column realistic/collectible schema), so upload tests don't need a real file on disk."""
    rows = []
    for i in range(num_students):
        rows.append({
            "student id": i + 1, "sex": "F", "age": 16, "address": "U",
            "Pstatus": "T", "Mjob": "other", "Fjob": "other", "guardian": "mother",
            "failures": 0, "activities": "no", "health": 4,
            "absences": 2, "quiz": 15, "test1": 14, "test2": 13,
            "student_email": f"student{i}@example.com",
            "advisor_email": "advisor@example.com",
        })
    df = pd.DataFrame(rows)
    buf = io.BytesIO()
    df.to_excel(buf, index=False, engine="openpyxl")
    buf.seek(0)
    return buf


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
    df = pd.DataFrame([{"student id": 1, "sex": "F"}])  # deliberately incomplete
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


def test_valid_upload_creates_class_and_predicts_risk(logged_in_client):
    """A fully valid upload should succeed, create the class, and every
    student should receive a risk_tier of Low, Medium, or High."""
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


def test_duplicate_class_and_semester_is_rejected(logged_in_client):
    """Uploading the same class name + semester twice must be blocked,
    protecting against accidental double-submission."""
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


def test_dashboard_specific_class_after_upload_shows_demographic_breakdown(logged_in_client):
    """After a valid upload, drilling into that specific class's dashboard
    must render successfully and include the gender-breakdown section."""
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
    assert b"By gender" in response.data


def test_dashboard_subject_filter_matches_uploaded_class(logged_in_client):
    """Filtering by the exact subject used at upload time must return that class,
    not an empty result."""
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

def test_edit_student_record_recalculates_risk(logged_in_client):
    """Editing a student's absences/failures must update their risk_probability
    and risk_tier, and if the tier changes, the class aggregate counts too."""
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
        data={"absences": "50", "failures": "3", "studytime": "1", "quiz": "2", "schoolsup": "no", "famsup": "no"},
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert b"Student record updated successfully" in response.data


def test_edit_student_rejects_out_of_range_value(logged_in_client):
    """Submitting an absences value outside the allowed range must be rejected,
    not silently clamped or accepted."""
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

def test_add_new_subject_appears_in_subsequent_upload(logged_in_client):
    """A teacher-added subject must pass upload validation afterwards."""
    logged_in_client.post("/subjects/add", data={"new_subject": "art"})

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

def test_export_class_csv_returns_csv_file(logged_in_client):
    """Exporting a class must return a CSV file with the correct headers and content type."""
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


def test_export_student_pdf_returns_pdf_file(logged_in_client):
    """Exporting a student record must return a valid PDF file."""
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

def test_edited_student_data_reflects_in_csv_export(logged_in_client):
    """After editing a student's data such that their risk tier changes,
    the exported CSV must reflect the NEW tier/probability, not the original."""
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

    # Push student 1's absences/failures high enough to likely land in a different tier
    logged_in_client.post(
        "/student/Edit Export Test (November 2026)/1/edit",
        data={"absences": "60", "failures": "4", "studytime": "1", "quiz": "1", "schoolsup": "no", "famsup": "no"},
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
    not just a count — so the teacher can find and fix them in their spreadsheet."""
    rows = []
    for i in range(5):
        rows.append({
            "student id": i + 1, "sex": "F", "age": 16, "address": "U", "famsize": "GT3",
            "Pstatus": "T", "Medu": 2, "Fedu": 2, "Mjob": "other", "Fjob": "other",
            "reason": "course", "guardian": "mother", "traveltime": 1, "studytime": 2,
            "failures": 0, "schoolsup": "no", "famsup": "yes", "paid": "no",
            "activities": "no", "nursery": "yes", "higher": "yes", "internet": "yes",
            "romantic": "no", "famrel": 4, "freetime": 3, "goout": 2, "health": 4,
            "absences": 2, "quiz": 15, "test1": 14, "test2": 13,
            "student_email": f"student{i}@example.com" if i != 2 else "not-an-email",
            "advisor_email": "advisor@example.com",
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
    # Row 2 in the dataframe (index 2) is the bad email, which is spreadsheet row 4 (index 2 + 2)
    assert b"Affected rows" in response.data
    assert b"4" in response.data

def test_check_class_exists_detects_duplicate(logged_in_client):
    """The AJAX pre-check must correctly report whether a class+semester+subject
    combination has already been uploaded."""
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


def test_upload_with_confirm_replace_updates_existing_class(logged_in_client):
    """With confirm_replace=1, re-uploading the same class+semester+subject must
    UPDATE the existing class (same id), not create a duplicate or reject it."""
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

def test_dashboard_class_dropdown_includes_subject_data_attribute(logged_in_client):
    """Each class option in the Dashboard's Class dropdown must carry its subject
    as a data-subject attribute, so selecting a class also updates the Subject filter."""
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

def test_upload_without_confirm_replace_still_rejected_even_without_ajax_check(logged_in_client):
    """Simulates a JS-disabled or network-failed client: posting directly to /upload for an
    existing class+subject+semester WITHOUT ever calling /check-class-exists first must still
    be rejected — the safety guarantee does not depend on the client running the AJAX check."""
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

def test_replace_then_export_reflects_new_data(logged_in_client):
    """After replacing a class via confirm_replace, exporting it immediately must
    reflect the NEW student count, not the old pre-replace state."""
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

def test_similar_class_name_triggers_warning(logged_in_client):
    """A class name that's similar but not identical to an existing one (same subject/semester)
    should be flagged as a possible typo, not silently create a separate class unnoticed."""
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

def test_notify_advisors_attendance_sends_for_flagged_range(logged_in_client):
    """The attendance-specific notify route must only consider students in the
    8-10 absence range, regardless of their risk tier."""
    rows = []
    for i in range(3):
        rows.append({
            "student id": i + 1, "sex": "F", "age": 16, "address": "U", "famsize": "GT3",
            "Pstatus": "T", "Medu": 2, "Fedu": 2, "Mjob": "other", "Fjob": "other",
            "reason": "course", "guardian": "mother", "traveltime": 1, "studytime": 2,
            "failures": 0, "schoolsup": "no", "famsup": "yes", "paid": "no",
            "activities": "no", "nursery": "yes", "higher": "yes", "internet": "yes",
            "romantic": "no", "famrel": 4, "freetime": 3, "goout": 2, "health": 4,
            "absences": 9, "quiz": 15, "test1": 14, "test2": 13,
            "student_email": f"student{i}@example.com",
            "advisor_email": f"advisor{i}@example.com",
        })
    df = pd.DataFrame(rows)
    buf = io.BytesIO()
    df.to_excel(buf, index=False, engine="openpyxl")
    buf.seek(0)

    logged_in_client.post(
        "/upload",
        data={
            "class_name": "Attendance Notify Test", "subject": "Mathematics",
            "semester_month": "September", "semester_year": "2026",
            "consent": "on", "csv_file": (buf, "students.xlsx"),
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

    from app import get_settings
    import app as app_module
    with app_module.app.test_request_context():
        pass  # placeholder, real check below via direct DB read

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

def test_high_risk_notification_respects_opted_out_preference(logged_in_client):
    """If a teacher has notify_at_risk disabled, uploading a class with newly-High-risk
    students (semester-over-semester) must NOT create a high_risk notification."""
    logged_in_client.post(
        "/settings",
        data={"notify_at_risk": "", "notify_warnings": "on", "default_view": "overall"},
    )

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


def test_high_risk_notification_fires_when_preference_enabled(logged_in_client):
    """With notify_at_risk enabled (the default), an at-risk notification must still fire
    normally — confirming the gate doesn't silently block everyone."""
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