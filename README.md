# EduHelp

Flask web app that flags students at academic risk early in the semester and tracks
whether they improve once Test 2 is in.

- **Admin** registers students and their background data (the "master database").
- **Lecturer** uploads marks per class and semester (absences, quiz, lab/tuto, assignment,
  Test 1, and optionally Test 2). EduHelp merges them with the master data and predicts risk.

## The two models

| Model | Predicts | Inputs | Files |
|---|---|---|---|
| Early-warning | Chance of scoring **below 10/20 on Test 2** | Background data, absences, quiz, lab/tuto, assignment, Test 1 | `models/best_model.joblib`, `feature_cols.joblib`, `threshold.json` |
| Final-exam | Chance of scoring **below 10/20 on the final exam** | Same, plus Test 2 | `models/final_risk_model.joblib`, `final_feature_cols.joblib`, `final_threshold.json` |

**Status** says where a student stands for the final exam once Test 2 is in, with the
early warning as context:

| Early warning | Final-exam model | Status |
|---|---|---|
| High | High | Still At Risk |
| not High | High | Newly At Risk |
| High | not High | No Longer At Risk |
| not High | not High | On Track |
| High, no Test 2 yet | – | Awaiting Test 2 |

It deliberately doesn't say "Improved" or "Worsened". The two models predict different
events: in their test sets 15% of students failed Test 2 but 30% failed the (simulated) final exam, so
the final-exam model puts far more students in High (314 of 649 in the sample data, against
123 for the early warning). Earlier versions compared the two (first the raw probabilities,
then the tiers) and labelled 92%, then 45%, of students "Worsened", which measured the
difference between the models rather than any change in the students.

**At risk now** = Awaiting Test 2 + Still At Risk + Newly At Risk: flagged High with no
Test 2 yet, or High for the final exam once Test 2 is in. It's the one rule behind every
action: both "at-risk" Notify emails and the "At Risk Now" export. It's also the number on
the homepage headline, the bell notification after an upload, and the "At risk now" cards
(class and Overall dashboards, Students page). Each class stores it as `at_risk_now_count`,
refreshed on upload, Edit Record, admin recalculation and restore; classes uploaded before
the column existed are filled in at startup. The "High risk (early warning)" cards and the
Risk tier column still show the early warning, so lecturers can see who was flagged before
Test 2.

The final-exam model is optional. Without it, "at risk" after Test 2 means Test 2 itself is
below 10/20, and the dashboard shows a notice saying so.

## Setup

1. Create a virtual environment and install dependencies:
   ```
   python -m venv venv
   venv\Scripts\pip install flask flask-wtf flask-limiter mysql-connector-python pandas openpyxl joblib scikit-learn reportlab python-dotenv pytest
   ```
2. Create a MySQL database (`eduhelp_db`, plus `eduhelp_test_db` for tests).
3. Create a `.env` file (never commit it) with:
   ```
   SECRET_KEY=...
   DB_HOST=... DB_PORT=... DB_USER=... DB_PASSWORD=... DB_NAME=eduhelp_db
   EMAIL_ADDRESS=...        EMAIL_APP_PASSWORD=...     STUDENT_ALERT_EMAIL=...
   # optional, defaults shown:
   SMTP_HOST=smtp.gmail.com SMTP_PORT=587              EMAIL_DAILY_LIMIT=500
   BASE_URL=http://localhost:5000
   HTTPS_ENABLED=0
   MODEL_SHA256=...         FEATURES_SHA256=...
   FINAL_MODEL_SHA256=...   FINAL_FEATURES_SHA256=...
   ```
4. Run: `venv\Scripts\python.exe app.py`

## Training data

`data/train/student-por-train.xlsx` is built from the UCI Student Performance dataset
(Portuguese course, `data/train/student-por.csv`, 649 students). Comparing the two row by row:

| Column in the training file | Source |
|---|---|
| `quiz`, `test1`, `test2` | UCI `G1`, `G2`, `G3`, unchanged (identical in every row) |
| `sex`, `age`, `address`, `Pstatus`, `Mjob`, `Fjob`, `guardian`, `activities` (the other background inputs the models use) | UCI, unchanged |
| `labtuto`, `assignment`, `finalexam` | **Simulated**: UCI has only three grades |
| `absences` | **Adjusted**: differs from UCI in 92% of rows (mean 3.7 → 6.0) |
| `health` | **Adjusted**: differs from UCI in 79% of rows |
| `failures` | **Adjusted**: differs from UCI in 23% of rows (152 students) |
| `studytime`, `schoolsup`, `famsup`, `higher`, `famrel`, `freetime`, `goout` | Adjusted, but **not used by either model** (dropped as not collectible by a school) |

What this means for the models:

- **Early-warning model:** its target (`test2 < 10`) is UCI's real end-of-year grade, so it
  learns from a real outcome. Its inputs include the simulated `labtuto` and `assignment`
  and the adjusted `absences`, `health` and `failures`.
- **What the early-warning model learned:** Test 1 (41%) and Quiz (37%) carry 78% of its
  weight; Assignment, Lab/Tuto, absences and background factors add little. That's why
  lecturers should upload only after Quiz and Test 1 are marked. The student page and PDF
  show each student's values for the model's top three factors, taken from the model's own
  importances (so they stay right after a retrain); health and demographic factors are never
  singled out.
- **Final-exam model:** its target (`finalexam < 10`) is simulated. Its figures show how well
  it learned that simulation, not real final exams. 195 students score below 10 on
  `finalexam`, against 100 on `test2`, which is why it flags more students High.
- In the adjusted data, absences and failures are strongly linked (correlation 0.73, against
  0.12 in UCI), so what the models learn about attendance partly reflects the adjustment.

**How the simulated and adjusted columns were made:** _to be documented by the author:
the method (formula, script or spreadsheet steps) and why absences and failures were
adjusted (`absences`, `health`, `failures` and the unused survey columns)._

## Retraining the models

The app checks the SHA-256 hash of every model file at startup and **refuses to start** if a
file doesn't match `.env`. This stops a tampered or accidentally swapped model from silently
serving wrong predictions. So after any retrain:

1. Run `venv\Scripts\python.exe src\data_prep.py` (early-warning) and/or
   `venv\Scripts\python.exe src\data_prep_final.py` (final-exam).
2. Each script prints its hash lines at the end. Copy them into `.env`, replacing the old values.
3. Restart the app.

## Model comparison (final-exam model)

We checked whether a different method would predict final-exam failure better than the
Random Forest in use. Reproduce with `venv\Scripts\python.exe src\compare_final_models.py`
(read-only: it doesn't change the saved model).

**How we measured.** The 130-student test set shown on Model Performance is too small to
compare models: only 39 of those students fail, so a single miss moves recall by about 3
points. Instead, every model was trained and tested on the same 50 splits of all 649
students (5-fold cross-validation, repeated 10 times with different shuffles), and compared
split by split. We report four measures:

- **ROC-AUC**: how well the model ranks failing students above passing ones.
- **PR-AUC**: the same, but focused on the at-risk group. It's more informative than
  accuracy when only 30% fail.
- **Brier score**: whether the percentages are honest (when the model says 80%, do about
  80% fail?). Lower is better.
- **False alarms at 90% recall**: with the cut-off set to catch 90% of failing students,
  how many passing students are also flagged, per 130 students. This is the practical cost
  to a lecturer.

| Model | ROC-AUC | PR-AUC | Brier | False alarms /130 | AUC beats saved model |
|---|---|---|---|---|---|
| **Random Forest, 22 inputs (in use)** | 0.867 | 0.771 | 0.145 | 33.4 | — |
| Random Forest, marks only | 0.874 | 0.773 | 0.140 | 33.5 | 40 of 50 |
| Logistic regression, 22 inputs | 0.877 | 0.801 | 0.140 | 35.7 | 36 of 50 |
| Logistic regression, marks only | 0.887 | 0.810 | 0.136 | 31.7 | 45 of 50 |
| Score regression, marks only | 0.889 | 0.813 | 0.116 | 30.3 | 45 of 50 |
| Test 2 alone (baseline) | 0.863 | 0.724 | 0.131 | 44.0 | 22 of 50 |

"Marks only" means Test 2, Test 1, Quiz, Assignment, Lab/Tuto, absences and failures.
"Score regression" predicts the final-exam mark with linear regression, then the chance it
falls below 10 from the spread of its past errors.

**Why the differences are small.** In the training data the final-exam mark is closely tied
to Test 2 (correlation 0.81): on average it's half a mark lower, give or take about 2.3
marks. Nothing in the inputs explains that ±2-mark spread, so it limits every model. For
example, a student with exactly 10/20 on Test 2 is close to a coin flip (52% of such
students failed the final exam).

**Decision: keep the Random Forest.** Score regression was best on every measure and beat
the Random Forest's ranking in 45 of 50 splits, with percentages about 20% better calibrated
and about 3 fewer false alarms per 130 students. But the gain is small, and it was measured
on a **simulated** final-exam score, so it shows which model copies the simulation best,
not which predicts real exams best. Switching would also change the method, the student
explanations and every stored prediction. We kept the Random Forest, so both models use the
same method, and recommend re-running this comparison once real final-exam results from
local students are available (see "Validating the model on local students") before deciding
whether to switch.

## Running the tests

```
venv\Scripts\python.exe -m pytest test_app.py -q
```

Tests use `eduhelp_test_db` and never send real email (`conftest.py` captures all outgoing mail).
Use the `venv` interpreter; the system Python and `.venv` are missing `flask_wtf`.

## Security notes

- **2FA:** a 6-digit code is emailed at login. "Remember this device" only skips the code on a
  browser that has already passed 2FA (signed cookie, 30 days). The cookie is tied to the
  password, so changing or resetting the password revokes every trusted device.
- Remembered sessions last 7 days. Changing or resetting the password signs out every other
  signed-in browser on its next request (the browser that changed it stays signed in).
  Accounts lock for 15 minutes after 5 wrong passwords.
- Unexpected errors (e.g. the database being unreachable) show a plain-language page in the
  normal layout; the technical details go only to `logs/eduhelp.log`, never to the browser.
  (With `FLASK_DEBUG=1` Flask shows its debugger instead, one more reason to keep it off.)
- CSRF protection, rate limiting, security headers (CSP, X-Frame-Options, HSTS when
  `HTTPS_ENABLED=1`) and an audit log of security events and Admin edits.

## Deployment checklist

`app.py` as-is is set up for running on your own machine. Before putting it on a server
other people can reach:

- [ ] **`FLASK_DEBUG=0`** (or unset). With `FLASK_DEBUG=1`, an error page opens the Werkzeug
      debugger, an in-browser Python console that can run code on the server.
- [ ] **Run it with a production server** (e.g. `waitress-serve --port=5000 app:app` on
      Windows, or gunicorn on Linux), not `python app.py`.
- [ ] **HTTPS in front of it**, then `HTTPS_ENABLED=1` (secure cookies + HSTS) and
      `BASE_URL=https://...` so emailed links (verify, reset, unlock) point to the real address.
- [ ] **A strong random `SECRET_KEY`** (e.g. `python -c "import secrets; print(secrets.token_hex(32))"`).
      Changing it logs everyone out and invalidates trusted devices.
- [ ] **A dedicated MySQL user** with rights on `eduhelp_db` only, not `root`.
- [ ] **Institutional email.** Set `SMTP_HOST` / `SMTP_PORT` to the institution's mail server
      and use a service account, not a personal Gmail. Set `EMAIL_DAILY_LIMIT` to that
      server's daily sending limit (Gmail's is about 500). Bulk notify emails stop at the
      limit, keeping 20 free for login codes and password resets; the Notify menu shows how
      many are left today. Each Notify batch logs in once and stops early if the mail server
      can't be reached, refuses the login, or fails 3 emails in a row. The lecturer is told how
      many emails weren't tried. Only one batch per class and button runs at a time, and each
      student is recorded as notified as soon as their email goes out.
- [ ] **Rate limits that survive restarts.** Limits are kept in memory (`storage_uri="memory://"`),
      so they reset when the app restarts and aren't shared between worker processes. For
      more than one process, use Redis: `storage_uri="redis://localhost:6379"`. Account
      lockout is stored in the database, so it's unaffected either way.
- [ ] **Back up the database** on a schedule, and test restoring it.
- [ ] **Keep student files out of git.** `data/admin/`, `data/lecturer/` and `*.pkl` are in
      `.gitignore`; keep any real class or master file the institution provides in those
      folders (or outside the project), never elsewhere in the repository. The sample files
      there are for local testing only.
- [ ] **Restrict sign-up to the organisation's email domain.** Anyone can register, but a new
      account can't sign in until an Admin approves it (Settings → Lecturer Sign-ups; the
      Admin's bell shows each new sign-up, and the person is emailed either way). Registering
      always creates a lecturer account; the admin role is only set in the database. Before
      real student data goes in, consider also accepting only the institution's domain
      (e.g. `@utp.edu.my`) at sign-up.

## Data retention

EduHelp holds personal data about students (background details, marks and risk
predictions) and about staff (names, emails, security events). Under the PDPA's retention
principle, data should be kept only as long as it's needed. Here is what the app does today:

| Data | Kept | Removed by |
|---|---|---|
| Master records (student background) | Until removed | No button in the app; the system administrator removes them in the database (the `delete_master_class` route has no UI) |
| Lecturer class data (marks, predictions, interventions) | Until removed | Lecturer deleting the class |
| Deleted-class undo copy | 7 days | Automatic purge |
| Security events (sign-ins, edits, uploads) | 6 months (`SECURITY_EVENT_KEEP_DAYS`) | Automatic purge at startup and once a day |
| In-app notifications (the bell) | 7 days once read, 30 days if unread (`NOTIFICATION_KEEP_DAYS`, `UNREAD_NOTIFICATION_KEEP_DAYS`) | Automatic purge |
| Email send counts (no addresses or content) | 2 days | Automatic purge |
| Application log file (`logs/eduhelp.log`) | About 6 MB total (5 rotated files) | Automatic rotation |
| Unverified sign-up codes, reset and unlock links | 10–15 minutes | Expire on their own |

**Emails carry as little personal data as possible.** Advisor alerts list only the Student
IDs to check in with: no risk percentages, failures or absences. Student emails mention
only that student. The "students needing attention" summary (students at risk now with no
extracurricular activities) goes only to the lecturer who asked for it.

**Suggested policy for the institution to adopt:**
- Delete a class's data once its semester's results are final and any appeal period is over
  (e.g. one semester after it ends).
- Only Admin deletes master records; lecturers delete their own classes.

## Validating the model on local students (PDPA-compatible plan)

Local student records can't be used to develop this project, because sharing them outside
the institution would breach the PDPA. Validation can still happen **inside** the
institution, without personal data ever leaving it:

1. **Anonymise in place.** The institution's data officer exports one or more past cohorts
   with final results, replaces Student IDs with random codes, and removes names and emails.
   Only the columns the model uses are kept.
2. **Evaluate in place.** On an institution machine, run the evaluation (the same
   train/test steps as `src/data_prep.py` and `src/data_prep_final.py`, scoring the existing
   models against the local records).
3. **Release only aggregates.** Accuracy, recall, precision and the confusion-matrix
   counts for each model. These describe the model, not any student, so they aren't
   personal data.
4. **Decide.** If recall for at-risk students stays near the current 90%, the models can be
   trialled. If it drops, retrain on the anonymised local data (again inside the
   institution), update the model hashes, and re-evaluate.

Alternative: one pilot class gives explicit, informed consent for their marks to be used
for evaluation, with the right to withdraw.

Until this is done, EduHelp's risk scores should be treated as a reason to check in with a
student, not a verdict.

## Limitations

- Both models were trained on an adapted version of the **UCI Student Performance dataset**
  (649 Portuguese secondary-school students); see **Training data** above for exactly what is
  real and what is simulated. The final-exam model's figures describe how well it learned a
  simulated score. Neither model has been **validated on local students**. See the validation
  plan above; it's the main item of future work.
- The early-warning model's test set has only 20 truly at-risk students, so its recall
  (90%) moves about 5 points for every missed student.
- **"No Longer At Risk" is rare.** On the sample data, every student the early warning
  flagged High is also High for the final exam. The final-exam model is tuned to miss few
  students (recall 90%, precision 54%), so it flags generously. Local validation (above)
  will show whether its cut-off should move.
- **Attendance reminders use a fixed threshold** (more than 10 absences), whatever the
  point in the semester: 10 absences in week 3 is far more worrying than in week 14. A
  check-in email skips students who got an attendance reminder in the last 7 days
  (`CHECKIN_SKIP_AFTER_REMINDER_DAYS`), so nobody gets two emails in a row; everyone else at
  risk now gets one.
- A score of 0 is treated as a real score. Lecturers should upload only after Quiz, Lab/Tuto,
  Assignment and Test 1 are marked. The upload page says so, and after uploading EduHelp
  warns about any score column that is all 0 and any student with 0 in two or more
  assessments. A single 0 can't be told apart from a genuine score, so it isn't flagged.
- When Admin edits a student's background data (one record, or a master re-upload), both
  models are re-run straight away for every lecturer record of the changed students, in one
  batch, using the marks already on file. Student rows are locked during the batch, so a
  lecturer's edit saved at the same moment is never overwritten. If the recalculation fails,
  the edit is still saved and the student page and PDF show an out-of-date notice. Admin can
  retry with **Recalculate out-of-date predictions** on Register Students (shown only when
  needed), and any master re-upload also catches up out-of-date students.
- **Re-uploading a class updates what the file contains and never erases what it doesn't.**
  The file's marks replace the stored ones, but a Test 2 score entered in EduHelp is kept for
  any student whose row in the file has no Test 2. Other marks corrected in Edit Record are
  replaced by the file's; the confirmation popup reminds lecturers to fix them in their
  file too (EduHelp doesn't track which marks were edited). Students missing from the new file are
  removed; the confirmation popup says how many first. A re-upload can't be undone (deleting
  a class can, for 7 days).
- **Lecturers aren't assigned to classes.** Any lecturer can upload marks for any class the
  Admin has registered, and so see those students' master records. The system trusts each
  lecturer to upload only their own classes; restricting sign-up to the institution's
  domain (see the deployment checklist) keeps this to staff.
- Admin can't deactivate a lecturer account from the app (out of scope: the project focuses
  on the lecturer side). Removing a leaver's access means removing their row in the database.
- Built for department scale. Class data is rebuilt from JSON per request. The homepage
  reads only the stored per-class counts (about 20 ms), and a dashboard reads each class
  once per page. On the sample data (6 classes, 3,894 students) the Overall dashboard takes
  about 0.7 s and grows with the number of classes. Storing the decoded data in proper
  columns is the next step for institution-wide use.
