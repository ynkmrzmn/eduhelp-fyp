# EduHelp

**A two-stage machine learning early-warning system that helps lecturers find students at risk of failing, early enough to help them.**

EduHelp is a Flask web application built by **Nurul Shazliana binti Kamaruzaman** as a Final Year Project (Bachelor of Computer Science, Universiti Teknologi PETRONAS, 2026). A lecturer uploads a class's marks; two Random Forest models predict each student's risk of failing, explain why in plain terms, and update the picture once Test 2 is marked. The lecturer decides what to do: EduHelp guides, it never decides.

**[Project page](https://ynkmrzmn.github.io/eduhelp-fyp/)** · **[▶ Watch the 2-minute demo](https://ynkmrzmn.github.io/eduhelp-fyp/media/eduhelp-demo.mp4)**

![Class dashboard](docs/screenshots/dashboard.png)

## Highlights

- **Two-stage prediction.** An early-warning model runs after Test 1 and predicts failing Test 2; a final-exam model runs after Test 2 and predicts failing the final exam. The two are combined into one status per student.
- **Recall first.** Decision thresholds are tuned with the F2 score, because missing a struggling student costs far more than an unnecessary check-in.
- **Explanations a lecturer can act on.** Every risk score comes with up to three "what-if" reasons in marks, e.g. *"At 13/20, typical for students who passed, the risk would be 53% instead of 75%."*
- **Lecturer in control.** No email about a student is sent automatically: the lecturer chooses each Notify action and confirms it, and student emails never show a risk score.
- **Secure by design.** Two-factor sign-in, role-based access, CSRF protection, rate limiting, security headers, model-file integrity checks, an audit log and PDPA-based data retention.
- **Tested.** 204 automated pytest tests, 84 manual acceptance test cases (all passed), and a usability score of 81.8 on the System Usability Scale from 15 lecturers (benchmark: 68).

## Results

Measured on 130 held-out test students that the models never saw during training or tuning.

| Model | When it runs | At-risk students found | Recall | Precision | ROC-AUC |
|---|---|---|---|---|---|
| Early warning (Test 2 < 10/20) | After Test 1 | 18 of 20 | 0.90 | 0.53 | 0.931 |
| Final exam (final < 10/20) | After Test 2 | 34 of 39 | 0.87 | 0.54 | 0.848 |

- **Benchmark.** Flagging only the students who failed Test 2 finds 16 of the 39 students who later fail the final exam; the final-exam model finds 34.
- **Across all 649 students** (five-fold out-of-fold predictions), the two-stage status flags 180 of the 194 students who failed the final exam (92.8%). 78.8% of students marked *Still At Risk* failed, against 4.6% of those *On Track*.
- **Honest limits.** At the early-warning stage the model finds the same students as the simple rule "Test 1 below 10"; its value there is the ranking, the reasons and the follow-up after Test 2. Simpler models (score regression, logistic regression on marks) matched or slightly beat the Random Forest in repeated cross-validation; see [Model comparison](#model-comparison).

## Screenshots

| Upload marks | Student page with explanations |
|---|---|
| ![Upload page](docs/screenshots/upload.png) | ![Student page](docs/screenshots/student.png) |

![Lecturer control: the Notify menu and the guidance on the Prediction Model page](docs/screenshots/lecturer-control.png)

## How it works

```
Admin ──master data──▶ ┌──────────────────────────────┐ ──▶ MySQL / MariaDB
                       │ Flask application            │     (master records, classes,
Lecturer ─marks file─▶ │  validate + merge by ID      │      predictions, audit log)
                       │  Stage 1: early-warning RF   │
                       │  Stage 2: final-exam RF      │ ──▶ Dashboards, student pages,
                       │  status rules                │     PDF / Excel reports,
                       └──────────────────────────────┘     Notify emails (SMTP)
```

| Early warning | Final exam | Status |
|---|---|---|
| High | No Test 2 yet | Awaiting Test 2 |
| High | High | Still At Risk |
| Medium or Low | High | Newly At Risk |
| High | Medium or Low | No Longer At Risk |
| Medium or Low | Medium or Low | On Track |

Students are **High** at or above the model's threshold (0.195 early warning, 0.153 final exam), **Medium** at or above half of it, and **Low** below that. **At risk now** = Awaiting Test 2 + Still At Risk + Newly At Risk; this one rule drives every count, export and alert.

The two models answer different questions, so their percentages are never compared directly; the status compares risk levels instead.

## Tech stack

Python 3.13 · Flask + Jinja2 · scikit-learn · pandas · MariaDB/MySQL · Chart.js · ReportLab · openpyxl · pytest

## Data

Real student records can't leave an institution under Malaysia's Personal Data Protection Act, so the models were trained on the public [UCI Student Performance dataset](https://doi.org/10.24432/C5TG7T) (Portuguese course, 649 students). All student emails in the repository are placeholders (`@example.com`).

| Column | Source |
|---|---|
| `quiz`, `test1`, `test2` | UCI grades `G1`, `G2`, `G3`, unchanged |
| Background inputs (`sex`, `age`, `address`, `Pstatus`, `Mjob`, `Fjob`, `guardian`, `activities`, `failures`, `health`, `absences`) | UCI, unchanged |
| `labtuto`, `assignment`, `finalexam` | **Simulated** by a seeded Python script, because UCI has only three grades |

Survey-only attributes (study time, family relationships, going out and so on) are dropped, because an institution doesn't normally collect them. The early-warning model has 22 inputs after encoding; the final-exam model has the same plus Test 2.

The early-warning target (`test2 < 10`) is a real recorded grade. The final-exam target is simulated, so the final-exam figures show how well the model learned that simulation. Validating both models on local students is the main item of future work.

## Getting started

1. Create a virtual environment and install dependencies:
   ```
   python -m venv venv
   venv\Scripts\pip install flask flask-wtf flask-limiter mysql-connector-python pandas openpyxl joblib scikit-learn reportlab python-dotenv pytest
   ```
2. Create two MySQL/MariaDB databases: `eduhelp_db` and `eduhelp_test_db`.
3. Create a `.env` file in the project folder (it is git-ignored; never commit it):
   ```
   SECRET_KEY=...
   DB_HOST=... DB_PORT=... DB_USER=... DB_PASSWORD=... DB_NAME=eduhelp_db
   EMAIL_ADDRESS=...        EMAIL_APP_PASSWORD=...
   BASE_URL=http://127.0.0.1:5000
   MODEL_SHA256=...         FEATURES_SHA256=...
   FINAL_MODEL_SHA256=...   FINAL_FEATURES_SHA256=...
   ```
   Optional: `SMTP_HOST` (default `smtp.gmail.com`), `SMTP_PORT` (587), `EMAIL_DAILY_LIMIT` (500), `HTTPS_ENABLED` (0).
4. Run `venv\Scripts\python.exe app.py` and open http://127.0.0.1:5000.

### Running the tests

```
venv\Scripts\python.exe -m pytest test_app.py -q
```

Tests use `eduhelp_test_db`, and all outgoing email is captured, never sent.

### Retraining the models

The app checks the SHA-256 hash of every model file at start-up and refuses to start if one doesn't match `.env`, so a swapped or tampered model can never serve predictions quietly. After a retrain:

1. Run `src\data_prep.py` (early warning) and/or `src\data_prep_final.py` (final exam).
2. Copy the hash lines each script prints into `.env`.
3. Restart the app.

## Project structure

```
app.py                      Flask application: routes, prediction, emails, security
src/data_prep.py            trains the early-warning model
src/data_prep_final.py      trains the final-exam model
src/compare_final_models.py repeated cross-validation comparison (read-only)
models/                     saved models, feature lists, thresholds and test metrics
templates/, static/         page templates, styles, icons and animations
test_app.py, conftest.py    automated test suite
data/train/                 training data (UCI-based, placeholder emails)
```

## Model comparison

A single 130-student test set is too small to separate close models, so the final-exam Random Forest was compared with five alternatives over 50 identical splits (5-fold cross-validation repeated 10 times). Reproduce with `src\compare_final_models.py`.

| Model | ROC-AUC | PR-AUC | Brier | False alarms per 130 at 90% recall |
|---|---|---|---|---|
| **Random Forest, 23 inputs (in use)** | 0.895 | 0.814 | 0.115 | 29.8 |
| Random Forest, marks only | 0.900 | 0.820 | 0.123 | 28.1 |
| Logistic regression, 23 inputs | 0.894 | 0.825 | 0.127 | 32.7 |
| Logistic regression, marks only | 0.910 | 0.844 | 0.119 | 28.4 |
| Score regression, marks only | 0.910 | 0.843 | 0.105 | 27.8 |
| Test 2 alone (baseline) | 0.883 | 0.752 | 0.121 | 36.6 |

Score regression was consistently a little better (about two fewer false alarms per 130 students), but it was measured on a simulated final exam. The Random Forest was kept so both stages use one method with per-input importances, and the comparison should be repeated on real local results.

## Security and privacy

- **Sign-in:** hashed passwords, a 6-digit email code at every sign-in, optional trusted devices (revoked on password change), lockout after 5 wrong passwords, admin approval for new lecturer accounts.
- **Access control:** every page checks the user's role; lecturers can't reach admin pages or data, and the reverse.
- **Web protections:** CSRF tokens on all forms, rate limits, Content Security Policy and other security headers, plain-language error pages with no technical detail.
- **Accountability:** security events and every admin edit are logged at field level.
- **PDPA:** emails carry as little personal data as possible (advisor alerts list Student IDs only), and data is purged automatically when no longer needed.

| Data | Kept for |
|---|---|
| Lecturer class data | Until the lecturer deletes the class |
| Deleted-class undo copy | 7 days |
| Security events | 6 months |
| In-app notifications | 7 days read / 30 days unread |
| Sign-up codes, reset and unlock links | 10 to 15 minutes |

## Deployment notes

The app runs on a single machine as-is. Before putting it on a shared server: set `FLASK_DEBUG=0`; run behind a production server (waitress or gunicorn) with HTTPS and `HTTPS_ENABLED=1`; set `BASE_URL` to the real address so emailed links work; use a strong random `SECRET_KEY`, a dedicated database user, an institutional mail account, Redis-backed rate limits for multiple workers, and scheduled database backups.

## Limitations and future work

- Not yet validated on local students; the recommended plan evaluates the models inside the institution and releases only aggregate figures.
- The final-exam mark and two coursework marks are simulated.
- Small test sets: each missed student moves early-warning recall by 5 points.
- With the current final-exam threshold, *No Longer At Risk* never occurred in the evaluation data, and about half of all students are at risk after Test 2.
- Attendance reminders use a fixed count of more than 10 absences; lecturers aren't assigned to classes yet.
- Built for department scale; storing decoded class data in dedicated columns is the next step for institution-wide use.
