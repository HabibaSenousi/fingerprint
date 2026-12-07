# Fingerprint: keystroke-based Parkinson screening (Intro to AI project)

Flask backend + SQLite + plain HTML/CSS/JS frontend. The server uses the project's real code:
`features.py` (week9 feature definitions), `evaluate.py` (shared GroupKFold evaluation) and
the week10/11 models (LR, SVM, k-NN, Random Forest, XGBoost) trained on `features.csv`.

## Run locally (Windows / Mac / Linux)
```
python3 -m venv venv
source venv/bin/activate            # Windows: venv\Scripts\activate
pip install -r requirements.txt
python app.py                       # Mac: PORT=5001 python app.py  (AirPlay uses port 5000)
```
Mac only, once: `brew install libomp` (XGBoost needs it).
Open http://127.0.0.1:5000 (or :5001).

The FIRST start trains and evaluates all models (2-6 minutes, printed in the terminal: CV AUC, nested CV,
person-level results, bootstrap and permutation tests) and saves them to `models/`. Next starts are instant.
To retrain: delete the `models/` folder.

## Put it online
Free, no card: **DEPLOY_PYTHONANYWHERE.md** (live at `https://<username>.pythonanywhere.com`).
Any Docker host (Render, etc.): **DEPLOY.md**, Dockerfile and `render.yaml` included, production server = gunicorn.

## Tests
```
pip install -r requirements-dev.txt
python -m pytest
```
33 automated tests cover feature extraction, registration/consent, login, rate limiting, JSON-only writes,
security headers, scoring and the 20-window rule, data export, account deletion, the monitoring agent
and the doctor search (including the backup map server and cache).

## Security & privacy
- **Health data encrypted at rest with AES-256-GCM** (`secure.py`): diagnosis, scores, model probabilities and
  typing features. Random 96-bit nonce per value; associated data binds each value to its table, column and owner,
  so tampering or moving a value to another user's row is detected. Key from `FINGERPRINT_DATA_KEY`, separate
  from the session key and never stored in the database. Old plaintext rows are encrypted automatically on startup.
  (Encryption at rest: protects a stolen database file or backup; the running server holds the key.)
- Passwords hashed with salted scrypt (Werkzeug), not plain SHA-256, which is too fast to resist guessing; 8-128 characters; sessions in signed, HTTP-only, SameSite cookies (Secure + HSTS in production).
- All writes must be JSON, which blocks cross-site form attacks (CSRF); login/register/test/search are rate-limited.
- Content-Security-Policy, X-Frame-Options, nosniff, Referrer-Policy and Permissions-Policy headers on every response.
- Consent (18+, privacy notice) required at sign-up and recorded. `/privacy` explains what is stored.
- `/account`: download all your data as JSON, or delete your account and every record permanently.
- Only key timings and left/right/space are stored, never which keys; locations are never saved.

## Pages
- `/`           Home + typing test (login required to run it)
- `/login`, `/register`   separate pages
- `/performance` Performance Lab: 14 metrics explained (chance vs perfect), confusion matrix, bias/variance,
                 person-level results, bootstrap CI, permutation test, thresholds, calibration, all models
- `/about`      Why Fingerprint: the problem, real stories, comparison with other approaches, sources
- `/community`  live averages from the people who really used this app
- `/monitor`    all-day passive monitoring (needs the background agent, see below)
- `/account`    your personal score progress, download my data, delete my account
- `/privacy`    privacy notice
- `/stories`    community stories (share, report, delete; pinned cited story)
- `/healthz`    health check used by the hosting platform
- `/doctors`    Find a doctor: warning signs worth checking, then nearby neurology services, hospitals and
                clinics ranked by specialty and distance (OpenStreetMap data fetched by the server via
                `/api/places`, with backup map servers and a 1-hour cache; locations are never saved), plus Google Maps searches as a fallback

## Files
- `app.py` API + pages + SQLite (`fingerprint.db` is created automatically)
- `features.py`, `ml.py`, `train_models.py`, `evaluate.py`, `features.csv`
- `static/` frontend

## All-day monitoring (background agent)
A web page can only see keys typed inside itself, so system-wide monitoring uses a small local program:
1. Start the server (`python app.py`), login, open http://127.0.0.1:5000/monitor
2. Click **Generate agent token** (shown once) and copy the command it prints.
3. In a second terminal (same venv): `pip install -r agent/requirements.txt`, then paste the command, e.g.
   `python agent/typing_agent.py --server http://127.0.0.1:5000 --token <TOKEN>`
4. Type normally all day. Every 200 keystrokes become one window, scored by the same trained models.
   The Monitor page refreshes every 15 s (today's average, per-hour timeline, per-model scores).

Privacy: the agent sends only press/release times + left/right/space (never which key), ignores shortcuts,
writes nothing to disk, pauses with Ctrl+Alt+P, never hides or auto-starts. Data can be deleted from the page.
macOS: allow Terminal under System Settings > Privacy & Security > Input Monitoring / Accessibility.
Linux: works on X11 (Wayland blocks global key listeners).

## Notes
- Browsers only expose keys typed inside the page's text box (not the whole keyboard).
- Research prototype, not a medical device. Final model (Logistic Regression, C=0.0001, cap of 200 windows per person):
  cross-validated AUC 0.667 on windows of unseen people (nested CV 0.663 ± 0.08), train-test gap 0.007;
  per person (median of a person's windows) AUC 0.556, permutation p = 0.18; for the 63 people with >= 20 windows
  AUC 0.614, p = 0.06: promising but not yet significant. The app therefore shows a personal score only after
  20 windows (~4,000 keystrokes), combining typing tests and all-day monitoring.
  Other models (LR C=1, SVM, k-NN, RF, XGBoost) score 0.50-0.57 and are shown for comparison.
