# Put Fingerprint online for free with PythonAnywhere (no card)

You get a permanent link: `https://<username>.pythonanywhere.com`.
Free-plan limits: XGBoost is skipped (too big for the 512 MB disk; the other 5 models,
including the final model, run normally), and once every 3 months you press a "Run until 3 months
from today" button on the Web tab so it stays on. Accounts and results are kept between restarts.

## 1. Sign up
pythonanywhere.com → Pricing & signup → **Create a Beginner account** (free).
In these steps the username is `habibasenousi`; if yours differs, use yours.

## 2. Get the code and train the models (one time)
Dashboard → **New console: Bash**, then run:

```bash
git clone https://github.com/HabibaSenousi/fingerprint.git
cd fingerprint
python3.12 -c "import flask, sklearn, pandas, numpy, joblib, cryptography; print('OK, flask', flask.__version__)"
python3.12 train_models.py
python3.12 -c "import secrets; print(secrets.token_urlsafe(32))"
```
- The last line prints your **data encryption key**. Copy it for step 4, and keep a copy somewhere safe:
  if it is lost, the encrypted health data cannot be recovered.
- If the check line errors, or says flask 2.x, run `pip3.12 install --user "flask>=3.0"` (or the missing package) and repeat it.
- Training takes a few minutes and ends with the results table. "xgboost is not available" is expected.

## 3. Create the web app
**Web** tab → **Add a new web app** → Next → **Manual configuration** (not "Flask") → **Python 3.12** → Next.

## 4. Point it at the app
Still on the Web tab:
1. Click the **WSGI configuration file** link (`/var/www/habibasenousi_pythonanywhere_com_wsgi.py`).
2. Delete everything in it and paste the contents of `pythonanywhere_wsgi.py` from this project.
3. Replace `PASTE-A-LONG-RANDOM-TEXT-HERE` with any long random text and `PASTE-THE-GENERATED-KEY-HERE`
   with the key from step 2 (keep the quotes) → **Save**.
4. Back on the Web tab, under **Security**, turn **Force HTTPS** on.
5. Press the big green **Reload** button.

Open `https://habibasenousi.pythonanywhere.com`, and `/healthz` should show `"ok": true`.

## Updating after a change
Push to GitHub from your Mac, then in a PythonAnywhere Bash console:
```bash
cd ~/fingerprint && git pull
```
then **Reload** on the Web tab. (Re-run `python3.12 train_models.py` only if model code changed.)

## If something breaks
Web tab → **Error log** (bottom of the page). Copy the last lines.
