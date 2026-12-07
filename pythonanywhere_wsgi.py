# PythonAnywhere WSGI file for Fingerprint.
# Copy ALL of this into the WSGI file that PythonAnywhere shows on the Web tab
# (/var/www/<username>_pythonanywhere_com_wsgi.py), replacing what is there.
import os
import sys

USERNAME = "habibasenousi"                       # your PythonAnywhere username
PROJECT = f"/home/{USERNAME}/fingerprint"

os.environ["PRODUCTION"] = "1"
os.environ["FINGERPRINT_SECRET"] = "PASTE-A-LONG-RANDOM-TEXT-HERE"   # never put this on GitHub
os.environ["FINGERPRINT_DB"] = f"{PROJECT}/fingerprint.db"

if PROJECT not in sys.path:
    sys.path.insert(0, PROJECT)
os.chdir(PROJECT)

from app import app as application  # noqa: E402
