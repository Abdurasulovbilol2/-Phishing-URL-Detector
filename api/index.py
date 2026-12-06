import os
import sys

PROJECT_DIR = os.path.join(os.path.dirname(__file__), "..", "phishing_url_detector")
sys.path.insert(0, os.path.abspath(PROJECT_DIR))

from app import app


app = app
