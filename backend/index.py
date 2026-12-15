# Vercel entrypoint: it looks for a FastAPI `app` in index.py.
from app.main import app  # noqa: F401
