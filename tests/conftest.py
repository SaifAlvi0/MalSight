"""Settings every test needs, set before MalSight is imported."""
import os

# Starlette's TestClient calls the server "testserver".
os.environ.setdefault("MALSIGHT_ALLOWED_HOSTS", "localhost,127.0.0.1,::1,testserver")
