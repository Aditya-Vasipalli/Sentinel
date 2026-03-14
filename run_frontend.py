"""
SENTINEL Launcher.
Starts the full API server with the frontend dashboard.
Run: python run_frontend.py
"""

import uvicorn


if __name__ == "__main__":
    print("SENTINEL: http://localhost:8000/")
    print("  Dashboard: http://localhost:8000/")
    print("  API Docs:  http://localhost:8000/docs")
    print()
    uvicorn.run("src.api.main:app", host="0.0.0.0", port=8000, reload=True)

