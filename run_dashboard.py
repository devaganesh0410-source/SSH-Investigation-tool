"""Local server launcher for the SSH Incident Investigator SOC Dashboard."""

import uvicorn


if __name__ == "__main__":
    print("Starting SSH Incident Investigator SOC Dashboard on http://127.0.0.1:8000")
    print("Bound to localhost (127.0.0.1) only for local security.")
    uvicorn.run("web.app:app", host="127.0.0.1", port=8000, reload=False)
