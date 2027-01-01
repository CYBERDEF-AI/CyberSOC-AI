"""Start the employee portal: python -m cybersoc.portal"""

import os
from pathlib import Path
from secrets import token_urlsafe

import uvicorn

from cybersoc.portal.app import create_portal
from cybersoc.portal.company import load_employees

CONTROLS = Path("artifacts/controls/controls.json")


def main() -> None:
    password = os.getenv("PORTAL_PASSWORD")
    if not password:
        password = token_urlsafe(9)
        print(f"PORTAL_PASSWORD is not set. Until the next start, sign in with: {password}")
    portal = create_portal(load_employees(Path(".")), password, CONTROLS)
    print("The employee portal is ready.", flush=True)
    # No proxy headers: the portal must see the real address of each connection.
    uvicorn.run(portal, host="0.0.0.0", port=8080, access_log=False, proxy_headers=False)


if __name__ == "__main__":
    main()
