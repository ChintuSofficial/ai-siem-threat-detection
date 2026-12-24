"""Emergency: removes face login for one user, e.g. if the webcam stops working.

Usage: python reset_face.py admin
"""
import sys

import auth
import face
import soc

if len(sys.argv) != 2:
    raise SystemExit("Usage: python reset_face.py <username>")
user = next((u for u in auth.list_users("siem.db") if u["username"] == sys.argv[1].lower()), None)
if not user:
    raise SystemExit("No such user.")
face.remove("siem.db", user["id"])
soc.log("siem.db", "command line", "Removed face login", user["username"])
print("Face login removed for", user["username"])
