# -*- coding: utf-8 -*-
# RESTART_V1
"""Auto-generated restart helper. ASCII only. Launches start.bat."""
import os, sys, time, subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
time.sleep(4)
os.chdir(HERE)

bat = os.path.join(HERE, "start.bat")
if os.name == "nt" and os.path.isfile(bat):
    comspec = os.environ.get("COMSPEC", "cmd.exe")
    subprocess.call([comspec, "/c", bat], cwd=HERE)
else:
    for target in ("start_prod.py", "app.py"):
        p = os.path.join(HERE, target)
        if os.path.isfile(p):
            try:
                os.execv(sys.executable, [sys.executable, target])
            except Exception:
                subprocess.call([sys.executable, target])
            break
