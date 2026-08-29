@echo off
REM Build fingerAttend into a single .exe. Run this on a Windows machine
REM with Python 3.10+ installed (tkinter ships with the standard installer —
REM if using a minimal/embeddable Python build, reinstall with the full
REM installer from python.org instead).

python -m venv venv
call venv\Scripts\activate
pip install --upgrade pip
pip install -r requirements.txt pyinstaller

REM --console kept ON for now (unlike winMon's --noconsole) since this is an
REM operator-facing kiosk app with its own Tkinter window, not a silent
REM background agent — remove --console once the app is stable and you want
REM it to look cleaner (no black terminal window behind the GUI).
pyinstaller --onefile --name fingerAttend --version-file version_info.txt agent.py

echo.
echo Built: dist\fingerAttend.exe
