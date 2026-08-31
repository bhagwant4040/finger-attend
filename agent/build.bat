@echo off
REM Build fingerAttend into a single .exe. Run this on a Windows machine
REM with Python 3.10+ installed (tkinter ships with the standard installer —
REM if using a minimal/embeddable Python build, reinstall with the full
REM installer from python.org instead).

python -m venv venv
call venv\Scripts\activate
pip install --upgrade pip
pip install -r requirements.txt pyinstaller

REM --windowed: no black terminal window behind the Tkinter GUI on launch.
pyinstaller --onefile --name fingerAttend --windowed --version-file version_info.txt agent.py

echo.
echo Built: dist\fingerAttend.exe
