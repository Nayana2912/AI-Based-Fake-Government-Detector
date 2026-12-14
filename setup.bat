@echo off
cd /d "%~dp0"
python -c "import sys; sys.exit(0 if (3,10)<=sys.version_info[:2]<=(3,13) else 1)"
if errorlevel 1 (echo Install Python 3.10 to 3.13 from python.org and tick "Add Python to PATH". & pause & exit /b 1)
if not exist venv python -m venv venv
if errorlevel 1 (echo Could not create the virtual environment. & pause & exit /b 1)
venv\Scripts\python -m pip install -r requirements.txt
if errorlevel 1 (echo Install failed. Check your internet connection and retry. & pause & exit /b 1)
venv\Scripts\python train_model.py
if errorlevel 1 (echo Training failed. & pause & exit /b 1)
echo Setup complete. Now run run.bat
pause
