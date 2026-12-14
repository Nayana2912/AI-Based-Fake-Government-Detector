@echo off
cd /d "%~dp0"
if not exist venv\Scripts\activate.bat (echo Run setup.bat first. & pause & exit /b 1)
call venv\Scripts\activate.bat
if not exist models\model.pkl python train_model.py
echo Open http://127.0.0.1:8000 in your browser. Press Ctrl+C to stop.
python -m uvicorn main:app --host 127.0.0.1 --port 8000
pause
