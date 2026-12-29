@echo off
cd /d "%~dp0"
py -m pip install -r requirements.txt || goto end
py -m streamlit run app.py
:end
pause
