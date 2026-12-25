@echo off
cd /d "%~dp0"
py -m pip install --user cryptography
py test_aegis.py
pause
