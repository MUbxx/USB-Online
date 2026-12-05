@echo off
cd /d %~dp0

echo Setting USB Monitor email configuration...

set USB_MONITOR_APP_PASSWORD=xxxx xxxx xxxx

echo Starting USB Monitor Agent...
python monitor.py

pause
