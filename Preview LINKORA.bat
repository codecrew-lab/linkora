@echo off
rem Starts the LINKORA live preview and opens it in your browser.
cd /d "%~dp0"
set "NODE=node"
if exist ".tools\node\node.exe" set "NODE=.tools\node\node.exe"
if exist "..\metropolis\.tools\node\node.exe" if not exist ".tools\node\node.exe" set "NODE=..\metropolis\.tools\node\node.exe"
start "" http://127.0.0.1:5610/
"%NODE%" tools\preview-server.mjs
pause
