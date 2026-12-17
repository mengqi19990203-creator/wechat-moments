@echo off
rem 构建 Windows 桌面应用（dist\\WeChatMoments.exe）。
rem 用法：双击运行，或在命令行执行 packaging\\build_win.bat
setlocal
cd /d "%~dp0.."

if not exist ".build-venv\Scripts\python.exe" (
  python -m venv .build-venv
  if errorlevel 1 exit /b 1
)
".build-venv\Scripts\python.exe" -m pip install --quiet --upgrade pip pyinstaller pillow
if errorlevel 1 exit /b 1

set "ICON_ARGS="
if exist "%CD%\packaging\AppIcon.ico" set "ICON_ARGS=--icon %CD%\packaging\AppIcon.ico"

".build-venv\Scripts\pyinstaller.exe" --noconfirm --clean --onefile --windowed ^
  --name "WeChatMoments" ^
  --paths "%CD%" ^
  --add-data "%CD%\wechat_moments\pbkdf_probe.py;wechat_moments" ^
  %ICON_ARGS% ^
  --distpath "%CD%\dist" ^
  --workpath "%CD%\build\pyinstaller" ^
  --specpath "%CD%\build" ^
  "%CD%\packaging\launcher.py"
if errorlevel 1 exit /b 1

echo 构建完成: %CD%\dist\WeChatMoments.exe
