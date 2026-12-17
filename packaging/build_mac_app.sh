#!/usr/bin/env bash
# 构建 macOS 桌面应用（dist/我的朋友圈存档.app）。
# 用法：bash packaging/build_mac_app.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

PYTHON_BIN="${PYTHON:-python3}"
VENV="${BUILD_VENV:-$ROOT/.build-venv}"
if [ ! -x "$VENV/bin/python" ]; then
  "$PYTHON_BIN" -m venv "$VENV"
fi
"$VENV/bin/python" -m pip install --quiet --upgrade pip pyinstaller pillow

rm -rf "$ROOT/dist/我的朋友圈存档.app"
EXTRA_ARGS=()
if [ -f "$ROOT/packaging/AppIcon.icns" ]; then
  EXTRA_ARGS+=(--icon "$ROOT/packaging/AppIcon.icns")
fi

"$VENV/bin/pyinstaller" \
  --noconfirm --clean --windowed \
  --name "我的朋友圈存档" \
  --osx-bundle-identifier "com.mengqi.wechatmoments" \
  --paths "$ROOT" \
  --add-data "$ROOT/wechat_moments/pbkdf_probe.py:wechat_moments" \
  ${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"} \
  --distpath "$ROOT/dist" \
  --workpath "$ROOT/build/pyinstaller" \
  --specpath "$ROOT/build" \
  "$ROOT/packaging/launcher.py"

APP="$ROOT/dist/我的朋友圈存档.app"
VERSION="$("$VENV/bin/python" -c "import sys; sys.path.insert(0, '$ROOT'); import wechat_moments; print(wechat_moments.__version__)")"
PLIST="$APP/Contents/Info.plist"
for key in CFBundleShortVersionString CFBundleVersion; do
  /usr/libexec/PlistBuddy -c "Set :$key $VERSION" "$PLIST" 2>/dev/null \
    || /usr/libexec/PlistBuddy -c "Add :$key string $VERSION" "$PLIST"
done
/usr/libexec/PlistBuddy -c "Add :NSHighResolutionCapable bool true" "$PLIST" 2>/dev/null || true
/usr/libexec/PlistBuddy -c "Add :LSApplicationCategoryType string public.app-category.utilities" "$PLIST" 2>/dev/null || true
/usr/bin/codesign --force --deep --sign - "$APP"

echo "构建完成：$APP"
