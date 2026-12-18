#!/bin/bash
set -euo pipefail
test "$(uname -m)" = "arm64"
XCODE="/Applications/Xcode_27.1.app/Contents/Developer"
test -d "$XCODE" || { echo "Xcode 27.1 is absent on this runner"; exit 1; }
sudo xcode-select --switch "$XCODE"
xcodebuild -version
xcrun --sdk iphoneos --show-sdk-version
python3 -c 'import sys; assert sys.version_info >= (3, 11), "Python 3.11+ required"'
df -h "$RUNNER_TEMP"
