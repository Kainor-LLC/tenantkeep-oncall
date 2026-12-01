#!/bin/zsh
# The app target's own tests (App/lapslock/lapslockTests), run inside the app on a simulator.
# The fourth gate beside isolation-check.sh, pre-push-scan.sh and test-check.sh, from 2.1
# (second review, R2-30): the package tests cannot run the screens' models, and the tests
# that read the app's source as text passed with its guards broken.
#
#   ./scripts/app-test-check.sh
#   APP_TEST_DESTINATION='platform=iOS Simulator,id=<udid>' ./scripts/app-test-check.sh
set -euo pipefail
cd "$(dirname "$0")/.."
destination=${APP_TEST_DESTINATION:-"platform=iOS Simulator,name=iPhone 18 Pro"}
log=$(mktemp -t app-test-check)
if xcodebuild test -project App/lapslock/lapslock.xcodeproj -scheme lapslock \
     -destination "$destination" -only-testing:lapslockTests >"$log" 2>&1; then
  ran=$(grep -E "^\s+Executed [0-9]+ tests?, with 0 failures" "$log" | tail -1 | sed -E 's/.*Executed ([0-9]+) tests?.*/\1/')
  echo "✅ app-test-check passed: ${ran:-?} app tests on $destination"
else
  grep -E " error: |Test Case .* failed|TEST FAILED" "$log" | head -20
  echo "❌ app-test-check failed. Full log: $log"
  exit 1
fi

# The Mac menu bar app has no tests of its own. What DeinitPathTests checks in the iPhone and
# watch binaries is checked in the Mac's here: no class with a deinit the compiler runs on the
# main actor ("fZ" ends its name), except the one in Xcode's generated asset symbols, which
# nothing makes. The build goes where verify.sh's Mac build goes, so after it there is nothing
# to compile.
mac=DerivedData/verify
if ! xcodebuild -project App/lapslock/lapslock.xcodeproj -scheme TenantKeepMac \
     -destination 'generic/platform=macOS' -configuration Debug -derivedDataPath "$mac" \
     CODE_SIGNING_ALLOWED=NO -quiet build >"$log" 2>&1; then
  tail -20 "$log"
  echo "❌ app-test-check failed: the Mac app did not build. Full log: $log"
  exit 1
fi
names=$(nm "$mac/Build/Products/Debug/TenantKeep Menu Bar.app/Contents/MacOS/TenantKeep Menu Bar.debug.dylib")
if ! grep -q 'MacModelCfD$' <<<"$names"; then
  echo "❌ app-test-check failed: the Mac app's binary has no names to read, so its deinits cannot be checked."
  exit 1
fi
isolated=$(grep -E 'fZ$' <<<"$names" | grep -v ResourceBundleClass || true)
if [[ -n "$isolated" ]]; then
  print -r -- "$isolated"
  echo "❌ app-test-check failed: write \`nonisolated deinit {}\` in these Mac app classes (see SignInAgain.swift)."
  exit 1
fi
echo "✅ app-test-check: no Mac app class has a deinit run on the main actor"
