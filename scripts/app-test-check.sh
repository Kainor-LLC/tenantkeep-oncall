#!/bin/zsh
# The app target's own tests (App/TenantKeepOnCall/TenantKeepOnCallTests), run inside the app on a simulator.
# The fourth gate beside isolation-check.sh, pre-push-scan.sh and test-check.sh, from 2.1
# (second review, R2-30): the package tests cannot run the screens' models, and the tests
# that read the app's source as text passed with its guards broken.
#
#   ./scripts/app-test-check.sh
#   APP_TEST_DESTINATION='platform=iOS Simulator,id=<udid>' ./scripts/app-test-check.sh
set -euo pipefail
cd "$(dirname "$0")/.."
destination=${APP_TEST_DESTINATION:-"platform=iOS Simulator,name=iPhone 18 Pro"}

# How many tests ran in the TenantKeepOnCallTests bundle and how many of them were skipped, read from
# the bundle's own result: the line after "Test Suite 'TenantKeepOnCallTests.xctest' passed". Not the
# last "Executed" line in the log, which can be another suite's. Prints the words, or nothing
# when the log has no such result.
bundle_count() {
  local counts ran skipped tests skips
  counts=$(awk '
    /^Test Suite .TenantKeepOnCallTests\.xctest. passed at / { next_line = 1; next }
    next_line {
      next_line = 0
      if ($0 ~ /^[ \t]+Executed [0-9]+ tests?, with /) {
        ran = $0; sub(/^[ \t]+Executed /, "", ran); sub(/ .*/, "", ran)
        skipped = 0
        if ($0 ~ /, with [0-9]+ tests? skipped and /) { skipped = $0; sub(/.*, with /, "", skipped); sub(/ .*/, "", skipped) }
        found = ran " " skipped
      }
    }
    END { if (found != "") print found }' "$1")
  [[ -n $counts ]] || return 0
  ran=${counts% *} skipped=${counts#* }
  tests="app tests"; (( ran == 1 )) && tests="app test"
  case $skipped in
    0) skips="no test skipped" ;;
    1) skips="1 test skipped" ;;
    *) skips="$skipped tests skipped" ;;
  esac
  print -r -- "$ran $tests, $skips"
}

log=$(mktemp -t app-test-check)
if xcodebuild test -project App/TenantKeepOnCall/TenantKeepOnCall.xcodeproj -scheme "TenantKeep On-Call" \
     -destination "$destination" -only-testing:TenantKeepOnCallTests >"$log" 2>&1; then
  counted=$(bundle_count "$log")
  if [[ -n $counted ]]; then
    echo "✅ app-test-check passed: $counted, on $destination. Log: $log"
  else
    echo "✅ app-test-check passed on $destination, but its log has no result for the TenantKeepOnCallTests bundle, so how many tests ran is not known. Log: $log"
  fi
else
  grep -E " error: |Test Case .* failed|TEST FAILED" "$log" | head -20
  echo "❌ app-test-check failed. Full log: $log"
  exit 1
fi

# The Mac menu bar app has no tests of its own. What DeinitPathTests checks in the iPhone and
# watch binaries is checked in the Mac's here: no class with a deinit the compiler runs on the
# main actor ("fZ" ends its name), except the one in Xcode's generated asset symbols, which
# nothing makes. The build goes where verify.sh's Mac build goes, so after it there is nothing
# to compile. Its log is its own, so the test run's is kept.
mac=DerivedData/verify
mac_log=$(mktemp -t app-test-check-mac)
if ! xcodebuild -project App/TenantKeepOnCall/TenantKeepOnCall.xcodeproj -scheme TenantKeepMac \
     -destination 'generic/platform=macOS' -configuration Debug -derivedDataPath "$mac" \
     CODE_SIGNING_ALLOWED=NO -quiet build >"$mac_log" 2>&1; then
  tail -20 "$mac_log"
  echo "❌ app-test-check failed: the Mac app did not build. Full log: $mac_log"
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
