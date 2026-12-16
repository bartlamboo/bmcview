#!/bin/bash
# Starts the program on macOS and checks the menu bar of the system: reads
# it through the accessibility interface, chooses entries in it and looks at
# what the program then does. Pictures of the screen go to the output folder.
#
#   scripts/macos-menu-check.sh <path to bmcview> <output folder>
#
# A check that cannot be made fails; nothing is skipped quietly.
set -u
bin=$1
out=$2
mkdir -p "$out"
config=$(mktemp -d)
failed=0

"$bin" --config-dir "$config" >"$out/app.log" 2>&1 &
pid=$!

ask() {
  osascript -e "tell application \"System Events\" to tell (first process whose unix id is $pid) to $1" 2>>"$out/osascript.log"
}
shot() { screencapture -x "$out/$1.png" || true; }
check() { # check <what> <text> <must contain>
  if [[ "$2" == *"$3"* ]]; then
    echo "ok: $1"
  else
    echo "FAILED: $1: wanted '$3' in '$2'"
    failed=1
  fi
}
absent() {
  if [[ "$2" == *"$3"* ]]; then
    echo "FAILED: $1: '$3' in '$2'"
    failed=1
  else
    echo "ok: $1"
  fi
}

windows=0
for _ in $(seq 60); do
  windows=$(ask 'count of windows' || echo 0)
  [[ "${windows:-0}" -ge 1 ]] && break
  kill -0 "$pid" 2>/dev/null || break
  sleep 1
done
check "the program shows a window" "windows=${windows:-0}" "windows=1"
ask 'set frontmost to true' >/dev/null
sleep 2
shot 1-start

bar=$(ask 'name of every menu bar item of menu bar 1')
echo "menu bar: $bar"
for title in bmcview File View Go Window; do
  check "the bar has $title" ", $bar," ", $title,"
done

app_menu=$(ask 'name of every menu item of menu 1 of menu bar item "bmcview" of menu bar 1')
echo "bmcview: $app_menu"
check "Quit is in the menu of the program" "$app_menu" "Quit"
file_menu=$(ask 'name of every menu item of menu 1 of menu bar item "File" of menu bar 1')
echo "File: $file_menu"
check "File has the settings" "$file_menu" "Settings"
check "File has what left the bar" "$file_menu" "Scan a range"
absent "File has no second Quit" "$file_menu" "Quit"
go_menu=$(ask 'name of every menu item of menu 1 of menu bar item "Go" of menu bar 1')
echo "Go: $go_menu"
check "Go has the audit log" "$go_menu" "Audit log"
view_menu=$(ask 'name of every menu item of menu 1 of menu bar item "View" of menu bar 1')
echo "View: $view_menu"
absent "View holds no settings" "$view_menu" "Theme"
absent "Go holds no settings pages" "$go_menu" "Network"

before=$(ask 'name of window 1')
ask 'click menu bar item "Go" of menu bar 1' >/dev/null
sleep 1
shot 2-go-open
ask 'click menu item "Audit log" of menu 1 of menu bar item "Go" of menu bar 1' >/dev/null
sleep 2
after=$(ask 'name of window 1')
echo "window title: '$before' -> '$after'"
absent "the window was not on the audit log before" "$before" "Audit log"
check "choosing Go > Audit log moves the window there" "$after" "Audit log"
shot 3-audit
# The sort order belongs to the list of BMCs: back to it.
ask 'click menu bar item "Go" of menu bar 1' >/dev/null
sleep 1
ask 'click menu item "BMCs" of menu 1 of menu bar item "Go" of menu bar 1' >/dev/null
sleep 2

mark() {
  ask "value of attribute \"AXMenuItemMarkChar\" of menu item \"$1\" of menu 1 of menu bar item \"View\" of menu bar 1"
}
ask 'click menu bar item "View" of menu bar 1' >/dev/null
sleep 1
ask 'click menu item "Sort by host" of menu 1 of menu bar item "View" of menu bar 1' >/dev/null
sleep 2
host=$(mark "Sort by host")
name=$(mark "Sort by name")
echo "marks after Sort by host: host='$host' name='$name'"
check "Sort by host is marked after choosing it" "mark=$host" "mark=✓"
absent "Sort by name is not marked" "mark=$name" "✓"
# Choosing what is already chosen: the system flips the mark off by itself;
# the program has to put it back.
ask 'click menu bar item "View" of menu bar 1' >/dev/null
sleep 1
ask 'click menu item "Sort by host" of menu 1 of menu bar item "View" of menu bar 1' >/dev/null
sleep 2
check "Sort by host stays marked when chosen again" "mark=$(mark "Sort by host")" "mark=✓"
ask 'click menu bar item "View" of menu bar 1' >/dev/null
sleep 1
shot 4-view-open
ask 'key code 53' >/dev/null # Escape
sleep 1

ask 'click menu bar item "bmcview" of menu bar 1' >/dev/null
sleep 1
ask 'click menu item "Quit" of menu 1 of menu bar item "bmcview" of menu bar 1' >/dev/null
code=still-running
for _ in $(seq 20); do
  if ! kill -0 "$pid" 2>/dev/null; then
    wait "$pid"
    code=$?
    break
  fi
  sleep 1
done
check "Quit ends the program cleanly" "exit=$code" "exit=0"
kill -9 "$pid" 2>/dev/null
shot 5-after-quit
exit $failed
