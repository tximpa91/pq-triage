#!/bin/bash
# Double-click on a Mac. Checks a website's TLS, or scans a code folder.
cd "$(dirname "$0")" || exit 1
tool="$(command -v pq-triage)"
if [ -z "$tool" ]; then
  if ! command -v cargo >/dev/null; then
    echo "This needs Rust. Install it from https://rustup.rs, then try again."
    read -n 1 -s -p "Press any key to close."
    exit 1
  fi
  echo "Building pq-triage. The first time takes a few minutes."
  cargo build --release --quiet || exit 1
  tool=./target/release/pq-triage
fi
echo "Type a website you own, or drag a code folder here."
read -p "Press Enter for luisangelparada.com: " target   # no -r: a dragged folder has escaped spaces
target="${target:-luisangelparada.com}"
if [ -d "$target" ]; then mode=scan; else mode=live; fi
echo
{ date; "$tool" "$mode" "$target"; } 2>&1 | tee last-result.txt
echo
echo "Saved in last-result.txt."
read -n 1 -s -p "Press any key to close."
echo
