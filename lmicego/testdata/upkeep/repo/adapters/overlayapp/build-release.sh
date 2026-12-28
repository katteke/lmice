#!/bin/sh
# A made-up builder for lmice upkeep's tests.
case "$1" in
--check) printf '%s' 'id=overlayapp
installed=2.0.0+overlay
latest=2.0.0
'
;;
stable)
echo "building overlayapp"
echo "line 2"
echo 'the build broke' >&2
exit 1
;;
esac
