#!/bin/sh
# A made-up builder for lmice upkeep's tests.
case "$1" in
--check) printf '%s' 'id=demoapp
installed=1.2.0
latest=1.10.0
'
;;
stable)
echo "building demoapp"
echo "line 2"
;;
esac
