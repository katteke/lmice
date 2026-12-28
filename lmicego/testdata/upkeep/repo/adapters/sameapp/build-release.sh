#!/bin/sh
# A made-up builder for lmice upkeep's tests.
case "$1" in
--check) printf '%s' 'id=sameapp
installed=3.1.0
latest=3.1.0
'
;;
stable)
echo "building sameapp"
echo "line 2"
;;
esac
