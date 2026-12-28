#!/bin/sh
# A made-up builder for lmice upkeep's tests.
case "$1" in
--check) printf '%s' 'error=upstream did not answer
'
exit 1
;;
stable)
echo "building brokenapp"
echo "line 2"
;;
esac
