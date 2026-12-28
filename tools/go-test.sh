#!/bin/sh
# go-test.sh DIR: `go test ./...` in the Go module DIR, with its root
# package's tests split over the CPUs as separate processes.
#
# A test that sets an environment variable (t.Setenv, its own HOME) cannot
# run beside another test in one process; in separate processes it can.
# The test binary is built once; each process runs every Nth test of its
# list. GO_TEST_PROCS sets the number of processes (default: the CPUs).
set -eu

dir=${1:?usage: tools/go-test.sh DIR}
cd "$dir"
procs=${GO_TEST_PROCS:-$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)}
case $procs in '' | *[!0-9]* | 0) echo "go-test.sh: GO_TEST_PROCS must be a positive number" >&2; exit 2 ;; esac

# The test binary lives in the user's cache, not in /tmp: lmice intrusion
# counts a program run from a temporary folder as a finding. The root
# package's own folders (t.TempDir) stay in a temporary folder, one of this
# run's own (in TMPDIR, else /var/tmp), removed after it: a Unix socket's
# path has a length limit (so the name is short), and tests check paths
# for hidden parts. Not /tmp
# itself: PowerShell for Linux lists every folder above a path it resolves,
# so each entry in /tmp (any program's leftovers) slows every PowerShell
# test; what a test leaves behind goes with this folder.
cache=${XDG_CACHE_HOME:-$HOME/.cache}
mkdir -p "$cache"
# Clear leftover temp dirs from earlier runs that were killed before their trap ran.
find "$cache" -maxdepth 1 -type d -name 'lmice-go-test.*' -mmin +120 -exec rm -rf {} + 2>/dev/null || true
work=$(mktemp -d "$cache/lmice-go-test.XXXXXX")
tmp=$(mktemp -d "${TMPDIR:-/var/tmp}/lgt.XXXXXX" 2>/dev/null || mktemp -d)
trap 'rm -rf "$work" "$tmp"' EXIT INT TERM

root=$(go list .)
others=$(go list ./... | grep -vx "$root" || true)
if [ -n "$others" ]; then
	# shellcheck disable=SC2086 # package paths hold no spaces
	go test -count=1 $others
fi

# The binary has the system's own suffix (.exe on Windows): a test that
# starts the test binary again (os.Args[0]) finds it only by that name.
test="$work/test$(go env GOEXE)"
go test -c -o "$test" .
# Tests, examples and fuzz seeds are what `go test` runs; benchmarks are not.
"$test" -test.list '.*' | grep -E '^(Test|Example|Fuzz)' >"$work/all" || true
total=$(wc -l <"$work/all" | tr -d ' ')
if [ "$total" -eq 0 ]; then
	echo "ok  	$root	(no tests)"
	exit 0
fi

# Each test's seconds in the last run (NAME SECONDS), so the processes get
# equal shares: the longest test first, each to the process with the least
# so far. A test with no time yet counts as 0.1 s. LC_ALL=C: a decimal point
# in every locale.
times="$cache/lmice-go-test-times-$(printf '%s' "$root" | tr -c 'A-Za-z0-9' '_')"
[ -s "$times" ] || : >"$times"
LC_ALL=C awk 'FILENAME == ARGV[1] { t[$1] = $2; next } { print (($1 in t) ? t[$1] : 0.1), $1 }' "$times" "$work/all" |
	LC_ALL=C sort -k1,1gr -k2,2 |
	LC_ALL=C awk -v n="$procs" -v out="$work/names" '
		BEGIN { for (p = 0; p < n; p++) load[p] = 0 }
		{ best = 0; for (p = 1; p < n; p++) if (load[p] < load[best]) best = p
		  load[best] += $1; list[best] = list[best] (list[best] == "" ? "" : "|") $2 }
		END { for (p = 0; p < n; p++) print list[p] > (out p) }'

start=$(date +%s)
i=0
while [ "$i" -lt "$procs" ]; do
	if [ -s "$work/names$i" ]; then
		(
			# A process's list goes in runs of at most 20,000 characters, one
			# after another: Windows refuses a command line over 32,767
			# ("Argument list too long"), which a list of many short tests passes.
			LC_ALL=C awk -v RS='|' -v out="$work/names$i.run" '
				{ sub(/\n$/, ""); if ($0 == "") next
				  if (n > 0 && len + length($0) + 1 > 20000) { n++; len = 0; sep = "" } else if (n == 0) n = 1
				  printf "%s%s", sep, $0 > (out n); len += length($0) + 1; sep = "|" }' "$work/names$i"
			rc=0
			for run in "$work/names$i".run*; do
				TMPDIR=$tmp "$test" -test.v -test.count=1 -test.timeout=20m -test.run "^($(cat "$run"))\$" >>"$work/out$i" 2>&1 || rc=1
			done
			echo "$rc" >"$work/exit$i"
		) &
	fi
	i=$((i + 1))
done
wait

failed=0
i=0
while [ "$i" -lt "$procs" ]; do
	if [ -s "$work/names$i" ] && [ "$(cat "$work/exit$i" 2>/dev/null || echo 1)" != 0 ]; then
		failed=1
		echo "--- process $((i + 1)) of $procs:"
		# -test.v for the times; a failure shows what it showed without it.
		grep -v -E '^(=== (RUN|PAUSE|CONT|NAME) |\s*--- (PASS|SKIP): |PASS$)' "$work/out$i" || true
	fi
	i=$((i + 1))
done
took=$(($(date +%s) - start))
# This run's times for the next split (top-level tests only).
cat "$work"/out* | LC_ALL=C sed -n -E 's/^--- (PASS|FAIL): ([^ ]+) \(([0-9.]+)s\)$/\2 \3/p' >"$work/times" || true
if [ -s "$work/times" ]; then
	cp "$work/times" "$times.new" && mv "$times.new" "$times"
fi
if [ "$failed" -ne 0 ]; then
	echo "FAIL	$root	${took}s ($total tests in $procs processes)"
	exit 1
fi
echo "ok  	$root	${took}s ($total tests in $procs processes)"
