#!/bin/bash
# Overload harness: max_queue_time, session_queues and the overload counters.
#
#   run.sh <workdir> [scenario ...]        default: all
#
# Needs radiusd and radmin built from the ref under test with rlm_python3, and python3.
# Everything is on 127.0.0.1 ports 18120/18130; no capabilities:
#
#   docker run --rm --network none -v "$PWD:/h:ro" <image> /h/run.sh /tmp/w
#
# Output: <workdir>/results.tsv and a directory per scenario (raddb, radiusd.log, seen.tsv).
# Exit:   0 all PASS, 1 any FAIL.
set -u
export RADIUSD=${RADIUSD:-radiusd}
export RADMIN=${RADMIN:-radmin}
export LIBDIR=${LIBDIR:-/usr/lib/freeradius}
export DICTDIR=${DICTDIR:-/usr/share/freeradius}
exec python3 "$(dirname "$0")/overload.py" "$@"
