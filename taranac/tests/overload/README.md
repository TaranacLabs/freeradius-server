# Overload harness

Tests for what the server does when requests arrive faster than its worker threads process
them: `max_queue_time` (`src/main/process.c`, documented in `raddb/radiusd.conf.in`),
`session_queues` in the thread pool (`src/main/threads.c`), the overload counters with their
`Overload:` log line and `radmin` `stats queue`, and freeing a request which the thread pool
queue refuses. Not part of upstream's `make test`.

## Running

Build and install the branch (`make install`), then, anywhere with `radiusd`, `radmin` (with
rlm_python3) and `python3`:

    ./run.sh <workdir> [burst retransmit running noqueuetime clamp continuation mixed status maxreq queuefull]

Everything is on 127.0.0.1 ports 18120 (auth) and 18130 (acct), so no capability is needed:

    docker run --rm --network none -v "$PWD:/h:ro" <image> /h/run.sh /tmp/w

Each scenario starts its own radiusd with **one** worker thread and an rlm_python3 module which
sleeps for `NAS-Port` milliseconds and then accepts. The module writes one line per call to
`seen.tsv`; with one worker, that file is the order in which requests left the queue. The
packets are built by `overload.py` itself (one socket per request), so State,
Message-Authenticator and retransmissions are exactly what a case needs. Counters are read
with `radmin -e "stats queue"` on a control socket.

Output: `<workdir>/results.tsv` and a directory per scenario with the raddb, `radiusd.log`,
`stdout.log` and `seen.tsv`. Exit status 0 when every case passes. The whole run takes about 5 minutes, most of
it the 60 s flood in `queuefull` and the 10 s waits in `maxreq` and `idle`.

Times are checked against generous bounds (0.3 s over the computed value). Under ASan or
valgrind, or on a loaded host, the timing rows of `burst` and `noqueuetime` may fail without a
defect.

A build without the change ignores `max_queue_time` and `session_queues` (unknown options are
ignored) and has no counters: `burst`, `retransmit`, `running`, `continuation`, `mixed`,
`maxreq`, `queuefull` and `idle` fail against it, and the `queuefull` flood shows the leak (about
130 MB of growth in 55 s, against a few kB with the fix). `noqueuetime`, `status` and the
`_off` rows pass on any build: they guard against regressions.

## Scenarios

- `burst` — `max_queue_time = 2`, 60 Access-Requests of 100 ms each at once: some are
  answered, the rest expire, answered + `expired_auth` = sent, the slowest reply comes within
  Q + service, every request which reached the module was answered, and the warning is logged.
- `retransmit` — Q = 1: B waits behind a 1.5 s request and expires; its retransmission (the
  same octets) is a new request and is answered; B reaches the module once.
- `running` — Q = 1: a request which runs for 3 s (a push wait) is answered; the one queued
  behind it expires.
- `noqueuetime` — `max_queue_time = 0`: 40 requests of 100 ms are all answered, the last one
  after about 4 s; nothing expires.
- `clamp` — `max_queue_time = 30` with `max_request_time = 30` is forced to 29 by `-XC`.
- `continuation` — `session_queues = yes`, while one 400 ms request runs, in this order: 3 new
  Access-Requests, 3 Accounting-Requests, 2 new, 3 with State and a Message-Authenticator made
  with the wrong secret, 3 with State and none, 5 with State and a valid one. The dequeue order
  is the 5 valid continuations first, then everything else in arrival order, accounting
  included; the forged ones are run by the refused server and get no reply.
  `continuation_off` (without the option): arrival order on the auth queue, accounting last.
- `mixed` — Q = 2, 50 Access-Requests and 100 Accounting-Requests of 40 ms interleaved:
  answered + expired = sent, and accounting gets between 0.4 and 0.85 of the answers. It is 2/3
  of what is sent, but when both sockets are backlogged (a slow main thread, e.g. under ASan)
  the main thread reads them in turn, and its share of the queue is nearer 1/2. `mixed_off`
  records the starting point: accounting gets almost none.
- `status` — `session_queues = yes`: a Status-Server sent after 10 new and 3 continuing
  Access-Requests is answered before any of them.
- `maxreq` — `max_requests = 5`: answered + `max_requests_auth` = sent; the `Overload:` line
  appears within 10 s with the same count, no new line while nothing changes, and one more at
  exit.
- `idle` — in debug mode, with `-X` (no threads) and with `-f -xx`: the idle server prints
  "Ready to process requests" (it does so only when no timer is pending) and does not wake up
  for 22 s; a burst against `max_requests = 2` gives one `Overload:` line 10 s after the drop,
  then "Ready to process requests" again, and no further line while idle.
- `queuefull` — `max_queue_size = 2`: answered + `queue_full_auth` = sent; then 400
  Access-Requests/s for 60 s against a worker which handles 50/s: the refusals are counted, and
  the RSS of radiusd grows by less than 16 MiB between 5 s and 59 s.
