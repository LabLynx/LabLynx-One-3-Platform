# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""How long transactions wait for the audit chain's one lock (#103 R107 (7)).

Every audit entry is chained under one site-wide lock (pg_advisory_xact_lock 7031001), held to the end of the
transaction. Since every view, search, download, export and printable copy of records is an entry (R107), reads now
wait for that lock as writes do. This is the published measurement of that wait: before a transaction's first append,
db.Tx takes the lock itself and times only the wait, and the time goes here. GET /metrics publishes it (WEB-07):

    oap_audit_lock_wait_seconds_bucket{le="..."}   how many waits were at most that long (a Prometheus histogram)
    oap_audit_lock_wait_seconds_sum                 the total time waited
    oap_audit_lock_wait_seconds_count               how many transactions took the lock
    oap_audit_lock_wait_seconds_max                 the longest wait since the process started

The numbers are this process's own, from its start, as every counter of /metrics is. Nothing opens the database to
measure it: the time is taken where the lock is taken."""
import threading

LOCK_KEY = 7031001
TAKE = "SELECT pg_advisory_xact_lock(7031001)"
BUCKETS = (0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)


class LockWait:
    def __init__(self):
        self._lock = threading.Lock()
        self.reset()

    def reset(self):
        with self._lock:
            self.counts = [0] * len(BUCKETS)
            self.total, self.n, self.most = 0.0, 0, 0.0

    def add(self, seconds):
        with self._lock:
            for i, le in enumerate(BUCKETS):
                if seconds <= le:
                    self.counts[i] += 1
            self.total += seconds
            self.n += 1
            self.most = max(self.most, seconds)

    def text(self):
        with self._lock:
            lines = ["# HELP oap_audit_lock_wait_seconds How long a transaction waited for the audit chain's lock "
                     "(#103 R107 (7))", "# TYPE oap_audit_lock_wait_seconds histogram"]
            lines += ['oap_audit_lock_wait_seconds_bucket{le="%s"} %d' % (le, c) for le, c in zip(BUCKETS, self.counts)]
            lines += ['oap_audit_lock_wait_seconds_bucket{le="+Inf"} %d' % self.n,
                      "oap_audit_lock_wait_seconds_sum %.6f" % self.total,
                      "oap_audit_lock_wait_seconds_count %d" % self.n,
                      "# TYPE oap_audit_lock_wait_seconds_max gauge",
                      "oap_audit_lock_wait_seconds_max %.6f" % self.most]
            return "\n".join(lines) + "\n"


WAITS = LockWait()
