# QSA-14B technical assessment

A socket can belong to the caller even when a library operation uses it. The tests examined address handling and which party must close a borrowed socket after a failed listen. The result covers the tested socket operations. A complete authenticated connection has its own TLS evidence.

[Read the Networking assessment](../../../../Assurance-Reports/Components/Networking.md#4-final-technical-security-assessment) · [Decision record](../../../qualification-status.json#L762)

The tested foundation contracts have positive implementation evidence at the identified source and configuration. Acceptance is limited to the measured and verified properties.

## Findings

- GCC -fanalyzer reported descriptor ownership at socketbase.c:747 in qsc_socket_listen. Source inspection shows it operates on a borrowed const socket and does not acquire a descriptor; no leak is established in this function itself. Blocking server wrappers return errors without locally disposing the caller-owned source; caller cleanup and documented ownership require reconciliation before disposition.
- socketbase.c:2507 ignores the eventfd read result. Review wakeup return/error handling and verify intended lifecycle. Not an established runtime defect from current evidence.
- The TSan address-only workload does not qualify socket concurrency.
- Shared compilation diagnostic: testutils.c:280 ignores fgets return value in the existing interactive helper. Not exercised by the noninteractive driver; review separately without modifying protected tests.
- All fourteen distinct configuration targets passed. Windows IPv6, failed listen/caller close and IOCP idle wake/destroy tests passed; AppleClang IPv6 and caller cleanup tests passed.
- GCC qsc_socket_listen descriptor diagnostic is consistent with caller ownership: the const socket is borrowed, the function acquires no new descriptor, and the tested failed-listen caller closes successfully. The low-level listen contract preserves caller ownership.
- Linux eventfd read return-value warning not established as a runtime defect; wakeup contract tested, but interrupted/error read paths are unverified. Existing qsc_async_launch_thread joins before returning, so the POSIX wake fixture does not establish simultaneous wait/wake behaviour.

## Remaining acceptance obligations

- IOCP overlapped send/receive/cancellation, concurrent wait/wake and socket lifecycle, socketclient/socketserver/netutils residual coverage and fault injection remain open.
- Resolve eventfd fault handling disposition with further targeted review; no unsupported clean-static-analysis claim.

[Initial review](collective-review.json) | [Supplemental review](supplemental-review.json) | [Primary evidence](../Results/README.md)
