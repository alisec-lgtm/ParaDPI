# ParaDPI – Architecture

ParaDPI is a **parallel and distributed Deep Packet Inspection (DPI) engine** written in Java 17.
It reads an offline packet capture (PCAP), looks inside every packet's payload for known
attack strings (rules), and reports alerts. The work is split across **threads** (inside one
process) and across **processes / machines** (MPI, sockets or simulated ranks).

## 1. Data flow (one picture)

```
                 +-------------+     +----------------+     +---------------------+
 capture.pcap -> |  PcapReader | --> |  PacketParser  | --> | Packet (5-tuple +    |
                 | (pkts lib)  |     | (pkts lib)     |     | payload bytes)       |
                 +-------------+     +----------------+     +----------+----------+
                                                                       |
                                    symmetric flow hash % N            v
                           +-------------------+-------------------+-------------------+
                           |  queue 0          |  queue 1          |  queue N-1        |
                           |  WorkerTask 0     |  WorkerTask 1     |  WorkerTask N-1   |
                           |  Inspector        |  Inspector        |  Inspector        |
                           +---------+---------+---------+---------+---------+---------+
                                     \                   |                   /
                                      +---------> AlertCollector <----------+
                                                  (merge + sort)
                                                        |
                                                        v
                                              report / GUI table / CSV
```

## 2. Packages

| Package | Responsibility |
|---|---|
| `model` | Plain data classes: `Packet`, `FlowKey`, `Rule`, `Alert`, `Severity`, `RuleProtocol` |
| `rules` | `RuleLoader` reads and validates `rules/*.rules`; bad lines raise `RuleValidationException` and are reported, never fatal |
| `match` | `MatcherFactory` builds two Aho-Corasick automata (case-sensitive / case-insensitive); `Inspector` applies them to one packet |
| `pcap`  | `PcapReader` (file checks, magic number, link type, reading loop), `PacketParser` (Ethernet → IPv4 → TCP/UDP), `PcapWriter` + `FrameBuilder` (write test captures) |
| `engine`| `SequentialEngine` (single-thread baseline), `ThreadedEngine` (producer-consumer thread pool), `WorkerTask`, `EngineResult` |
| `dist`  | `Transport` interface with `LocalTransport`, `SocketTransport`, `MpiTransport`; `Coordinator` (rank 0), `RankWorker` (ranks 1..N-1), `Wire` (serialization) |
| `bench` | `SyntheticPcapGenerator`, `Benchmark` (timings, speedup, efficiency, CSV, correctness check) |
| `gui`   | `MainWindow` (Swing) |
| root    | `Main` – the command line entry point |

## 3. Aho-Corasick (how the matching works)

Checking every rule pattern against every payload one by one costs *O(payload × patterns)*.
Aho-Corasick checks **all patterns in one pass** over the payload: *O(payload + matches)*.

1. **Trie.** All patterns are inserted into a tree of characters. Example patterns
   `he`, `she`, `his`, `hers` share prefixes (`h` → `e` → `r` → `s`).
2. **Failure links.** For every trie node we pre-compute where to jump when the next
   character does not fit: the longest proper suffix of the current text that is also a
   prefix in the trie. (After reading `sh` and failing, we jump to node `h`.) This is
   like the KMP failure function, but for many patterns at once.
3. **Output links.** A node also remembers which patterns end there, including patterns
   reached through failure links (node `she` also outputs `he`).
4. **Scanning.** We walk the payload one character at a time, following trie edges or
   failure links. We never move backwards in the text, so the cost is linear.

We use the well-known library `org.ahocorasick:ahocorasick` (Robert Bor) for the automaton.
Our own code decides what text to feed it and what to do with the matches:

* Payload bytes are converted to a `String` with **ISO-8859-1**, which maps every byte
  0–255 to exactly one char. No byte is lost or changed, so binary payloads are safe.
* We build **two automata**: one for case-sensitive patterns and one for case-insensitive
  ones. For the second one we lowercase the patterns and the payload (ASCII only) once.
* After a pattern is found we check the rule's **protocol** and **destination port**
  before raising an alert. One packet raises **at most one alert per rule**.

**Why the automaton is thread-safe:** it is built completely before any worker starts and
is never modified afterwards (read-only). Each `parseText` call keeps its walking state in
local variables, so many threads can scan with the same automaton at the same time
without locks.

## 4. Level 1 parallelism – threads (`ThreadedEngine`)

* **Producer-consumer.** One *reader/dispatcher* thread reads packets and puts each one
  into the bounded `BlockingQueue` of one worker. *N* worker threads take packets out and
  inspect them.
* **Bounded queues** (default 1024 packets each) give back-pressure: if workers are slow,
  the reader blocks instead of filling the memory.
* **Flow affinity.** The worker is chosen by `symmetricFlowHash % N`, so all packets of
  one connection go to the same worker (needed later for stream reassembly / stateful
  rules, and good for CPU cache).
* **Symmetric hash.** The two endpoints `(ip, port)` are put in a fixed order before
  hashing, so `A→B` and `B→A` (request and reply) give the same hash.
* **No shared mutable state.** Each worker has its own queue, its own alert list and its
  own counters. Only the read-only automaton is shared. Global counters use `AtomicLong`.
* **Shutdown with a poison pill.** After the last packet the reader puts a special
  `POISON` packet into every queue; a worker that takes it finishes. Then the engine
  joins the threads and merges the per-worker alert lists, sorted by
  `(packet index, rule id)` so the output is identical for any number of threads.
* `InterruptedException` is never swallowed: the interrupt flag is restored and the run
  is stopped.

## 5. Level 2 parallelism – distributed ranks (`dist` package)

```
 rank 0 (Coordinator)                         rank 1..N-1 (RankWorker)
 ---------------------                        ------------------------
 send CONFIG (rules text, threads)   ----->   build automaton, start ThreadedEngine
 read PCAP, batch 1000 packets per
 destination rank (flowHash % (N-1))
 send BATCH ...                      ----->   decode batch, submit to ThreadedEngine
 send END                            ----->   finish engine
 receive RESULT                      <-----   send alerts + statistics
 merge + sort all alerts
```

* The **`Transport` interface** has only `rank()`, `size()`, `send(dest, bytes)`,
  `receive(source)` and `close()`. Coordinator and worker code do not know whether the
  bytes travel by MPI, TCP sockets or an in-memory queue.
  * `MpiTransport` – MPJ Express (`MPI.COMM_WORLD.Send/Recv`). All MPI calls live here.
  * `SocketTransport` – plain TCP; rank 0 listens, workers connect (star topology).
  * `LocalTransport` – ranks are threads in one JVM, messages go through bounded queues.
    Used for tests and as a fallback when MPI is not available.
* **Two-level routing.** Rank = `flowHash % (N-1) + 1`; inside a rank the thread is chosen
  with a *re-mixed* hash. Re-mixing matters: every packet arriving at rank 1 has the same
  remainder `flowHash % (N-1)`, so using the plain hash again would leave some threads idle.
* **Serialization (`Wire`)** uses `DataOutputStream`: a 1-byte message type, then for each
  packet: index, timestamp, 5-tuple and payload length + bytes. Alerts are sent as
  `(packet index, timestamp, 5-tuple, rule id)`; rank 0 looks the rule up again by id.
* The rules are sent from rank 0 inside the CONFIG message, so worker machines do not
  need a copy of the rules file.

## 6. Correctness strategy

`SequentialEngine` is the simplest possible loop (one thread, no queues). Every other
mode (threads, local ranks, socket ranks, MPI ranks) must give the **exact same sorted
alert list**. The unit tests and the benchmark both check this.

## 7. Known limitations (by design)

* **No TCP stream reassembly.** Each packet is inspected alone, so a pattern split across
  two TCP segments is missed.
* IPv4 only (IPv6, VLAN, ARP, ... are counted as *skipped*); IP fragments are skipped.
* Ethernet link type only, classic `.pcap` (not `.pcapng`), offline files only.
* Literal string patterns only (no regex), no decoding (gzip, chunked, URL-encoding, TLS).
