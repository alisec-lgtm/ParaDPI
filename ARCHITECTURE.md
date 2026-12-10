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

