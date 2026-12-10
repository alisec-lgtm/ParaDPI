# ParaDPI – Modules and who presents what

This file splits the project into **four parts, one per team member**. Each part lists
the files, what they do, the ideas to explain, a demo command and questions the
teacher may ask (with short answers). Read `ARCHITECTURE.md` first for the big picture.

All commands assume you are in the project folder and have built the jar once with
`mvnw.cmd package` (Windows) or `./mvnw package` (Linux/macOS).

---

## Member 1 – Packet input: PCAP reading, parsing, flows

**Files:** `pcap/PcapReader.java`, `pcap/PacketParser.java`, `pcap/ReadStats.java`,
`pcap/PacketSource.java`, `pcap/PacketSink.java`, `pcap/PcapWriter.java`,
`pcap/FrameBuilder.java`, `bench/SyntheticPcapGenerator.java`,
`model/Packet.java`, `model/FlowKey.java`

**What it does.** `PcapReader` opens a classic `.pcap` file, checks it (exists, not empty,
magic number, Ethernet link type) and reads every frame with the pure-Java **pkts**
library. `PacketParser` turns each frame into our own `Packet` (5-tuple + payload) or
counts it as *skipped* (ARP, IPv6, ICMP, IP fragments) or *malformed* (broken header
lengths, frames cut inside a header, incomplete last record). Nothing ever crashes the
program. `SyntheticPcapGenerator` writes realistic test traffic (HTTP, HTTPS, DNS, SSH,
FTP, both directions, a chosen % of attacks, some noise frames) so we can test without
real captures.

**Ideas to explain**
* PCAP layout: 24-byte global header, then `16-byte record header + frame` repeated.
* Magic number tells byte order and µs/ns timestamps: `a1b2c3d4`, `d4c3b2a1`, `a1b23c4d`, `4d3cb2a1`.
* Frame layout: Ethernet (14 B) → IPv4 (IHL×4 B, at least 20) → TCP (data offset×4) / UDP (8) → payload.
* **Why we check raw bytes ourselves on top of the library:** testing showed pkts accepts
  an IPv4 header length of 12 bytes (gives port 0), calls a frame cut inside the IP
  header "not IPv4", stops silently at a broken last record, and returns nanoseconds for
  nanosecond files. We fixed each case and wrote a test for it.
* The 5-tuple and the **symmetric flow hash** (`FlowKey.symmetricHash`): sort the two
  endpoints, then hash, so A→B and B→A give the same number. MurmurHash3 `fmix32`
  spreads the bits evenly.

**Demo**
```
java -jar target/paradpi.jar generate --out samples/demo.pcap --packets 100000
java -jar target/paradpi.jar inspect --pcap samples/demo.pcap --rules rules/default.rules --mode seq --show 5
```
Point at the counters: parsed / skipped / malformed.

**Likely questions**
* *Why a symmetric hash?* So the request and the reply of one connection go to the same
  worker; needed for any per-flow state (e.g. future stream reassembly).
* *What happens with a corrupted file?* Header problems give a clear error message; a
  broken packet is counted as malformed and reading continues.
* *Why not IPv6?* Out of scope for the time we had; IPv6 frames are counted as skipped.
* *Why ISO-8859-1 later?* It maps every byte 0–255 to exactly one char, so no byte is lost.

---

## Member 2 – Rules and Aho-Corasick matching (+ GUI)

**Files:** `rules/RuleLoader.java`, `rules/RuleSet.java`, `rules/RuleValidationException.java`,
`model/Rule.java`, `model/RuleProtocol.java`, `model/Severity.java`, `model/Alert.java`,
`match/MatcherFactory.java`, `match/RuleMatcher.java`, `match/Inspector.java`,
`rules/default.rules`, `rules/invalid-examples.rules`, `gui/MainWindow.java`, `gui/AlertTableModel.java`, `gui/MpiPanel.java`, `gui/BarChart.java`

**What it does.** `RuleLoader` reads `id|protocol|dstPort|pattern|caseSensitive|severity|description`
lines, validates every field and rejects bad lines with a message (never crashes).
`MatcherFactory` builds **two Aho-Corasick automata** (one case-sensitive, one
case-insensitive on lowercased text) using the `org.ahocorasick` library. `Inspector`
scans a payload once per automaton, then checks protocol and destination port, and
raises at most one alert per rule per packet. The Swing GUI runs everything on a
`SwingWorker` so the window never freezes.

**Ideas to explain**
* **Aho-Corasick** = trie of all patterns + failure links (like KMP for many patterns) +
  output links. One pass over the text finds all patterns: O(text + matches) instead of
  O(text × patterns). See `ARCHITECTURE.md` §3 for the he/she/his/hers example (our
  test `findsOverlappingPatterns` uses exactly that example).
* Overlapping matches are kept on purpose (no `ignoreOverlaps`), otherwise a rule could be missed.
* **Thread safety:** the automaton is built once, then only read. Read-only shared data
  needs no locks.
* Validation rules: 7 fields, positive unique id, TCP/UDP/ANY, port 1–65535 or ANY,
  pattern 1–256 single-byte chars, true/false, LOW/MEDIUM/HIGH.

**Demo**
```
java -jar target/paradpi.jar inspect --pcap samples/demo.pcap --rules rules/invalid-examples.rules --show 0
java -jar target/paradpi.jar gui
```
In the GUI: run an inspection, sort the alert table by Severity, save the CSV. The
"MPI (MPJ Express)" tab (`gui/MpiPanel.java`, `gui/BarChart.java`) starts the MPJ launcher as a
separate process (`ProcessBuilder`), shows its output line by line and reads
`results/benchmark-mpi.csv` into a table and a bar chart.

**Likely questions**
* *Why two automata?* Case-insensitive patterns must match `UNION SELECT` and `union select`;
  we lowercase the payload once for them, while case-sensitive ones see the original text.
* *Why check port/protocol after the match?* The pattern scan is the expensive part and
  covers all rules at once; header checks are cheap and only run for hits.
* *Can a pattern split over two packets be found?* No – no TCP reassembly (documented limitation).
* *Why does the GUI start MPI as a separate process?* MPJ Express must start its own JVM
  for the ranks (`starter.jar`), so the GUI runs the same command as `scripts\run-mpi.bat`.
* *Why is the GUI not frozen during a run?* Work runs in `SwingWorker.doInBackground()`;
  only `done()` touches Swing components, on the event dispatch thread.

---

## Member 3 – Shared-memory parallelism: the thread pool (+ benchmark)

**Files:** `engine/ThreadedEngine.java`, `engine/WorkerTask.java`, `engine/AlertCollector.java`,
`engine/SequentialEngine.java`, `engine/EngineResult.java`, `engine/InspectionEngine.java`,
`engine/Reports.java`, `bench/Benchmark.java`

**What it does.** `SequentialEngine` is the simple single-threaded baseline. `ThreadedEngine`
is a **producer-consumer** pipeline: the reader thread puts each packet into the bounded
queue of the worker chosen by `symmetricHash % N`; N `WorkerTask`s take packets, inspect
them, and keep alerts in private lists; a **poison pill** ends each worker; alerts are
merged and sorted. `Benchmark` measures speedup and checks correctness.

**Ideas to explain**
* Bounded `ArrayBlockingQueue` → **back-pressure**: a full queue blocks the reader, so memory stays bounded.
* One queue per worker + flow hash → **flow affinity** and no shared mutable state.
* Shared things are either read-only (automaton), thread-safe (`AlertCollector` is
  `synchronized`, called once per worker) or atomic (`AtomicLong` counters).
* **Poison pill** shutdown; `InterruptedException` is passed on, never swallowed.
* If inspection throws, the worker remembers the error but keeps draining its queue
  (otherwise the reader would block forever = deadlock), and `finish()` reports it.
* Sorting by (packet index, rule id) makes output identical for any thread count.
