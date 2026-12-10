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

