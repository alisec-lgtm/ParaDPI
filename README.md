# ParaDPI – Parallel and Distributed Deep Packet Inspection (Java 17)

ParaDPI reads an offline packet capture (`.pcap`), searches every packet's payload for
known attack strings with the **Aho-Corasick** algorithm, and reports alerts. The work
runs in parallel on two levels:

1. **Shared memory:** a pool of worker threads inside one process (producer-consumer).
2. **Distributed:** several processes ("ranks"), each with its own thread pool, over
   **MPI (MPJ Express)**, plain **TCP sockets**, or **simulated ranks** in one JVM.

Every parallel mode is checked against a simple single-threaded baseline: they must
produce exactly the same alerts.

* Design and the Aho-Corasick explanation: [ARCHITECTURE.md](ARCHITECTURE.md)
* What each team member presents: [MODULES.md](MODULES.md)

---

## 1. Requirements

* **JDK 17 or newer** (tested with Temurin JDK 21 on Windows 10). `java -version` must work.
* **No Maven installation needed:** the Maven Wrapper (`mvnw` / `mvnw.cmd`) downloads
  Maven 3.9 automatically on the first build (needs internet once).
* For real MPI runs only: **MPJ Express 0.44** (see section 6.3).

## 2. Build and test (one command each)

```
Windows:   mvnw.cmd package          Linux/macOS:   ./mvnw package
```
This compiles, runs all unit tests, and creates **`target/paradpi.jar`** (one runnable jar
with all libraries inside). Tests only: `mvnw.cmd test`.

## 3. Quick start

```
# 1. create a test capture (100,000 packets, about 5% contain attacks)
java -jar target/paradpi.jar generate --out samples/demo.pcap --packets 100000

# 2. inspect it with 4 threads
java -jar target/paradpi.jar inspect --pcap samples/demo.pcap --rules rules/default.rules --threads 4

# 3. open the GUI (double-clicking paradpi.jar does the same)
java -jar target/paradpi.jar gui
```

## 4. Command line reference

| Command | Purpose |
|---|---|
| `inspect --pcap F --rules R [--mode seq\|threads\|ranks] [--threads N] [--ranks N] [--batch N] [--queue N] [--csv out.csv] [--show N]` | Inspect a capture. `seq` = single-threaded baseline, `threads` = thread pool (default), `ranks` = simulated distributed ranks, each with `--threads` threads. |
| `generate --out F [--packets N] [--flows N] [--malicious PCT] [--seed N] [--no-noise]` | Write a synthetic capture (same seed → same file). |
| `bench --pcap F --rules R [--threads 1,2,4,8] [--ranks 1,2,4] [--rank-threads N] [--runs N] [--csv results/benchmark.csv]` | Speedup / efficiency measurements plus correctness check. |
| `master --pcap F --rules R --workers N [--port 5000] [--threads N]` | Rank 0 of a socket-based distributed run. |
| `worker --host H [--port 5000]` | A worker rank that connects to the master (retries for 30 s). |
| `gui` | Swing user interface: tabs Alerts, Benchmark (table + bar chart) and MPI (MPJ Express), which starts real MPI runs and the 1/2/4-rank MPI benchmark and shows their live output, table and chart. |
| `help` | Usage text. |

MPI runs use the separate entry point `com.paradpi.dist.MpiMain` (section 6.3).

Input validation: files must exist, be readable and non-empty; the PCAP magic number is
checked (both byte orders, micro- and nanosecond variants; PCAPNG gets a clear message);
only Ethernet captures are accepted; threads 1–64; batch > 0; unknown or misspelled options
are rejected. Errors are shown as one line, never as a stack trace. Exit code 0 = ok,
1 = runtime error, 2 = bad command line.

## 5. Rule file format

`rules/default.rules` (26 rules), one rule per line, `#` starts a comment:
```
id|protocol|dstPort|pattern|caseSensitive|severity|description
1001|TCP|80|/etc/passwd|true|HIGH|Path traversal attempt
1002|TCP|80|union select|false|HIGH|SQL injection
1003|ANY|ANY|cmd.exe|false|MEDIUM|Windows shell string
```
Rejected (with a message, the rest still loads): wrong number of fields, non-numeric /
non-positive / duplicate id, protocol not TCP/UDP/ANY, port not 1–65535/ANY, empty or
>256-character pattern, non-Latin-1 characters, caseSensitive not true/false, severity not
LOW/MEDIUM/HIGH. `rules/invalid-examples.rules` demonstrates every case.

The port is compared with the packet's **destination** port. A packet raises at most one
alert per rule.

## 6. Distributed runs

All three variants run the *same* `Coordinator` / `RankWorker` code; only the
`Transport` differs. Rank 0 reads the capture and needs the files; the rules are sent
to the workers inside the first message.

### 6.1 Simulated ranks (one JVM, always available)
```
java -jar target/paradpi.jar inspect --pcap samples/demo.pcap --rules rules/default.rules --mode ranks --ranks 4 --threads 2
```

### 6.2 TCP sockets (separate processes, one PC or several VMs, no MPI needed)
One PC: `scripts\demo-socket.bat 2` (Windows) or `scripts/demo-socket.sh 2`.

Several VMs (same `paradpi.jar` on every VM, Java 17+):
```
VM A (rank 0):  java -jar paradpi.jar master --pcap demo.pcap --rules default.rules --workers 2 --port 5000
VM B, VM C:     java -jar paradpi.jar worker --host <IP of VM A> --port 5000
```
Open TCP port 5000 on VM A's firewall. Only VM A needs the capture and the rules file.

### 6.3 MPI with MPJ Express
1. Download `mpj-v0_44.zip` from <https://sourceforge.net/projects/mpjexpress/files/releases/>
   and unzip it into `tools/` (so `tools/mpj-v0_44/lib/starter.jar` exists), or anywhere and
   set `MPJ_HOME` to that folder.
2. Build the jar (`mvnw.cmd package`).
3. One machine, 4 ranks (multicore device):
   ```
   scripts\run-mpi.bat 4 samples\demo.pcap rules\default.rules 2
   scripts/run-mpi.sh  4 samples/demo.pcap rules/default.rules 2
   ```
   which runs `java -jar %MPJ_HOME%\lib\starter.jar -np 4 -dev multicore -cp target\paradpi.jar com.paradpi.dist.MpiMain --pcap ... --rules ... --threads 2`.
4. MPI benchmark with **1, 2 and 4 ranks** (1 warm-up run discarded + 5 measured runs each,
   median reported, alerts compared with the sequential engine):
   ```
   scripts\bench-mpi.bat samples\demo.pcap rules\default.rules 2 5
   scripts/bench-mpi.sh  samples/demo.pcap rules/default.rules 2 5
   ```
   Each rank count is one `MpiMain ... --runs 5 --bench-csv results/benchmark-mpi.csv` launch:
   rank 0 loads the packets into memory, then the same MPI processes run the job 6 times
   (worker ranks loop in `RankWorker.serve` until rank 0 sends `SHUTDOWN`). One CSV row per
   rank count is appended to `results/benchmark-mpi.csv`. With `-np 1` there is no worker rank,
   so rank 0 inspects with its own thread pool.

**Running on several VMs (Linux, MPJ "niodev" cluster device)** – from the MPJ Express README:
* Same Java version, the same MPJ Express folder and **the project at the same path** on every VM;
  `MPJ_HOME` and `PATH=$MPJ_HOME/bin:$PATH` set on every VM.
* A `machines` file listing one host name or IP per line (the first is rank 0).
* `mpjboot machines` starts the MPJ daemons on all hosts (over SSH, so set up
  **passwordless SSH** from the first VM to all others); `mpjhalt machines` stops them.
* Firewall: allow the MPJ ports between the VMs – daemon ports **40055, 40052** and mpjrun
  port **40002** (from `$MPJ_HOME/conf/mpjexpress.conf`) plus the ports niodev opens for data;
  on a private lab network it is simplest to allow all traffic between the VMs.
* Run: `DEVICE=niodev MACHINES=machines scripts/run-mpi.sh 4 samples/demo.pcap rules/default.rules 2`
  (uses `mpjrun.sh -np 4 -dev niodev -machinesfile machines ...`). If MPJ picks the wrong
  working directory, add `-wdir /path/to/project` (known MPJ issue).

> **Verified MPI run (2026-12-08):** `scripts\run-mpi.bat 4` on the test machine
> (MPJ Express 0.44, multicore device, JDK 21, 4 ranks = rank 0 + 3 worker ranks x 2
> threads) on the 100,000-frame capture gave **3561 alerts, identical to the sequential
> baseline**, with packets per worker rank 32678 / 34850 / 31453. Two single runs took
> 2650.8 ms (first, cold JVM) and 1216.6 ms. These are single runs (no warm-up, no
> median), so they are not part of the benchmark tables below; the median-based MPI
> benchmark is `scripts\bench-mpi.bat` (step 4). Running across several
> VMs (niodev) has **not** been tested; the steps above come from the MPJ Express README.
> The socket variant (`scripts\demo-socket.bat 2`) gave the same 3561 alerts in 1896.4 ms
> and 1403.8 ms.

## 7. Results

Raw data: `results/benchmark-100k.csv|.txt` and `results/benchmark-1m.csv|.txt`
(reproduce with the `bench` command). Machine: Intel Core i5-8265U
(4 physical cores, 8 logical CPUs with Hyper-Threading), 7.8 GB RAM, Windows 10, JDK 21.
Method: packets read into memory once (file reading excluded), 1 warm-up run discarded,
median of the measured runs, speedup relative to the 1-thread `ThreadedEngine`,
efficiency = speedup / inspecting threads. "ranks" rows are **simulated ranks**
(`LocalTransport`, one JVM, rank 0 only distributes), not MPI.

**100,000-frame capture** (98,981 IPv4 packets, 47.9 MB payload, 26 rules, 5 measured runs):

| config | inspecting threads | median ms | packets/s | speedup vs 1 thread | efficiency | speedup vs sequential | alerts |
|---|---:|---:|---:|---:|---:|---:|---|
| sequential | 1 | 1368.9 | 72,306 | 1.22x | – | 1.00x | 3561 identical |
| threads=1 | 1 | 1673.5 | 59,146 | 1.00x | 1.00 | 0.82x | 3561 identical |
| threads=2 | 2 | 907.0 | 109,129 | 1.85x | 0.92 | 1.51x | 3561 identical |
| threads=4 | 4 | 519.1 | 190,665 | 3.22x | 0.81 | 2.64x | 3561 identical |
| threads=8 | 8 | 427.7 | 231,419 | 3.91x | 0.49 | 3.20x | 3561 identical |
| ranks=2 × 2 threads | 2 | 1003.4 | 98,647 | 1.67x | 0.83 | 1.36x | 3561 identical |
| ranks=3 × 2 threads | 4 | 718.1 | 137,838 | 2.33x | 0.58 | 1.91x | 3561 identical |
| ranks=4 × 2 threads | 6 | 571.8 | 173,092 | 2.93x | 0.49 | 2.39x | 3561 identical |

**1,000,000-frame capture** (989,865 IPv4 packets, 480 MB payload, 3 measured runs, `-Xmx2g`):

| config | inspecting threads | median ms | packets/s | speedup vs 1 thread | efficiency | speedup vs sequential | alerts |
|---|---:|---:|---:|---:|---:|---:|---|
| sequential | 1 | 13472.4 | 73,474 | 1.23x | – | 1.00x | 36266 identical |
| threads=1 | 1 | 16612.0 | 59,588 | 1.00x | 1.00 | 0.81x | 36266 identical |
| threads=2 | 2 | 9674.5 | 102,317 | 1.72x | 0.86 | 1.39x | 36266 identical |
| threads=4 | 4 | 6344.5 | 156,019 | 2.62x | 0.65 | 2.12x | 36266 identical |
| threads=8 | 8 | 4604.6 | 214,972 | 3.61x | 0.45 | 2.93x | 36266 identical |
| ranks=2 × 2 threads | 2 | 11507.9 | 86,016 | 1.44x | 0.72 | 1.17x | 36266 identical |
| ranks=4 × 2 threads | 6 | 6291.5 | 157,335 | 2.64x | 0.44 | 2.14x | 36266 identical |

**Correctness:** in every run of every configuration the full sorted alert list was
identical to the sequential baseline.

**What the numbers say (and why scaling flattens):**
* Up to 4 threads the speedup grows well (3.2x on 100k). From 4 to 8 threads it grows much
  less: the CPU has only **4 physical cores**; threads 5–8 run on Hyper-Threading siblings
  that share the same execution units.
* There is **one reader/dispatcher thread** feeding all workers; it also needs a core, and
  its share of the work cannot be parallelised (Amdahl's law).
* `threads=1` is about 18 % **slower than the sequential baseline**: the same inspection
  work plus handing every packet through a blocking queue to another thread. That is why
  we also report "speedup vs sequential" (the real gain): about **3x with 8 threads**.
* The 1 M capture scales a little worse than the 100k one: ~480 MB of payload in a 2 GB
  heap on a machine with ~1.3 GB of free RAM during the test means more garbage
  collection and memory-bandwidth pressure.
* **Simulated ranks** are slower than threads with the same number of inspecting threads:
  rank 0 must serialize every packet into a batch and each rank deserializes it again
  (extra copies), and rank 0 does not inspect. With 2 ranks there is only one worker rank,
  so it is barely better than 2 plain threads. These rows show the cost of the distributed
  design inside one machine; real gains from ranks need several machines.
* Timings on a laptop vary between runs (an earlier 100k run gave 4.42x for 8 threads);
  min/max columns in the result files show the spread.

## 8. Limitations (honest list)

* **No TCP stream reassembly.** Every packet is inspected on its own, so a pattern split
  across two TCP segments (e.g. `union sel` + `ect`) is **missed**. Out-of-order and
  retransmitted segments are not handled either.
* IPv4 only. IPv6, VLAN-tagged, ARP, ICMP and other frames are counted as *skipped*.
  **IP fragments are skipped** (no reassembly).
* Ethernet link type and classic `.pcap` only (no `.pcapng`, no live capture).
* Literal patterns only: no regular expressions, no decoding (URL-encoding, gzip, chunked
  HTTP, base64), no protocol parsers, **no inspection of encrypted traffic** (HTTPS/SSH
  payloads are opaque).
* Rules check the destination port only; the source port is not considered.
* Payload bytes are scanned as ISO-8859-1 text; case-insensitive matching only folds ASCII A–Z.
* The distributed coordinator (rank 0) reads and serializes all packets alone, so it
  becomes the bottleneck as ranks are added; it does not inspect packets itself.
* The socket transport is a star (workers talk only to rank 0) and is unencrypted and
  unauthenticated – use it only on a trusted lab network.
* The benchmark keeps the whole capture in memory; a 1 M packet capture needs a heap of
  about 2 GB (`java -Xmx2g -jar ...`).

## 9. Libraries

| Library | Version | Purpose |
|---|---|---|
| `io.pkts:pkts-core` (+ `pkts-buffers`) | 3.0.18 | Pure-Java PCAP reading and Ethernet/IPv4/TCP/UDP field access (wrapped by `PcapReader`/`PacketParser`) |
| `org.ahocorasick:ahocorasick` | 0.6.3 | Aho-Corasick automaton (wrapped by `MatcherFactory`/`Inspector`) |
| MPJ Express `mpj.jar` | 0.44 | MPI for Java, only used by `MpiTransport`/`MpiMain`; kept in `lib/repo/` (project-local Maven repository) because it is not on Maven Central (MIT licence); not packed into our jar, `mpjrun` provides it |
| `org.junit.jupiter:junit-jupiter` | 5.14.5 | Unit tests |
| Swing, `java.util.concurrent` | JDK | GUI and threads |

Versions were verified on Maven Central and by building on JDK 21 with `--release 17`.

## 10. Project layout

```
src/main/java/com/paradpi/   model, rules, match, pcap, engine, dist, bench, gui, Main
src/test/java/com/paradpi/   JUnit 5 tests (unit + end-to-end + distributed)
rules/                       default.rules, invalid-examples.rules
scripts/                     run-mpi.bat/.sh, bench-mpi.bat/.sh, demo-socket.bat/.sh
results/                     benchmark CSV and tables (real measurements)
lib/repo/                    MPJ Express API jar in a tiny local Maven repository (compile only)
```
