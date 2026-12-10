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

