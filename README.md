# ParaDPI – Parallel and Distributed Deep Packet Inspection (Java 17)

ParaDPI reads an offline packet capture (`.pcap`), searches every packet's payload for
known attack strings with the **Aho-Corasick** algorithm, and reports alerts. The work
runs in parallel on two levels:

1. **Shared memory:** a pool of worker threads inside one process (producer-consumer).
2. **Distributed:** several processes ("ranks"), each with its own thread pool, over
   **MPI (MPJ Express)**, plain **TCP sockets**, or **simulated ranks** in one JVM.

Every parallel mode is checked against a simple single-threaded baseline: they must
