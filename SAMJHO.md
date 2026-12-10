# ParaDPI – Team ke liye aasan guide (Roman Urdu)

Ye file sirf hamari team ke liye hai, taa ke har banda project ko apni zubaan mein samajh
sake. Teacher ke liye documents English mein hain: `README.md`, `ARCHITECTURE.md`,
`MODULES.md`. Presentation se pehle ye teeno ek dafa zaroor parh lena.

---

## 1. Project ek line mein

Hum ek **network traffic ki recording** (`.pcap` file) lete hain, har packet ke andar ka data
(payload) dekhte hain ke us mein koi **attack wali string** to nahi (jaise `/etc/passwd`,
`union select`, `mimikatz`), aur milne par **alert** dete hain. Ye kaam **bohat saare threads**
aur **bohat saare processes / computers** mil kar karte hain, isi liye ye PDC project hai.

## 2. Packet ka safar (shuru se aakhir tak)

1. **PcapReader** file kholta hai, check karta hai ke file sahi hai (magic number, Ethernet).
2. **PacketParser** har frame ko todta hai: Ethernet → IPv4 → TCP/UDP → payload.
   Ghalat packets "malformed" gine jaate hain, IPv6/ARP "skipped". Program kabhi crash nahi hota.
3. **FlowKey** banta hai (src IP, dst IP, src port, dst port, protocol) = 5-tuple.
4. **Symmetric hash** se faisla hota hai ke packet kis worker ke paas jayega.
   Request (A→B) aur reply (B→A) dono ek hi worker ke paas jaate hain.
5. **Inspector** Aho-Corasick se payload mein saare patterns ek hi pass mein dhoondta hai.
6. Pattern mila → rule ka protocol aur port check → **Alert**.
7. Saare alerts jama karke **sort** hote hain (packet number, phir rule id), taa ke
   1 thread ho ya 8 threads ya 4 ranks, result hamesha bilkul ek jaisa aaye.

## 3. Aho-Corasick – teacher zaroor poochhega

* Agar 26 patterns hain to seedha tareeqa: har pattern ko alag alag payload mein dhoondo
  = 26 dafa payload parho. Dheema.
* Aho-Corasick: saare patterns ka ek **trie (tree)** banao, phir har node par **failure link**
  lagao ("agar agla character match na ho to kahan jump karna hai"). Phir payload ko
  **sirf ek dafa** shuru se aakhir tak parho aur saare patterns mil jaate hain.
* Misaal: patterns `he, she, his, hers`, text `ushers` → `she`, `he`, `hers` milte hain.
  Ye hamara test `findsOverlappingPatterns` hai.
* Ye **thread-safe** kyun hai? Automaton ek dafa banta hai aur phir sirf **parha** jaata hai.
  Jis cheez ko koi change na kare, use bohat saare threads bina lock ke parh sakte hain.

## 4. Level 1: Threads (ThreadedEngine)

* **Producer–consumer:** ek reader thread (producer) packets parhta hai, har worker ki apni
  **queue** mein daalta hai; workers (consumers) queue se nikaal kar inspect karte hain.
* **Bounded queue (1024):** queue bhar jaaye to reader ruk jaata hai = **back-pressure**,
  memory khatam nahi hoti.
* **Poison pill:** aakhir mein har queue mein ek khaas "POISON" packet daala jaata hai.
  Worker use dekh kar samajh jaata hai ke kaam khatam.
* **Koi shared mutable state nahi:** har worker ki apni list, apna counter. Sirf aakhir
  mein ek dafa `AlertCollector` (synchronized) mein alerts jama karta hai.
* Agar ek worker mein error aaye to wo queue khaali karta rehta hai, warna reader hamesha
  ke liye atak jaata (**deadlock**). Error aakhir mein saaf report hota hai.

## 5. Level 2: Distributed (ranks)

* **Rank 0 (Coordinator):** file parhta hai, har packet ko `hash % (ranks-1) + 1` wale rank
  ko bhejta hai, **1000 packets ka batch** bana kar (har packet alag bhejna bohat mehenga).
* **Rank 1..N-1 (RankWorker):** batch leta hai aur **apne threads** se inspect karta hai
  (do levels of parallelism!). Aakhir mein alerts rank 0 ko wapas bhejta hai.
* **Transport interface:** algorithm ko farq nahi padta ke data kaise ja raha hai:
  * `MpiTransport` → MPJ Express (asal MPI)
  * `SocketTransport` → TCP sockets (alag processes / alag VMs, MPI ke baghair)
  * `LocalTransport` → ek hi program mein threads (testing / fallback)
* Rank ke andar thread chunne ke liye **doosra hash** (secondary hash) use hota hai. Warna
  rank 1 ke saare packets ka `hash % 3` ek jaisa hota aur kuch threads khaali baithe rehte.

## 6. Results – kya bolna hai (imaandari se)

* Har configuration mein alerts **IDENTICAL** aaye (correctness proved).
* 8 threads par 1 thread ke muqable mein ~3.6–3.9x tez, aur sequential ke muqable mein ~2.9–3.2x (README section 7).
* Speedup 8x kyun nahi? Laptop mein **4 asal cores** hain (8 hyper-threads), aur file
  parhne / packets baantne wala **reader sirf ek** hai (Amdahl's law). Queue ka bhi kharcha hai.
* `threads=1` sequential se dheema kyun? Same kaam + queue ke zariye packet ek thread se
  doosre ko dena (overhead). Isi liye hum "vs seq" column bhi dikhate hain.
* Benchmark table ke "ranks" wale results **simulated ranks** ke hain (ek hi JVM).
* **Asal MPI run (MPJ Express, 4 ranks) chal chuka hai:** 3561 alerts, baseline ke bilkul
  barabar; time 2650.8 ms (pehla, cold) aur 1216.6 ms. Ye single runs hain, benchmark nahi.
* Kai VMs par MPI (niodev) test nahi hua; teacher poochhe to sach batao, steps README mein hain.

## 7. Demo ki tarteeb (presentation day)

Pehle ek dafa: `mvnw.cmd package` (build + 60 tests).

1. `java -jar target\paradpi.jar generate --out samples\demo.pcap --packets 100000`
2. Sequential: `java -jar target\paradpi.jar inspect --pcap samples\demo.pcap --rules rules\default.rules --mode seq --show 5`
3. Threads: same command `--threads 8` → time kam, alerts same (3561).
4. Ghalat rules ka demo: `--rules rules\invalid-examples.rules` → 8 lines reject, program chalta rehta hai.
5. Distributed: `--mode ranks --ranks 4 --threads 2`, phir `scripts\demo-socket.bat 2` (3 alag processes).
6. MPI: `scripts\run-mpi.bat 4` (ye chal chuka hai, 3561 alerts aate hain).
   MPI benchmark (1, 2 aur 4 ranks, har ek ka 1 warm-up + 5 runs, median): `scripts\bench-mpi.bat`
   → result `results\benchmark-mpi.csv` mein. Workers `RankWorker.serve()` mein loop karte hain
   jab tak rank 0 `SHUTDOWN` message na bheje.
7. GUI: `java -jar target\paradpi.jar gui` → Run Inspection, table sort, Run Benchmark (table + bar chart).
   **"MPI (MPJ Express)" tab:** "Run MPI inspection" (ranks chuno) aur "Run MPI benchmark (1, 2, 4 ranks)".
   GUI andar se wahi MPJ command chalata hai jo `scripts\run-mpi.bat` chalata hai (alag process,
   `ProcessBuilder`), output live dikhata hai, phir `results\benchmark-mpi.csv` ko table aur
   chart mein dikhata hai. "Stop" button process band kar deta hai.
   Sawal: *GUI ke andar hi MPI kyun nahi?* → MPJ Express ranks ke liye apna JVM khud start karta
   hai (`starter.jar`), is liye GUI use alag process ki tarah chalata hai.
8. `results\benchmark-100k.txt` aur `results\benchmark-1m.txt` dikhao.

## 8. Kaun kya present karega

`MODULES.md` dekho: Member 1 = PCAP/parsing, Member 2 = rules + Aho-Corasick + GUI,
Member 3 = threads + benchmark, Member 4 = distributed/MPI. Har hisse ke neeche
"Likely questions" ke jawab bhi likhe hain.

## 9. Limitations – khud batao, teacher ke poochhne se pehle

* TCP reassembly nahi: agar `union sel` ek packet mein aur `ect` doosre mein ho to miss hoga.
* IPv6, IP fragments, encrypted (HTTPS) traffic inspect nahi hota.
* Sirf seedhi strings (regex nahi).
* Rank 0 akela file parhta hai, zyada ranks par wahi bottleneck banta hai.
