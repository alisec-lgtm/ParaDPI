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
