# CSE 406 — Cyber Security Sessional

Coursework for **CSE 406: Cyber Security Sessional** (BUET, Department of Computer Science and Engineering). This repository collects the two offline assignments, two online tasks, and the term project completed for the course.

Each piece of work lives in its own folder with its own README explaining the task, the files, and how to run them.

## Repository structure

| Folder | Topic | Language |
|---|---|---|
| [`Offline-1/`](Offline-1/) | AES encryption + Diffie–Hellman key exchange | Python |
| [`Offline-2/`](Offline-2/) | Side-channel timing attack | Python |
| [`Online-1/`](Online-1/) | Stack buffer overflow with canary bypass | Python + C |
| [`Online-2/`](Online-2/) | Web security: SQL injection, stored XSS, XSS→CSRF | SQL |
| [`Term-Project/`](Term-Project/) | ICMP redirect & ping-spoofing attacks and defenses | Python |

---

## Offline 1 — AES + Diffie–Hellman

A symmetric-key cryptosystem. Two parties agree on a shared key using **Diffie–Hellman** over a finite field, then use it for **AES** encryption/decryption, demonstrated over a TCP socket.

- AES-128/192/256: key schedule, round transformations, ECB and CBC modes, PKCS#7 padding, timing.
- Diffie–Hellman: Miller–Rabin primality testing, safe-prime and generator generation, timing for k = 128/192/256.
- Alice/Bob socket programs that derive the shared key and exchange an encrypted message.

See [`Offline-1/README.md`](Offline-1/README.md) for details and run commands.

## Offline 2 — Side-Channel Timing Attack

Recovers a secret 4-digit PIN from a verification server that checks the PIN digit by digit and returns early on the first wrong digit. By averaging response times per candidate digit at each position, the exploit recovers the PIN one digit at a time and plots the timing evidence.

See [`Offline-2/README.md`](Offline-2/README.md).

## Online 1 — Stack Buffer Overflow

Exploits a stack buffer overflow in a vulnerable C program guarded by a stack canary. The exploit overflows the buffer, rewrites the canary with its correct value so the check passes, and overwrites the return address to run injected shellcode that spawns a shell.

See [`Online-1/README.md`](Online-1/README.md).

## Online 2 — Web Security (SQLi / XSS / CSRF)

Attacks a deliberately vulnerable "Student Portal" web app whose login form is injectable. The solution enumerates the database, extracts every student's marks and computes the average, plants a stored XSS payload via a stacked SQL statement, and chains that XSS into a CSRF request against a Student Chat service.

See [`Online-2/README.md`](Online-2/README.md).

## Term Project — ICMP Redirect & Ping-Spoofing

A network-security study of two ICMP-based attacks on a local lab network, with detection and mitigation. The attacks run in a Mininet topology (and a real two-device LAN variant), with a host-level IDS and switch/kernel defenses that make them fail.

See [`Term-Project/README.md`](Term-Project/README.md).

---

## Running the code

Each task targets Linux and its own dependencies (Python standard library, Scapy, Mininet, `requests`, `matplotlib`, `BitVector`, a C compiler, etc.). Install per-task requirements as noted in each folder's README, and run the attack/lab scripts only against hosts and services you control.

## Note on included files

Everything here was uploaded through GitHub's web interface, so some large or binary files that belong to a task are referenced but not stored in the repo:

- Offline 1: the two source research papers (Sabharwal) are linked rather than committed.
- Offline 2: the target-server binaries are provided separately (one exceeds GitHub's upload limit).
- Online 2: the lab target (a Docker image tar + spec PDF) is distributed as a password-protected archive.
- Term Project: the final report PDF lives in the project's Google Drive.

## Academic integrity

This is coursework completed for CSE 406. It is shared for reference and portfolio purposes. Please follow your own institution's academic-integrity policies — do not copy it for a graded submission.
