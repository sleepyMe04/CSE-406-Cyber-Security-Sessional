# Offline 1: AES + Diffie-Hellman Cryptosystem

A symmetric-key cryptosystem: the two parties agree on a shared key with **Diffie-Hellman**, then use it for **AES** encryption and decryption over a TCP socket. The full task description is in [CSE406_Assignment_v2.pdf](CSE406_Assignment_v2.pdf).

## Files

| File | What it does |
|---|---|
| `2105114_aes.py` | AES (128/192/256-bit keys): key schedule, round transformations, ECB and CBC modes, PKCS#7 padding, timing |
| `2105114_dh.py` | Diffie-Hellman: Miller-Rabin primality test, safe-prime and generator generation, key exchange, timing report for k = 128/192/256 |
| `2105114_alice.py` | Sender: generates P, g, A, sends them to Bob, derives the shared AES key and sends the CBC ciphertext |
| `2105114_bob.py` | Receiver: replies with B, derives the same key and decrypts the ciphertext |
| `2105114_helper.py` | Length-prefixed send/receive helpers for the socket |
| `aes_helpers.py` | Provided by the course: S-box, inverse S-box, Rcon, MixColumns matrices, GF(2^8) multiplication |
| `sampleio 2.png` | Sample output of the AES/CBC run |

## How to run

```bash
pip install BitVector

# Task 1: AES demo (ECB and CBC)
python3 2105114_aes.py

# Task 2: Diffie-Hellman timing report
python3 2105114_dh.py

# Task 3: whole cryptosystem over sockets (two terminals)
python3 2105114_bob.py      # start Bob first
python3 2105114_alice.py "your message"
```

## Notes

- **Keys of other lengths:** keys shorter than 16 bytes are padded with zero bytes; longer keys are truncated down to the nearest valid AES size (16, 24 or 32 bytes).
- **AES key from the shared secret:** the low k bits of the Diffie-Hellman shared secret s.
- **Diffie-Hellman primes:** P is a safe prime (P = 2q + 1, q prime), so g is a generator when g^2 and g^q are both not 1 mod P.

![Sample output](sampleio%202.png)
