

import random
import time


class DiffieHellman:
    
    def __init__(self, bits: int, seed: int = None):
        if seed is not None:
            random.seed(seed)
        self.bits = bits
        
        self.P, self._q = self._generate_safe_prime(bits)
        self.g = self._find_generator(self.P, self._q)

    @classmethod
    def from_params(cls, P: int, g: int):
        
        session = cls.__new__(cls)
        session.bits = P.bit_length()
        session.P = P
        session.g = g
        return session

    
    
    @staticmethod
    def _witness_says_composite(n: int, d: int, r: int) -> bool:
       
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            return False
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                return False
        return True

    @classmethod
    def _is_probable_prime(cls, n: int, rounds: int = 20) -> bool:
        if n < 2:
            return False
        if n in (2, 3):
            return True
        if n % 2 == 0:
            return False

        d, r = n - 1, 0
        while d % 2 == 0:
            d //= 2
            r += 1

        return not any(cls._witness_says_composite(n, d, r) for _ in range(rounds))

    @classmethod
    def _generate_safe_prime(cls, bits: int):
        
        while True:
            q = random.getrandbits(bits - 1) | (1 << (bits - 2)) | 1
            if not cls._is_probable_prime(q):
                continue
            P = 2 * q + 1
            if cls._is_probable_prime(P):
                return P, q

    @staticmethod
    def _find_generator(P: int, q: int) -> int:
       
        g = 2
        while True:
            if pow(g, 2, P) != 1 and pow(g, q, P) != 1:
                return g
            g += 1

   
    def generate_private_key(self, bits: int = None) -> int:
    
        bits = bits or self.bits
        return random.getrandbits(bits) | (1 << (bits - 1))

    def compute_public_key(self, private_key: int) -> int:
        return pow(self.g, private_key, self.P)

    def compute_shared_secret(self, other_public: int, own_private: int) -> int:
        return pow(other_public, own_private, self.P)

    @staticmethod
    def derive_aes_key(shared_secret: int, k: int) -> bytes:
        
        key_int = shared_secret & ((1 << k) - 1)
        return key_int.to_bytes(k // 8, "big")



def run_trial(k: int):
    alice = DiffieHellman(k)
    bob = DiffieHellman.from_params(alice.P, alice.g)

    t0 = time.perf_counter()
    Ka = alice.generate_private_key(k)
    A = alice.compute_public_key(Ka)
    t_A = (time.perf_counter() - t0) * 1000.0

    t0 = time.perf_counter()
    Kb = bob.generate_private_key(k)
    B = bob.compute_public_key(Kb)
    t_B = (time.perf_counter() - t0) * 1000.0

    t0 = time.perf_counter()
    s_alice = alice.compute_shared_secret(B, Ka)
    t_s = (time.perf_counter() - t0) * 1000.0
    s_bob = bob.compute_shared_secret(A, Kb)

    assert s_alice == s_bob, "Shared secrets do not match!"
    return t_A, t_B, t_s


def run_demo(trials: int = 5):
    print("Diffie-Hellman key exchange -- timing report")
    print(f"(average over {trials} trials per key size)\n")
    print(f"{'k':>5} | {'A (ms)':>12} | {'B (ms)':>12} | {'shared s (ms)':>14}")
    print("-" * 52)
    for k in (128, 192, 256):
        tA_total = tB_total = ts_total = 0.0
        for _ in range(trials):
            tA, tB, ts = run_trial(k)
            tA_total += tA
            tB_total += tB
            ts_total += ts
        print(f"{k:>5} | {tA_total / trials:>12.4f} | {tB_total / trials:>12.4f} | {ts_total / trials:>14.4f}")
    print()


if __name__ == "__main__":
    run_demo(trials=5)
