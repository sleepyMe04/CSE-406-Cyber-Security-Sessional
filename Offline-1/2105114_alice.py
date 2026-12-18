

import importlib.util
import json
import os
import socket
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
HOST = "127.0.0.1"
PORT = 65432
KEY_BITS = 128
DH_PARAM_BITS = 128 

MESSAGE = "We need picnic"  

def _load_module(name: str, filename: str):
    path = os.path.join(BASE_DIR, filename)
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


dh = _load_module("dh_2105114", "2105114_dh.py")
aesmod = _load_module("aes_2105114", "2105114_aes.py")
helper = _load_module("helper_2105114", "2105114_helper.py")


def main():
    message = sys.argv[1] if len(sys.argv) > 1 else MESSAGE

    #  generate P, g and Alice's keypair
    session = dh.DiffieHellman(DH_PARAM_BITS)
    P, g = session.P, session.g
    Ka = session.generate_private_key(KEY_BITS)
    A = session.compute_public_key(Ka)
    print(f"[ALICE] Generated P ({P.bit_length()} bits), g={g}")

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((HOST, PORT))
    print(f"[ALICE] Connected to Bob at {HOST}:{PORT}")

    try:
        #  send P, g, A to Bob
        helper.send_msg(sock, json.dumps({"P": P, "g": g, "A": A}).encode())
        print("[ALICE] Sent P, g, A to Bob")

        #  receive B
        reply = json.loads(helper.recv_msg(sock).decode())
        B = reply["B"]
        print("[ALICE] Received B from Bob")

        #  compute shared secret, derive AES key
        s = session.compute_shared_secret(B, Ka)
        aes_key = session.derive_aes_key(s, KEY_BITS)
        print(f"[ALICE] Shared secret computed. Derived AES-{KEY_BITS} key: {aes_key.hex()}")

        #  encrypt and send
        aes = aesmod.AES(aes_key)
        plaintext = message.encode("latin-1")
        ivct, _, enc_ms = aes.encrypt_cbc(plaintext)
        helper.send_msg(sock, ivct)
        print(f"[ALICE] Sent ciphertext for message: {message!r}")
        print(f"[ALICE] Encryption time: {enc_ms:.4f} ms")

    finally:
        sock.close()


if __name__ == "__main__":
    main()
