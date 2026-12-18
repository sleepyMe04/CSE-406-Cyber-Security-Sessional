
import importlib.util
import json
import os
import socket
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
HOST = "127.0.0.1"
PORT = 65432
KEY_BITS = 128  


def _load_module(name: str, filename: str):
    """Load a module whose filename starts with a digit (can't `import` it directly)."""
    path = os.path.join(BASE_DIR, filename)
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


dh = _load_module("dh_2105114", "2105114_dh.py")
aesmod = _load_module("aes_2105114", "2105114_aes.py")
helper = _load_module("helper_2105114", "2105114_helper.py")


def main():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT))
    server.listen(1)
    print(f"[BOB] Listening on {HOST}:{PORT} ...")

    conn, addr = server.accept()
    print(f"[BOB] Connection from {addr}")

    try:
        #  receive P, g, A from Alice
        params_raw = helper.recv_msg(conn)
        params = json.loads(params_raw.decode())
        P, g, A = params["P"], params["g"], params["A"]
        print(f"[BOB] Received P ({P.bit_length()} bits), g={g}, A")

        #  Bob builds his DH session around Alice's P, g, picks Kb, computes B
        session = dh.DiffieHellman.from_params(P, g)
        Kb = session.generate_private_key(KEY_BITS)
        B = session.compute_public_key(Kb)
        helper.send_msg(conn, json.dumps({"B": B}).encode())
        print("[BOB] Sent B to Alice")

        #  compute shared secret and derive AES key
        s = session.compute_shared_secret(A, Kb)
        aes_key = session.derive_aes_key(s, KEY_BITS)
        print(f"[BOB] Shared secret computed. Derived AES-{KEY_BITS} key: {aes_key.hex()}")

        # wait for the ciphertext and decrypt it
        ivct = helper.recv_msg(conn)
        print(f"[BOB] Received ciphertext ({len(ivct)} bytes, IV + CT)")

        aes = aesmod.AES(aes_key)
        plaintext, _, dec_ms = aes.decrypt_cbc(ivct)
        print(f"[BOB] Decrypted plaintext: {plaintext.decode('latin-1')!r}")
        print(f"[BOB] Decryption time: {dec_ms:.4f} ms")

    finally:
        conn.close()
        server.close()


if __name__ == "__main__":
    main()
