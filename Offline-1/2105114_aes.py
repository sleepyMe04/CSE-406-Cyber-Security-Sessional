

import time
import secrets

from aes_helpers import Sbox, InvSbox, Rcon, Mixer, InvMixer, gf_mult

BLOCK_SIZE = 16  


def bytes_to_state(block):
    state = [[0, 0, 0, 0] for _ in range(4)]
    for col in range(4):
        for row in range(4):
            state[row][col] = block[4 * col + row]
    return state


def state_to_bytes(state):
    result = bytearray(16)
    for col in range(4):
        for row in range(4):
            result[4 * col + row] = state[row][col]
    return bytes(result)


class AES:
    def __init__(self, key: bytes):
        
        if len(key) in (16, 24, 32):
            self.key = key
        elif len(key) < 16:
            self.key = key + b"\x00" * (16 - len(key))
        elif len(key) < 24:
            self.key = key[:16]
        elif len(key) < 32:
            self.key = key[:24]
        else:
            self.key = key[:32]

        self.Nk = len(self.key) // 4                # words in the key
        self.Nr = {4: 10, 6: 12, 8: 14}[self.Nk]     # number of rounds

        t0 = time.perf_counter()
        self.round_keys = self.expand_key()
        self.key_schedule_time_ms = (time.perf_counter() - t0) * 1000.0

   
    def expand_key(self):
        Nk, Nr = self.Nk, self.Nr
        total_words_needed = 4 * (Nr + 1)

        
        words = []
        for i in range(Nk):
            words.append(list(self.key[4 * i: 4 * i + 4]))

       
        for i in range(Nk, total_words_needed):
            temp = list(words[i - 1])

            if i % Nk == 0:
                
                temp = temp[1:] + temp[:1]
               
                temp = [Sbox[b] for b in temp]
               
                temp[0] = temp[0] ^ Rcon[i // Nk]
            elif Nk > 6 and i % Nk == 4:
               
                temp = [Sbox[b] for b in temp]

            new_word = []
            for j in range(4):
                new_word.append(words[i - Nk][j] ^ temp[j])
            words.append(new_word)

        
        round_keys = []
        for r in range(Nr + 1):
            key_bytes = bytearray(16)
            for col in range(4):
                word = words[r * 4 + col]
                for row in range(4):
                    key_bytes[4 * col + row] = word[row]
            round_keys.append(bytes(key_bytes))
        return round_keys

  
    def sub_bytes(self, state):
        new_state = [[0, 0, 0, 0] for _ in range(4)]
        for row in range(4):
            for col in range(4):
                new_state[row][col] = Sbox[state[row][col]]
        return new_state

    def inv_sub_bytes(self, state):
        new_state = [[0, 0, 0, 0] for _ in range(4)]
        for row in range(4):
            for col in range(4):
                new_state[row][col] = InvSbox[state[row][col]]
        return new_state

    def shift_rows(self, state):
        new_state = [[0, 0, 0, 0] for _ in range(4)]
        for row in range(4):
            for col in range(4):
                new_state[row][col] = state[row][(col + row) % 4]
        return new_state

    def inv_shift_rows(self, state):
        new_state = [[0, 0, 0, 0] for _ in range(4)]
        for row in range(4):
            for col in range(4):
                new_state[row][col] = state[row][(col - row) % 4]
        return new_state

    def mix_columns(self, state):
        new_state = [[0, 0, 0, 0] for _ in range(4)]
        for col in range(4):
            c0 = state[0][col]
            c1 = state[1][col]
            c2 = state[2][col]
            c3 = state[3][col]
            for row in range(4):
                new_state[row][col] = (
                    gf_mult(Mixer[row][0], c0)
                    ^ gf_mult(Mixer[row][1], c1)
                    ^ gf_mult(Mixer[row][2], c2)
                    ^ gf_mult(Mixer[row][3], c3)
                )
        return new_state

    def inv_mix_columns(self, state):
        new_state = [[0, 0, 0, 0] for _ in range(4)]
        for col in range(4):
            c0 = state[0][col]
            c1 = state[1][col]
            c2 = state[2][col]
            c3 = state[3][col]
            for row in range(4):
                new_state[row][col] = (
                    gf_mult(InvMixer[row][0], c0)
                    ^ gf_mult(InvMixer[row][1], c1)
                    ^ gf_mult(InvMixer[row][2], c2)
                    ^ gf_mult(InvMixer[row][3], c3)
                )
        return new_state

    def add_round_key(self, state, round_key):
        round_key_state = bytes_to_state(round_key)
        new_state = [[0, 0, 0, 0] for _ in range(4)]
        for row in range(4):
            for col in range(4):
                new_state[row][col] = state[row][col] ^ round_key_state[row][col]
        return new_state

   
    #  encrypt / decrypt one 16-byte block.
   
    def encrypt_block(self, block):
        state = bytes_to_state(block)
        state = self.add_round_key(state, self.round_keys[0])

        for round_num in range(1, self.Nr):
            state = self.sub_bytes(state)
            state = self.shift_rows(state)
            state = self.mix_columns(state)
            state = self.add_round_key(state, self.round_keys[round_num])

        # final round has no mix_columns
        state = self.sub_bytes(state)
        state = self.shift_rows(state)
        state = self.add_round_key(state, self.round_keys[self.Nr])

        return state_to_bytes(state)

    def decrypt_block(self, block):
        state = bytes_to_state(block)
        state = self.add_round_key(state, self.round_keys[self.Nr])
        state = self.inv_shift_rows(state)
        state = self.inv_sub_bytes(state)

        for round_num in range(self.Nr - 1, 0, -1):
            state = self.add_round_key(state, self.round_keys[round_num])
            state = self.inv_mix_columns(state)
            state = self.inv_shift_rows(state)
            state = self.inv_sub_bytes(state)

        state = self.add_round_key(state, self.round_keys[0])
        return state_to_bytes(state)

   
    #  PKCS#7 padding.
    
    def pad(self, data):
        pad_len = BLOCK_SIZE - (len(data) % BLOCK_SIZE)
        if pad_len == 0:
            pad_len = BLOCK_SIZE
        return data + bytes([pad_len]) * pad_len

    def unpad(self, data):
        pad_len = data[-1]
        return data[:-pad_len]
   
    # CBC mode -- chain each block to the previous ciphertext block.
    
    def encrypt_cbc(self, plaintext, iv=None):
        padded = self.pad(plaintext)
        if iv is None:
            iv = secrets.token_bytes(BLOCK_SIZE)

        t0 = time.perf_counter()
        previous_block = iv
        ciphertext = b""
        for i in range(0, len(padded), BLOCK_SIZE):
            block = padded[i:i + BLOCK_SIZE]
            xored = bytes([block[j] ^ previous_block[j] for j in range(BLOCK_SIZE)])
            encrypted = self.encrypt_block(xored)
            ciphertext += encrypted
            previous_block = encrypted
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        return iv + ciphertext, padded, elapsed_ms

    def decrypt_cbc(self, iv_and_ciphertext):
        iv = iv_and_ciphertext[:BLOCK_SIZE]
        ciphertext = iv_and_ciphertext[BLOCK_SIZE:]

        t0 = time.perf_counter()
        previous_block = iv
        padded = b""
        for i in range(0, len(ciphertext), BLOCK_SIZE):
            block = ciphertext[i:i + BLOCK_SIZE]
            decrypted = self.decrypt_block(block)
            plain_block = bytes([decrypted[j] ^ previous_block[j] for j in range(BLOCK_SIZE)])
            padded += plain_block
            previous_block = block
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        plaintext = self.unpad(padded)
        return plaintext, padded, elapsed_ms


   
    #  ECB mode -- encrypt/decrypt each block independently.
   
    def encrypt_ecb(self, plaintext):
        padded = self.pad(plaintext)
        t0 = time.perf_counter()
        ciphertext = b""
        for i in range(0, len(padded), BLOCK_SIZE):
            block = padded[i:i + BLOCK_SIZE]
            ciphertext += self.encrypt_block(block)
        elapsed_time_ms = (time.perf_counter() - t0) * 1000.0
        return ciphertext, padded, elapsed_time_ms

    def decrypt_ecb(self, ciphertext):
        t0 = time.perf_counter()
        padded = b""
        for i in range(0, len(ciphertext), BLOCK_SIZE):
            block = ciphertext[i:i + BLOCK_SIZE]
            padded += self.decrypt_block(block)
        elapsed_time_ms = (time.perf_counter() - t0) * 1000.0
        plaintext = self.unpad(padded)
        return plaintext, padded, elapsed_time_ms




def to_hex(data):
    return " ".join(f"{b:02x}" for b in data)


def to_ascii(data):
    return "".join(chr(b) for b in data)


def run_demo(mode, key_ascii, plaintext_ascii):
    key = key_ascii.encode("latin-1")
    plaintext = plaintext_ascii.encode("latin-1")
    aes = AES(key)

    print(f"========================= AES / {mode} =========================\n")
    print("Key:")
    print(f"In ASCII: {key_ascii}")
    print(f"In HEX: {to_hex(aes.key)}\n")

    print("Plain Text:")
    print(f"In ASCII: {plaintext_ascii}")
    print(f"In HEX: {to_hex(plaintext)}")

    if mode == "ECB":
        ciphertext, padded, enc_ms = aes.encrypt_ecb(plaintext)
    else:
        ciphertext, padded, enc_ms = aes.encrypt_cbc(plaintext)

    print(f"In ASCII (After Padding): {to_ascii(padded)}")
    print(f"In HEX (After Padding): {to_hex(padded)}\n")

    print("Ciphered Text:")
    if mode == "CBC":
        print("(IV is the first 16 bytes, followed by the actual ciphertext)")
    print(f"In HEX: {to_hex(ciphertext)}")
    print(f"In ASCII: {to_ascii(ciphertext)}\n")

    if mode == "ECB":
        recovered, padded_dec, dec_ms = aes.decrypt_ecb(ciphertext)
    else:
        recovered, padded_dec, dec_ms = aes.decrypt_cbc(ciphertext)

    print("Deciphered Text:")
    print("Before Unpadding:")
    print(f"In HEX: {to_hex(padded_dec)}")
    print(f"In ASCII: {to_ascii(padded_dec)}")
    print("After Unpadding:")
    print(f"In ASCII: {recovered.decode('latin-1')}")
    print(f"In HEX: {to_hex(recovered)}\n")

    

    print("Execution Time Details:")
    print(f"Key Schedule Time: {aes.key_schedule_time_ms} ms")
    print(f"Encryption Time: {enc_ms} ms")
    print(f"Decryption Time: {dec_ms} ms")
    print()


if __name__ == "__main__":
    

    run_demo("ECB", "BUET CSE20 Batch", "We need picnic")
    run_demo("CBC", "BUET CSE20 Batch", "We need picnic")
