import socket
import struct
import json
import re
import math
import sys

HOST = '127.0.0.1'
PORT = 65432

# =====================================================================
# CIPHER IMPLEMENTATIONS (Hand-coded from scratch)
# =====================================================================

# --- CAESAR CIPHER ---
def caesar_encrypt(plaintext: str, shift: int) -> str:
    result = []
    shift = shift % 26
    for char in plaintext:
        if 'a' <= char <= 'z':
            result.append(chr(ord('a') + (ord(char) - ord('a') + shift) % 26))
        elif 'A' <= char <= 'Z':
            result.append(chr(ord('A') + (ord(char) - ord('A') + shift) % 26))
        else:
            result.append(char)
    return "".join(result)

def caesar_decrypt(ciphertext: str, shift: int) -> str:
    return caesar_encrypt(ciphertext, -shift)

# --- PLAYFAIR CIPHER ---
def prepare_playfair_key(key: str):
    key_clean = re.sub(r'[^A-Z]', '', key.upper()).replace('J', 'I')
    alphabet = "ABCDEFGHIKLMNOPQRSTUVWXYZ"
    seen = set()
    matrix_chars = []
    for c in key_clean + alphabet:
        if c not in seen:
            seen.add(c)
            matrix_chars.append(c)
    matrix = [matrix_chars[i:i+5] for i in range(0, 25, 5)]
    pos_map = {}
    for r in range(5):
        for c in range(5):
            pos_map[matrix[r][c]] = (r, c)
    return matrix, pos_map

def prepare_playfair_text(text: str) -> str:
    clean = re.sub(r'[^A-Z]', '', text.upper()).replace('J', 'I')
    if not clean:
        return ""
    prepared = []
    i = 0
    while i < len(clean):
        c1 = clean[i]
        if i + 1 < len(clean):
            c2 = clean[i+1]
            if c1 == c2:
                prepared.extend([c1, 'X'])
                i += 1
            else:
                prepared.extend([c1, c2])
                i += 2
        else:
            prepared.extend([c1, 'X'])
            i += 1
    return "".join(prepared)

def playfair_encrypt(plaintext: str, key: str) -> str:
    matrix, pos_map = prepare_playfair_key(key)
    prep = prepare_playfair_text(plaintext)
    cipher = []
    for i in range(0, len(prep), 2):
        c1, c2 = prep[i], prep[i+1]
        r1, col1 = pos_map[c1]
        r2, col2 = pos_map[c2]
        if r1 == r2:
            cipher.append(matrix[r1][(col1 + 1) % 5])
            cipher.append(matrix[r2][(col2 + 1) % 5])
        elif col1 == col2:
            cipher.append(matrix[(r1 + 1) % 5][col1])
            cipher.append(matrix[(r2 + 1) % 5][col2])
        else:
            cipher.append(matrix[r1][col2])
            cipher.append(matrix[r2][col1])
    return "".join(cipher)

def playfair_decrypt(ciphertext: str, key: str) -> str:
    matrix, pos_map = prepare_playfair_key(key)
    clean_cipher = re.sub(r'[^A-Z]', '', ciphertext.upper()).replace('J', 'I')
    plain = []
    for i in range(0, len(clean_cipher), 2):
        if i + 1 >= len(clean_cipher):
            break
        c1, c2 = clean_cipher[i], clean_cipher[i+1]
        r1, col1 = pos_map[c1]
        r2, col2 = pos_map[c2]
        if r1 == r2:
            plain.append(matrix[r1][(col1 - 1) % 5])
            plain.append(matrix[r2][(col2 - 1) % 5])
        elif col1 == col2:
            plain.append(matrix[(r1 - 1) % 5][col1])
            plain.append(matrix[(r2 - 1) % 5][col2])
        else:
            plain.append(matrix[r1][col2])
            plain.append(matrix[r2][col1])
    return "".join(plain)

# --- S-DES CIPHER ---
P10_TABLE = [2, 4, 1, 6, 3, 9, 0, 8, 7, 5]
P8_TABLE  = [5, 2, 6, 3, 7, 4, 9, 8]
IP_TABLE  = [1, 5, 2, 0, 3, 7, 4, 6]
IPIP_TABLE= [3, 0, 2, 4, 6, 1, 7, 5]
EP_TABLE  = [3, 0, 1, 2, 1, 2, 3, 0]
P4_TABLE  = [1, 3, 2, 0]

S0 = [
    [1, 0, 3, 2],
    [3, 2, 1, 0],
    [0, 2, 1, 3],
    [3, 1, 3, 2]
]
S1 = [
    [0, 1, 2, 3],
    [2, 0, 1, 3],
    [3, 0, 1, 0],
    [2, 1, 0, 3]
]

def sdes_permute(bits: int, table: list, in_len: int) -> int:
    res = 0
    for p in table:
        bit = (bits >> (in_len - 1 - p)) & 1
        res = (res << 1) | bit
    return res

def sdes_left_shift(bits: int, n_bits: int, shift: int) -> int:
    mask = (1 << n_bits) - 1
    return ((bits << shift) | (bits >> (n_bits - shift))) & mask

def sdes_generate_subkeys(key10: int):
    p10 = sdes_permute(key10, P10_TABLE, 10)
    left5, right5 = (p10 >> 5) & 0x1F, p10 & 0x1F
    
    left5_ls1 = sdes_left_shift(left5, 5, 1)
    right5_ls1 = sdes_left_shift(right5, 5, 1)
    k1 = sdes_permute((left5_ls1 << 5) | right5_ls1, P8_TABLE, 10)
    
    left5_ls2 = sdes_left_shift(left5_ls1, 5, 2)
    right5_ls2 = sdes_left_shift(right5_ls1, 5, 2)
    k2 = sdes_permute((left5_ls2 << 5) | right5_ls2, P8_TABLE, 10)
    
    return k1, k2

def sdes_fk(bits8: int, subkey8: int) -> int:
    left4, right4 = (bits8 >> 4) & 0x0F, bits8 & 0x0F
    ep = sdes_permute(right4, EP_TABLE, 4)
    xored = ep ^ subkey8
    
    x_l, x_r = (xored >> 4) & 0x0F, xored & 0x0F
    row0 = (((x_l >> 3) & 1) << 1) | (x_l & 1)
    col0 = (x_l >> 1) & 3
    val0 = S0[row0][col0]
    
    row1 = (((x_r >> 3) & 1) << 1) | (x_r & 1)
    col1 = (x_r >> 1) & 3
    val1 = S1[row1][col1]
    
    p4 = sdes_permute((val0 << 2) | val1, P4_TABLE, 4)
    return ((left4 ^ p4) << 4) | right4

def sdes_encrypt_byte(byte_val: int, key10: int) -> int:
    k1, k2 = sdes_generate_subkeys(key10)
    ip = sdes_permute(byte_val, IP_TABLE, 8)
    r1 = sdes_fk(ip, k1)
    sw = ((r1 & 0x0F) << 4) | ((r1 >> 4) & 0x0F)
    r2 = sdes_fk(sw, k2)
    return sdes_permute(r2, IPIP_TABLE, 8)

def sdes_decrypt_byte(byte_val: int, key10: int) -> int:
    k1, k2 = sdes_generate_subkeys(key10)
    ip = sdes_permute(byte_val, IP_TABLE, 8)
    r1 = sdes_fk(ip, k2)
    sw = ((r1 & 0x0F) << 4) | ((r1 >> 4) & 0x0F)
    r2 = sdes_fk(sw, k1)
    return sdes_permute(r2, IPIP_TABLE, 8)

def parse_key10(key_input) -> int:
    if isinstance(key_input, int):
        return key_input & 0x3FF
    k_str = str(key_input).strip()
    if k_str.startswith('0b'):
        k_str = k_str[2:]
    try:
        return int(k_str, 2) & 0x3FF
    except ValueError:
        try:
            return int(k_str) & 0x3FF
        except ValueError:
            return 0b1010000010

def sdes_encrypt(plaintext: str, key10_input) -> str:
    k = parse_key10(key10_input)
    raw_bytes = plaintext.encode('utf-8')
    enc_bytes = bytes([sdes_encrypt_byte(b, k) for b in raw_bytes])
    return enc_bytes.hex()

def sdes_decrypt(ciphertext_hex: str, key10_input) -> str:
    k = parse_key10(key10_input)
    try:
        raw_bytes = bytes.fromhex(ciphertext_hex)
    except ValueError:
        raw_bytes = ciphertext_hex.encode('utf-8')
    dec_bytes = bytes([sdes_decrypt_byte(b, k) for b in raw_bytes])
    return dec_bytes.decode('utf-8', errors='replace')

# --- VIGENÈRE CIPHER ---
def vigenere_encrypt(plaintext: str, key: str) -> str:
    if not key:
        return plaintext
    key_upper = [c.upper() for c in key if c.isalpha()]
    if not key_upper:
        return plaintext
    result = []
    key_idx = 0
    key_len = len(key_upper)
    for char in plaintext:
        if char.isalpha():
            p_val = ord(char.upper()) - ord('A')
            k_val = ord(key_upper[key_idx % key_len]) - ord('A')
            result.append(chr(ord('A') + (p_val + k_val) % 26))
            key_idx += 1
        else:
            result.append(char)
    return "".join(result)

def vigenere_decrypt(ciphertext: str, key: str) -> str:
    if not key:
        return ciphertext
    key_upper = [c.upper() for c in key if c.isalpha()]
    if not key_upper:
        return ciphertext
    result = []
    key_idx = 0
    key_len = len(key_upper)
    for char in ciphertext:
        if char.isalpha():
            c_val = ord(char.upper()) - ord('A')
            k_val = ord(key_upper[key_idx % key_len]) - ord('A')
            result.append(chr(ord('A') + (c_val - k_val) % 26))
            key_idx += 1
        else:
            result.append(char)
    return "".join(result)

# --- SINGLE COLUMNAR TRANSPOSITION CIPHER ---
def columnar_encrypt(plaintext: str, key: str, filler: str = 'X') -> str:
    if not key:
        return plaintext
    num_cols = len(key)
    clean_text = plaintext.upper()
    num_rows = math.ceil(len(clean_text) / num_cols)
    pad_len = (num_rows * num_cols) - len(clean_text)
    padded_text = clean_text + (filler * pad_len)
    
    grid = [list(padded_text[r * num_cols : (r + 1) * num_cols]) for r in range(num_rows)]
    key_sorted = sorted([(char, i) for i, char in enumerate(key.upper())], key=lambda x: x[0])
    
    cipher = []
    for char, col_idx in key_sorted:
        for r in range(num_rows):
            cipher.append(grid[r][col_idx])
    return "".join(cipher)

def columnar_decrypt(ciphertext: str, key: str) -> str:
    if not key:
        return ciphertext
    num_cols = len(key)
    num_rows = len(ciphertext) // num_cols
    if num_rows == 0:
        return ciphertext
    key_sorted = sorted([(char, i) for i, char in enumerate(key.upper())], key=lambda x: x[0])
    
    grid = [[''] * num_cols for _ in range(num_rows)]
    curr_idx = 0
    for char, col_idx in key_sorted:
        for r in range(num_rows):
            grid[r][col_idx] = ciphertext[curr_idx]
            curr_idx += 1
            
    plain = []
    for r in range(num_rows):
        plain.extend(grid[r])
    return "".join(plain)

# =====================================================================
# LENGTH-PREFIXED SOCKET HELPERS
# =====================================================================

def send_msg(sock, msg_dict):
    data = json.dumps(msg_dict).encode('utf-8')
    sock.sendall(struct.pack('!I', len(data)) + data)

def recv_msg(sock):
    header = bytearray()
    while len(header) < 4:
        chunk = sock.recv(4 - len(header))
        if not chunk:
            return None
        header.extend(chunk)
    length = struct.unpack('!I', header)[0]
    buf = bytearray()
    while len(buf) < length:
        chunk = sock.recv(length - len(buf))
        if not chunk:
            raise ConnectionError("Socket closed while reading body")
        buf.extend(chunk)
    return json.loads(buf.decode('utf-8'))

# =====================================================================
# CLIENT MAIN MENU & LOGIC
# =====================================================================

def main():
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.connect((HOST, PORT))
        print(f"[CLIENT] Connected to Task 1 Server at {HOST}:{PORT}")
    except Exception as e:
        print(f"[CLIENT] Connection failed: {e}")
        print("[CLIENT] Ensure task1_server.py is running first.")
        return

    try:
        while True:
            print("\n" + "="*40)
            print("      Task 1 Cryptography Menu")
            print("="*40)
            print("1. Caesar Cipher")
            print("2. Playfair Cipher")
            print("3. SDES")
            print("4. Vigenere Cipher")
            print("5. Single Columnar Transposition")
            print("0. Exit")
            print("="*40)

            choice = input("Select an option (0-5): ").strip()
            if choice == "0":
                print("[CLIENT] Exiting Task 1 Client.")
                send_msg(sock, {"type": "DISCONNECT"})
                break

            if choice not in ["1", "2", "3", "4", "5"]:
                print("[CLIENT] Invalid selection. Choose 0-5.")
                continue

            algo_map = {
                "1": ("Caesar Cipher", "Caesar", "3"),
                "2": ("Playfair Cipher", "Playfair", "MONARCHY"),
                "3": ("SDES", "SDES", "1010000010"),
                "4": ("Vigenere Cipher", "Vigenere", "AYUSH"),
                "5": ("Single Columnar Transposition", "Columnar", "GERMAN")
            }

            display_name, algo_key, default_key = algo_map[choice]
            key = input(f"Enter Key for {display_name} [Default '{default_key}']: ").strip()
            if not key:
                key = default_key

            plaintext = input(f"Enter Plaintext message: ").strip()
            if not plaintext:
                plaintext = "HELLO WORLD"

            # Encrypt locally
            if algo_key == "Caesar":
                shift = int(key) if key.isdigit() else 3
                ciphertext = caesar_encrypt(plaintext, shift)
            elif algo_key == "Playfair":
                ciphertext = playfair_encrypt(plaintext, key)
            elif algo_key == "SDES":
                ciphertext = sdes_encrypt(plaintext, key)
            elif algo_key == "Vigenere":
                ciphertext = vigenere_encrypt(plaintext, key)
            elif algo_key == "Columnar":
                ciphertext = columnar_encrypt(plaintext, key)

            print("\n" + "="*50)
            print(f"[CLIENT] Algorithm: {display_name} | Key: {key}")
            print(f"[CLIENT] Plaintext : {plaintext}")
            print(f"[CLIENT] Ciphertext: {ciphertext}")
            print("[CLIENT] Sent to server, waiting for reply...")
            print("="*50)

            send_msg(sock, {
                "type": "TEXT",
                "algorithm": algo_key,
                "key": key,
                "ciphertext": ciphertext
            })

            reply = recv_msg(sock)
            reply_ciphertext = reply.get("ciphertext")

            # Decrypt server reply locally
            if algo_key == "Caesar":
                shift = int(key) if key.isdigit() else 3
                reply_plaintext = caesar_decrypt(reply_ciphertext, shift)
            elif algo_key == "Playfair":
                reply_plaintext = playfair_decrypt(reply_ciphertext, key)
            elif algo_key == "SDES":
                reply_plaintext = sdes_decrypt(reply_ciphertext, key)
            elif algo_key == "Vigenere":
                reply_plaintext = vigenere_decrypt(reply_ciphertext, key)
            elif algo_key == "Columnar":
                reply_plaintext = columnar_decrypt(reply_ciphertext, key)

            print("\n" + "="*50)
            print(f"[CLIENT] Reply Ciphertext: {reply_ciphertext}")
            print(f"[CLIENT] Reply Plaintext : {reply_plaintext}")
            print("="*50)

    except (KeyboardInterrupt, ConnectionError) as e:
        print(f"\n[CLIENT] Disconnected: {e}")
    finally:
        sock.close()

if __name__ == '__main__':
    main()
