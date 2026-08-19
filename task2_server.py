import socket
import struct
import json
from Crypto.Random import get_random_bytes
from Crypto.Hash import SHA256

HOST = '127.0.0.1'
PORT = 65433

# =====================================================================
# S-DES CIPHER IMPLEMENTATION (Hand-coded from scratch, byte-by-byte ECB)
# Note: ECB mode encryption byte-by-byte is used for pedagogical SDES.
# =====================================================================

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

def sdes_encrypt_bytes(data: bytes, key10_int: int) -> bytes:
    return bytes([sdes_encrypt_byte(b, key10_int) for b in data])

def sdes_decrypt_bytes(data: bytes, key10_int: int) -> bytes:
    return bytes([sdes_decrypt_byte(b, key10_int) for b in data])

def parse_key10(key_input) -> int:
    if isinstance(key_input, int):
        return key_input & 0x3FF
    k_str = str(key_input).strip()
    if k_str.startswith('0b'):
        k_str = k_str[2:]
    try:
        return int(k_str, 2) & 0x3FF
    except ValueError:
        return 0b1010000010

# =====================================================================
# LENGTH-PREFIXED FRAMING HELPERS (Metadata + Binary Payload)
# =====================================================================

def send_msg(sock, msg_dict, payload_bytes=b""):
    meta_bytes = json.dumps(msg_dict).encode('utf-8')
    header = struct.pack("!II", len(meta_bytes), len(payload_bytes))
    sock.sendall(header + meta_bytes + payload_bytes)

def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Socket closed prematurely")
        buf.extend(chunk)
    return bytes(buf)

def recv_msg(sock):
    header = recv_exact(sock, 8)
    meta_len, payload_len = struct.unpack("!II", header)
    meta_bytes = recv_exact(sock, meta_len)
    msg_dict = json.loads(meta_bytes.decode('utf-8'))
    payload_bytes = b""
    if payload_len > 0:
        payload_bytes = recv_exact(sock, payload_len)
    return msg_dict, payload_bytes

# =====================================================================
# TASK 2 SERVER MAIN
# =====================================================================

def main():
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_sock.bind((HOST, PORT))
    server_sock.listen(5)
    print(f"[SERVER] Task 2 SDES File Transfer Server listening on {HOST}:{PORT}...")

    try:
        while True:
            conn, addr = server_sock.accept()
            print(f"\n[SERVER] Connection accepted from {addr[0]}:{addr[1]}")
            while True:
                try:
                    meta, payload = recv_msg(conn)
                except (ConnectionError, struct.error):
                    print("[SERVER] Client disconnected.")
                    break

                action = meta.get("action")

                if action == "UPLOAD_1MB":
                    key10_int = parse_key10(meta.get("key", "1010000010"))
                    orig_sha = meta.get("sha256")
                    
                    print("\n" + "="*55)
                    print("[SERVER] Received 1 MB File Upload Request from Client")
                    print(f"[SERVER] Encrypted Payload Size : {len(payload)} bytes")
                    print(f"[SERVER] Ciphertext Preview (Hex 64B): {payload[:64].hex()}")

                    print("[SERVER] Decrypting 1 MB file byte-by-byte using SDES...")
                    decrypted_bytes = sdes_decrypt_bytes(payload, key10_int)

                    rec_sha = SHA256.new(decrypted_bytes).hexdigest()
                    print(f"[SERVER] Plaintext Preview (Hex 64B) : {decrypted_bytes[:64].hex()}")
                    print(f"[SERVER] Expected SHA-256           : {orig_sha}")
                    print(f"[SERVER] Computed SHA-256           : {rec_sha}")
                    match = (rec_sha.lower() == orig_sha.lower())
                    print(f"[SERVER] Integrity Verification     : {'MATCHED (SUCCESS)' if match else 'FAILED'}")
                    print("="*55)

                    send_msg(conn, {"status": "SUCCESS" if match else "FAILED", "sha256": rec_sha})

                elif action == "DOWNLOAD_10KB_REQ":
                    key10_int = parse_key10(meta.get("key", "1010000010"))
                    print("\n" + "="*55)
                    print("[SERVER] Received 10 KB File Download Request from Client")
                    
                    # Generate 10 KB file in-memory
                    data_10kb = get_random_bytes(10 * 1024)
                    sha_10kb = SHA256.new(data_10kb).hexdigest()

                    print(f"[SERVER] Generated 10 KB File Size   : {len(data_10kb)} bytes")
                    print(f"[SERVER] Plaintext Preview (Hex 64B): {data_10kb[:64].hex()}")
                    print(f"[SERVER] Original SHA-256           : {sha_10kb}")

                    print("[SERVER] Encrypting 10 KB file byte-by-byte using SDES...")
                    enc_10kb = sdes_encrypt_bytes(data_10kb, key10_int)
                    print(f"[SERVER] Ciphertext Preview (Hex 64B): {enc_10kb[:64].hex()}")
                    print("[SERVER] Transmitting encrypted file payload to client...")
                    print("="*55)

                    send_msg(conn, {"action": "DOWNLOAD_10KB_RESP", "sha256": sha_10kb}, enc_10kb)

                elif action == "DISCONNECT":
                    print("[SERVER] Client requested disconnect.")
                    break
    except KeyboardInterrupt:
        print("\n[SERVER] Task 2 Server shutting down...")
    finally:
        server_sock.close()

if __name__ == '__main__':
    main()
