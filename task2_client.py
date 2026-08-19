import socket
import struct
import json
import time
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
# TASK 2 CLIENT MAIN
# =====================================================================

def main():
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.connect((HOST, PORT))
        print(f"[CLIENT] Connected to Task 2 SDES Server at {HOST}:{PORT}")
    except Exception as e:
        print(f"[CLIENT] Connection failed: {e}")
        print("[CLIENT] Ensure task2_server.py is running first.")
        return

    default_key = "1010000010"
    key10_int = parse_key10(default_key)

    try:
        # Part i: 1 MB file upload Client -> Server
        print("\n" + "="*55)
        print("[CLIENT] SCENARIO 1: 1 MB SDES File Upload (Client -> Server)")
        print("="*55)
        
        data_1mb = get_random_bytes(1024 * 1024)
        sha_1mb = SHA256.new(data_1mb).hexdigest()

        print(f"[CLIENT] Generated 1 MB Payload Size : {len(data_1mb)} bytes")
        print(f"[CLIENT] Plaintext Preview (Hex 64B): {data_1mb[:64].hex()}")
        print(f"[CLIENT] Original SHA-256           : {sha_1mb}")

        print("[CLIENT] Encrypting 1 MB file byte-by-byte using SDES...")
        enc_1mb = sdes_encrypt_bytes(data_1mb, key10_int)
        print(f"[CLIENT] Ciphertext Preview (Hex 64B): {enc_1mb[:64].hex()}")
        print("[CLIENT] Transmitting encrypted file payload to server...")

        send_msg(sock, {"action": "UPLOAD_1MB", "key": default_key, "sha256": sha_1mb}, enc_1mb)
        ack_meta, _ = recv_msg(sock)

        print(f"[CLIENT] Server Ack Status           : {ack_meta.get('status')}")
        print(f"[CLIENT] Server Computed SHA-256     : {ack_meta.get('sha256')}")
        print("="*55)

        time.sleep(1)

        # Part ii: 10 KB file download Server -> Client
        print("\n" + "="*55)
        print("[CLIENT] SCENARIO 2: 10 KB SDES File Download (Server -> Client)")
        print("="*55)
        print("[CLIENT] Requesting 10 KB file download from server...")

        send_msg(sock, {"action": "DOWNLOAD_10KB_REQ", "key": default_key})
        resp_meta, enc_10kb_payload = recv_msg(sock)
        expected_sha10 = resp_meta.get("sha256")

        print(f"[CLIENT] Received Encrypted Payload : {len(enc_10kb_payload)} bytes")
        print(f"[CLIENT] Ciphertext Preview (Hex 64B): {enc_10kb_payload[:64].hex()}")

        print("[CLIENT] Decrypting 10 KB payload byte-by-byte using SDES...")
        dec_10kb = sdes_decrypt_bytes(enc_10kb_payload, key10_int)
        rec_sha10 = SHA256.new(dec_10kb).hexdigest()

        print(f"[CLIENT] Plaintext Preview (Hex 64B): {dec_10kb[:64].hex()}")
        print(f"[CLIENT] Server Expected SHA-256    : {expected_sha10}")
        print(f"[CLIENT] Client Computed SHA-256    : {rec_sha10}")
        match = (rec_sha10.lower() == expected_sha10.lower())
        print(f"[CLIENT] Hash Integrity Match       : {'MATCHED (SUCCESS)' if match else 'FAILED'}")
        print("="*55)

        send_msg(sock, {"action": "DISCONNECT"})

    except (KeyboardInterrupt, ConnectionError) as e:
        print(f"\n[CLIENT] Disconnected: {e}")
    finally:
        sock.close()

if __name__ == '__main__':
    main()
