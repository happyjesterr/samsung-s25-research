import os
import base64
import hashlib
import hashcode
import binascii

from pwn import *

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding

from typing import Tuple, List


def decrypt_java_aes_cbc_int(iv_plus_ciphertext: bytes, key: bytes) -> bytes:
    """
    Decrypts a blob produced by Java AES/CBC/PKCS5Padding.
    Blob layout: [16-byte IV][ciphertext...]
    key must be 16, 24, or 32 bytes (AES-128/192/256).
    """
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16, 24, or 32 bytes")
    if len(iv_plus_ciphertext) < 16:
        raise ValueError("Blob must be at least 16 bytes (the IV)")

    iv = iv_plus_ciphertext[:16]
    ciphertext = iv_plus_ciphertext[16:]
    if len(ciphertext) % 16 != 0:
        raise ValueError("Ciphertext length must be a multiple of 16 bytes")

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()
    # print(key)

    # Java PKCS5Padding == PKCS7 with 128-bit block size
    unpadder = padding.PKCS7(128).unpadder()
    plaintext = unpadder.update(padded_plaintext) + unpadder.finalize()
    return plaintext

def decrypt_java_aes_cbc(iv_plus_ciphertext: bytes, key: bytes, cut = False) -> bytes:
    if len(key) != 32:
        key = hashlib.sha256(key).digest()
    if cut:
        key = key[:16]
    return decrypt_java_aes_cbc_int(iv_plus_ciphertext, key)

def encrypt_java_aes_cbc(plaintext: bytes, key: bytes, iv = b'', cut = False) -> bytes:
    if len(key) != 32:
        key = hashlib.sha256(key).digest()
    if cut:
        key = key[:16]

    if len(iv) == 0:
        iv = os.urandom(16)

    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    enc = cipher.encryptor()
    ciphertext = enc.update(padded) + enc.finalize()

    return iv + ciphertext

def basic_repack_pkt(data: bytes, src_ip: str):
    encoded_ip = bytes(int(x) for x in src_ip.split('.'))
    data = data[:20] + encoded_ip + data[24:]
    return data


def repack_pkt(data: bytes, key: bytes, src_ip: str, f):
    hdr = data[:32]
    enc = data[32:]
    # print("enc len", len(enc))

    decrypted = decrypt_java_aes_cbc(enc, key)
    decrypted_s = decrypted.decode()
    # print("dec len", len(decrypted_s))
    
    decrypted_s = f(decrypted_s)

    content = encrypt_java_aes_cbc(decrypted_s.encode(), key)
    new_sz = len(decrypted_s)
    hdr = hdr[:4] + p64(new_sz, endian = 'big') + hdr[12:]
    data = hdr + content

    encoded_ip = bytes(int(x) for x in src_ip.split('.'))
    data = data[:20] + encoded_ip + data[24:]
    return data

if __name__ == "__main__":
    inp = input("Key: ")
    if hashcode.verify_hash(inp):
        key1 = hashcode.get_key(inp)
        print("Three byte key:", [x for x in key1])
        pkt = input("Hex-encoded packet: ")
        r = binascii.unhexlify(pkt.encode())[32:]
        print(decrypt_java_aes_cbc(r, key1))
    else:
        print("Invalid key")
