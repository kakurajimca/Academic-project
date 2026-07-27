from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
import os

BLOCK_SIZE = 16

def pad(data):
    padding_length = BLOCK_SIZE - len(data) % BLOCK_SIZE
    return data + bytes([padding_length]) * padding_length

def unpad(data):
    return data[:-data[-1]]

def encrypt_file(input_path, output_path, key):
    cipher = AES.new(key, AES.MODE_CBC)
    
    with open(input_path, 'rb') as f:
        data = f.read()

    encrypted_data = cipher.encrypt(pad(data))

    with open(output_path, 'wb') as f:
        f.write(cipher.iv)
        f.write(encrypted_data)

def decrypt_file(input_path, output_path, key):
    with open(input_path, 'rb') as f:
        iv = f.read(16)
        encrypted_data = f.read()

    cipher = AES.new(key, AES.MODE_CBC, iv)
    decrypted_data = unpad(cipher.decrypt(encrypted_data))

    with open(output_path, 'wb') as f:
        f.write(decrypted_data)