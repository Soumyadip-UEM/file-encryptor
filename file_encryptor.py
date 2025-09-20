import os
import getpass
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Random import get_random_bytes
import sys
import base64

PBKDF2_ITERATIONS=200_000
SALT_SIZE = 16
KEY_LEN = 32
NONCE_SIZE = 12
TAG_SIZE = 16

def derive_key(password:str,salt:bytes)->bytes:
    return PBKDF2(password, salt,dkLen=KEY_LEN,count=PBKDF2_ITERATIONS)

def encrypt_file(password:str,inPath:str,outPath:str)->None:
    with open(inPath,"rb") as f:
        plaintext = f.read()
    salt = get_random_bytes(SALT_SIZE)
    key = derive_key(password,salt)
    nonce=get_random_bytes(NONCE_SIZE)
    cipher = AES.new(key,AES.MODE_GCM,nonce=nonce)
    cipherText, tag = cipher.encrypt_and_diggest(plaintext)

    with open(outPath,"wb") as f:
        f.write(salt,nonce+tag+cipherText)
    print(f"Encrypted '{inPath}'-> '{outPath}'")
def decryptFile(password:str,inPath:str,outPath:str)->None:
    with open(inPath,"rb") as f:
            data = f.read()
    salt=data[:SALT_SIZE]
    nonce=data[SALT_SIZE:SALT_SIZE+NONCE_SIZE]
    tag = data[SALT_SIZE+NONCE_SIZE:SALT_SIZE+NONCE_SIZE+TAG_SIZE]
    cipherText=data[SALT_SIZE+NONCE_SIZE+TAG_SIZE:]

    key = derive_key(password,salt)
    cipher=AES.new(key,AES.MODE_GCM,nonce=nonce)
    try:
        plaintext=cipher.decrypt_and_verify(cipherText,tag)
    except ValueError:
        raise ValueError("Decryption failed: Wrong password or file was tampered with.")
    with open(outPath, "wb") as f:
        f.write(plaintext)

    print(f"Decrypted '{inPath}' -> '{outPath}'")

def prompt_and_run():
    if len(sys.argv) < 4:
        print("Usage:")
        print("  To encrypt: python file_encryptor.py enc  input_file output_file")
        print("  To decrypt: python file_encryptor.py dec  input_file output_file")
        return

    action = sys.argv[1].lower()
    in_path = sys.argv[2]
    out_path = sys.argv[3]

    if not os.path.exists(in_path):
        print("Input file does not exist:", in_path)
        return

    password = getpass.getpass("Enter password: ")

    if action in ("enc", "encrypt"):
        encrypt_file(password, in_path, out_path)
    elif action in ("dec", "decrypt"):
        try:
            decryptFile(password, in_path, out_path)
        except ValueError as e:
            print("ERROR:", e)
    else:
        print("Unknown action:", action)

if __name__ == "__main__":
    prompt_and_run()
