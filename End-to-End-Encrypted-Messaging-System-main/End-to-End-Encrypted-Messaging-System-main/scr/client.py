import socket             
import sys
import threading
import math
import os
import time
import hashlib
import random
from Crypto.Cipher import DES3
import pickle

P = 'ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7edee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb9ed529077096966d670c354e4abc98041746c08ca18217c32905e462e36ce3be39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf6955817183995497cea956ae515d2261898fa051015728e5a8aacaa68ffffffffffffffff'
P = int(P, 16)
G = 2
grp2Key = dict()

# ✅ Fixed constructor with double underscores
class sendObject:
    def __init__(self, Type, GroupName, Message, FileName, chunkLength):
        self.Type = Type
        self.GroupName = GroupName
        self.Message = Message
        self.FileName = FileName
        self.chunkLength = chunkLength


def ensure_key_bytes(session_key):
    """Return a bytes object 16 or 24 bytes long suitable for DES3.new"""
    if isinstance(session_key, str):
        key_bytes = session_key.encode('utf-8')
    else:
        key_bytes = session_key
    if len(key_bytes) < 16:
        key_bytes = key_bytes.ljust(24, b'0')[:24]
    elif 16 <= len(key_bytes) < 24:
        key_bytes = key_bytes.ljust(24, b'0')[:24]
    elif len(key_bytes) >= 24:
        key_bytes = key_bytes[:24]
    return key_bytes


def getGroupKey(tokens, sock):
    global grp2Key
    grpKey_enc = sock.recv(1024)
    session_key = makeSessionKey(psw)
    desKey = DES3.new(ensure_key_bytes(session_key), DES3.MODE_ECB)
    try:
        grpKey = desKey.decrypt(grpKey_enc).rstrip(b'\x00').decode('utf-8', 'ignore')
    except:
        grpKey = desKey.decrypt(grpKey_enc).decode('utf-8', 'ignore').rstrip('\x00')
    grp2Key[tokens[1]] = grpKey


def makeSessionKey(psw):
    n = 24 // len(psw)
    n += 1
    session_key = psw * n
    session_key = session_key[:24]
    return session_key


def generate_pvt_key():
    global rollno
    global private_key
    r = random.getrandbits(100)
    pvt = (str(r) + rollno)
    result = hashlib.sha256(pvt.encode())
    hex_str = "0x" + result.hexdigest()
    hex_int = int(hex_str, 16)
    new_int = (hex_int + 0x200)
    private_key = int(hex(new_int), 16)
    x = int(pow(G, private_key, P))
    return str(x)


def diffie_hellman(snd_sock):
    global private_key
    x = generate_pvt_key()
    y = int((snd_sock.recv(1024)).decode('utf-8', 'ignore'))
    snd_sock.sendall(str.encode(x))
    session_key = str(int(pow(y, private_key, P)))
    session_key = session_key[:24]
    return session_key


def diffie_hellman_2(snd_sock):
    global private_key
    x = generate_pvt_key()
    snd_sock.sendall(str.encode(x))
    y = int((snd_sock.recv(1024)).decode('utf-8', 'ignore'))
    session_key = str(int(pow(y, private_key, P)))
    session_key = session_key[:24]
    return session_key


def padding(text):
    while len(text) % 8 != 0:
        text = text + ' '
    return text


def paddingBytes(text: bytes):
    while len(text) % 8 != 0:
        text = text + bytes([0])
    return text


def encryptDES3(session_key, msg):
    key_bytes = ensure_key_bytes(session_key)
    desKey = DES3.new(key_bytes, DES3.MODE_ECB)
    if isinstance(msg, str):
        msg_bytes = msg.encode('utf-8')
    else:
        msg_bytes = msg
    padded = paddingBytes(msg_bytes)
    cipheredText = desKey.encrypt(padded)
    return cipheredText


def decryptDES3(session_key, cipheredText):
    key_bytes = ensure_key_bytes(session_key)
    desKey = DES3.new(key_bytes, DES3.MODE_ECB)
    decrypted = desKey.decrypt(cipheredText)
    decrypted = decrypted.rstrip(b'\x00')
    try:
        return decrypted.decode('utf-8', 'ignore').strip()
    except:
        return str(decrypted).strip()


def sendFile2Peer(port, filename):
    try:
        filesize = os.stat(filename).st_size
    except FileNotFoundError:
        print("File not found:", filename)
        return
    total_chunks = math.ceil(filesize / 1024)
    snd_sock = socket.socket()
    snd_sock.connect(('127.0.0.1', int(port)))
    msg2peerObject = sendObject("PeerFile", "", "", filename, total_chunks)
    msg2peer = pickle.dumps(msg2peerObject)
    snd_sock.sendall(msg2peer)
    session_key = diffie_hellman(snd_sock)
    key_bytes = ensure_key_bytes(session_key)
    desKey = DES3.new(key_bytes, DES3.MODE_ECB)
    inFile = open(filename, mode='rb')
    chunk = inFile.read(1024)
    while chunk:
        paddedText = paddingBytes(chunk)
        cipheredText = desKey.encrypt(paddedText)
        snd_sock.sendall(cipheredText)
        chunk = inFile.read(1024)
    inFile.close()
    ACK = (snd_sock.recv(1024)).decode('utf-8', 'ignore')
    if (ACK == "RECEIVED"):
        print("FILE SENT")
    snd_sock.close()


def getPeerMsg2(sock):
    global usrname
    try:
        msg = sock.recv(1024)
        if not msg:
            return
        msg = pickle.loads(msg)
    except Exception:
        return

    if msg.Type == "PeerText":
        session_key = diffie_hellman_2(sock)
        enc_msg = sock.recv(1024)
        decrypted = decryptDES3(session_key, enc_msg)
        print(decrypted)

    elif msg.Type == "PeerFile":
        file = msg.FileName.split('.')
        recv_filename = file[0] + usrname + "_recv." + file[1]
        outFile = open(recv_filename, mode='ab')
        n = int(msg.chunkLength)
        session_key = diffie_hellman_2(sock)
        key_bytes = ensure_key_bytes(session_key)
        desKey = DES3.new(key_bytes, DES3.MODE_ECB)
        while n > 0:
            chunk = sock.recv(1024)
            if not chunk:
                break
            chunk = desKey.decrypt(chunk)
            outFile.write(chunk)
            n -= 1
        outFile.close()
        print("FILE RECEIVED")
        sock.sendall(b"RECEIVED")


def myServer():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(('', listen_port))
    s.listen(10)
    while True:
        c, addr = s.accept()
        threading.Thread(target=getPeerMsg2, args=(c,)).start()


def sign_up_or_in(sock):
    global usrname, psw, rollno
    print("Enter 1 to sign up, 2 for sign in")
    choice = int(input("Enter your choice: "))
    if choice == 1:
        usrname = input("Enter name: ")
        psw = input("Enter password: ")
        rollno = input("Enter roll number: ")
        msg = f"SIGNUP {usrname} {psw}"
        sock.sendall(msg.encode())
        print(sock.recv(1024).decode())
    else:
        while True:
            usrname = input("Enter your name: ")
            psw = input("Enter password: ")
            msg = f"SIGNIN {usrname} {psw}"
            sock.sendall(msg.encode())
            ACK = sock.recv(1024).decode()
            print(ACK)
            if ACK == "VALID":
                break
            print("INVALID CREDENTIALS, Enter details again")


# main client execution
s = socket.socket()
port = 5131
if len(sys.argv) < 2:
    print("Usage: python client.py <listen_port>")
    sys.exit(1)

listen_port = int(sys.argv[1])
server_thread = threading.Thread(target=myServer)
server_thread.daemon = True
server_thread.start()

s.connect(('127.0.0.1', port))
s.sendall(str(listen_port).encode())

usrname = ""
psw = ""
rollno = ""
private_key = 0
sign_up_or_in(s)

print("--------------------------------------------------------")
print("List of Commands")
print("SEND Username Message")
print("SENDFILE Filename Username")
print("----------------------------------------------------------")

while True:
    try:
        msg = input()
    except KeyboardInterrupt:
        print("Exiting client.")
        break
    if not msg:
        continue

    tokens = msg.split(' ')
    if tokens[0] == "SEND":
        msg = f"PEER {tokens[1]}".encode()
        s.sendall(msg)
        ACK = s.recv(1024).decode('utf-8', 'ignore')
        snd_sock = socket.socket()
        snd_sock.connect(('127.0.0.1', int(ACK)))
        msg2peerObject = sendObject("PeerText", "", "", "", 0)
        msg2peer = pickle.dumps(msg2peerObject)
        snd_sock.sendall(msg2peer)
        session_key = diffie_hellman(snd_sock)
        body = " ".join(tokens[2:])
        plain_text = f"{usrname}: {body}"
        encrypted = encryptDES3(session_key, plain_text)
        snd_sock.sendall(encrypted)
        snd_sock.close()

    elif tokens[0] == "SENDFILE":
        if len(tokens) < 3:
            print("Usage: SENDFILE <Filename> <Username>")
            continue
        msg = f"SENDFILE {tokens[2]}".encode()
        s.sendall(msg)
        port = s.recv(1024).decode('utf-8', 'ignore')
        threading.Thread(target=sendFile2Peer, args=(port, tokens[1])).start()

s.close()
