import json
import os
import secrets
import socket
import threading

from crypto_utils import gen_prime, mod_pow

HOST = "127.0.0.1"
PORT = 65432
ROUNDS = 20                 # 2^-20 ~ 1e-6 — вероятность обмана
KEY_DB = "server_keys.json"


def load_or_create_system():
    """Загружает систему из файла или создаёт новую (генерирует p, q, n)."""
    if os.path.exists(KEY_DB):
        with open(KEY_DB, "r", encoding="utf-8") as f:
            return json.load(f)

    print("[server] генерация p, q (512 бит)...")
    p = gen_prime(512)
    q = gen_prime(512)
    while p == q:
        q = gen_prime(512)
    n = p * q

    data = {"n": n, "p": p, "q": q, "users": {}}
    with open(KEY_DB, "w", encoding="utf-8") as f:
        json.dump(data, f)
    print(f"[server] модуль n готов ({n.bit_length()} бит).")
    return data


def save_db(db):
    with open(KEY_DB, "w", encoding="utf-8") as f:
        json.dump(db, f)


def add_user(login, v):
    """Добавляет/обновляет открытый ключ пользователя."""
    db = load_or_create_system()
    db["users"][login] = v
    save_db(db)


def recv_line(sock):
    """Читает одну JSON-строку (до \n)."""
    buf = b""
    while not buf.endswith(b"\n"):
        chunk = sock.recv(8192)
        if not chunk:
            raise ConnectionError("соединение закрыто")
        buf += chunk
    return json.loads(buf.decode())


def send_line(sock, obj):
    sock.sendall((json.dumps(obj) + "\n").encode())


def handle_client(conn, db):
    """Полный цикл обслуживания одного клиента."""
    n = db["n"]
    try:
        # --- 1. Открытые параметры системы ---
        send_line(conn, {"n": n})

        # --- 2. Логин и открытый ключ ---
        msg = recv_line(conn)
        login = msg["login"]
        if login not in db["users"]:
            send_line(conn, {"error": "unknown_user"})
            print(f"[server] неизвестный логин: {login}")
            return
        v = db["users"][login]
        send_line(conn, {"v": v, "rounds": ROUNDS})
        print(f"[server] {login}: начало аутентификации, v = {v}")

        # --- 3. Раунды ---
        for i in range(ROUNDS):
            # Commit
            x = recv_line(conn)["x"]

            # Challenge
            e = secrets.randbits(1)
            send_line(conn, {"e": e})

            # Response
            y = recv_line(conn)["y"]

            # Verify: y^2 == x * v^e (mod n)
            lhs = mod_pow(y, 2, n)
            rhs = (x * mod_pow(v, e, n)) % n
            if lhs != rhs:
                send_line(conn, {"result": "FAIL", "round": i})
                print(f"[server] {login}: ПРОВАЛ на раунде {i}")
                return
            send_line(conn, {"result": "OK", "round": i})

        print(f"[server] {login}: аутентификация пройдена")
    except Exception as ex:
        print(f"[server] ошибка: {ex}")
    finally:
        conn.close()


def main():
    db = load_or_create_system()
    print(f"[server] n = {db['n']}")
    print(f"[server] пользователи: {list(db['users'].keys())}")

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, PORT))
    srv.listen(5)
    print(f"[server] слушаю {HOST}:{PORT}")

    while True:
        conn, addr = srv.accept()
        print(f"[server] подключение от {addr}")
        threading.Thread(target=handle_client, args=(conn, db), daemon=True).start()

main()