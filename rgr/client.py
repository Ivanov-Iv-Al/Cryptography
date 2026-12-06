import json
import secrets
import socket

from crypto_utils import mod_pow

HOST = "127.0.0.1"
PORT = 65432


def recv_line(sock):
    buf = b""
    while not buf.endswith(b"\n"):
        chunk = sock.recv(8192)
        if not chunk:
            raise ConnectionError("соединение закрыто")
        buf += chunk
    return json.loads(buf.decode())


def send_line(sock, obj):
    sock.sendall((json.dumps(obj) + "\n").encode())


def main():
    # --- Ввод данных ---
    login = input("Логин: ").strip()
    s = int(input("Закрытый ключ s: ").strip())

    # --- Подключение ---
    sock = socket.create_connection((HOST, PORT))

    # --- 1. Открытые параметры ---
    n = recv_line(sock)["n"]
    print(f"[client] получен модуль n = {n}")

    # --- 2. Логин и v ---
    send_line(sock, {"login": login})
    resp = recv_line(sock)
    if "error" in resp:
        print("[client] сервер не знает такого пользователя")
        return
    v_server = resp["v"]
    rounds = resp["rounds"]

    # --- 3. Проверка v ---
    v_local = mod_pow(s, 2, n)
    if v_local != v_server:
        print(f"[client] ОШИБКА: v не совпадает.\n"
              f"         local  = {v_local}\n"
              f"         server = {v_server}\n"
              f"         Неверный s или подмена сервера.")
        return
    print(f"[client] v подтверждён: {v_local}")
    print(f"[client] раундов: {rounds}")

    # --- 4. Раунды ---
    for i in range(rounds):
        # Commit
        r = secrets.randbelow(n - 1) + 1
        x = mod_pow(r, 2, n)
        send_line(sock, {"x": x})

        # Challenge
        e = recv_line(sock)["e"]

        # Response
        y = (r * mod_pow(s, e, n)) % n
        send_line(sock, {"y": y})

        # Verify
        res = recv_line(sock)
        if res["result"] != "OK":
            print(f"[client] раунд {i}: ОТКАЗ сервера")
            return
        print(f"[client] раунд {i:02d}: OK  (e = {e})")

    print("[client] АУТЕНТИФИКАЦИЯ ПРОЙДЕНА")

main()