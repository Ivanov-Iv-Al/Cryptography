import math

from crypto_utils import mod_pow
import server


def main():
    db = server.load_or_create_system()
    n = db["n"]
    print(f"[register] модуль n = {n}")

    login = input("Логин: ").strip()
    s_str = input("Закрытый ключ s (целое, сохраните его!): ").strip()
    s = int(s_str)

    if not (1 < s < n) or math.gcd(s, n) != 1:
        print("Ошибка: нужно 1 < s < n и gcd(s, n) = 1")
        return

    v = mod_pow(s, 2, n)
    db["users"][login] = v
    server.save_db(db)
    print(f"[register] пользователь {login} добавлен, открытый ключ v = {v}")
    print("[register] ЗАКРЫТЫЙ КЛЮЧ s НЕ СОХРАНЁН — не потеряйте его!")

main()