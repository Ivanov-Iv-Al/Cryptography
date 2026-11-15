import hashlib
import secrets
import sys

def mod_pow(base, exp, mod):
    result = 1
    base %= mod
    while exp > 0:
        if exp & 1:
            result = (result * base) % mod
        base = (base * base) % mod
        exp >>= 1
    return result

def egcd(a, b):
    if b == 0:
        return a, 1, 0
    g, x1, y1 = egcd(b, a % b)
    return g, y1, x1 - (a // b) * y1

def mod_inverse(a, m):
    g, x, _ = egcd(a, m)
    if g != 1:
        raise ValueError("Инверсии нет")
    return x % m

def is_probable_prime(n, rounds=40):
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n == p:
            return True
        if n % p == 0:
            return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = mod_pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False
    return True

def gen_prime(bits):
    while True:
        n = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(n):
            return n

def fips186_generate_keys(bits=256):
    while True:
        q = gen_prime(bits)
        k = gen_prime(bits // 2)
        p = k * q + 1
        if is_probable_prime(p):
            break
    while True:
        h = secrets.randbelow(p - 3) + 2
        g = mod_pow(h, (p - 1) // q, p)
        if g != 1:
            break
    x = secrets.randbelow(q - 2) + 1  # Закрытый ключ
    y = mod_pow(g, x, p)              # Открытый ключ
    return dict(p=p, q=q, g=g, y=y, x=x)

def fips186_sign_file(in_path, key):
    # Подпись: r = (g^k mod p) mod q, s = k^-1 (H + x*r) mod q
    with open(in_path, 'rb') as f:
        h = hashlib.sha256(f.read()).digest()
    p, q, g, x = key['p'], key['q'], key['g'], key['x']
    H = int.from_bytes(h, 'big') % q
    while True:
        k = secrets.randbelow(q - 2) + 1
        r = mod_pow(g, k, p) % q
        if r == 0:
            continue
        k_inv = mod_inverse(k, q)
        s = (k_inv * (H + x * r)) % q
        if s != 0:
            break
    byte_len = (q.bit_length() + 7) // 8
    return r.to_bytes(byte_len, 'big') + s.to_bytes(byte_len, 'big')

def fips186_verify_file(in_path, sig, key):
    # Проверка: w = s^-1 mod q, u1 = H*w mod q, u2 = r*w mod q
    # v = ((g^u1 * y^u2) mod p) mod q, верно если v == r
    p, q, g, y = key['p'], key['q'], key['g'], key['y']
    byte_len = (q.bit_length() + 7) // 8
    if len(sig) != 2 * byte_len:
        return False
    r = int.from_bytes(sig[:byte_len], 'big')
    s = int.from_bytes(sig[byte_len:], 'big')
    if not (0 < r < q) or not (0 < s < q):
        return False
    with open(in_path, 'rb') as f:
        h = hashlib.sha256(f.read()).digest()
    H = int.from_bytes(h, 'big') % q
    w = mod_inverse(s, q)
    u1 = (H * w) % q
    u2 = (r * w) % q
    v = (mod_pow(g, u1, p) * mod_pow(y, u2, p)) % p % q
    return v == r

def lab12_mental_poker():
    print("\n=== Лаба 12: Ментальный покер (Алиса, Боб и 3 карты) ===")
    p = 23
    cards_hat = {2: "Тройка (α)", 3: "Семерка (β)", 5: "Туз (γ)"}

    cA, cB = 7, 9
    dA, dB = mod_inverse(cA, p - 1), mod_inverse(cB, p - 1)
    print(f"Параметры: p={p}, cA={cA}, dA={dA}, cB={cB}, dB={dB}")
    print(f"Карты (закрытые числа): {cards_hat}")
    
    u = [mod_pow(c, cA, p) for c in cards_hat.keys()]
    secrets.SystemRandom().shuffle(u)
    print(f"Шаг 1. Алиса шифрует и перемешивает: u = {u}")
    
    u_alice = u[1] # Предположим, Боб выбрал вторую
    print(f"Шаг 2. Боб выбирает для Алисы: {u_alice}")
    
    hat_alice = mod_pow(u_alice, dA, p)
    print(f"       Алиса расшифровывает и получает карту: {hat_alice} ({cards_hat[hat_alice]})")
    
    remaining_u = [x for x in u if x != u_alice]
    v = [mod_pow(c, cB, p) for c in remaining_u]
    secrets.SystemRandom().shuffle(v)
    print(f"Шаг 3. Боб шифрует оставшиеся и перемешивает: v = {v}")
    
    v_bob = v[0] # Предположим, Алиса выбрала первую
    w = mod_pow(v_bob, dA, p)
    print(f"Шаг 4. Алиса выбирает для Боба: {v_bob}, расшифровывает своим ключом: {w}")

    hat_bob = mod_pow(w, dB, p)
    print(f"       Боб расшифровывает и получает карту: {hat_bob} ({cards_hat[hat_bob]})")
    
    v_prikup = v[1]
    print(f"Карта в прикупе (Боб и Алиса не знают её): {v_prikup} (это зашифрованное значение)")

def lab13_blind_signature():
    print("\nЛаба 13: Слепая подпись (Анонимное голосование)")
    
    p, q = 61, 53
    N = p * q
    c = 17 # Секретный ключ комиссии
    d = mod_inverse(c, (p - 1) * (q - 1)) # Открытый ключ
    print(f"[Сервер] Ключи: N={N}, c={c} (секрет), d={d} (открыт)")
    
    print("\n[Клиент] Выбирает вариант ответа:")
    print("1. Да\n2. Нет\n3. Воздержался")
    choice = input("Ваш выбор (1-3): ").strip()

    vote_val = int(choice) * 100 
    print(f"[Клиент] Выбрано число (с избыточностью): m = {vote_val}")
    
    while True:
        r = secrets.randbelow(N - 2) + 2
        if egcd(r, N)[0] == 1:
            break
    m_blind = (vote_val * mod_pow(r, d, N)) % N
    print(f"[Клиент] Выбирает маскирующий множитель r = {r}")
    print(f"[Клиент] Отправляет на сервер ослепленный бюллетень m' = {m_blind}")
    
    s_blind = mod_pow(m_blind, c, N)
    print(f"[Сервер] Ставит слепую подпись: s' = {s_blind}")
    
    r_inv = mod_inverse(r, N)
    s = (s_blind * r_inv) % N
    print(f"[Клиент] Снимает ослепление: s = {s}")
    print(f"[Клиент] Готовый бюллетень: <m={vote_val}, s={s}>")

    print("\n[Сервер] Получил бюллетень. Проверка:")
    check_sig = mod_pow(s, d, N) == vote_val
    check_redundancy = (vote_val % 100 == 0) and (vote_val in [100, 200, 300])
    
    print(f" - Подпись верна: {check_sig}")
    print(f" - Избыточность корректна: {check_redundancy}")
    
    if check_sig and check_redundancy:
        print(f" - Бюллетень ПРИНЯТ. Голос: {vote_val // 100}")
    else:
        print(" - Бюллетень ОТКЛОНЕН.")

def run_all_on_file(in_path):
    print(f"\nПрогон лаб 11-13 на файле: {in_path}\n")

    #Лаба 11
    key11 = fips186_generate_keys(256)
    sig11 = fips186_sign_file(in_path, key11)
    sig11_path = in_path + '.lab11.sig'
    with open(sig11_path, 'wb') as f:
        f.write(sig11)
    ok11 = fips186_verify_file(in_path, sig11, key11)
    print(f"[Лаба 11] Подпись сохранена: {sig11_path} ({len(sig11)} байт), проверка: {'ВЕРНА' if ok11 else 'НЕВЕРНА'}\n")

    #Лаба 12
    lab12_mental_poker()
    
    #Лаба 13
    lab13_blind_signature()

    print("\n Готово")

if __name__ == '__main__':
    if len(sys.argv) > 1:
        path = sys.argv[1]
    else:
        path = input("Путь к файлу для прогона всех лаб: ").strip().strip('"').strip("'")
    run_all_on_file(path)