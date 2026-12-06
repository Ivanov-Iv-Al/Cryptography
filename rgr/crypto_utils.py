import secrets

def mod_pow(base, exp, mod):
    """Быстрое модульное возведение в степень (square-and-multiply)."""
    result = 1
    base %= mod
    while exp > 0:
        if exp & 1:
            result = (result * base) % mod
        base = (base * base) % mod
        exp >>= 1
    return result


def egcd(a, b):
    """Расширенный алгоритм Евклида: возвращает (g, x, y), где ax + by = g."""
    if b == 0:
        return a, 1, 0
    g, x1, y1 = egcd(b, a % b)
    return g, y1, x1 - (a // b) * y1


def mod_inverse(a, m):
    """Обратный элемент a^{-1} mod m. Бросает исключение, если его нет."""
    g, x, _ = egcd(a, m)
    if g != 1:
        raise ValueError("Инверсии нет")
    return x % m


def is_probable_prime(n, rounds=40):
    """Тест Миллера-Рабина. Вероятность ошибки < 4^{-40}."""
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
    """Генерация случайного простого числа заданной битности."""
    while True:
        n = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(n):
            return n