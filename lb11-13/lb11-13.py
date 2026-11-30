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
    root = tk.Tk()
    root.title("Лаба 12: Ментальный покер (Алиса, Боб и 3 карты)")
    root.geometry("760x620")
    root.configure(bg="#1e272e")

    p = 23
    cards_hat = {2: "Тройка (α)", 3: "Семерка (β)", 5: "Туз (γ)"}
    
    # Состояние игры
    state = {
        "cA": 7, "cB": 9, "dA": None, "dB": None,
        "u": [], "v": [], "remaining_u": []
    }

    # --- Верхняя панель параметров ---
    param_frame = tk.LabelFrame(
        root, text=" Параметры криптосистемы (p = 23) ",
        bg="#2f3640", fg="#f5f6fa", font=("Arial", 10, "bold"), padx=10, pady=8
    )
    param_frame.pack(fill="x", padx=15, pady=10)

    tk.Label(param_frame, text="Ключ Алисы (cA):", bg="#2f3640", fg="#dcdde1").grid(row=0, column=0, padx=5)
    entry_ca = tk.Entry(param_frame, width=8, justify="center")
    entry_ca.insert(0, "7")
    entry_ca.grid(row=0, column=1, padx=5)

    tk.Label(param_frame, text="Ключ Боба (cB):", bg="#2f3640", fg="#dcdde1").grid(row=0, column=2, padx=5)
    entry_cb = tk.Entry(param_frame, width=8, justify="center")
    entry_cb.insert(0, "9")
    entry_cb.grid(row=0, column=3, padx=5)

    lbl_keys_info = tk.Label(param_frame, text="dA = ?, dB = ?", bg="#2f3640", fg="#4cd137", font=("Consolas", 10, "bold"))
    lbl_keys_info.grid(row=0, column=4, padx=15)

    # --- Игровой стол ---
    table_frame = tk.Frame(root, bg="#218c74", bd=3, relief="ridge")
    table_frame.pack(fill="x", padx=15, pady=5)

    f_alice = tk.Frame(table_frame, bg="#218c74", pady=10)
    f_alice.pack(side="left", expand=True)
    tk.Label(f_alice, text="Карта Алисы", bg="#218c74", fg="white", font=("Arial", 10, "bold")).pack()
    lbl_alice_card = tk.Label(f_alice, text="❓", bg="white", fg="#2f3640", width=16, height=3, font=("Arial", 11, "bold"), relief="raised")
    lbl_alice_card.pack(pady=5)

    f_prikup = tk.Frame(table_frame, bg="#218c74", pady=10)
    f_prikup.pack(side="left", expand=True)
    tk.Label(f_prikup, text="Прикуп (закрыто)", bg="#218c74", fg="#ffeaa7", font=("Arial", 10, "bold")).pack()
    lbl_prikup_card = tk.Label(f_prikup, text="❓", bg="#dcdde1", fg="#2f3640", width=16, height=3, font=("Arial", 11, "bold"), relief="sunken")
    lbl_prikup_card.pack(pady=5)

    f_bob = tk.Frame(table_frame, bg="#218c74", pady=10)
    f_bob.pack(side="left", expand=True)
    tk.Label(f_bob, text="Карта Боба", bg="#218c74", fg="white", font=("Arial", 10, "bold")).pack()
    lbl_bob_card = tk.Label(f_bob, text="❓", bg="white", fg="#2f3640", width=16, height=3, font=("Arial", 11, "bold"), relief="raised")
    lbl_bob_card.pack(pady=5)

    # --- Панель шагов ---
    steps_frame = tk.LabelFrame(
        root, text=" Интерактивное выполнение шагов ",
        bg="#2f3640", fg="#f5f6fa", font=("Arial", 10, "bold"), padx=10, pady=8
    )
    steps_frame.pack(fill="x", padx=15, pady=8)

    # --- Лог ---
    log_frame = tk.LabelFrame(
        root, text=" Протокол вычислений ",
        bg="#2f3640", fg="#f5f6fa", font=("Arial", 10, "bold"), padx=10, pady=8
    )
    log_frame.pack(fill="both", expand=True, padx=15, pady=(0, 15))

    log_area = scrolledtext.ScrolledText(log_frame, bg="#192a56", fg="#f5f6fa", font=("Consolas", 10), state="disabled")
    log_area.pack(fill="both", expand=True)

    def write_log(text):
        log_area.configure(state="normal")
        log_area.insert(tk.END, text + "\n")
        log_area.see(tk.END)
        log_area.configure(state="disabled")

    # --- Логика шагов ---
    def do_step1():
        state["u"] = [mod_pow(c, state["cA"], p) for c in cards_hat.keys()]
        secrets.SystemRandom().shuffle(state["u"])
        write_log(f"Шаг 1. Алиса шифрует и перемешивает: u = {state['u']}\n")

        btn_step1.config(state="disabled")
        for i, val in enumerate(state["u"]):
            bob_choice_btns[i].config(text=f"{val}", state="normal")

    def do_step2(idx):
        u_alice = state["u"][idx]
        hat_alice = mod_pow(u_alice, state["dA"], p)
        card_name = cards_hat[hat_alice]

        write_log(f"Шаг 2. Боб выбирает для Алисы: {u_alice}")
        write_log(f"       Алиса расшифровывает и получает карту: {hat_alice} ({card_name})\n")

        lbl_alice_card.config(text=f"{card_name}\n(число {hat_alice})", bg="#dff9fb")
        for b in bob_choice_btns:
            b.config(state="disabled")

        state["remaining_u"] = [x for i, x in enumerate(state["u"]) if i != idx]
        btn_step3.config(state="normal")

    def do_step3():
        state["v"] = [mod_pow(c, state["cB"], p) for c in state["remaining_u"]]
        secrets.SystemRandom().shuffle(state["v"])
        write_log(f"Шаг 3. Боб шифрует оставшиеся и перемешивает: v = {state['v']}\n")

        btn_step3.config(state="disabled")
        for i, val in enumerate(state["v"]):
            alice_choice_btns[i].config(text=f"{val}", state="normal")

    def do_step4(idx):
        v_bob = state["v"][idx]
        v_prikup = state["v"][1 - idx]

        w = mod_pow(v_bob, state["dA"], p)
        hat_bob = mod_pow(w, state["dB"], p)
        card_name = cards_hat[hat_bob]

        write_log(f"Шаг 4. Алиса выбирает для Боба: {v_bob}, расшифровывает своим ключом: {w}")
        write_log(f"       Боб расшифровывает и получает карту: {hat_bob} ({card_name})\n")
        write_log(f"Карта в прикупе (Боб и Алиса не знают её): {v_prikup} (зашифрованное значение)")

        lbl_bob_card.config(text=f"{card_name}\n(число {hat_bob})", bg="#dff9fb")
        lbl_prikup_card.config(text=f"Шифр: {v_prikup}\n(неизвестно)", bg="#f6e58d")
        for b in alice_choice_btns:
            b.config(state="disabled")

    def reset_protocol():
        try:
            cA = int(entry_ca.get())
            cB = int(entry_cb.get())
            dA = mod_inverse(cA, p - 1)
            dB = mod_inverse(cB, p - 1)
            if dA is None or dB is None:
                raise ValueError("Обратный элемент не существует")
        except Exception as e:
            messagebox.showerror("Ошибка ключей", f"Ключи cA и cB должны быть взаимно просты с p-1 = {p - 1}!\n{e}")
            return

        state.update({"cA": cA, "cB": cB, "dA": dA, "dB": dB})
        lbl_keys_info.config(text=f"dA = {dA}, dB = {dB}")

        lbl_alice_card.config(text="❓", bg="white")
        lbl_bob_card.config(text="❓", bg="white")
        lbl_prikup_card.config(text="❓", bg="#dcdde1")

        btn_step1.config(state="normal")
        btn_step3.config(state="disabled")
        for i, b in enumerate(bob_choice_btns):
            b.config(text=f"u[{i}]", state="disabled")
        for i, b in enumerate(alice_choice_btns):
            b.config(text=f"v[{i}]", state="disabled")

        log_area.configure(state="normal")
        log_area.delete(1.0, tk.END)
        log_area.configure(state="disabled")

        write_log("=== Лаба 12: Ментальный покер (Алиса, Боб и 3 карты) ===")
        write_log(f"Параметры: p={p}, cA={cA}, dA={dA}, cB={cB}, dB={dB}")
        write_log(f"Карты (закрытые числа): {cards_hat}\n")

    # --- Кнопки управления ---
    btn_reset = tk.Button(
        param_frame, text="🔄 Сброс / Новая раздача", command=reset_protocol,
        bg="#e84118", fg="white", font=("Arial", 9, "bold"), relief="flat", padx=10, pady=4
    )
    btn_reset.grid(row=0, column=5, padx=10)

    btn_step1 = tk.Button(steps_frame, text="Шаг 1: Алиса шифрует колоду", command=do_step1, bg="#0097e6", fg="white", width=28)
    btn_step1.grid(row=0, column=0, padx=5, pady=4, sticky="w")

    f_step2 = tk.Frame(steps_frame, bg="#2f3640")
    f_step2.grid(row=0, column=1, padx=10, pady=4, sticky="w")
    tk.Label(f_step2, text="Шаг 2 (Боб выбирает для Алисы):", bg="#2f3640", fg="#dcdde1").pack(side="left")
    bob_choice_btns = []
    for i in range(3):
        b = tk.Button(f_step2, text=f"u[{i}]", width=6, state="disabled", command=lambda idx=i: do_step2(idx), bg="#8c7ae6", fg="white")
        b.pack(side="left", padx=3)
        bob_choice_btns.append(b)

    btn_step3 = tk.Button(steps_frame, text="Шаг 3: Боб шифрует остаток", command=do_step3, state="disabled", bg="#0097e6", fg="white", width=28)
    btn_step3.grid(row=1, column=0, padx=5, pady=4, sticky="w")

    f_step4 = tk.Frame(steps_frame, bg="#2f3640")
    f_step4.grid(row=1, column=1, padx=10, pady=4, sticky="w")
    tk.Label(f_step4, text="Шаг 4 (Алиса выбирает для Боба):", bg="#2f3640", fg="#dcdde1").pack(side="left")
    alice_choice_btns = []
    for i in range(2):
        b = tk.Button(f_step4, text=f"v[{i}]", width=6, state="disabled", command=lambda idx=i: do_step4(idx), bg="#8c7ae6", fg="white")
        b.pack(side="left", padx=3)
        alice_choice_btns.append(b)

    reset_protocol()
    root.mainloop()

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
