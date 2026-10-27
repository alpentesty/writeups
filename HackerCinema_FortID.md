# Writeup: Hacker Cinema

* **Категория:** Crypto / Web
* **Сложность:** Medium
* **Флаг:** `FortID{F0rg3_7h3_T1ck37_4nd_H4CK_TH3_PL4N3T!_3c849c8f7c}`

---

## 1. Описание задания

Веб-приложение представляет собой сервис кинотеатра **«Hacker Cinema»**, в котором можно бесплатно заказать билет на показ фильма *«Hackers»*, скачать сгенерированный PNG-билет с QR-кодом и загрузить его в форму `/check` для проверки выигрыша («Neon prize checker»).

Внутри обработчика проверки билета (`public/index.php`):
```php
if (($ticket['movie'] ?? '') === MOVIE && ($ticket['screen'] ?? '') === SCREEN && ($ticket['winner'] ?? false) === true) {
    render_check('', 'JACKPOT ACCEPTED.', read_flag());
    exit;
}
```
Если на сервер отправлен валидно подписанный билет с полем `"winner": true`, сервис возвращает флаг.

---

## 2. Анализ исходного кода

### Архитектура подписи билетов
В приложении используется криптосистема на базе эллиптической кривой **secp256k1** (`src/crypto.php`). Сервер подписывает билеты алгоритмом ECDSA-SHA256, используя закрытый ключ кинотеатра $d$.

Билет сериализуется в канонический JSON (`src/json.php`) и подписывается функцией `make_ticket` (`src/tickets.php`):

```php
function make_ticket(string $seat, int $screeningTs): array {
    $ticket = [
        'date' => ticket_date_from_timestamp($screeningTs),
        'movie' => MOVIE,
        'screen' => SCREEN,
        'seat' => $seat,
        'winner' => miracle_winner($seat, $screeningTs),
    ];
    $message = canonical_json($ticket);
    [$r, $s] = ecdsa_sign($message, derive_nonce($ticket, $screeningTs));
    ...
```

Сгенерировать билет с `"winner": true` через штатный интерфейс `/buy` невозможно, так как функция `miracle_winner` требует 64 нуля в SHA-256 хеше (`hash('sha256', ...) === str_repeat('0', 64)`).

### Формирование одноразового числа (nonce $k$)
В классическом ECDSA одноразовое число $k$ должно быть абсолютно случайным и никогда не повторяться для разных сообщений. В данном приложении $k$ детерминированно вычисляется через функцию `derive_nonce` (`src/tickets.php`):

```php
function derive_nonce(array $ticket, int $screeningTs): GMP {
    $domain = [
        'movie' => $ticket['movie'],
        'screen' => $ticket['screen'],
        'seat' => $ticket['seat'],
        'date' => kiosk_partition_date($screeningTs),
        'winner' => $ticket['winner'],
    ];
    $material = hash_hmac('sha256', 'ticket-v1|' . canonical_json($domain), nonce_key(), true);
    return gmp_add(gmp_mod(gmp_from_bytes($material), gmp_sub(N(), 1)), 1);
}
```

Здесь видно разделение логики формирования дат:
1. Для формирования поля билета используется функция **`ticket_date_from_timestamp($screeningTs)`**.
2. Для вычисления nonce $k$ используется функция **`kiosk_partition_date($screeningTs)`**.

---

## 3. Уязвимость: Расхождение парсеров дат в PHP

Обратимся к файлу `src/calendar.php`:

```php
function ticket_date_from_timestamp(int $ts): string {
    $dt = DateTimeImmutable::createFromFormat('U', (string)$ts);
    if ($dt === false) {
        throw new RuntimeException('ticket calendar rejected the screening');
    }
    return $dt->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d');
}

function kiosk_partition_date(int $ts): string {
    $dt = new DateTimeImmutable('@' . (string)$ts);
    return $dt->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d');
}
```

* `ticket_date_from_timestamp` использует `DateTimeImmutable::createFromFormat('U', (string)$ts)`.
* `kiosk_partition_date` использует конструктор `new DateTimeImmutable('@' . (string)$ts)`.

В конфиге `src/config.php` разрешены таймстемпы вплоть до далекого прошлого:
```php
const MIN_SCREENING_TS = -70000000000;
const MAX_SCREENING_TS = 4102444800;
```

В PHP на больших отрицательных таймстемпах (в районе нулевого года н.э.) парсер `createFromFormat('U')` и конструктор `@$ts` по-разному обрабатывают високосные дни и астрономические смещения.

Просканировав допустимый диапазон, находим пару таймстемпов с разницей ровно в 1 сутки:
* $ts_1 = -62164729600$:
  * `kiosk_partition_date` $\to$ `0000-01-29`
  * `ticket_date_from_timestamp` $\to$ `0000-01-29`
* $ts_2 = -62164643200$:
  * `kiosk_partition_date` $\to$ `0000-01-29` *(совпадает с $ts_1$)*
  * `ticket_date_from_timestamp` $\to$ `0000-01-30` *(отличается от $ts_1$)*

Так как `kiosk_partition_date` совпадает, HMAC в `derive_nonce` выдает **идентичный $k$** (соответственно, координата точки подписи $r$ будет одинаковой: $r_1 = r_2$).  
Но так как `ticket_date_from_timestamp` отличается, сами билеты — это **разные сообщения** ($z_1 \neq z_2$).

Мы получили классическую уязвимость **ECDSA Nonce Reuse**.

---

## 4. Математика восстановления ключа

Сигнатуры двух билетов определяются уравнениями:
$$s_1 \equiv k^{-1}(z_1 + r \cdot d) \pmod N$$
$$s_2 \equiv k^{-1}(z_2 + r \cdot d) \pmod N$$

где:
* $N$ — порядок базовой точки кривой secp256k1;
* $z_1, z_2$ — целые числа, полученные из $\text{SHA-256}(\text{canonical\_json}(\text{ticket}))$;
* $r$ — общая координата обеих подписей;
* $d$ — закрытый ключ сервера.

Вычитаем одно уравнение из другого:
$$s_1 - s_2 \equiv k^{-1}(z_1 - z_2) \pmod N$$

Отсюда находим $k$:
$$k \equiv (z_1 - z_2) \cdot (s_1 - s_2)^{-1} \pmod N$$

Зная $k$, выражаем закрытый ключ $d$:
$$d \equiv (s_1 \cdot k - z_1) \cdot r^{-1} \pmod N$$

---

## 5. Эксплуатация

1. Запрашиваем два билета через `POST /buy` с параметрами:
   * Билет 1: `screening = -62164729600`, `seat = 'A01'`
   * Билет 2: `screening = -62164643200`, `seat = 'A01'`
2. Скачиваем `/ticket.png` для каждого и декодируем QR-код с помощью `cv2.QRCodeDetector`.
3. Извлекаем $(r, s_1)$ и $(r, s_2)$, а также тексты билетов для вычисления $z_1, z_2$.
4. Вычисляем $k$ и приватный ключ $d$.
5. Формируем победный JSON:
   ```json
   {
     "date": "0000-01-29",
     "movie": "Hackers",
     "screen": "mainframe-1",
     "seat": "A01",
     "winner": true
   }
   ```
6. Подписываем его ключом $d$, генерируем новый QR-код и отправляем на `/check`.

### Полный скрипт решения (`probe.py`)

Ниже приведен полный рабочий скрипт, автоматизирующий весь процесс: покупку двух коллизионных билетов, декодирование QR-кодов, математическое восстановление приватного ключа $d$, подпись победного билета с `"winner": true` и отправку на валидатор для получения флага:

```python
import sys
import json
import hashlib
from urllib.parse import urlparse, parse_qs
import requests
import cv2
import numpy as np
import qrcode
import io

# Параметры кривой secp256k1
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

def inv_mod(k, m=N):
    return pow(k, -1, m)

def pt_add(p1, p2):
    if not p1: return p2
    if not p2: return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    lam = (3 * x1 * x1 * pow(2 * y1, -1, P)) % P if p1 == p2 else ((y2 - y1) * pow(x2 - x1, -1, P)) % P
    x3 = (lam * lam - x1 - x2) % P
    return (x3, (lam * (x1 - x3) - y1) % P)

def scalar_mul(k, pt=G):
    k %= N
    res = None
    cur = pt
    while k > 0:
        if k & 1:
            res = pt_add(res, cur)
        cur = pt_add(cur, cur)
        k >>= 1
    return res

def canonical_json(val):
    if isinstance(val, dict):
        items = sorted(val.items(), key=lambda x: str(x[0]))
        return '{' + ','.join(f'{json.dumps(k)}:{canonical_json(v)}' for k, v in items) + '}'
    elif isinstance(val, list):
        return '[' + ','.join(canonical_json(x) for x in val) + ']'
    elif isinstance(val, str):
        return json.dumps(val)
    elif isinstance(val, bool):
        return 'true' if val else 'false'
    elif isinstance(val, int):
        return str(val)
    return json.dumps(val)

def sha256_int(b):
    return int.from_bytes(hashlib.sha256(b).digest(), 'big') % N

def buy_ticket(url, seat, ts):
    r = requests.post(f"{url}/buy", data={'seat': seat, 'screening': str(ts)}, allow_redirects=False)
    loc = r.headers.get('Location', '')
    tid = parse_qs(urlparse(loc).query).get('id', [None])[0]
    if not tid:
        raise RuntimeError(f"rejected: {loc}")

    raw = requests.get(f"{url}/ticket.png", params={'id': tid}).content
    img = cv2.imdecode(np.frombuffer(raw, np.uint8), cv2.IMREAD_COLOR)

    crop = img[120:390, 800:1070]
    gray = cv2.cvtColor(crop, cv2.COLOR_BGR2GRAY)
    _, thresh = cv2.threshold(gray, 128, 255, cv2.THRESH_BINARY)
    val, _, _ = cv2.QRCodeDetector().detectAndDecode(thresh)
    if not val:
        val, _, _ = cv2.QRCodeDetector().detectAndDecode(img)
    if not val:
        raise RuntimeError(f"qr decode failed ({tid})")
    return json.loads(val)

def sign_ticket(ticket, privkey):
    msg = canonical_json(ticket).encode()
    z = sha256_int(msg)
    k = 0x133742
    r_pt = scalar_mul(k)
    r = r_pt[0] % N
    s = (inv_mod(k, N) * (z + r * privkey)) % N
    envelope = {
        "ticket": ticket,
        "signature": {
            "alg": "ECDSA-secp256k1-SHA256",
            "r": f"{r:064x}",
            "s": f"{s:064x}"
        }
    }
    return canonical_json(envelope)

def claim_jackpot(url, envelope_json):
    qr = qrcode.QRCode(box_size=5, border=2)
    qr.add_data(envelope_json)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    
    buf = io.BytesIO()
    img.save(buf, format='PNG')
    buf.seek(0)

    files = {'qr': ('ticket.png', buf.getvalue(), 'image/png')}
    resp = requests.post(f"{url}/check", files=files)
    print("\nResponse from /check:")
    if "JACKPOT ACCEPTED" in resp.text:
        print("SUCCESS! ACCEPTED!")
        for line in resp.text.splitlines():
            if "FORTID{" in line or "FLAG" in line or "<pre>" in line:
                print(">>>", line.strip())
    else:
        print(resp.text[:500])

def main():
    if len(sys.argv) < 2:
        print("Usage: py -3 probe.py <target_url>")
        return
    target = sys.argv[1].rstrip('/')

    print("Probing target:", target)

    seen = {}
    # Пара таймстемпов, приводящая к коллизии в PHP:
    # ts1 = -62164729600 -> kiosk_date: 0000-01-29, ticket_date: 0000-01-29
    # ts2 = -62164643200 -> kiosk_date: 0000-01-29, ticket_date: 0000-01-30
    ts_list = [
        -62164729600, -62164643200,
    ]

    for ts in ts_list:
        try:
            t = buy_ticket(target, 'A01', ts)
            r = t['signature']['r']
            s = t['signature']['s']
            date = t['ticket']['date']

            if r in seen:
                prev_date, prev_s, prev_t = seen[r]
                if prev_date != date:
                    print(f"\n[!!!] COLLISION FOUND!")
                    print(f"r = {r}")
                    print(f"Ticket 1: date={prev_date}, s={prev_s}")
                    print(f"Ticket 2: date={date}, s={s}")

                    # Восстанавливаем k и приватный ключ d
                    z1 = sha256_int(canonical_json(prev_t['ticket']).encode())
                    z2 = sha256_int(canonical_json(t['ticket']).encode())
                    r_int = int(r, 16)
                    s1_int = int(prev_s, 16)
                    s2_int = int(s, 16)

                    k = ((z1 - z2) * inv_mod(s1_int - s2_int, N)) % N
                    d = ((s1_int * k - z1) * inv_mod(r_int, N)) % N
                    print(f" private key d = {hex(d)}")

                    # Создаем выигрышный билет
                    win_ticket = {
                        "date": date,
                        "movie": "Hackers",
                        "screen": "mainframe-1",
                        "seat": "A01",
                        "winner": True
                    }
                    env = sign_ticket(win_ticket, d)
                    print("Created winning ticket envelope!")
                    claim_jackpot(target, env)
                    return
                else:
                    print(f"ts={ts:<16} (same date {date})")
            else:
                seen[r] = (date, s, t)
                print(f"ts={ts:<16} date={date} r={r[:16]}")
        except Exception as e:
            print(f"ts={ts:<16} err: {e}")

if __name__ == '__main__':
    main()
```

---

## 6. Результат выполнения

```text
Probing target: https://hacker-cinema-f2868ff0b821.inst5.ctf.fortid.com
ts=-62164729600     date=0000-01-29 r=228a4fb49b162edb

[!!!] COLLISION FOUND!
r = 228a4fb49b162edbce4154711b564a3b6d2f31c5ee7c899aaac2ae38bf831593
Ticket 1: date=0000-01-29, s=6c385cac21d856193cf6fab74153a9542de26a7949819eb2708e99e1d2dcd1bb
Ticket 2: date=0000-01-30, s=981274c89be10461644d66433e92612ff01b9a13974cdcadd6a4fadc32e99d04
 private key d = 0x951bfadb4d5d1fa563d00f0fafd7f15dcb6434901823ea5867cd35180d865e4a
Created winning ticket envelope!

Response from /check:
SUCCESS! ACCEPTED!
<p class="ok">JACKPOT ACCEPTED.</p>
<pre>FortID{F0rg3_7h3_T1ck37_4nd_H4CK_TH3_PL4N3T!_3c849c8f7c}</pre>
```
