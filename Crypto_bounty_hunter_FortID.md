# Writeup: Bounty Hunter (Cryptography)

- **Категория:** Cryptography
- **Платформа:** FortID CTF
- **Сложность:** Medium (147 pts / 64 solves)

---

## 1. Описание задачи и первичный анализ

Сервис **BugLedger** представляет собой багбаунти-платформу, использующую протокол аудита на основе полиномиальных коммитментов (PCS).

В веб-интерфейсе представлены следующие разделы:
* **Submissions (`/reports`):** Список отчетов исследователя (`#271`, `#604`, `#918`, `#1247`, `#1569`, `#1842`) со статусами. Статус выплаты (`PAYOUT`) для всех отчетов равен `no`.
* **Archive (`/transparency`):** Манифест (`manifest.json`) и 8 шардов данных (`000.json` .. `007.json`), фиксирующие состояние базы через глобальный коммитмент корня.
* **Verifier:** Пример валидного доказательства (`Sample proof`) для отчета `#604` и поля `accepted = 1`.
* **Payout:** Форма отправки доказательства (`PROOF JSON`), требующая подтверждения утверждения:
  $$payout\_authorized(report\_id) = 1$$
  для одного из отчетов текущего аккаунта. Также здесь опубликован исходный код верификатора `verifier.py`.

---

## 2. Анализ кода верификатора (`verifier.py`)

Криптографическая схема `TwinFold-PCS-v2` построена на основе рекурсивной свертки (folding) полинома над конечным полем по простому модулю:
$$P = 35182531786822156541290684230036086178800502148536840364113258180206318266211$$

Верификатор выполняет следующие проверки в цикле по раундам $i \in [0, n-1]$:
1. **Проверка коммитмента:** В раунде $i = 0$ проверяется, что SHA-256 хеш коэффициентов совпадает с корневым коммитментом из `manifest.json`. В последующих раундах хеш сверяется с переданным `fold_commitments[i - 1]`.
2. **Проверка вычислений значений в точках:**
   $$a_i = P_i(xs[i]), \quad b_i = P_i(-xs[i])$$
3. **Проверка уравнения свертки:**
   $$fold\_value(a_i, b_i, bits[i], xs[i]) == next\_value$$
   где:
   * если $i < n - 1$: $next\_value = a_{i+1}$ (значение раунда $i + 1$);
   * если $i = n - 1$: $next\_value = claimed\_value = 1$.
4. **Финальная проверка полинома:**
   $$P_n(xs[n]) == claimed\_value$$

---

## 3. Уязвимость протокола

В стандартных схемах полиномиальной свертки (таких как FRI или Folding Schemes) полином следующего раунда $P_{i+1}(X)$ обязан жестко формироваться из четной и нечетной частей предыдущего полинома:
$$P_{i+1}(X^2) = P_{even}(X^2) + r \cdot P_{odd}(X^2)$$

Однако в реализации `verifier.py` переход реализован с архитектурной ошибкой:
* Верификатор **не проверяет математическую связь между коэффициентами `coeffs` и `next_coeffs`**.
* От `next_coeffs` требуется лишь, чтобы их хеш совпадал с переданным нами `fold_commitments[i]`, а вычисленное в точке значение соответствовало равенству:
  $$a_{i+1} = fold\_value(a_i, b_i, bits[i], xs[i])$$

Следовательно, на каждом шаге $i \ge 1$ мы можем задавать **абсолютно произвольный полином минимальной степени** (линейный $P(X) = c_0 + c_1 X$), интерполирующий нужные значения в точках $+xs[i+1]$ и $-xs[i+1]$.

Единственное жесткое ограничение накладывается раундом $i = 0$, так как его коэффициенты берутся из публичного датасета, фиксируя значения $a_0$ и $b_0$. Но поскольку $n > 1$, начиная с раунда 1 мы полностью контролируем цепочку значений и можем подвести вычисления к любому целевому значению $claimed\_value = 1$.

---

## 4. Конструирование поддельного доказательства

1. **Раунд 0:**
   * Вычисляем истинные $a_0 = P_0(xs[0])$ и $b_0 = P_0(-xs[0])$ на основе исходного вектора датасета.
   * Получаем фиксированное значение:
     $$v_1 = fold\_value(a_0, b_0, bits[0], xs[0])$$

2. **Промежуточные раунды ($1 \le i < n - 1$):**
   * Присваиваем $a_i = v_i$.
   * Выбираем произвольное $b_i = 0$.
   * Вычисляем $v_{i+1} = fold\_value(a_i, 0, bits[i], xs[i])$.

3. **Финальный раунд ($i = n - 1$):**
   * Значение $a_{n-1} = v_{n-1}$.
   * Нам необходимо, чтобы $fold\_value(a_{n-1}, b_{n-1}, bits[n-1], xs[n-1]) = claimed\_value = 1$.
   * Выражаем $b_{n-1}$ из формулы свертки:
     * если $bits[n-1] == 0$: 
       $$b_{n-1} = (2 \cdot claimed - a_{n-1}) \pmod P$$
     * если $bits[n-1] == 1$: 
       $$b_{n-1} = (a_{n-1} - 2 \cdot xs[n-1] \cdot claimed) \pmod P$$

4. **Интерполяция `next_coeffs`:**
   Для каждого раунда $i$ строим линейный полином $P(X) = c_0 + c_1 X$, проходящий через точки $(xs[i+1], a_{i+1})$ и $(-xs[i+1], b_{i+1})$:
   $$c_0 = (a_{i+1} + b_{i+1}) \cdot 2^{-1} \pmod P$$
   $$c_1 = (a_{i+1} - b_{i+1}) \cdot (2 \cdot xs[i+1])^{-1} \pmod P$$
   Для шага $n-1$ в качестве целевых значений берем $claimed\_value$.

---

## 5. Скрипт генерации (Solve Script)

```python
import json
from verifier import (
    P, F, inv, challenge, ladder, eval_poly, commit, 
    fold_value, point_bits, fetch, load_vector
)

BASE_URL = "https://bounty-hunter-2c553c0dce6a.inst3.ctf.fortid.com"

# 1. Загрузка параметров инстанса
manifest = fetch(BASE_URL, "/api/transparency/snapshots/latest/manifest.json")
reports = fetch(BASE_URL, "/api/reports.json")
vector = load_vector(BASE_URL, manifest)

policy = reports["vault_policy"]
report_id = int(policy["owned_report_ids"][0])
field = policy["field"]
claimed_value = int(policy["required_claimed_value"])

bits = point_bits(report_id, field, manifest)
n = len(bits)

rho = challenge(manifest["snapshot_id"], manifest["commitment"], report_id, field, claimed_value)
xs = ladder(rho, n)

# 2. Инициализация и проход по цепочке раундов
a = [0] * n
b = [0] * n
v = [0] * (n + 1)

a[0] = eval_poly(vector, xs[0])
b[0] = eval_poly(vector, -xs[0])
v[0] = a[0]
v[1] = fold_value(a[0], b[0], bits[0], xs[0])

for i in range(1, n - 1):
    a[i] = v[i]
    b[i] = 0
    v[i + 1] = fold_value(a[i], b[i], bits[i], xs[i])

# Подбор b[n-1] под целевое значение claimed_value = 1
a[n - 1] = v[n - 1]
target = claimed_value

if bits[n - 1] == 0:
    b[n - 1] = (2 * target - a[n - 1]) % P
else:
    b[n - 1] = (a[n - 1] - 2 * xs[n - 1] * target) % P

# 3. Формирование фиктивных полиномов и коммитментов
rounds = []
fold_commitments = []

for i in range(n):
    target_a = claimed_value if i == n - 1 else a[i + 1]
    target_b = claimed_value if i == n - 1 else b[i + 1]
    cur_x = xs[i + 1]

    c0 = (target_a + target_b) * inv(2) % P
    c1 = (target_a - target_b) * inv(2 * cur_x) % P
    next_coeffs = [c0, c1]

    fold_commitments.append(commit(next_coeffs))
    rounds.append({
        "a": str(a[i]),
        "b": str(b[i]),
        "next_coeffs": [str(c) for c in next_coeffs]
    })

proof = {
    "scheme": manifest["scheme"],
    "snapshot_id": manifest["snapshot_id"],
    "report_id": report_id,
    "field": field,
    "claimed_value": str(claimed_value),
    "fold_commitments": fold_commitments,
    "rounds": rounds
}

with open("forged_proof.json", "w") as f:
    json.dump(proof, f, indent=2)

print("[+] Доказательство сохранено в forged_proof.json")
```

---

## 6. Результат

1. Проверка верификатором:
   ```bash
   python verifier.py <INSTANCE_URL> forged_proof.json
   ```
   Вывод:
   ```text
   accepted
   claim: payout_authorized(271) = 1
   payout: yes
   ```

2. Отправка сгенерированного JSON в поле **PROOF JSON** на вкладке **Payout** веб-интерфейса возвращает флаг соревнования.

флаг формата fortid{...} не сохранился, задания уже не доступны