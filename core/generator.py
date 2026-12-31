"""
Kryptograficznie bezpieczny generator haseł i haseł wielowyrazowych (passphrases)
oraz analizator siły i entropii hasła.

Ocena siły nie liczy naiwnie "długość × log2(alfabet)" – wykrywa wzorce, od których
zaczynają ataki słownikowe (popularne hasła, słowa, lata, sekwencje, powtórzenia,
zamiany typu p@ssw0rd) i szacuje entropię tak, jak widzi ją atakujący.
"""

import math
import os
import re
import secrets
import string
from dataclasses import asdict, dataclass, fields
from functools import lru_cache
from typing import Dict, Any, FrozenSet, List, Tuple

from core.i18n import _

# Zestawy znaków
LOWERCASE = string.ascii_lowercase
UPPERCASE = string.ascii_uppercase
DIGITS = string.digits
SYMBOLS = "!@#$%^&*()_+-=[]{}|;:,.<>?"
AMBIGUOUS = "0Ool1I|"

_WORDLIST_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "wordlist_eff.txt")


@lru_cache(maxsize=1)
def get_wordlist() -> Tuple[str, ...]:
    """Lista EFF Large Wordlist (7776 słów, ~12.9 bita na słowo)."""
    with open(_WORDLIST_PATH, "r", encoding="utf-8") as f:
        words = tuple(line.strip() for line in f if line.strip() and not line.startswith("#"))
    if len(words) < 7776:
        raise RuntimeError(_("Uszkodzony plik listy słów generatora fraz (wordlist_eff.txt)."))
    return words


@lru_cache(maxsize=1)
def _wordset() -> FrozenSet[str]:
    return frozenset(get_wordlist())


BITS_PER_WORD = math.log2(7776)


def generate_password(
    length: int = 16,
    use_upper: bool = True,
    use_lower: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
    avoid_ambiguous: bool = True
) -> str:
    """Generuje kryptograficznie bezpieczne losowe hasło o zadanych parametrach."""
    char_pool = ""
    guaranteed = []

    if use_lower:
        chars = [c for c in LOWERCASE if not (avoid_ambiguous and c in AMBIGUOUS)]
        char_pool += "".join(chars)
        guaranteed.append(secrets.choice(chars))

    if use_upper:
        chars = [c for c in UPPERCASE if not (avoid_ambiguous and c in AMBIGUOUS)]
        char_pool += "".join(chars)
        guaranteed.append(secrets.choice(chars))

    if use_digits:
        chars = [c for c in DIGITS if not (avoid_ambiguous and c in AMBIGUOUS)]
        char_pool += "".join(chars)
        guaranteed.append(secrets.choice(chars))

    if use_symbols:
        chars = [c for c in SYMBOLS if not (avoid_ambiguous and c in AMBIGUOUS)]
        char_pool += "".join(chars)
        guaranteed.append(secrets.choice(chars))

    if not char_pool:
        # Fallback jeśli odznaczono wszystko
        char_pool = LOWERCASE + DIGITS
        guaranteed = [secrets.choice(char_pool)]

    if length < len(guaranteed):
        length = len(guaranteed)

    # Dopełnij resztę długości
    remaining = [secrets.choice(char_pool) for __ in range(length - len(guaranteed))]
    all_chars = guaranteed + remaining

    # Bezpieczne przetasowanie (Fisher-Yates z secrets)
    for i in range(len(all_chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        all_chars[i], all_chars[j] = all_chars[j], all_chars[i]

    return "".join(all_chars)


def generate_passphrase(
    word_count: int = 5,
    separator: str = "-",
    capitalize: bool = True,
    include_number: bool = True
) -> str:
    """
    Generuje łatwe do zapamiętania, silne hasło wielowyrazowe (Diceware, lista EFF).
    5 słów ≈ 64.6 bita, 6 słów ≈ 77.5 bita entropii (+ ~8 bitów za liczbę).
    """
    words = get_wordlist()
    chosen_words = [secrets.choice(words) for __ in range(max(1, word_count))]
    if capitalize:
        chosen_words = [w.capitalize() for w in chosen_words]

    if include_number:
        num = str(secrets.randbelow(90) + 10)
        idx = secrets.randbelow(len(chosen_words))
        chosen_words[idx] += num

    return separator.join(chosen_words)


# --------------------------------------------------------------------- opcje generatora (okno „Generator”)

LENGTH_MIN, LENGTH_MAX = 4, 128
WORDS_MIN, WORDS_MAX = 3, 10
SEPARATOR_MAX = 5
MODES = ("random", "passphrase")

# Grupy znaków jak w KeePassie; kolejność = kolejność pól wyboru w oknie
CHAR_GROUPS: Dict[str, str] = {
    "upper": UPPERCASE,
    "lower": LOWERCASE,
    "digits": DIGITS,
    "minus": "-",
    "underline": "_",
    "space": " ",
    "special": "!\"#$%&'*+,./:;=?@\\^`|~",
    "brackets": "[]{}()<>",
    "latin1": "".join(chr(c) for c in range(0xA1, 0x100) if c != 0xAD),  # bez miękkiego łącznika
}


def _printable(text: str) -> str:
    """Tylko znaki drukowalne do U+FFFF (Tk nie pokaże dalszych)."""
    return "".join(c for c in text if c.isprintable() and ord(c) <= 0xFFFF)


def sanitize_extra_chars(text: str) -> str:
    """Zbiór znaków wpisany przez użytkownika („dodaj” / „nigdy nie używaj”): drukowalne, bez powtórzeń."""
    return "".join(dict.fromkeys(_printable(text)))


@dataclass
class GeneratorOptions:
    mode: str = "random"
    length: int = 20
    upper: bool = True
    lower: bool = True
    digits: bool = True
    minus: bool = False
    underline: bool = False
    space: bool = False
    special: bool = True
    brackets: bool = False
    latin1: bool = False
    avoid_ambiguous: bool = True
    include: str = ""
    exclude: str = ""
    words: int = 5
    separator: str = "-"
    capitalize: bool = True
    add_number: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Any) -> "GeneratorOptions":
        """Odczyt z pliku ustawień – nigdy nie zgłasza wyjątku; złe lub brakujące pole = wartość domyślna."""
        opts = cls()
        if not isinstance(data, dict):
            return opts
        for f in fields(cls):
            value = data.get(f.name)
            if type(value) is not type(getattr(opts, f.name)):  # bool to nie int i odwrotnie
                continue
            setattr(opts, f.name, value)
        if opts.mode not in MODES:
            opts.mode = cls.mode
        opts.length = min(max(opts.length, LENGTH_MIN), LENGTH_MAX)
        opts.words = min(max(opts.words, WORDS_MIN), WORDS_MAX)
        opts.include = sanitize_extra_chars(opts.include)
        opts.exclude = sanitize_extra_chars(opts.exclude)
        opts.separator = _printable(opts.separator)[:SEPARATOR_MAX]  # separator to tekst, nie zbiór – powtórzenia zostają
        return opts


def generate_from_options(opts: GeneratorOptions) -> str:
    """
    Hasło według ustawień z okna generatora. Każda zaznaczona (niepusta) grupa i własne znaki dają
    co najmniej jeden znak. Gdy nie ma z czego losować – ValueError.
    """
    if opts.mode == "passphrase":
        words = min(max(opts.words, WORDS_MIN), WORDS_MAX)
        return generate_passphrase(word_count=words, separator=opts.separator,
                                   capitalize=opts.capitalize, include_number=opts.add_number)

    excluded = set(opts.exclude)
    groups: List[List[str]] = []
    for name, chars in CHAR_GROUPS.items():
        if not getattr(opts, name):
            continue
        group = [c for c in chars if c not in excluded and not (opts.avoid_ambiguous and c in AMBIGUOUS)]
        if group:
            groups.append(group)
    # Własne znaki wpisał użytkownik – „unikaj mylących” ich nie dotyczy
    custom = [c for c in sanitize_extra_chars(opts.include) if c not in excluded]
    if custom:
        groups.append(custom)
    if not groups:
        raise ValueError("empty pool")

    pool = list(dict.fromkeys(c for group in groups for c in group))
    length = min(max(opts.length, LENGTH_MIN, len(groups)), LENGTH_MAX)
    chars = [secrets.choice(group) for group in groups]
    chars += [secrets.choice(pool) for __ in range(length - len(chars))]
    for i in range(len(chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        chars[i], chars[j] = chars[j], chars[i]
    return "".join(chars)


# --------------------------------------------------------------------- ocena siły

# Najpopularniejsze hasła / rdzenie haseł (PL + EN). Wystarczy dopasowanie fragmentu.
COMMON_PASSWORDS = (
    "password", "passw0rd", "haslo", "haslo1", "qwerty", "qwertyuiop", "azerty", "zaq12wsx", "zaq1",
    "1qaz2wsx", "admin", "administrator", "root", "welcome", "letmein", "login", "master", "secret",
    "dragon", "monkey", "football", "baseball", "soccer", "iloveyou", "princess", "sunshine", "shadow",
    "superman", "batman", "michael", "jennifer", "jordan", "hunter", "killer", "trustno1", "starwars",
    "pokemon", "minecraft", "freedom", "whatever", "computer", "internet", "samsung", "google", "abc123",
    "kocham", "kochamcie", "kochanie", "misiek", "misiaczek", "polska", "polska1", "zaq123", "qazwsx",
    "marcin", "mateusz", "kasia", "agnieszka", "piotr", "tomek", "lukasz", "michal", "krzysiek", "bartek",
    "kacper", "kuba", "ania", "monika", "magda", "karolina", "natalia", "zuzia", "slonko", "skarbie",
    "legia", "lech", "wisla", "barcelona", "liverpool", "arsenal", "chelsea", "juventus", "realmadrid",
    "matrix", "hello", "test", "testing", "summer", "winter", "spring", "autumn", "love", "lovely",
    "flower", "orange", "banana", "cheese", "cookie", "chocolate", "pepper", "ginger", "angel", "lucky",
    "tigger", "charlie", "buster", "maggie", "bailey", "daniel", "thomas", "robert", "andrew", "joshua",
)

_KEYBOARD_ROWS = ("qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890", "qwertzuiop", "yxcvbnm")
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i", "|": "l"})


def _char_pool_size(password: str) -> int:
    pool = 0
    if any(c in LOWERCASE for c in password):
        pool += 26
    if any(c in UPPERCASE for c in password):
        pool += 26
    if any(c in DIGITS for c in password):
        pool += 10
    if any((not c.isalnum()) and ord(c) < 128 for c in password):
        pool += 33
    if any(ord(c) > 127 for c in password):
        pool += 50
    return max(pool, 1)


def calculate_entropy(password: str) -> float:
    """Naiwna górna granica entropii (długość × log2 alfabetu) – tylko informacyjnie."""
    if not password:
        return 0.0
    return len(password) * math.log2(_char_pool_size(password))


def _passphrase_bits(password: str) -> float:
    """Jeśli hasło to fraza ze słów listy EFF, zwraca jej entropię; w przeciwnym razie 0."""
    tokens = [t for t in re.split(r"[\s\-_.,;:+/]+", password) if t]
    if len(tokens) < 3:
        return 0.0
    words = _wordset()
    bits = 0.0
    for tok in tokens:
        core = re.sub(r"\d+$", "", tok).lower()
        if core not in words:
            return 0.0
        bits += BITS_PER_WORD
        if core != tok.lower():
            bits += 3.3  # dopisana liczba
    return bits


def _find_patterns(password: str) -> List[Tuple[int, int, float, str]]:
    """Zwraca listę dopasowań (start, koniec, bity, opis) dla przewidywalnych fragmentów."""
    lower = password.lower()
    leet = lower.translate(_LEET)
    found: List[Tuple[int, int, float, str]] = []

    # 1. Popularne hasła (także w wersji leet)
    for word in sorted(set(COMMON_PASSWORDS), key=len, reverse=True):
        for text in (lower, leet):
            start = text.find(word)
            while start != -1:
                seg = password[start:start + len(word)]
                bits = math.log2(len(COMMON_PASSWORDS)) + (1 if any(c.isupper() for c in seg) else 0) + (1 if text is leet and seg.lower() != word else 0)
                found.append((start, start + len(word), bits, "popularne hasło"))  # i18n: data
                start = text.find(word, start + 1)

    # 2. Słowa ze słownika (min. 4 litery)
    words = _wordset()
    n = len(lower)
    for i in range(n):
        for j in range(min(n, i + 12), i + 3, -1):
            if leet[i:j] in words or lower[i:j] in words:
                found.append((i, j, BITS_PER_WORD + (1 if any(c.isupper() for c in password[i:j]) else 0), "słowo"))  # i18n: data
                break

    # 3. Lata i daty
    for m in re.finditer(r"(19|20)\d{2}", password):
        found.append((m.start(), m.end(), 6.6, "rok"))

    # 4. Sekwencje: abcd, 4321, qwerty, asdf...
    def _is_seq(a: str, b: str) -> bool:
        if abs(ord(b) - ord(a)) == 1 and a.isalnum() and b.isalnum():
            return True
        return any(a + b in row or b + a in row for row in _KEYBOARD_ROWS)

    i = 0
    while i < n - 1:
        j = i
        while j + 1 < n and _is_seq(lower[j], lower[j + 1]):
            j += 1
        if j - i + 1 >= 3:
            found.append((i, j + 1, 4.0 + math.log2(j - i + 1), "sekwencja"))
            i = j + 1
        else:
            i += 1

    # 5. Powtórzenia: aaaa, abcabc
    for m in re.finditer(r"(.+?)\1{2,}|(.{2,}?)\2+", password):
        unit = m.group(1) or m.group(2)
        found.append((m.start(), m.end(), len(unit) * math.log2(_char_pool_size(unit)) + math.log2(len(m.group(0)) / len(unit) + 1), "powtórzenie"))  # i18n: data

    return found


def _estimate_bits(password: str) -> float:
    """Szacuje entropię z perspektywy atakującego: najtańsze pokrycie hasła wzorcami."""
    pool_bits = math.log2(_char_pool_size(password))
    n = len(password)
    patterns = _find_patterns(password)
    # Programowanie dynamiczne: minimalna liczba bitów do "zgadnięcia" prefiksu długości i
    best = [0.0] + [math.inf] * n
    for i in range(n):
        if best[i] == math.inf:
            continue
        best[i + 1] = min(best[i + 1], best[i] + pool_bits)
        for start, end, bits, __ in patterns:
            if start == i:
                best[end] = min(best[end], best[i] + bits)
    matched = sum(1 for p in patterns if p[3] in ("popularne hasło", "słowo"))  # i18n: data
    # Atakujący musi też zgadnąć strukturę (kolejność i liczbę elementów)
    return best[n] + (math.log2(matched + 1) if matched else 0.0)


def evaluate_password_strength(password: str) -> Dict[str, Any]:
    """
    Analizuje siłę hasła, oblicza ocenę (0-4), szacowaną entropię oraz zalecenia.
    Skala: <28 bitów bardzo słabe, <45 słabe, <60 średnie, <75 silne, ≥75 bardzo silne.
    """
    if not password:
        return {
            "score": 0,
            "label": _("Brak hasła"),
            "color": "#e74c3c",
            "entropy": 0.0,
            "feedback": [_("Wprowadź hasło.")]
        }

    # Fraza ze słownika: atakujący zgaduje słowa, nie pojedyncze znaki
    phrase_bits = _passphrase_bits(password)
    entropy = phrase_bits if phrase_bits else _estimate_bits(password)
    feedback = []

    if entropy < 28:
        score = 0
    elif entropy < 45:
        score = 1
    elif entropy < 60:
        score = 2
    elif entropy < 75:
        score = 3
    else:
        score = 4

    labels = {
        0: (_("Bardzo słabe"), "#e74c3c"),
        1: (_("Słabe"), "#e67e22"),
        2: (_("Średnie"), "#f1c40f"),
        3: (_("Silne"), "#2ecc71"),
        4: (_("Bardzo silne"), "#27ae60")
    }

    kinds = {p[3] for p in _find_patterns(password)} if not phrase_bits else set()
    if phrase_bits and score < 3:
        feedback.append(_("Fraza ma za mało słów – użyj co najmniej 5 losowych słów."))
    if "popularne hasło" in kinds:  # i18n: data
        feedback.append(_("Zawiera popularne hasło – jest w słownikach ataków."))
    if "rok" in kinds:
        feedback.append(_("Lata i daty łatwo zgadnąć."))
    if "sekwencja" in kinds or "powtórzenie" in kinds:  # i18n: data
        feedback.append(_("Unikaj sekwencji (abc, 123, qwerty) i powtórzeń."))
    if score < 3 and len(password) < 14:
        feedback.append(_("Wydłuż hasło – najlepiej do 16+ losowych znaków lub 5-6 losowych słów."))

    label, color = labels[score]
    return {
        "score": score,
        "label": label,
        "color": color,
        "entropy": round(entropy, 1),
        "feedback": feedback
    }


MASTER_MIN_LENGTH = 12
MASTER_MIN_SCORE = 3   # „silne” (~60+ bitów) – plik sejfu może trafić w obce ręce i być łamany offline


def check_master_password(password: str) -> Tuple[bool, str]:
    """
    Polityka hasła głównego. Zwraca (dozwolone, komunikat):
    - (False, błąd) – hasło zbyt krótkie albo słabsze niż „silne”, nie wolno go użyć,
    - (True, "")    – hasło silne.
    Komunikat w (True, …) jest zachowany w sygnaturze dla zgodności z wywołującymi (zawsze pusty).
    """
    if len(password) < MASTER_MIN_LENGTH:
        return False, _("Hasło główne musi mieć co najmniej {n} znaków.", n=MASTER_MIN_LENGTH)
    res = evaluate_password_strength(password)
    if res["score"] < MASTER_MIN_SCORE:
        hint = " ".join(res["feedback"])
        return False, _("Hasło główne jest zbyt słabe ({label}, ~{bits} bitów). {hint}", label=res['label'],
                               bits=res['entropy'], hint=hint).strip()
    return True, ""
