"""
Валідація ключів DES:
- перевірка формату (16 шістнадцяткових символів);
- перевірка непарної парності кожного байта (попередження в stderr);
- відхилення 4 слабких і 12 напівслабких ключів незалежно від бітів парності.
"""

import sys
from typing import TextIO

WEAK_KEYS_HEX = (
    "0101010101010101",
    "FEFEFEFEFEFEFEFE",
    "E0E0E0E0F1F1F1F1",
    "1F1F1F1F0E0E0E0E",
)

SEMI_WEAK_KEYS_HEX = (
    "01FE01FE01FE01FE", "FE01FE01FE01FE01",
    "1FE01FE00EF10EF1", "E01FE01FF10EF10E",
    "01E001E001F101F1", "E001E001F101F101",
    "1FFE1FFE0EFE0EFE", "FE1FFE1FFE0EFE0E",
    "011F011F010E010E", "1F011F010E010E01",
    "E0FEE0FEF1FEF1FE", "FEE0FEE0FEF1FEF1",
)


class KeyValidationError(ValueError):
    """Помилка формату або безпеки ключа DES."""


def strip_parity(key_bytes: bytes) -> bytes:
    """Обнуляє молодший біт (біт парності) у кожному з 8 байтів ключа."""
    return bytes(b & 0xFE for b in key_bytes)


_WEAK_KEYS_STRIPPED = frozenset(strip_parity(bytes.fromhex(k)) for k in WEAK_KEYS_HEX)
_SEMI_WEAK_KEYS_STRIPPED = frozenset(strip_parity(bytes.fromhex(k)) for k in SEMI_WEAK_KEYS_HEX)


def parse_key_hex(key_hex: str) -> bytes:
    """Перетворює рядок із 16 hex-символів на 8 байтів."""
    cleaned = key_hex.strip()
    if len(cleaned) != 16:
        raise KeyValidationError(
            f"Ключ має містити рівно 16 hex-символів, отримано {len(cleaned)}."
        )
    try:
        return bytes.fromhex(cleaned)
    except ValueError as exc:
        raise KeyValidationError("Ключ містить неприпустимі символи (очікується hex).") from exc


def find_parity_errors(key_bytes: bytes) -> list[int]:
    """Повертає 1-індексовані номери байтів, у яких порушено непарну парність."""
    return [idx for idx, byte in enumerate(key_bytes, start=1) if byte.bit_count() % 2 == 0]


def is_weak_key(key_bytes: bytes) -> bool:
    """Перевіряє, чи є ключ одним із 4 слабких ключів DES (без урахування бітів парності)."""
    return strip_parity(key_bytes) in _WEAK_KEYS_STRIPPED


def is_semi_weak_key(key_bytes: bytes) -> bool:
    """Перевіряє, чи є ключ одним із 12 напівслабких ключів DES (без урахування бітів парності)."""
    return strip_parity(key_bytes) in _SEMI_WEAK_KEYS_STRIPPED


def validate_key(key_hex: str, warn_stream: TextIO | None = sys.stderr) -> bytes:
    """
    Повна перевірка ключа для робочих режимів CLI:
    1) парсить 16 hex-символів;
    2) перевіряє непарну парність і попереджає про порушення у warn_stream;
    3) відхиляє слабкі та напівслабкі ключі.
    """
    key_bytes = parse_key_hex(key_hex)

    bad_bytes = find_parity_errors(key_bytes)
    if bad_bytes and warn_stream is not None:
        positions = ", ".join(str(i) for i in bad_bytes)
        print(
            f"Попередження: порушено непарну парність у байтах ключа: {positions}.",
            file=warn_stream,
        )

    if is_weak_key(key_bytes):
        raise KeyValidationError("Відхилено: вказаний ключ належить до слабких ключів DES.")

    if is_semi_weak_key(key_bytes):
        raise KeyValidationError("Відхилено: вказаний ключ належить до напівслабких ключів DES.")

    return key_bytes


if __name__ == "__main__":
    for valid_hex in ("133457799BBCDFF1", "0123456789ABCDEF"):
        parsed = validate_key(valid_hex)
        assert find_parity_errors(parsed) == []
    print("OK: валідні ключі з правильною парністю прийнято без попереджень.")

    bad_parity_key = validate_key("0023456789ABCDEE")
    assert find_parity_errors(bad_parity_key) == [1, 8]
    print("OK: ключ із порушеною парністю виявлено (попередження виведено в stderr).")

    for wk in WEAK_KEYS_HEX + ("0000000000000000",):
        try:
            validate_key(wk, warn_stream=None)
            raise AssertionError(f"Слабкий ключ {wk} не було відхилено!")
        except KeyValidationError:
            pass
    print("OK: усі 4 слабкі ключі (включно з варіантом зі зміненою парністю) відхилено.")

    for swk in SEMI_WEAK_KEYS_HEX:
        try:
            validate_key(swk, warn_stream=None)
            raise AssertionError(f"Напівслабкий ключ {swk} не було відхилено!")
        except KeyValidationError:
            pass
    print("OK: усі 12 напівслабких ключів відхилено.")

    for invalid in ("1234", "ZZZZZZZZZZZZZZZZ", "0123456789ABCDEFF"):
        try:
            validate_key(invalid, warn_stream=None)
            raise AssertionError(f"Некоректний ключ {invalid!r} не було відхилено!")
        except KeyValidationError:
            pass
    print("OK: некоректні формати ключів відхилено.")