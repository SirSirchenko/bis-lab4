"""
Доповнення PKCS#7 та режими роботи блокового шифру DES:
- CBC (шифрування та розшифрування довільних байтів, формат IV || ciphertext);
- CBC-MAC (нульовий IV, доповнення PKCS#7, тег — останній 8-байтовий блок);
- безпечна перевірка MAC за постійний час.
"""

import hmac
import os
from typing import TypedDict

try:
    from des_core import des_block, generate_round_keys
except ImportError:
    from src.des_core import des_block, generate_round_keys

BLOCK_SIZE = 8
ZERO_IV = b"\x00" * BLOCK_SIZE


class PaddingError(ValueError):
    """Помилка структури шифротексту або доповнення PKCS#7."""


class CBCStep(TypedDict):
    """Один крок трасування ланцюжка CBC для звіту."""

    block_index: int
    plaintext: bytes
    prev_cipher: bytes
    xored: bytes
    ciphertext: bytes


def xor_bytes(a: bytes, b: bytes) -> bytes:
    """Побайтовий XOR двох послідовностей однакової довжини."""
    return bytes(x ^ y for x, y in zip(a, b))


def pkcs7_pad(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    """Доповнює дані за стандартом PKCS#7 (для кратних block_size додає цілий блок)."""
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len]) * pad_len


def pkcs7_unpad(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    """Знімає та повністю перевіряє доповнення PKCS#7."""
    if not data or len(data) % block_size != 0:
        raise PaddingError("Довжина розшифрованих даних не кратна розміру блоку.")

    pad_len = data[-1]
    if pad_len < 1 or pad_len > block_size:
        raise PaddingError("Некоректне значення байта доповнення PKCS#7.")

    if data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise PaddingError("Пошкоджені байти доповнення PKCS#7 (можливо, невірний ключ або файл).")

    return data[:-pad_len]


def cbc_encrypt(
    plaintext: bytes,
    key_bytes: bytes,
    iv: bytes | None = None,
    trace: list[CBCStep] | None = None,
) -> bytes:
    """
    Шифрує довільні байти у режимі DES-CBC із доповненням PKCS#7.
    Повертає IV (8 байтів) || шифротекст.
    """
    if iv is None:
        iv = os.urandom(BLOCK_SIZE)
    elif len(iv) != BLOCK_SIZE:
        raise ValueError("Вектор ініціалізації (IV) має складатися рівно з 8 байтів.")

    round_keys = generate_round_keys(key_bytes)
    padded = pkcs7_pad(plaintext, BLOCK_SIZE)

    output = bytearray(iv)
    prev_block = iv

    for idx, offset in enumerate(range(0, len(padded), BLOCK_SIZE), start=1):
        plain_block = padded[offset : offset + BLOCK_SIZE]
        xored = xor_bytes(plain_block, prev_block)
        cipher_block = des_block(xored, round_keys, decrypt=False)

        if trace is not None:
            trace.append(
                {
                    "block_index": idx,
                    "plaintext": plain_block,
                    "prev_cipher": prev_block,
                    "xored": xored,
                    "ciphertext": cipher_block,
                }
            )

        output.extend(cipher_block)
        prev_block = cipher_block

    return bytes(output)


def cbc_decrypt(data: bytes, key_bytes: bytes) -> bytes:
    """
    Розшифровує дані формату IV (8 байтів) || шифротекст у режимі DES-CBC
    та знімає доповнення PKCS#7.
    """
    if len(data) < 2 * BLOCK_SIZE or len(data) % BLOCK_SIZE != 0:
        raise PaddingError(
            "Некоректний розмір зашифрованого файлу (очікується щонайменше 16 байтів і кратність 8)."
        )

    round_keys = generate_round_keys(key_bytes)
    iv = data[:BLOCK_SIZE]
    ciphertext = data[BLOCK_SIZE:]

    decrypted_padded = bytearray()
    prev_block = iv

    for offset in range(0, len(ciphertext), BLOCK_SIZE):
        cipher_block = ciphertext[offset : offset + BLOCK_SIZE]
        decrypted_block = des_block(cipher_block, round_keys, decrypt=True)
        plain_block = xor_bytes(decrypted_block, prev_block)
        decrypted_padded.extend(plain_block)
        prev_block = cipher_block

    return pkcs7_unpad(bytes(decrypted_padded), BLOCK_SIZE)


def cbc_mac(data: bytes, key_bytes: bytes) -> bytes:
    """Обчислює 8-байтовий CBC-MAC (нульовий IV, доповнення PKCS#7)."""
    round_keys = generate_round_keys(key_bytes)
    padded = pkcs7_pad(data, BLOCK_SIZE)

    prev_block = ZERO_IV
    for offset in range(0, len(padded), BLOCK_SIZE):
        block = padded[offset : offset + BLOCK_SIZE]
        prev_block = des_block(xor_bytes(block, prev_block), round_keys, decrypt=False)

    return prev_block


def verify_mac(data: bytes, key_bytes: bytes, tag_hex: str) -> bool:
    """Перевіряє CBC-MAC за постійний час (без урахування регістру hex)."""
    cleaned = tag_hex.strip()
    if len(cleaned) != 16:
        return False

    try:
        provided_tag = bytes.fromhex(cleaned)
    except ValueError:
        return False

    if len(provided_tag) != BLOCK_SIZE:
        return False

    expected_tag = cbc_mac(data, key_bytes)
    return hmac.compare_digest(expected_tag, provided_tag)


if __name__ == "__main__":
    key = bytes.fromhex("0123456789ABCDEF")
    msg = b"Now is the time for all "
    iv = bytes.fromhex("1234567890ABCDEF")
    expected_first_24 = "E5C7CDDE872BF27C43E934008C389C0F683788499A7C05F6"

    cbc_trace: list[CBCStep] = []
    encrypted = cbc_encrypt(msg, key, iv=iv, trace=cbc_trace)
    ciphertext_only = encrypted[BLOCK_SIZE:]

    print("=== Вектор 3 (CBC FIPS 81) ===")
    print(f"IV:               {iv.hex().upper()}")
    print(f"Перші 24 байти C: {ciphertext_only[:24].hex().upper()}")
    print(f"Очікувано:        {expected_first_24}")
    print(f"Блок доповнення:  {ciphertext_only[24:].hex().upper()}")
    assert ciphertext_only[:24].hex().upper() == expected_first_24, "Помилка на векторі 3!"
    assert cbc_decrypt(encrypted, key) == msg, "Помилка розшифрування вектора 3!"

    print("\nБлок | P_i              | C_{i-1}          | P_i XOR C_{i-1}  | C_i")
    print("-" * 78)
    for step in cbc_trace:
        print(
            f"  {step['block_index']}  | "
            f"{step['plaintext'].hex().upper()} | "
            f"{step['prev_cipher'].hex().upper()} | "
            f"{step['xored'].hex().upper()} | "
            f"{step['ciphertext'].hex().upper()}"
        )

    expected_mac4 = "11B27D834A55577B"
    mac4 = cbc_mac(msg, key)
    print("\n=== Вектор 4 (MAC) ===")
    print(f"MAC:       {mac4.hex().upper()} (expected: {expected_mac4})")
    assert mac4.hex().upper() == expected_mac4, "Помилка на векторі 4!"
    assert verify_mac(msg, key, expected_mac4) is True
    assert verify_mac(msg, key, expected_mac4.lower()) is True
    assert verify_mac(msg + b"!", key, expected_mac4) is False

    expected_mac5 = "086F9A1D74C94D4E"
    mac5 = cbc_mac(b"", key)
    print("\n=== Вектор 5 (MAC порожнього файлу) ===")
    print(f"MAC:       {mac5.hex().upper()} (expected: {expected_mac5})")
    assert mac5.hex().upper() == expected_mac5, "Помилка на векторі 5!"
    assert verify_mac(b"", key, expected_mac5) is True

    print("\nУсі три контрольні вектори (3, 4, 5) пройдено успішно.")