"""
Точка входу CLI (DES-CBC та CBC-MAC).
Підтримує команди:
  enc KEYHEX in out
  dec KEYHEX in out
  mac KEYHEX in
  verify KEYHEX in TAGHEX
  interactive (або запуск без аргументів) — інтерактивний режим із getpass
"""

import getpass
import sys
from pathlib import Path

try:
    from keys import KeyValidationError, validate_key
    from modes import PaddingError, cbc_decrypt, cbc_encrypt, cbc_mac, verify_mac
except ImportError:
    from src.keys import KeyValidationError, validate_key
    from src.modes import PaddingError, cbc_decrypt, cbc_encrypt, cbc_mac, verify_mac

USAGE = (
    "Використання:\n"
    "  sh run.sh enc         KEYHEX in_file out_file\n"
    "  sh run.sh dec         KEYHEX in_file out_file\n"
    "  sh run.sh mac         KEYHEX in_file\n"
    "  sh run.sh verify      KEYHEX in_file TAGHEX\n"
    "  sh run.sh interactive"
)


def read_file(path_str: str) -> bytes:
    path = Path(path_str)
    if not path.is_file():
        raise FileNotFoundError(f"Файл не знайдено: {path_str}")
    return path.read_bytes()


def write_file(path_str: str, data: bytes) -> None:
    path = Path(path_str)
    if path.parent and not path.parent.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def cmd_enc(key_hex: str, in_path: str, out_path: str) -> int:
    key_bytes = validate_key(key_hex)
    plaintext = read_file(in_path)
    encrypted = cbc_encrypt(plaintext, key_bytes)
    write_file(out_path, encrypted)
    return 0


def cmd_dec(key_hex: str, in_path: str, out_path: str) -> int:
    key_bytes = validate_key(key_hex)
    ciphertext = read_file(in_path)
    plaintext = cbc_decrypt(ciphertext, key_bytes)
    write_file(out_path, plaintext)
    return 0


def cmd_mac(key_hex: str, in_path: str) -> int:
    key_bytes = validate_key(key_hex)
    data = read_file(in_path)
    tag = cbc_mac(data, key_bytes)
    print(tag.hex().upper())
    return 0


def cmd_verify(key_hex: str, in_path: str, tag_hex: str) -> int:
    key_bytes = validate_key(key_hex)
    data = read_file(in_path)
    if verify_mac(data, key_bytes, tag_hex):
        print("OK")
        return 0
    print("FAIL")
    return 1


def run_interactive() -> int:
    """Інтерактивний режим із прихованим введенням ключа (getpass)."""
    print("Інтерактивний режим DES-CBC / CBC-MAC")
    print("Оберіть операцію: enc | dec | mac | verify")

    try:
        mode = input("Режим: ").strip().lower()
        if mode not in ("enc", "dec", "mac", "verify"):
            print("Помилка: невідомий режим. Доступні: enc, dec, mac, verify.", file=sys.stderr)
            return 2

        key_hex = getpass.getpass("Введіть ключ (16 hex-символів, введення приховано): ")

        if mode in ("enc", "dec"):
            in_path = input("Шлях до вхідного файлу: ").strip()
            out_path = input("Шлях до вихідного файлу: ").strip()
            rc = cmd_enc(key_hex, in_path, out_path) if mode == "enc" else cmd_dec(key_hex, in_path, out_path)
            print(f"Готово: результат збережено у {out_path}")
            return rc

        if mode == "mac":
            in_path = input("Шлях до файлу: ").strip()
            return cmd_mac(key_hex, in_path)

        in_path = input("Шлях до файлу: ").strip()
        tag_hex = input("Очікуваний MAC (16 hex-символів): ").strip()
        return cmd_verify(key_hex, in_path, tag_hex)

    except (EOFError, KeyboardInterrupt):
        print("\nСкасовано користувачем.", file=sys.stderr)
        return 130


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv

    try:
        if not args or args == ["interactive"] or args == ["-i"]:
            return run_interactive()

        cmd = args[0].lower()

        if cmd in ("-h", "--help", "help"):
            print(USAGE)
            return 0

        if cmd == "enc" and len(args) == 4:
            return cmd_enc(args[1], args[2], args[3])

        if cmd == "dec" and len(args) == 4:
            return cmd_dec(args[1], args[2], args[3])

        if cmd == "mac" and len(args) == 3:
            return cmd_mac(args[1], args[2])

        if cmd == "verify" and len(args) == 4:
            return cmd_verify(args[1], args[2], args[3])

        print(f"Помилка аргументів.\n{USAGE}", file=sys.stderr)
        return 2

    except (KeyValidationError, PaddingError, FileNotFoundError, OSError, ValueError) as exc:
        print(f"Помилка: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())