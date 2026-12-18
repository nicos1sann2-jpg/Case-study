"""
Генератор и проверщик надёжных паролей с локальным профилем настроек.

Примеры запуска из терминала:
  python password_tool.py
  python password_tool.py --length 24 --save-profile
  python password_tool.py --check "MyPassword123!"
  python password_tool.py --check "MyPassword123!" --json
"""

from __future__ import annotations

import argparse
import json
import math
import secrets
import string
from pathlib import Path
from typing import Any

DEFAULT_PROFILE: dict[str, Any] = {
    "length": 16,
    "use_upper": True,
    "use_lower": True,
    "use_digits": True,
    "use_symbols": True,
    "exclude_ambiguous": True,
}

AMBIGUOUS_CHARS = set("O0Il1|")
SYMBOL_CHARS = "!@#$%^&*()-_=+[]{};:,.?"


def save_profile(profile_path: Path, profile: dict[str, Any]) -> None:
    """Сохраняет локальный профиль настроек в JSON-файл."""
    profile_path.parent.mkdir(parents=True, exist_ok=True)
    with profile_path.open("w", encoding="utf-8") as f:
        json.dump(profile, f, ensure_ascii=False, indent=2)


def load_profile(profile_path: Path) -> dict[str, Any]:
    """Загружает настройки профиля из JSON или создаёт файл с параметрами по умолчанию."""
    if not profile_path.exists():
        save_profile(profile_path, DEFAULT_PROFILE)
        return dict(DEFAULT_PROFILE)

    try:
        with profile_path.open("r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError):
        return dict(DEFAULT_PROFILE)

    if not isinstance(data, dict):
        return dict(DEFAULT_PROFILE)

    merged = dict(DEFAULT_PROFILE)
    for key, default_val in DEFAULT_PROFILE.items():
        if key in data and type(data[key]) is type(default_val):
            merged[key] = data[key]

    try:
        merged["length"] = max(6, min(128, int(merged["length"])))
    except (TypeError, ValueError):
        merged["length"] = DEFAULT_PROFILE["length"]

    return merged


def build_pools(profile: dict[str, Any]) -> list[str]:
    """Формирует списки допустимых символов по категориям с учётом исключений."""
    pools: list[str] = []
    categories = [
        ("use_upper", string.ascii_uppercase),
        ("use_lower", string.ascii_lowercase),
        ("use_digits", string.digits),
        ("use_symbols", SYMBOL_CHARS),
    ]
    exclude_ambiguous = bool(profile.get("exclude_ambiguous", True))

    for flag, chars in categories:
        if profile.get(flag):
            filtered = [
                ch for ch in chars if not (exclude_ambiguous and ch in AMBIGUOUS_CHARS)
            ]
            if filtered:
                pools.append("".join(filtered))

    if not pools:
        fallback = string.ascii_lowercase + string.digits
        if exclude_ambiguous:
            fallback = "".join(ch for ch in fallback if ch not in AMBIGUOUS_CHARS)
        pools.append(fallback or string.ascii_lowercase)

    return pools


def generate_password(profile: dict[str, Any]) -> str:
    """Генерирует пароль, гарантируя наличие символов из каждого активного набора."""
    target_length = max(6, min(128, int(profile.get("length", 16))))
    pools = build_pools(profile)
    length = max(target_length, len(pools))

    password_chars = [secrets.choice(pool) for pool in pools]
    combined = "".join(pools)

    while len(password_chars) < length:
        password_chars.append(secrets.choice(combined))

    # Перемешивание Фишера — Йетса на криптографически стойком генераторе
    for i in range(len(password_chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        password_chars[i], password_chars[j] = password_chars[j], password_chars[i]

    return "".join(password_chars)


def evaluate_password(password: str, profile: dict[str, Any]) -> dict[str, Any]:
    """Оценивает надёжность пароля по длине, разнообразию классов символов и энтропии."""
    pools = build_pools(profile)
    alphabet_size = len(set("".join(pools)))
    entropy_bits = (
        len(password) * math.log2(alphabet_size)
        if alphabet_size > 1 and password
        else 0.0
    )

    checks = {
        "length_ge_12": len(password) >= 12,
        "has_upper": any(ch.isupper() for ch in password),
        "has_lower": any(ch.islower() for ch in password),
        "has_digits": any(ch.isdigit() for ch in password),
        "has_symbols": any(not ch.isalnum() for ch in password),
    }
    passed_checks = sum(1 for ok in checks.values() if ok)

    if entropy_bits >= 80 and passed_checks >= 4:
        rating = "Высокая"
    elif entropy_bits >= 55 and passed_checks >= 3:
        rating = "Средняя"
    else:
        rating = "Низкая"

    return {
        "length": len(password),
        "entropy_bits": round(entropy_bits, 1),
        "rating": rating,
        "checks": checks,
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Генератор и проверщик надёжных паролей с локальным JSON-профилем."
    )
    parser.add_argument(
        "--profile",
        type=Path,
        default=Path("password_profile.json"),
        help="Путь к JSON-файлу профиля (по умолчанию: password_profile.json)",
    )
    parser.add_argument(
        "--length",
        type=int,
        default=None,
        help="Переопределить длину пароля (6..128)",
    )
    parser.add_argument(
        "--no-ambiguous",
        action="store_true",
        help="Принудительно исключить символы O0Il1|",
    )
    parser.add_argument(
        "--save-profile",
        action="store_true",
        help="Сохранить обновлённые параметры в файл профиля",
    )
    parser.add_argument(
        "--check",
        type=str,
        default=None,
        help="Проверить указанный пароль вместо генерации нового",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Вывести результат в формате JSON",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    profile = load_profile(args.profile)

    if args.length is not None:
        profile["length"] = max(6, min(128, args.length))
    if args.no_ambiguous:
        profile["exclude_ambiguous"] = True
    if args.save_profile:
        save_profile(args.profile, profile)

    if args.check is not None:
        report = evaluate_password(args.check, profile)
        payload = {"mode": "check", "report": report}
        if args.json:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            print(f"Длина: {report['length']}")
            print(f"Энтропия: {report['entropy_bits']} бит")
            print(f"Надёжность: {report['rating']}")
            print("Проверки:", report["checks"])
        return

    password = generate_password(profile)
    report = evaluate_password(password, profile)
    payload = {"mode": "generate", "password": password, "report": report}

    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(f"Сгенерированный пароль: {password}")
        print(f"Оценка надёжности: {report['rating']} ({report['entropy_bits']} бит)")


if __name__ == "__main__":
    main()
