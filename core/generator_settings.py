"""
Zapamiętane ustawienia okna „Generator” – klucz "generator" w ~/.keystead/config.json.

Ustawienia nie są tajne, więc trzymamy je poza sejfem (działają też przed odblokowaniem).
Plik config.json dzielimy z innymi modułami (profil serwera, Client ID chmur) – zapis
podmienia tylko nasz klucz i nie gubi pozostałych.
"""

import json
import os
from typing import Any, Dict, Optional

from core.generator import GeneratorOptions
from core.paths import CONFIG_FILE

CONFIG_KEY = "generator"


def _read_config() -> Optional[Dict[str, Any]]:
    """Zawartość pliku; {} gdy go nie ma lub jest uszkodzony; None gdy nie da się go odczytać (np. zablokowany)."""
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        return {}
    except ValueError:
        return {}
    except OSError:
        return None
    return data if isinstance(data, dict) else {}


def load_options() -> GeneratorOptions:
    return GeneratorOptions.from_dict((_read_config() or {}).get(CONFIG_KEY))


def save_options(opts: GeneratorOptions) -> bool:
    data = _read_config()
    if data is None:
        return False  # zapis „na ślepo” skasowałby profil serwera i ustawienia chmur zapisane w tym pliku
    data[CONFIG_KEY] = opts.to_dict()
    tmp = CONFIG_FILE + ".tmp"
    try:
        os.makedirs(os.path.dirname(CONFIG_FILE) or ".", exist_ok=True)
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        os.replace(tmp, CONFIG_FILE)
        return True
    except OSError:
        try:
            os.remove(tmp)
        except OSError:
            pass
        return False
