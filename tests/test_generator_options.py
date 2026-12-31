"""
Testy opcji generatora haseł: grupy znaków, znaki dodatkowe i wykluczone, granice długości,
fraza oraz zapamiętywanie ustawień w config.json.
"""

import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from core.generator import (CHAR_GROUPS, LENGTH_MAX, LENGTH_MIN, GeneratorOptions,
                            generate_from_options, sanitize_extra_chars)


class TestGenerateFromOptions(unittest.TestCase):
    def test_defaults_match_spec(self):
        o = GeneratorOptions()
        self.assertEqual((o.mode, o.length, o.words, o.separator), ("random", 20, 5, "-"))
        self.assertTrue(o.upper and o.lower and o.digits and o.special and o.avoid_ambiguous)
        self.assertFalse(o.minus or o.underline or o.space or o.brackets or o.latin1)
        self.assertTrue(o.capitalize and o.add_number)

    def test_group_contents(self):
        self.assertEqual(list(CHAR_GROUPS), ["upper", "lower", "digits", "minus", "underline", "space",
                                             "special", "brackets", "latin1"])
        self.assertEqual(CHAR_GROUPS["special"], "!\"#$%&'*+,./:;=?@\\^`|~")
        self.assertEqual(CHAR_GROUPS["brackets"], "[]{}()<>")
        self.assertNotIn("\u00ad", CHAR_GROUPS["latin1"])
        self.assertEqual(len(CHAR_GROUPS["latin1"]), 94)  # U+00A1..U+00FF = 95 bez miękkiego łącznika

    def test_only_checked_groups_and_each_present(self):
        o = GeneratorOptions(upper=False, lower=False, special=False, digits=True, minus=True, length=40)
        for _ in range(50):
            p = generate_from_options(o)
            self.assertEqual(len(p), 40)
            self.assertTrue(set(p) <= set("23456789-"))  # 0 i 1 usunięte jako mylące
            self.assertIn("-", p)

    def test_exclude_removes_everywhere(self):
        o = GeneratorOptions(exclude="abcABC123!", include="!xyz", length=128)
        p = generate_from_options(o)
        self.assertFalse(set(p) & set("abcABC123!"))
        self.assertTrue(set(p) & set("xyz"))  # grupa własnych znaków ma gwarantowany znak

    def test_custom_chars_not_filtered_by_ambiguous(self):
        o = GeneratorOptions(upper=False, lower=False, digits=False, special=False, include="0O")
        p = generate_from_options(o)
        self.assertTrue(set(p) <= {"0", "O"})
        self.assertEqual(len(p), 20)

    def test_empty_pool_raises(self):  # Review Focus 1
        o = GeneratorOptions(upper=False, lower=False, special=False, exclude="0123456789")
        with self.assertRaises(ValueError):
            generate_from_options(o)

    def test_length_clamped(self):
        self.assertEqual(len(generate_from_options(GeneratorOptions(length=1))), LENGTH_MIN)
        self.assertEqual(len(generate_from_options(GeneratorOptions(length=10_000))), LENGTH_MAX)
        many = GeneratorOptions(minus=True, underline=True, brackets=True, latin1=True, length=4)
        self.assertEqual(len(generate_from_options(many)), 8)  # 8 grup z gwarantowanym znakiem

    def test_passphrase_separator_kept_verbatim(self):
        p = generate_from_options(GeneratorOptions(mode="passphrase", words=3, separator=" - ", add_number=False))
        self.assertEqual(len(p.split(" - ")), 3)

    def test_passphrase_mode(self):
        p = generate_from_options(GeneratorOptions(mode="passphrase", words=4, separator=".", add_number=False))
        self.assertEqual(len(p.split(".")), 4)

    def test_sanitize_extra_chars(self):  # Review Focus 4
        self.assertEqual(sanitize_extra_chars("a\n\tab😀€a"), "ab€")

    def test_from_dict_is_forgiving(self):  # Review Focus 3 (model)
        o = GeneratorOptions.from_dict({"length": "20", "upper": "yes", "words": 99, "mode": "x",
                                        "separator": "------x", "minus": True, "unknown": 1})
        self.assertEqual((o.length, o.upper, o.words, o.mode, o.separator, o.minus),
                         (20, True, 10, "random", "-----", True))
        self.assertEqual(GeneratorOptions.from_dict({"separator": "abcdefg"}).separator, "abcde")
        self.assertEqual(GeneratorOptions.from_dict({"separator": " - "}).separator, " - ")  # bez usuwania powtórzeń
        self.assertEqual(GeneratorOptions.from_dict({"separator": "-\n-"}).separator, "--")
        self.assertEqual(GeneratorOptions.from_dict("garbage"), GeneratorOptions())
        self.assertEqual(GeneratorOptions.from_dict({"length": True}).length, 20)
        self.assertEqual(GeneratorOptions.from_dict({"length": 1}).length, LENGTH_MIN)
        o2 = GeneratorOptions(length=33, include="#")
        self.assertEqual(GeneratorOptions.from_dict(o2.to_dict()), o2)


def write_json(path, data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f)


def read_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


class TestGeneratorSettings(unittest.TestCase):
    def setUp(self):
        from core import generator_settings
        self.gs = generator_settings
        self.tmp = tempfile.mkdtemp()
        self.path = os.path.join(self.tmp, "config.json")
        patcher = mock.patch.object(generator_settings, "CONFIG_FILE", self.path)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_missing_file_gives_defaults(self):
        self.assertEqual(self.gs.load_options(), GeneratorOptions())

    def test_roundtrip(self):
        o = GeneratorOptions(length=42, minus=True, exclude="<>", mode="passphrase", words=7)
        self.assertTrue(self.gs.save_options(o))
        self.assertEqual(self.gs.load_options(), o)

    def test_keeps_other_keys(self):  # Review Focus 3
        write_json(self.path, {"sync_server": {"url": "https://x"}, "oauth_clients": {"g": {"client_id": "1"}}})
        self.gs.save_options(GeneratorOptions(length=30))
        data = read_json(self.path)
        self.assertEqual(data["sync_server"], {"url": "https://x"})
        self.assertEqual(data["oauth_clients"], {"g": {"client_id": "1"}})
        self.assertEqual(data["generator"]["length"], 30)

    def test_corrupt_files(self):  # Review Focus 3
        for content in ("{not json", "[1, 2]", '{"generator": "x"}', '{"generator": {"length": "20"}}'):
            with open(self.path, "w", encoding="utf-8") as f:
                f.write(content)
            self.assertEqual(self.gs.load_options(), GeneratorOptions())
        self.assertTrue(self.gs.save_options(GeneratorOptions(length=9)))
        self.assertEqual(self.gs.load_options().length, 9)

    def test_unreadable_file_is_not_overwritten(self):  # plik zablokowany przez inny program
        write_json(self.path, {"sync_server": {"url": "https://x"}})
        real_open = open

        def locked_for_reading(path, mode="r", *a, **kw):  # odczyt zablokowany, zapis by się udał
            if "r" in mode:
                raise PermissionError(13, "zablokowany")
            return real_open(path, mode, *a, **kw)

        with mock.patch("core.generator_settings.open", side_effect=locked_for_reading, create=True):
            self.assertFalse(self.gs.save_options(GeneratorOptions(length=30)))
            self.assertEqual(self.gs.load_options(), GeneratorOptions())
        self.assertEqual(read_json(self.path), {"sync_server": {"url": "https://x"}})

    def test_save_failure_returns_false(self):
        os.makedirs(self.path)  # w miejscu pliku katalog – zapis musi się nie udać, bez wyjątku
        self.assertFalse(self.gs.save_options(GeneratorOptions()))


if __name__ == "__main__":
    unittest.main()
