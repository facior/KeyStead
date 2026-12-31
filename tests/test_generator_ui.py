"""
Testy okna generatora haseł (opcje, zapamiętywanie, komunikat o pustej puli) i jego użycia
w formularzu wpisu („⚡ Generuj” według ustawień, „▾” – pełny generator w tym samym panelu).
"""

import os
import shutil
import tempfile
import sys
import time
import unittest
from unittest import mock

from core import generator_settings
from core.generator import CHAR_GROUPS, GeneratorOptions

from tests.gui import has_display

HAS_DISPLAY = has_display()
if HAS_DISPLAY:
    import customtkinter as ctk

OFFSCREEN = "+-4000+-4000"


class GeneratorUIBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        patcher = mock.patch.object(generator_settings, "CONFIG_FILE", os.path.join(self.tmp, "config.json"))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.root = ctk.CTk()
        self.root.geometry("900x800" + OFFSCREEN)

    def tearDown(self):
        self.root.destroy()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def pump(self, seconds=0.0):
        end = time.perf_counter() + seconds
        while True:
            self.root.update()
            if time.perf_counter() >= end:
                break
            time.sleep(0.01)

    def frame(self):
        f = ctk.CTkFrame(self.root)
        f.pack(fill="both", expand=True)
        return f


@unittest.skipUnless(HAS_DISPLAY, "brak środowiska graficznego")
class TestGeneratorDrawer(GeneratorUIBase):
    def make(self, **kw):
        from ui.drawer_views import GeneratorDrawerView
        return GeneratorDrawerView(self.frame(), **kw)

    def test_loads_saved_options_and_saves_changes(self):
        generator_settings.save_options(GeneratorOptions(length=33, minus=True))
        v = self.make()
        self.assertEqual(len(v.pwd_entry.get()), 33)
        self.assertTrue(v.group_vars["minus"].get())
        v.group_vars["brackets"].set(True)
        v._on_change()
        self.assertTrue(generator_settings.load_options().brackets)
        self.assertEqual(v.options.length, 33)

    def test_length_entry_garbage_is_clamped(self):  # Review Focus 2
        v = self.make()
        for typed, expected in (("999", 128), ("0", 4), ("-5", 4), ("12", 12), ("abc", 12), ("", 12)):
            v.len_entry.delete(0, "end")
            v.len_entry.insert(0, typed)
            v._commit_length()
            self.assertEqual(len(v.pwd_entry.get()), expected, typed)
            self.assertEqual(int(v.len_slider.get()), expected, typed)
            self.assertEqual(v.len_entry.get(), str(expected), typed)

    def test_empty_pool_shows_hint(self):  # Review Focus 1
        v = self.make(on_use_password=lambda p: None)
        for k in ("upper", "lower", "special"):
            v.group_vars[k].set(False)
        v.exclude_entry.insert(0, "0123456789")
        v._on_change()
        self.assertEqual(v.pwd_entry.get(), "")
        self.assertEqual(v.error_lbl.cget("text"), "Zaznacz co najmniej jedną grupę znaków")
        self.assertEqual(v.use_btn.cget("state"), "disabled")
        v.exclude_entry.delete(0, "end")
        v._on_change()
        self.assertEqual(v.error_lbl.cget("text"), "")
        self.assertTrue(v.pwd_entry.get())
        self.assertEqual(v.use_btn.cget("state"), "normal")

    def test_include_and_exclude_fields_apply(self):
        v = self.make()
        for k in CHAR_GROUPS:
            v.group_vars[k].set(False)
        v.include_entry.insert(0, "xyz")
        v.exclude_entry.insert(0, "z")
        v._on_change()
        self.assertTrue(set(v.pwd_entry.get()) <= {"x", "y"})
        saved = generator_settings.load_options()
        self.assertEqual((saved.include, saved.exclude), ("xyz", "z"))

    def test_passphrase_options(self):
        v = self.make()
        v.mode_btn.set(v._passphrase_label)
        v._mode_change(v._passphrase_label)
        self.assertTrue(v.phrase_box.winfo_manager())
        self.assertFalse(v.random_box.winfo_manager())
        v.words_slider.set(4)
        v.separator_entry.delete(0, "end")
        v.separator_entry.insert(0, ".")
        v.number_var.set(False)
        v._on_change()
        self.assertEqual(len(v.pwd_entry.get().split(".")), 4)
        saved = generator_settings.load_options()
        self.assertEqual((saved.mode, saved.words, saved.separator, saved.add_number), ("passphrase", 4, ".", False))

    def test_separator_field_limited_to_five(self):
        v = self.make()
        v._mode_change(v._passphrase_label)
        v.separator_entry.delete(0, "end")
        v.separator_entry.insert(0, "abcdefg")
        v._on_change()
        self.assertEqual(v.separator_entry.get(), "abcde")  # pole pokazuje to, czego naprawdę użyto

    def test_back_button_only_with_callback(self):
        self.assertIsNone(self.make().back_btn)
        back = []
        v = self.make(on_back=lambda: back.append(1))
        v.back_btn.invoke()
        self.assertEqual(back, [1])


@unittest.skipUnless(HAS_DISPLAY, "brak środowiska graficznego")
class TestEntryFormGenerator(GeneratorUIBase):
    def form(self):
        from ui.drawer_views import EntryDrawerView
        return EntryDrawerView(self.frame(), categories=["Loginy"])

    def test_inline_generate_uses_saved_options(self):
        generator_settings.save_options(GeneratorOptions(length=37, special=False))
        form = self.form()
        form._generate_inline_pwd()
        p = form.pwd_entry.get()
        self.assertEqual(len(p), 37)
        self.assertFalse(set(p) & set(CHAR_GROUPS["special"]))

    def test_inline_generate_empty_pool_keeps_field(self):  # Review Focus 1 (formularz)
        generator_settings.save_options(GeneratorOptions(upper=False, lower=False, special=False, exclude="0123456789"))
        form = self.form()
        form.pwd_entry.insert(0, "stare")
        form._generate_inline_pwd()
        self.assertEqual(form.pwd_entry.get(), "stare")
        self.assertEqual(form.strength_lbl.cget("text"), "Zaznacz co najmniej jedną grupę znaków")

    def test_embedded_generator_insert(self):
        form = self.form()
        packed_before = [w for w in form.winfo_children() if w.winfo_manager()]
        form.gen_more_btn.invoke()
        # formularz ukryty (nie zniszczony) – w panelu widać tylko generator
        self.assertEqual([w for w in form.winfo_children() if w.winfo_manager()], [form._embedded_gen])
        pwd = form._embedded_gen.pwd_entry.get()
        self.assertTrue(pwd)
        form._embedded_gen.use_btn.invoke()
        self.assertEqual(form.pwd_entry.get(), pwd)
        self.assertIsNone(form._embedded_gen)
        self.assertEqual([w for w in form.winfo_children() if w.winfo_manager()], packed_before)
        self.assertTrue(form.strength_lbl.cget("text"))  # pasek siły odświeżony

    def test_back_keeps_typed_data(self):  # Review Focus 5
        form = self.form()
        form.title_entry.insert(0, "Bank")
        form.user_entry.insert(0, "jan")
        form.pwd_entry.insert(0, "stare")
        children_before = [w for w in form.winfo_children() if w.winfo_manager()]
        form._show_generator()
        form._embedded_gen.back_btn.invoke()
        self.assertEqual((form.title_entry.get(), form.user_entry.get(), form.pwd_entry.get()), ("Bank", "jan", "stare"))
        self.assertEqual([w for w in form.winfo_children() if w.winfo_manager()], children_before)  # ta sama kolejność


    def test_escape_in_embedded_generator_goes_back(self):
        form = self.form()
        form.title_entry.insert(0, "Bank")
        self.assertFalse(form.handle_escape())  # sam formularz: Escape zamyka panel jak dotąd
        form._show_generator()
        self.assertTrue(form.handle_escape())
        self.assertIsNone(form._embedded_gen)
        self.assertEqual(form.title_entry.get(), "Bank")

    def test_drawer_escape_asks_the_view_first(self):
        from ui.drawer import SlidingDrawer
        from ui.drawer_views import EntryDrawerView
        host = self.frame()
        drawer = SlidingDrawer(host)
        forms = []
        drawer.open("Nowy Wpis", build=lambda c: forms.append(EntryDrawerView(c, categories=["Loginy"])))
        self.pump(0.4)
        forms[0]._show_generator()
        drawer._on_escape_pressed()
        self.assertTrue(drawer.is_open)
        self.assertIsNone(forms[0]._embedded_gen)
        drawer._on_escape_pressed()
        self.assertFalse(drawer.is_open)
        self.pump(0.4)
        drawer.destroy()


@unittest.skipUnless(HAS_DISPLAY, "brak środowiska graficznego")
class TestFlatCheckBox(GeneratorUIBase):
    def test_click_toggles_variable_and_calls_command(self):
        from ui.flat_button import FlatCheckBox
        var = ctk.BooleanVar(value=False)
        calls = []
        box = FlatCheckBox(self.frame(), text="Minus (-)", variable=var, command=lambda: calls.append(var.get()))
        box.pack()
        self.pump()
        normal = str(box.cget("image"))
        box.toggle()
        self.assertTrue(var.get())
        self.assertEqual(calls, [True])
        self.assertNotEqual(str(box.cget("image")), normal)
        var.set(False)  # zmiana z kodu – obrazek nadąża za zmienną
        self.assertEqual(str(box.cget("image")), normal)
        self.assertEqual(box.cget("text"), "Minus (-)")

    def test_cheaper_than_ctk_checkbox(self):
        from ui.flat_button import FlatCheckBox

        def cost(make):
            # najlepszy z 5 pomiarów po 20 pól – pojedynczy pomiar (ok. 10 ms) to głównie szum maszyny CI
            best = None
            for _ in range(5):
                f = self.frame()
                t = time.perf_counter()
                for _ in range(20):
                    make(f).pack(anchor="w")
                self.root.update_idletasks()
                elapsed = time.perf_counter() - t
                f.destroy()
                best = elapsed if best is None else min(best, elapsed)
            return best

        cost(lambda f: FlatCheckBox(f, text="x", variable=ctk.BooleanVar()))  # obrazki w pamięci podręcznej
        flat = cost(lambda f: FlatCheckBox(f, text="Wielkie litery (A, B, C…)", variable=ctk.BooleanVar()))
        heavy = cost(lambda f: ctk.CTkCheckBox(f, text="Wielkie litery (A, B, C…)", variable=ctk.BooleanVar()))
        # Na macOS (Tk z Aqua) zysk jest mniejszy i mocno zależy od maszyny – tam wystarczy, że jest szybsze
        self.assertLess(flat, heavy if sys.platform == "darwin" else heavy / 3)


if __name__ == "__main__":
    unittest.main()
