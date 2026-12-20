"""Arabic search normalisation: diacritics, tatweel and the letter variants that share a sound."""

import pytest

from local_memory_bridge.store import normalize, tokens


@pytest.mark.parametrize(
    "written, normalized",
    [
        # Diacritics (تشكيل) are not part of the word.
        ("كَتَبَ", "كتب"),
        ("المَدْرَسَةِ", "المدرسه"),
        # Tatweel (تطويل) only stretches the line.
        ("كتابـــة", "كتابه"),
        # Hamza forms of alef.
        ("أحمد", "احمد"),
        ("إبراهيم", "ابراهيم"),
        ("آدم", "ادم"),
        # Alef maqsura and ta marbuta.
        ("مصطفى", "مصطفي"),
        ("مدرسة", "مدرسه"),
    ],
)
def test_the_variants_of_a_word_normalize_to_one_form(written, normalized):
    assert normalize(written) == normalized


@pytest.mark.parametrize(
    "one, other",
    [
        ("مدرسة", "مدرسه"),
        ("مصطفى", "مصطفي"),
        ("أحمد", "احمد"),
        ("كتابـة", "كتابة"),
        ("المَدْرَسَة", "المدرسه"),
    ],
)
def test_two_spellings_of_a_word_match(one, other):
    assert normalize(one) == normalize(other)


def test_latin_text_is_casefolded_and_width_normalized():
    assert normalize("Straße") == "strasse"
    assert normalize("ＡＢＣ") == "abc"


def test_tokens_keep_whole_words():
    assert tokens("الكتابة والكتابة") == {"الكتابه", "والكتابه"}
    assert tokens("مدرسة مدرسة") == {"مدرسه"}


def test_a_word_is_not_its_own_prefix():
    assert tokens("كتاب") != tokens("كتابة")
