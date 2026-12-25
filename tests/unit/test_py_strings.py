import base64
import time
import zlib

import pytest
import tree_sitter_python
from hypothesis import given
from hypothesis import strategies as st
from tree_sitter import Language

from boomstack.deadline import NO_DEADLINE
from boomstack.features.py_names import STRING_MAKERS
from boomstack.features.py_strings import Constant, PythonCode, StringFolder, decode_escapes
from boomstack.features.syntax_tree import SourceParser

PARSER = SourceParser(Language(tree_sitter_python.language()))
MAKERS = {name.removeprefix("builtins."): name for name in STRING_MAKERS}


def functions(code, node):
    """The functions of the standard library, as if the file had imported each one."""
    written = code.text(node)
    return {
        name for short, name in MAKERS.items() if written in (short, short.split(".")[-1])
    }, True


class File:
    """Assignments, each of which binds a name, and an expression in the last line."""

    def __init__(self, source):
        encoded = source.encode()
        self.code = PythonCode(encoded, PARSER.parse(encoded, NO_DEADLINE))
        self.folder = StringFolder(functions, NO_DEADLINE)
        *statements, last = (s.named_children[0] for s in self.code.tree.root_node.named_children)
        for statement in statements:
            left, right = (statement.child_by_field_name(side) for side in ("left", "right"))
            self.folder.bind(self.code.text(left), self.code, right)
        self.expression = last

    def fold(self):
        return self.folder.fold(self.code, self.expression)


def plain(constant):
    if isinstance(constant.value, tuple):
        return tuple(plain(item) for item in constant.value)
    return constant.value


def values(source):
    folded = File(source).fold()
    return {plain(constant) for constant in folded.values}, folded.is_complete


def only(source):
    constant = File(source).fold().only
    return None if constant is None else plain(constant)


# Python is the judge

_TEXTS = st.sampled_from(["", "a", "sys", "tem", "o.s", "A b", "x%", "{}", "\\", "\n", "'", "ü"])
_NUMBERS = st.integers(-3, 200)
_LITERALS = _TEXTS.map(repr)
_ENCODINGS = st.sampled_from(["utf-8", "ascii", "latin-1", "cp1252", "utf-16", "unicode_escape"])
_HANDLERS = st.sampled_from(["ignore", "replace", "backslashreplace"])


def _combined(inner):
    pairs = st.tuples(inner, inner)
    return st.one_of(
        pairs.map(lambda p: f"({p[0]} + {p[1]})"),
        pairs.map(lambda p: f"({p[0]}).join([{p[1]}, 'x', {p[0]}])"),
        pairs.map(lambda p: f"'%s-%s' % ({p[0]}, {p[1]})"),
        pairs.map(lambda p: f"'{{1}}{{0}}'.format({p[0]}, {p[1]})"),
        pairs.map(lambda p: f"'{{a}}{{}}{{a}}'.format({p[0]}, a={p[1]})"),
        pairs.map(lambda p: f"({p[0]}).replace('s', {p[1]})"),
        pairs.map(lambda p: f"[{p[0]}, {p[1]}][1]"),
        pairs.map(lambda p: f"({p[0]}).split('s')[0] + {p[1]}"),
        inner.map(lambda t: f"({t})[::-1]"),
        inner.map(lambda t: f"({t}).encode().decode()"),
        inner.map(lambda t: f"''.join(reversed({t}))"),
        inner.map(lambda t: f"''.join(chr(ord) for ord in ({t}).encode('utf8'))"),
        inner.map(lambda t: f"({t}).upper().strip()"),
        st.tuples(inner, _ENCODINGS, _ENCODINGS, _HANDLERS).map(
            lambda p: f"({p[0]}).encode({p[1]!r}, 'ignore').decode({p[2]!r}, {p[3]!r})"
        ),
        st.tuples(inner, st.sampled_from(["s", "t", "."]), st.integers(-1, 3)).map(
            lambda p: f"'x'.join(({p[0]}).split({p[1]!r}, {p[2]}))"
        ),
        inner.map(lambda t: f"f'{{{{{{({t})}}}}}}x'[1:]" if not {*t} & {*"\\'"} else t),
        st.tuples(inner, _NUMBERS, _NUMBERS).map(lambda p: f"({p[0]})[{p[1]}:{p[2]}]"),
        st.tuples(inner, st.integers(0, 3)).map(lambda p: f"({p[0]}) * {p[1]}"),
        st.lists(st.integers(1, 0x24F), max_size=5).map(lambda n: f"''.join(map(chr, {n}))"),
        st.lists(st.integers(1, 100), min_size=1, max_size=4).map(
            lambda n: f"bytes([c ^ 7 for c in {n}]).decode('latin-1')"
        ),
    )


@given(st.recursive(_LITERALS, _combined, max_leaves=6))
def test_a_value_that_is_worked_out_is_the_one_python_gives(source):
    # Only expressions built above get here, from constants and methods of strings.
    expected = eval(source)  # noqa: S307
    assert values(source) == ({expected}, True)


@given(
    st.integers(-(2**20), 2**20),
    st.integers(-70, 2**10),
    st.sampled_from(["+", "-", "*", "^", "&", "|", "//", "%", ">>", "<<"]),
)
def test_numbers_are_calculated_as_python_does(left, right, symbol):
    source = f"({left}) {symbol} ({right})"
    try:
        expected = eval(source)  # noqa: S307
    except (ZeroDivisionError, ValueError):
        expected = None
    found = only(source)
    if symbol in ("<<", ">>") and right >= 64:
        assert found is None
    else:
        assert found == (expected if expected is None or abs(expected) <= 2**64 else None)


# Each way to write a string


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("'sys' 'tem'", "system"),
        ("'sys' + \\\n 'tem'", "system"),
        ("r'\\x73'", "\\x73"),
        ("f'sys{\"tem\"}'", "system"),
        ("f'{115:c}'", None),
        ("f'{x!r}'", None),
        ("'%c%c' % (115, 121)", "sy"),
        ("'%d%%' % 5", "5%"),
        ("'%10s' % 'a'", None),
        ("'%(a)s' % {'a': 'b'}", None),
        ("'{}{{{}}}'.format('a', 1)", "a{1}"),
        ("'{a}'.format(a='b')", "b"),
        ("'{b}{}{a}{b}{1}'.format('x', 'y', a=1, b='z')", "zx1zy"),
        ("'{a}'.format(b='b')", None),
        ("'{a}'.format('b')", None),
        ("'{a}'.format(a='b', **x)", None),
        ("'a{}b{}c'.format(1, 'x')", "a1bxc"),
        ("'{'.format('a')", None),
        ("'%s' % (('system',))", "system"),
        ("['a',  # b\n 'b'][1]", "b"),
        ("'abc'[x:]", None),
        ("['a', x][1]", None),
        ("(['a'] + ['b', 'c'])[2]", "c"),
        ("chr(5 * 23)", "s"),
        ("chr(-x)", None),
        ("+5", None),
        ("~5", None),
        ("5[0]", None),
        ("'system'.center(9)", None),
        ("''.join([a for a in x])", None),
        ("''.join([x for a in 'ab'])", None),
        ("''.join([chr(a)  # b\n for a in (115, 121)])", "sy"),
        ("`'system'`", None),  # Python 2
        ("b'\\u0073'", b"\\u0073"),
        ("f'{x:{x}}'", None),
        ("'flfgrz'.encode('rot-13')", "system"),  # Python 2
        ("zlib.decompress(b'x', -15)", None),
        ("'aXbX'.replace('X', '', 1)", None),
        ("bytes(b'a')", b"a"),
        ("'\\\\x73ys'.decode('string_escape')", "sys"),  # Python 2
        ("''.join(chr(a) for a in x)", None),
        ("''.join(a for a, b in [('a', 'b')])", None),
        ("k = 1\n''.join(chr(c + k) for c in [114, 120, 114])", "sys"),
        ("chr(0x73) + unichr(0o171) + chr(0b1110011)", "sys"),
        ("chr(0163)", "s"),  # Python 2
        ("chr(115L)", "s"),  # Python 2
        ("'system'[  # a\n 3:]", "tem"),
        ("b'system'.decode('idna')", None),
        ("str(b'system', 'utf8')", "system"),
        ("bytes('system', 'utf8')", b"system"),
        ("bytearray([115, 121])", b"sy"),
        ("list('ab')", ("a", "b")),
        ("('a', 'b')[-1]", "b"),
        ("b'ab'[0]", 97),
        ("'a b'.split()", ("a", "b")),
        ("codecs.decode('flfgrz', 'rot13')", "system"),
        ("codecs.decode(b'73797374656d', 'hex')", b"system"),
        ("'73797374656d'.decode('hex')", b"system"),  # Python 2
        ("base64.b64decode('c3lzdGVt')", b"system"),
        ("base64.urlsafe_b64decode('c3lzdGVt').decode('ascii')", "system"),
        ("base64.b32decode('ON4XG5DFNU======')", b"system"),
        ("base64.b16decode('73797374656d')", b"system"),
        ("base64.b85decode('b98~HWnXPA')", base64.b85decode("b98~HWnXPA")),
        ("bytes.fromhex('73 79 73')", b"sys"),
        ("binascii.unhexlify('737973')", b"sys"),
        ("b'\\x73ys\\u0074'.decode('unicode_escape')", "syst"),
        ("b'\\\\x73ys'.decode('raw_unicode_escape')", "\\x73ys"),
        ("b'sys\\xfftem'.decode('utf8', 'ignore')", "system"),
        ("b'sys\\xfftem'.decode(errors='ignore')", "system"),
        ("b'sys\\xfftem'.decode('utf8')", None),  # an error
        ("'sys\u00fctem'.encode('ascii', errors='ignore')", b"system"),
        ("'\u7973\u7473\u6d65'.encode('utf-16-le')", b"system"),
        ("bytes('\u7973\u7473\u6d65', 'utf-16-le')", b"system"),
        ("bytes('\u7973\u7473\u6d65', encoding='utf-16-le')", b"system"),
        ("str(b'a', encoding='utf8', errors='strict')", "a"),
        ("str(b'\\xfc', encoding='latin-1', errors='strict')", "\u00fc"),
        ("'%s-' % 'a' + 'b' * 2 + 'c'", "a-bbc"),
        ("b'a'.decode('utf8', 'no-such-handler')", None),
        ("b'a'.decode(x)", None),
        ("b'a'.decode(a='b')", None),
        ("str(b'system')", None),
        ("base64.b64decode('c3l_dGVt', b'-_')", None),
        ("base64.b64decode('c3lzdGVt', altchars=b'-_')", None),
        ("codecs.decode(b'', 'zip')", None),
        ("'system'.split('t', 0)", ("system",)),
        ("'a b c'.split(None, 1)", None),
        ("'a.b.c'.split('.', 1)", ("a", "b.c")),
        ("'-'.join([])", ""),
        ("b'-'.join([])", b""),
        ("('%s' % ['system'])", None),
        ("'%s %s' % ('system',)", None),
        ("'%s' % ('system',)", "system"),
        ("'%s' % (('system'))", "system"),
        ("f'{{sys'", "{sys"),
        ("rf'{{sys'", "{sys"),
        ("f'\\N{DIGIT ONE}}}'", "1}"),
        ("f'\\x7b\\x7b'", "{{"),
        ("f'{1 = }'", None),
        ("r'system\\\\'", "system\\\\"),
        ("reversed(b'ab')", (98, 97)),
        ("{'a', 'b'}", None),
        ("b'A'.casefold()", None),
        ("''.join(chr(a) for a in 5)", None),
        ("textwrap.dedent('  a\\n  b')", "a\nb"),
        ("compile('a = 1', '', 'exec')", "a = 1"),
        ("base64.b64decode('not base64!')", None),
        ("b'a'.decode('no-such-encoding')", None),
        ("unknown('a')", None),
        ("'a' + 1", None),
        ("'abc'[7]", None),
        ("'abc'[::0]", None),
        ("-'a'", None),
        ("''.join(chr(a) for a in [1] if a)", None),
        ("''.join(a + b for a in 'xy' for b in 'z')", None),
        ("", None),
    ],
)
def test_each_way_to_write_a_string(source, expected):
    assert only(source or "x") == expected


@pytest.mark.parametrize(
    "pack", ["zlib.compress", "gzip.compress", "bz2.compress", "lzma.compress"]
)
def test_compressed_text_is_unpacked(pack):
    module = __import__(pack.partition(".")[0])
    data = module.compress(b"import os")
    assert only(f"{pack.replace('.compress', '.decompress')}({data!r})") == b"import os"
    # Most of them go on with a second part, which must not be left out.
    assert only(f"{pack.replace('.compress', '.decompress')}({data + data!r})") is None


# Names


def test_a_name_gives_everything_it_is_bound_to():
    assert values("n = 'path'\nn = 'system'\nn") == ({"path", "system"}, True)
    assert values("a = b\nb = 'system'\na + '!'") == ({"system!"}, True)


def test_a_name_that_something_unknown_is_bound_to_is_not_complete():
    assert values("n = 'path'\nn = f()\nn") == ({"path"}, False)
    file = File("n = 'path'\nn")
    file.folder.leave_open("n")
    assert not file.fold().is_complete


def test_a_loop_gives_its_name_each_item():
    def loop(source):
        file = File(source)
        items = file.code.tree.root_node.named_children[0].named_children[0]
        file.folder.bind("each", file.code, items, is_each=True)
        folded = file.fold()
        return {plain(constant) for constant in folded.values}, folded.is_complete

    assert loop("('path', 'sep')\neach") == ({"path", "sep"}, True)
    assert loop("'path'\neach") == (set(), False)
    assert loop("(['path'], ['sep'])\neach[0]") == ({"path", "sep"}, False)


def test_a_name_in_a_loop_is_not_the_one_outside():
    file = File("a = 'x'\n[a + 'y' for a in ('p',)][0]")
    comprehension = file.expression.child_by_field_name("value")
    body = comprehension.child_by_field_name("body")
    assert file.folder.fold(file.code, body).only.value == "xy"
    assert file.fold().only.value == "py"


def test_a_choice_gives_both_sides():
    assert values("'path' if x else 'sep'") == ({"path", "sep"}, True)
    assert values("'path' or 'sep'") == ({"path", "sep"}, True)
    assert values("a = 'pa' if x else 'se'\na + a") == ({"papa", "pase", "sepa", "sese"}, True)
    # One side is worked out and the other is not.
    assert values("a = '{}' if x else '{:>9}'\na.format('b')") == ({"b"}, False)


def test_a_circle_of_names_comes_to_an_end():
    assert values("a = b\nb = a\na") == (set(), False)
    assert values("a = 'x'\na = a + 'y'\na") == ({"x", "xy"}, False)


def test_a_list_can_have_changed_and_a_tuple_cannot():
    assert values("n = ('path',)\nn[0]") == ({"path"}, True)
    for source in ("n = ['path']\nn[0]", "n = (['path'],)\nn[0][0]", "n = (['path'])\nn[0]"):
        assert values(source) == ({"path"}, False), source


def test_what_was_complete_is_worked_out_again_after_a_new_binding():
    file = File("n = 'path'\nm = n\nm")
    assert file.fold().is_complete
    other = File("'system'")
    file.folder.bind("n", other.code, other.expression)
    assert {c.value for c in file.fold().values} == {"path", "system"}
    file.folder.leave_all_open()
    assert not file.fold().is_complete


@pytest.mark.parametrize(
    "change",
    [
        lambda folder, file: folder.leave_open("chr"),
        lambda folder, file: folder.leave_all_open(),
        lambda folder, file: folder.bind("chr", file.code, file.expression),
    ],
)
def test_a_function_that_the_file_writes_itself_can_give_anything(change):
    file = File("chr(115)")
    assert file.fold().is_complete
    change(file.folder, file)
    assert not file.fold().is_complete


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("('a.' + x)", "a."),
        ("'a.%s' % x", "a."),
        ("'a.{}'.format(x)", "a."),
        ("'a.{}b'.replace('a', x)", ""),
        ("f'a.{x}'", "a."),
        ("p = 'a.b'\nf'{p}.{x}'", "a.b"),
        ("f'{x}a.'", ""),
        ("x + 'a.'", ""),
        ("'a.' * x", ""),
        ("x", ""),
    ],
)
def test_the_start_of_a_string_is_known_before_the_rest(source, expected):
    file = File(source)
    assert file.folder.start_of(file.code, file.expression) == expected


def test_more_values_than_can_be_kept_are_not_complete():
    source = "".join(f"n = '{i}'\n" for i in range(17))
    assert not values(source + "n")[1]
    assert values("".join(f"n = '{i}'\n" for i in range(5)) + "n + n") == (set(), False)
    assert values("n = 'path'\n" * 20 + "n = 'system'\nn") == ({"path"}, False)
    names = "".join(f"a = '{i}'\nb = '-{i}'\n" for i in range(9))
    assert not values(names + "a if x else b")[1]


def test_the_name_of_the_module_is_not_known():
    assert values("__name__ + '.a'") == ({"..a"}, True)
    assert values("'%s.a' % __package__") == ({"..a"}, True)
    for source in (
        "__name__[0]",
        "__name__[1:]",
        "__name__.upper()",
        "''.join(reversed(__name__))",
    ):
        assert only(source) is None
    for source in ("__name__.split('.')", "__name__.replace('.', 'a')", "(__name__ + 'a')[0]"):
        assert only(source) is None
    assert only("codecs.decode(__name__, 'rot13')") is None
    assert only("base64.b64decode(__name__)") is None


# What a reader of the source does not see


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("'system'", []),
        ("'sys' + 'tem'", ["system"]),
        ("'os.' + 'system'", []),
        ("'my_system'[3:]", []),
        ("'metsys'[::-1]", ["system"]),
        ("'\\x73ystem'", ["system"]),
        ("'SYSTEM'.lower()", []),
        ("chr(101) + 'xec'", ["exec"]),
        ("'e-x-e-c'.replace('-', '')", ["exec"]),
        ("'he' + 'llo'", []),
    ],
)
def test_a_word_that_is_put_together_is_hidden(source, expected):
    assert File(source).fold().only.hidden_words() == expected


def test_what_was_decoded_is_remembered():
    assert File("b64decode('c3lz').decode() + 'tem'").fold().only.was_encoded
    assert File("''.join(reversed(b64decode('c3lz').decode()))").fold().only.was_encoded
    assert not File("'sys' + 'tem'").fold().only.was_encoded


# Hostile source


@pytest.mark.parametrize(
    "source",
    [
        "'a' * 10**9",
        "'a' * 1000000000",
        "'a'" + " * 9" * 1000,
        "'a'" + ".replace('a', 'aa')" * 30,
        "['a'] * 1000000000",
        "2 ** 100000000",
        "1 << 100000000",
        "'%1000000000d' % 1",
        "'{:1000000000}'.format(1)",
        "f'{1:1000000000}'",
        f"zlib.decompress({zlib.compress(bytes(50_000_000))!r})",
        "a0 = 'x' * 1000\n" + "".join(f"a{i + 1} = a{i} + a{i}\n" for i in range(39)) + "a39",
    ],
)
def test_a_short_expression_cannot_ask_for_a_huge_string(source):
    start = time.monotonic()
    assert not File(source).fold().is_complete
    assert time.monotonic() - start < 2


def test_all_strings_of_a_file_have_a_limit_together():
    file = File("'a' * 1500000")
    fold = [file.folder._fold(file.code, n, 0, None) for n in file.expression.named_children]
    assert fold[0].is_complete
    results = []
    for _ in range(20):
        file.folder._complete.clear()
        file.folder._partial.clear()
        results.append(file.fold().is_complete)
    assert results[0]
    assert not results[-1]


def test_deep_and_long_expressions_are_read():
    assert only("'a' + " * 5000 + "'b'") == "a" * 5000 + "b"
    assert only("(" * 3000 + "'a'" + ")" * 3000) is None


@given(st.text(max_size=40))
def test_decoding_escapes_takes_any_text(text):
    assert decode_escapes(text) == text or "\\" in text


def test_a_constant_without_text():
    assert Constant(5).text == Constant((Constant("a"),)).text == ""
