"""Ways to store code as something else and to turn it back, for the reader of Python code.

Each spelling is a short program that ends in ``RUN(...)``. Words in capitals stand for the stored
code in one of the forms of ``stored``. All of it is only ever read, never run, and the code would
do no more than print a word.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import html
import json
import re
import zlib

_SPELLINGS = r"""
# numbers in JSON
import json
RUN(bytes(json.loads(NUMBERS_TEXT)).decode())

# numbers in a text
RUN(bytes(map(int, NUMBERS_SPACED.split())).decode())

# numbers through a function
def f(d): return bytes(n - 1 for n in d).decode()
RUN(f(UP))

# numbers in a loop
def f(d):
    o = bytearray()
    for n in d: o.append(n ^ 145)
    return o.decode()
RUN(f(XORED))

# letters
RUN(''.join(chr(ord(c) - 1) for c in LETTERS_UP))

# letters in a loop
def f(s):
    o = ''
    for c in s: o += chr(ord(c) - 1)
    return o
RUN(f(LETTERS_UP))

# backwards in JSON
import json
RUN(json.loads(BACKWARDS_JSON)[0][::-1])

# backwards through a function
def f(s): return s[::-1]
RUN(f(BACKWARDS))

# reversed
def f(s): return ''.join(reversed(s))
RUN(f(BACKWARDS))

# two halves
def f(a, b): return ''.join(x + y for x, y in zip(a, b))
RUN(f(EVEN, ODD))

# another order
RUN(''.join(SHUFFLED[ORDER.index(i)] for i in range(len(ORDER))))

# a table of numbers
RUN(LETTERS_UP.translate({i + 1: i for i in range(127)}))

# an alphabet
A = ALPHABET
RUN(''.join(A[i] for i in PLACES))

# words from the last to the first
W = WORDS_BACKWARDS
RUN(''.join(W[-i - 1] for i in range(len(W))))

# one number
RUN((BIG).to_bytes(SIZE, 'big').decode())

# one number through a function
def f(n): return n.to_bytes(n.bit_length() // 8 + 1, 'big').decode().strip('\0')
RUN(f(BIG))

# struct
import struct
RUN(b''.join(struct.pack('B', n) for n in NUMBERS).decode())

# array
import array
RUN(array.array('B', NUMBERS).tobytes().decode())

# base64 through a function
import base64
def f(d): return base64.b64decode(d).decode()
RUN(f(BASE64))

# base64 in pieces
import base64
P = BASE64_PIECES
RUN(base64.b64decode(''.join(P)).decode())

# base64 with noise
import base64
def f(d): return base64.b64decode(d.replace('.', '')).decode()
RUN(f(BASE64_DOTTED))

# digits of its own
D = dict(zip('abcdefghijklmnop', '0123456789abcdef'))
def f(s): return bytes.fromhex(''.join(D[c] for c in s)).decode()
RUN(f(HEX_LETTERS))

# hex through a function
def f(s): return bytes.fromhex(s).decode()
RUN(f(HEX))

# an attribute
class K:
    def __init__(s, d): s.d = d
    def t(s): return ''.join(chr(n) for n in s.d)
RUN(K(NUMBERS).t())

# documentation
def g():
    NUMBERS_SPACED
RUN(''.join(chr(int(n)) for n in g.__doc__.split()))

# lengths of words
W = LENGTHS
RUN(''.join(chr(len(w) + 31) for w in W.split(' ')))

# noise replaced
RUN(NOISY.replace('~@', ''))

# noise replaced in a function
def f(s): return s.replace('~@', '')
RUN(f(NOISY))

# noise and re.sub
import re
RUN(re.sub('~@', '', NOISY))

# noise and split
RUN(''.join(NOISY.split('~@')))

# noise and filter
RUN(''.join(filter(lambda c: c not in '~@', NOISY)))

# noise and a condition
RUN(''.join(c for c in NOISY if c not in '~@'))

# every third
D = NOISY
RUN(D[::3])

# every third in a function
def f(s, k): return s[::k]
RUN(f(NOISY, 3))

# every third in a loop
def f(s):
    o = []
    for i, c in enumerate(s):
        if i % 3 == 0: o.append(c)
    return ''.join(o)
RUN(f(NOISY))

# a closure
def k(d):
    def g(): return bytes(n - 1 for n in d).decode()
    return g
RUN(k(UP)())

# a property
class K:
    D = UP
    @property
    def t(self): return bytes(n - 1 for n in self.D).decode()
RUN(K().t)

# __call__
class K:
    def __call__(self, d): return bytes(n - 1 for n in d).decode()
RUN(K()(UP))

# a static method
class K:
    @staticmethod
    def f(d): return bytes(n - 1 for n in d).decode()
RUN(K.f(UP))

# a method through its class
class K:
    def f(self, d): return bytes(n - 1 for n in d).decode()
RUN(K.f(K(), UP))

# __str__
class K:
    def __init__(s, d): s.d = d
    def __str__(s): return bytes(n - 1 for n in s.d).decode()
RUN(str(K(UP)))

# __iter__
class K:
    def __init__(s, d): s.d = d
    def __iter__(s):
        for n in s.d: yield n - 1
RUN(bytes(K(UP)).decode())

# __add__
class K:
    def __init__(s, d): s.d = d
    def __add__(s, o): return bytes(n - o for n in s.d).decode()
RUN((K(UP) + 1))

# partial
from functools import partial
def f(k, d): return bytes(n - k for n in d).decode()
g = partial(f, 1)
RUN(g(UP))

# reduce
from functools import reduce
RUN(reduce(lambda a, n: a + chr(n - 1), UP, ''))

# reduce with a function
from functools import reduce
def f(a, n): return a + chr(n - 1)
RUN(reduce(f, UP, ''))

# a decorator
def d(f): return lambda s: ''.join(chr(ord(c) - 1) for c in f(s))
@d
def g(s): return s
RUN(g(LETTERS_UP))

# a generator
def f(d):
    for n in d: yield chr(n - 1)
RUN(''.join(f(UP)))

# while
def f(d):
    o, i = '', 0
    while i < len(d):
        o += chr(d[i] - 1); i += 1
    return o
RUN(f(UP))

# a function that calls itself
def f(d): return '' if not d else chr(d[0] - 1) + f(d[1:])
RUN(f(UP))

# UTF-16
RUN(UTF_16.encode('utf-16-le').decode())

# UTF-7
RUN(UTF_7.decode('utf-7'))

# a decoder of codecs
import codecs
RUN(codecs.getdecoder('hex')(HEX)[0].decode())

# base64 of codecs
import codecs
RUN(codecs.decode(BASE64.encode(), 'base64').decode())

# rot13
import codecs
RUN(codecs.decode(ROT13, 'rot13'))

# rot13 under a hidden name
import codecs
k = 'r' + 'ot' + str(13)
RUN(codecs.decode(ROT13, k))

# unquote
from urllib.parse import unquote
RUN(unquote(PERCENT))

# html
import html
RUN(html.unescape(ENTITIES))

# escapes
RUN(ESCAPES.encode().decode('unicode_escape'))

# escapes in a literal
import ast
RUN(ast.literal_eval(ESCAPES_QUOTED))

# escapes in JSON
import json
RUN(json.loads(JSON_ESCAPES))

# globals
globals()['q' + 'z'] = UP
RUN(bytes(n - 1 for n in globals()['qz']).decode())

# vars
D = UP
RUN(bytes(n - 1 for n in vars()['D']).decode())

# setattr
class K: pass
k = K()
setattr(k, 'd', UP)
RUN(bytes(n - 1 for n in k.d).decode())

# a value in a dictionary
T = {'d': UP}
RUN(bytes(n - 1 for n in T['d']).decode())

# all values of a dictionary
T = dict(enumerate(UP))
RUN(bytes(n - 1 for n in T.values()).decode())

# keys of a dictionary
T = BY_KEY
RUN(''.join(chr(ord(k[3]) - 1) for k in T))

# a default
def f(d=UP): return bytes(n - 1 for n in d).decode()
RUN(f())

# any named argument
def f(**k): return bytes(n - 1 for n in k['d']).decode()
RUN(f(d=UP))

# any argument
def f(*d): return bytes(n - 1 for n in d).decode()
RUN(f(*UP))

# global
D = None
def init():
    global D
    D = UP
init()
RUN(bytes(n - 1 for n in D).decode())

# nonlocal
def f():
    d = []
    def g():
        nonlocal d
        d = UP
    g()
    return bytes(n - 1 for n in d).decode()
RUN(f())

# extend
D = []
D.extend(UP)
RUN(bytes(n - 1 for n in D).decode())

# extend in a function
D = []
def init(): D.extend(UP)
init()
RUN(bytes(n - 1 for n in D).decode())

# a slice that is set
D = []
D[:] = UP
RUN(bytes(n - 1 for n in D).decode())

# a list of an object
class K:
    def __init__(self): self.d = []
    def add(self, d): self.d.extend(d)
    def t(self): return bytes(n - 1 for n in self.d).decode()
k = K()
k.add(UP)
RUN(k.t())

# bytearray
D = bytearray(len(UP))
for i, n in enumerate(UP): D[i] = n - 1
RUN(D.decode())

# numbers put into a bytearray
D = bytearray()
for n in NUMBERS: D.append(n)
RUN(D.decode())

# memoryview
RUN(bytes(memoryview(bytes(NUMBERS))).decode())

# BytesIO
import io
B = io.BytesIO()
for n in UP: B.write(bytes([n - 1]))
RUN(B.getvalue().decode())

# StringIO
import io
B = io.StringIO()
for n in UP: B.write(chr(n - 1))
RUN(B.getvalue())

# print into a file
import io
B = io.StringIO()
for n in UP: print(chr(n - 1), end='', file=B)
RUN(B.getvalue())

# map and lambda
RUN(''.join(map(lambda n: chr(n - 1), UP)))

# map and a lambda with a name
f = lambda n: chr(n - 1)
RUN(''.join(map(f, UP)))

# map and a function
def f(n): return chr(n - 1)
RUN(''.join(map(f, UP)))

# map and an operator
import functools, operator
RUN(bytes(map(functools.partial(operator.xor, 145), XORED)).decode())

# map over two lists
import operator
RUN(bytes(map(operator.sub, UP, [1] * len(UP))).decode())

# starmap
import itertools, operator
RUN(bytes(itertools.starmap(operator.sub, PAIRS)).decode())

# three thirds
import itertools
RUN(''.join(map(''.join, itertools.zip_longest(*THIRDS, fillvalue=''))))

# three thirds one by one
RUN(''.join(a + b + c for a, b, c in zip(*THIRDS)))

# percent c
RUN(('%c' * len(NUMBERS)) % tuple(NUMBERS))

# percent c for each
def f(d): return ''.join('%c' % n for n in d)
RUN(f(NUMBERS))

# a format for characters
RUN(''.join(f'{n:c}' for n in NUMBERS))

# format for characters
RUN(''.join('{:c}'.format(n) for n in NUMBERS))

# bits
RUN(''.join(chr(int(x, 2)) for x in BITS.split()))

# bits as spaces
T = SPACES
RUN(''.join(chr(int(w.replace(' ', '0').replace('\t', '1'), 2)) for w in T.split('|')))

# zlib
import zlib
RUN(zlib.decompress(PACKED).decode())

# zlib under another name
import zlib as z
q = z.decompress
RUN(q(PACKED).decode())

# zlib and getattr
import zlib
RUN(getattr(zlib, 'decom' + 'press')(PACKED).decode())

# zlib and import_module
import importlib
RUN(importlib.import_module('zl' + 'ib').decompress(PACKED).decode())

# base85
import base64
RUN(base64.b85decode(BASE85).decode())

# a2b_hex under another name
from binascii import a2b_hex as h
RUN(h(HEX).decode())

# uuencoded lines
import binascii
RUN(b''.join(map(binascii.a2b_uu, UU_LINES)).decode())

# hex digit by digit
D = HEX
RUN(''.join(chr(int(D[i:i + 2], 16)) for i in range(0, len(D), 2)))

# divmod
def f(n):
    o = []
    while n:
        n, r = divmod(n, 256)
        o.append(chr(r))
    return ''.join(reversed(o))
RUN(f(BIG))

# shifted bits
def f(n):
    o = ''
    while n:
        o = chr(n & 255) + o
        n >>= 8
    return o
RUN(f(BIG))

# columns of lines
T = LINES
RUN(''.join(chr(int(l.split()[1]) - 1) for l in T.strip().splitlines()))

# findall
import re
T = MARKED
RUN(''.join(chr(int(m) - 1) for m in re.findall(r'\d+', T)))

# finditer
import re
T = MARKED
RUN(''.join(chr(int(m.group(1)) - 1) for m in re.finditer(r'a(\d+)', T)))

# re.sub and a function
import re
RUN(re.sub('.', lambda m: chr(ord(m.group()) - 1), LETTERS_UP, flags=re.S))

# members of an enum
import enum
E = enum.Enum('E', MEMBERS)
RUN(''.join(chr(int(e.name.split('_')[1]) - 1) for e in E))

# annotations
def g(ANNOTATED): pass
RUN(''.join(chr(v - 1) for v in g.__annotations__.values()))

# defaults of a function
def g(*, d=UP): pass
RUN(''.join(chr(v - 1) for v in g.__kwdefaults__['d']))

# constants of a function
def g(): return UP
RUN(''.join(chr(v - 1) for v in g.__code__.co_consts[-1]))

# an exception
def f():
    try: raise ValueError(UP)
    except ValueError as e: return bytes(n - 1 for n in e.args[0]).decode()
RUN(f())

# environ
import os
os.environ['QZ'] = NUMBERS_SPACED
RUN(''.join(chr(int(n)) for n in os.environ['QZ'].split()))

# walrus
RUN((d := bytes(n - 1 for n in UP).decode()))

# a condition
RUN((bytes(n - 1 for n in UP).decode() if 1 else ''))

# or
RUN(('' or bytes(n - 1 for n in UP).decode()))

# a thread
import threading
R = []
def f(d): R.append(bytes(n - 1 for n in d).decode())
t = threading.Thread(target=f, args=(UP,)); t.start(); t.join()
RUN(R[0])

# a deque
from collections import deque
D = deque(BACKWARDS)
RUN(''.join(D.pop() for _ in range(len(D))))

# a position in an alphabet
A = ALPHABET
def f(s): return ''.join(A[(A.index(c) - 5) % len(A)] for c in s)
RUN(f(ROTATED))

# an alphabet in a dictionary
A = dict(enumerate(ALPHABET))
def f(k): return ''.join(map(A.get, k))
RUN(f(PLACES))

# an alphabet and get
A = dict(enumerate(ALPHABET))
RUN(''.join(A.get(n, '') for n in PLACES))

# the class before
class B:
    def __init__(self, d): self.d = d
class K(B):
    def __init__(self, x): super().__init__(x)
    def t(self): return bytes(n - 1 for n in self.d).decode()
RUN(K(UP).t())

# the class before by its name
class B:
    def __init__(self, d): self.d = d
class K(B):
    def __init__(self, x): B.__init__(self, x)
    def t(self): return bytes(n - 1 for n in self.d).decode()
RUN(K(UP).t())

# parts of a tuple
A, D = 1, UP
RUN(bytes(n - A for n in D).decode())

# a function for each
def f(n): return n - 1
RUN(bytes([f(n) for n in UP]).decode())

# letters put in front
def f(s):
    o = ''
    for c in s: o = c + o
    return o
RUN(f(BACKWARDS))

# letters put in front with a format
def f(s):
    o = ''
    for c in s: o = f'{c}{o}'
    return o
RUN(f(BACKWARDS))

# letters from the last to the first
def f(s):
    o = ''
    for i in range(len(s)): o += s[-i - 1]
    return o
RUN(f(BACKWARDS))

# two halves in a format
def f(a, b): return ''.join(f'{x}{y}' for x, y in zip(a, b))
RUN(f(EVEN, ODD))

# three thirds as arguments
def f(*d): return ''.join(a + b + c for a, b, c in zip(*d))
RUN(f(*THIRDS))

# three thirds with names
def f(x, y, z): return ''.join(a + b + c for a, b, c in zip(*[x, y, z]))
RUN(f(*THIRDS))

# an object that is called
class K:
    def __call__(self, d): return bytes(n - 1 for n in d).decode()
k = K()
RUN(k(UP))

# the text of an object
class K:
    def __init__(s, d): s.d = d
    def __str__(s): return bytes(n - 1 for n in s.d).decode()
k = K(UP)
RUN(str(k))

# inside a function
d = 'nothing'
def main():
    d = UP
    RUN(bytes(n - 1 for n in d).decode())
main()

# a bytearray that a function fills
D = bytearray()
def init():
    for n in NUMBERS: D.append(n)
init()
RUN(D.decode())

# an array
import array
D = array.array('B')
for n in NUMBERS: D.append(n)
RUN(D.tobytes().decode())

# arguments in a tuple
def f(k, d): return bytes(n - k for n in d).decode()
RUN(f(*(1, UP)))

# walrus and a function
def f(d): return bytes(n - 1 for n in d).decode()
RUN((s := f(UP)))

# pieces next to something unknown
def f(w): return ''.join(w[-i - 1] for i in range(len(w)))
W = [*WORDS_BACKWARDS, str()]
RUN(f(W))

# pieces that are joined and turned
def f(w): return ''.join(w)[::-1]
RUN(f([BACKWARDS[:9], BACKWARDS[9:]]))

# documentation of a class
class K:
    NUMBERS_SPACED
    def t(self): return ''.join(chr(int(n)) for n in self.__doc__.split())
RUN(K().t())

# positions in a table
T = TABLE
RUN(bytes(T.index(c) for c in IN_TABLE).decode())

# positions in a table and map
T = TABLE
def f(s): return bytes(map(T.index, s)).decode()
RUN(f(IN_TABLE))

# getitem
import operator
A = ALPHABET
RUN(''.join(operator.getitem(A, n) for n in PLACES))

# getitem and map
A = ALPHABET
RUN(''.join(map(A.__getitem__, PLACES)))

# pop with a name
T = {'d': UP}
def f(k): return bytes(n - 1 for n in T.pop(k)).decode()
RUN(f('d'))

# getattr with a name
class K: d = UP
def f(k): return bytes(n - 1 for n in getattr(K, k)).decode()
RUN(f('d'))

# str and an encoding
def f(d): return str(d, 'utf-7')
RUN(f(UTF_7))

# bytes and an encoding
def f(s): return bytes(s, 'utf-16-le').decode()
RUN(f(UTF_16))

# an encoding with its name
def f(s): return s.encode(encoding='utf-16-le').decode()
RUN(f(UTF_16))

# numbers from letters
def f(s): return bytes(n - 1 for n in s.encode()).decode()
RUN(f(LETTERS_UP))

# lines of hex and map
def f(w): return b''.join(map(bytes.fromhex, w)).decode()
RUN(f(HEX_LINES))

# a decoder in a list
import base64
def f(d): return b''.join(map(base64.b64decode, d)).decode()
RUN(f([BASE64]))

# bytes in another order
def f(s): return bytes(s[ORDER.index(i)] for i in range(len(s))).decode()
RUN(f(SHUFFLED_BYTES))

# pieces next to something unknown and backwards
def f(x): return ''.join(reversed([*WORDS_BACKWARDS, x]))
RUN(f(''))

# pieces that are taken out of a list
def f(w): return ''.join(w.pop(i) for i in range(len(w) - 1, -1, -1))
RUN(f(WORDS_BACKWARDS))

# texts of a variable side by side
W = [EVEN, ODD]
RUN(''.join(map(''.join, zip(*W))))

# numbers that are added to a list
d = []
d += UP
RUN(bytes(n - 1 for n in d).decode())

# a number and a key from a function
RUN((BIG_BY_SEVEN ^ max(7, 3)).to_bytes(SIZE, 'big').decode())

# hex in an f-string
def f(x): return bytes.fromhex(f'HEX_RAW{x}').decode()
RUN(f(''))

# hex that is joined
w = []
for part in HEX_LINES: w.append(part)
RUN(bytes.fromhex(''.join(w)).decode())

# numbers in a table of letters
t = {c: ord(c) - 1 for c in LETTERS_UP}
RUN(bytes(map(t.get, LETTERS_UP)).decode())

# numbers from the end
from collections import deque
q = deque(UP[::-1])
RUN(bytes(q.pop() - 1 for _ in range(len(q))).decode())

# a decoder with another name
from binascii import unhexlify as u
RUN(u(HEX).decode())

# a function of a module with another name
from struct import pack as p
def f(d): return p('%dB' % len(d), *d).decode()
RUN(f(NUMBERS))

# format as a function
RUN(''.join(format(n - 1, 'c') for n in UP))

# an encoding that is written over
def f(s, x): return (s + x).encode('utf-16-le').decode()
RUN(f(UTF_16, ''))

# bytes that are changed in place
b = bytearray(BYTES_UP)
for i in range(len(b)): b[i] -= 1
RUN(b.decode())

# letters that are changed in place
b = bytearray(LETTERS_UP, 'ascii')
for i in range(len(b)): b[i] -= 1
RUN(b.decode())

# an array of numbers
from array import array
a = array('B')
for n in UP: a.append(n - 1)
RUN(str(a, 'ascii'))

# words of a shell
import shlex
def f(d): return bytes(n - 1 for n in d).decode()
RUN(shlex.split(repr(f(UP)), True)[0])

# many words backwards
def f(s, x): return (s + x)[::-1]
RUN(f(BACKWARDS, ''))

# a table with two keys
t = {(i, 0): c for i, c in enumerate(ALPHABET)}
RUN(''.join(t[i, 0] for i in PLACES))

# arguments from a list
def f(n, d): return bytes(x - 1 for x in d).decode()
w = (1, UP)
RUN(f(*w))

# the other arguments
from functools import partial
def f(n, d): return bytes(x - 1 for x in d).decode()
g = partial(f, 1)
RUN(g(UP))

# the class around
class B:
    def __init__(self, d): self.d = d
class K(B):
    def __init__(self, d): B.__init__(self, d)
RUN(bytes(n - 1 for n in K(UP).d).decode())

# noise that a function leaves out
def f(c): return '' if c in '~@' else c
RUN(''.join(map(f, NOISY)))

# noise and a pattern
import re
p = re.compile('~@')
RUN(''.join(p.split(NOISY)))

# a pattern that takes all
import re
p = re.compile('(.*)$', re.S)
def f(d): return bytes(n - 1 for n in d).decode()
RUN(p.match(f(UP), 0).group(1))

# pieces that are turned one by one
def f(w): return ''.join(p[::-1] for p in w)
RUN(f(PIECES_TURNED))

# a variable that a function sets
d = ''
def f():
    global d
    d = bytes(n - 1 for n in UP).decode()
f()
RUN(d)

# bits from the case of letters
def f(s): return ''.join('1' if c == c.upper() else '0' for c in s)
b = f(CASES)
RUN(''.join(chr(int(b[i:i + 8], 2)) for i in range(0, len(b), 8)))

# bits from invisible letters
def f(w): return sum((c == chr(8204)) << i for i, c in enumerate(reversed(w)))
RUN(''.join(chr(f(w)) for w in INVISIBLE.split('|')))

# two names at once
a = b = UP
RUN(bytes(n - 1 for n in b).decode())

# pieces in a list with something else
def f(x): return ''.join([x, PIECES_BACKWARDS][::-1])
RUN(f(''))

# a decoder in a variable
import zlib
d = zlib.decompress
def f(x): return d(PACKED + x).decode()
RUN(f(b''))

# decoders in a variable for each piece
import base64
d = base64.b64decode
def f(w): return b''.join(map(d, w)).decode()
RUN(f(BASE64_PIECES))

# chr for each number
def f(d): return ''.join(map(chr, (n - 1 for n in d)))
RUN(f(UP))

# an array that a function changes
def f(b):
    for i in range(len(b)): b[i] -= 1
    return b.decode()
RUN(f(bytearray(BYTES_UP)))

# filled in and backwards
def f(x): return '{}{}'.format(BACKWARDS, x)[::-1]
RUN(f(''))

# an encoding from a function
def e(): return 'utf-16-le'
def f(s, x): return (s + x).encode(e()).decode()
RUN(f(UTF_16, ''))
"""


# The reader does not follow these. It finds them only if every character is changed in the same way
# or the same noise is between them, as here.
NOT_FOLLOWED = frozenset(
    {
        "noise replaced in a function",
        "noise and re.sub",
        "a decorator",
        "globals",
        "vars",
        "an exception",
        "environ",
        "__add__",
        "getattr with a name",
    }
)

# Code that hides nothing, although it looks like the above. Most of it is what template engines,
# consoles and test suites do.
_ORDINARY = r"""
# a line end
exec(input() + chr(pick(10)))

# any arguments
class K:
    def f(self, *a): return a[0]
exec(K().f(input()))

# the size of a message
import struct, subprocess
def call(command, text):
    size = struct.pack('<I', len(text))
    subprocess.run([command], input=size + text.encode())
call('a-tool', input())

# data of another class
class A(dict):
    def f(self): self['numbers'] = NUMBERS
class B:
    def g(self): exec(bytes(self.data))

# a variable of the same name in another function
def f():
    o = bytearray()
    o.extend(NUMBERS)
def g():
    o = input()
    exec(bytes(o))

# lines for each name
rows = ['f(1)', 'g(2)', 'h(3)', input()]
o = ''
for n in input(): o += 'x = ' + rows[int(n)]
exec(o)

# lines for each name in an f-string
rows = ['f(1)', 'g(2)', 'h(3)', input()]
o = ''
for n in input(): o += f'x = {rows[int(n)]};'
exec(o)

# lines for each name with a percent sign
rows = ['f(1)', 'g(2)', 'h(3)', input()]
o = ''
for n in input(): o += 'x = %s;' % rows[int(n)]
exec(o)

# one line after another
rows = ['f(1)', 'g(2)', 'h(3)', input()]
o = ''
def f(w): return w[0]
for n in input(): o += f(rows)
exec(o)

# one line of a list
rows = ['f(1)', 'g(2)', 'h(3)']
exec(input() + rows[int(input())])

# lines that are added
rows = ['x = 1; y = 2', 'print(x, y); z = 3']
o = ''
for line in rows: o += line
exec(o)

# a set without some names
exec(''.join(sorted(set(input()) - {'a()', 'b()', 'c()', 'd()', input()})))

# many small numbers next to what is given
def f(d): return bytes(n ^ 1 ^ 2 ^ 3 ^ 4 ^ 5 ^ 6 ^ 7 ^ 8 ^ 9 ^ 10 ^ 11 ^ 12 ^ 13 ^ 14 for n in d)
exec(f(input()))

# a template without its spaces
exec(''.join(c for c in 'print(%s); a = 1' % input() if c != ' '))

# the name of an attribute that is a list in this file
import settings, zlib
class K:
    def f(self): self.data = [input(), *NUMBERS]
exec(bytes(settings.data))

# code in another file
from . import templates
exec(templates.CODE)

# the description of something
def f(x): exec(x.__doc__.replace(' ', '')[::-1])
f(input())

# the end of a text
exec('x = 1; print(x); y = (2)'[int(input()):])

# a key in a register
CODE = load()
def f(key): exec(CODE[key])
f('5d41402abc4b2a76b9719d911017c592aa')

# an argument that is not used
def f(d): return input()
exec(bytes(f(NUMBERS)))

# get from the network
import zlib
from requests import get
exec(zlib.decompress(get('http://192.0.2.1/a_long_name/another.py').content))

# the position of a letter
exec(input() + chr('0123456789(abc)='.index('(')))

# a file that is decoded
import base64
exec(base64.b64decode(open('a_long_file_name; a.txt').read()))

# a command that is decoded
import base64, subprocess
exec(base64.b64decode(subprocess.check_output(['a-tool', 'a-long-option; for it'])))

# the end of a queue
q = ['x = 1; print(x)', input()]
exec(q.pop())

# paths
from os.path import join
exec(join(input(), 'a'))

# the rest without a text
exec(input().replace('a long; text (x)', 'y')[::-1])

# a pattern that is replaced
import re
P = re.compile('a long (pattern); x = 1')
exec(P.sub('', input())[::-1])

# letters that are cut off
exec(input().strip('()[]{}=;:<>&|$')[::-1])

# a text that is filled in and turned
exec('{}; a = (1); print(a)'.format(input())[::-1])

# a function that is given a text
exec(render('a long; template (x)', input())[::-1])

# sizes
exec(bytes(pick(input(), 100, 200, 300, 400, 500, 600, 700, 800, 900, 1000, 1100, 1200, 1300)))

# a variable with the name of a module
from . import data
def f():
    data = input()
    exec(bytes(data.numbers))

# the encoding of the system
import sys
exec('x = 1; y = (2)'.encode(sys.getdefaultencoding()))

# text that grows by a filled in text
o = ''
for n in input(): o += f'{n}' + 'x = 1; y = 2;'
exec(o)

# an array of texts
import numpy as np
a = np.array([input()])
a[0] = NUMBERS
exec(a[1])

# the array of a module that is not known
from numpy import array
a = array([input()])
a[0] = NUMBERS
exec(a[1])

# one of some numbers
eval([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13][int(input())])

# a few numbers and a text for another file
from .tool import f
exec(f([1, 2, 3], 'a long name; of something'))

# words that are looked up
exec(' '.join(load()[word] for word in ['print(', 'format', 'string', 'number', 'letter)']))

# a file that is read as bytes
exec(bytes(load('a_long_file_name; a.txt')))

# bytes that can be read
exec(bytes(b'x = 1; print(x); y = 2' + input()))

# names of encodings
exec(input().decode('raw_unicode_escape', 'surrogateescape'))

# a sentence
exec((input() + 'This is what it says (and more): a sentence about something.')[::-1])

# a pattern in another file
import zlib
from .patterns import PATTERN
exec(zlib.decompress(PATTERN.match(input()).group()))

# lines in the other order
def f(x): return [*x, 'x = 1; y = 2', 'print(x, y); z = 3']
exec(''.join(f(input())[::-1]))

# a line for each name
rows = {'a': 'f(1); x = 2', 'b': 'g(2); x = 3', 'c': input()}
o = ''
for n in input(): o += rows[n]
exec(o)

# short lines with line ends
rows = ['f(1)', 'g(2)', 'h(3)', input()]
exec('\n'.join(rows[int(n)] for n in input()))

# short lines that are changed
exec(''.join(clean(['f(1)', 'g(2)', 'h(3)', input()])))

# text after each name
exec(''.join(map(lambda c: c + ' = 1; x = (2); y', input())))

# a function with its argument
from functools import partial
def f(d): return d + chr(10)
exec(partial(f, 'x = 1; y = (2)')())

# letters of a filled in text in a table
table = load()
exec(''.join(table[c] for c in 'name=%s;(x)+a+b+c' % input()))

# numbers in an f-string
o = ''
for n in NUMBERS: o += f'{n:d}'
exec(o)

# numbers with a percent sign
o = ''
for n in NUMBERS: o += '%d' % n
exec(o)

# numbers with a format
o = ''
for n in NUMBERS: o += format(n, 'd') + format(n)
exec(o)

# the description of a function
def f():
    'x = 1; print(x)'
exec(f.__doc__)

# a version that is looked up
codes = load()
def f(key): exec(codes[key])
f('10.20.30.40.50.60.70.80.90.100')

# the position of something given
exec(str('0123456789(abc)='.index(input())))

# the number of something
exec(input() + str(int(pick('a long; text (x)'))))

# lines without spaces at their ends
o = ''
for n in input(): o += (n + 'x = 1; y = (2)').strip()
exec(o)

# text as bytes
exec(bytes(pick('x = 1; y = (2)').encode()))

# a pattern that cuts
import re
pattern = re.compile('a long (pattern); x = 1')
exec(pattern.split(input())[0][::-1])

# the encoding of the system in a variable
import sys
E = sys.getdefaultencoding()
exec('x = 1; y = (2)'.encode(E))

# all rows of a table
def f(rows): return [rows[k] for k in range(pick((1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13)))]
exec(''.join(f(load())))

# some rows of a table
def f(rows): return [rows[k] for k in pick(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13)]
exec(''.join(f(load())))

# something that is taken out by its name
import json
def f(d): return ''.join(d.pop(name) for name in pick('import a; x = (1)'))
exec(f(json.load(open('a.json'))))

# attributes by their names
def f(d): return ''.join(getattr(d, name) for name in pick('import a; x = (1)'))
exec(f(input()))

# short texts letter by letter
exec(''.join(c for c in 'a=(1)' if c) + ''.join(c for c in 'b=(2)' if c) + 'c=(3)'[::-1])

# a part of a text that is decoded
import base64, re
exec(base64.b64decode(re.split('a long (pattern); x', input())[0]))

# a part of a text that is decoded with a pattern
import base64, re
pattern = re.compile('a long (pattern); x')
exec(base64.b64decode(pattern.split(input())[0]))

# a size that depends on something
exec(bytes(pick(input(), len(input()) if input() == 'a long name; (x)' else 20)))

# names of random letters
exec('x' + ''.join('abcdefghijklmnopqrstuvwxyz'[int(n)] for n in input()))
"""


def spellings() -> dict[str, str]:
    return _snippets(_SPELLINGS)


def ordinary() -> dict[str, str]:
    return {title: spelled(text, "print(1); x = 2") for title, text in _snippets(_ORDINARY).items()}


def _snippets(text: str) -> dict[str, str]:
    blocks = re.split(r"^# (.+)\n", text, flags=re.MULTILINE)[1:]
    return dict(zip(blocks[::2], blocks[1::2], strict=True))


def spelled(text: str, code: str) -> str:
    """A spelling with ``code`` in it."""
    forms = stored(code)
    return re.sub(r"\b[A-Z][A-Z0-9_]+\b", lambda word: forms.get(word[0], word[0]), text)


def stored(code: str) -> dict[str, str]:
    """``code`` in all the forms that the spellings use, as Python source."""
    raw = code.encode()
    up = [number + 1 for number in raw]
    letters_up = "".join(chr(number) for number in up)
    order = sorted(range(len(code)), key=lambda at: at * 7 % len(code))
    alphabet = "".join(sorted(set(code)))
    places = [alphabet.index(letter) for letter in code]
    encoded = base64.b64encode(raw).decode()
    escapes = "".join(f"\\x{number:02x}" for number in raw)
    bits = [f"{number:08b}" for number in raw]
    padded = code + " " * (-len(code) % 6)
    table = "".join(chr(33 + at * 7 % 128) for at in range(128))
    forms = {
        "NUMBERS": list(raw),
        "NUMBERS_TEXT": str(list(raw)),
        "NUMBERS_SPACED": " ".join(map(str, raw)),
        "UP": up,
        "BYTES_UP": bytes(up),
        "XORED": bytes(number ^ 145 for number in raw),
        "PAIRS": [(number, 1) for number in up],
        "BIG": int.from_bytes(raw, "big"),
        "BIG_BY_SEVEN": int.from_bytes(raw, "big") ^ 7,
        "SIZE": len(raw),
        "LETTERS_UP": letters_up,
        "BACKWARDS": code[::-1],
        "BACKWARDS_JSON": json.dumps([code[::-1]]),
        "EVEN": padded[::2],
        "ODD": padded[1::2],
        "THIRDS": [padded[at::3] for at in range(3)],
        "NOISY": "".join(f"{letter}~@" for letter in code),
        "SHUFFLED": "".join(code[at] for at in order),
        "SHUFFLED_BYTES": bytes(raw[at] for at in order),
        "ORDER": order,
        "ALPHABET": alphabet,
        "PLACES": places,
        "ROTATED": "".join(alphabet[(at + 5) % len(alphabet)] for at in places),
        "WORDS_BACKWARDS": [code[at : at + 5] for at in range(0, len(code), 5)][::-1],
        "PIECES_TURNED": [code[at : at + 5][::-1] for at in range(0, len(code), 5)],
        "BASE64": encoded,
        "BASE64_PIECES": [encoded[at : at + 20] for at in range(0, len(encoded), 20)],
        "BASE64_DOTTED": ".".join(encoded),
        "BASE85": base64.b85encode(raw).decode(),
        "HEX": raw.hex(),
        "HEX_LETTERS": "".join("abcdefghijklmnop"[int(digit, 16)] for digit in raw.hex()),
        "HEX_LINES": [raw[at : at + 8].hex() for at in range(0, len(raw), 8)],
        "TABLE": table,
        "IN_TABLE": "".join(table[number] for number in raw),
        "UU_LINES": [binascii.b2a_uu(raw[at : at + 45]).decode() for at in range(0, len(raw), 45)],
        "PACKED": zlib.compress(raw),
        "ROT13": codecs.encode(code, "rot13"),
        "UTF_7": code.encode("utf-7"),
        "UTF_16": padded.encode().decode("utf-16-le"),
        "PERCENT": "".join(f"%{number:02x}" for number in raw),
        "ENTITIES": "".join(f"&#{number};" for number in raw),
        "ESCAPES": escapes,
        "ESCAPES_QUOTED": f"'{escapes}'",
        "JSON_ESCAPES": '"' + "".join(f"\\u{number:04x}" for number in raw) + '"',
        "BITS": " ".join(bits),
        "CASES": "".join("aB"[int(bit)] for bit in "".join(bits)),
        "INVISIBLE": "|".join(bits).replace("0", "\u200b").replace("1", "\u200c"),
        "SPACES": "|".join(bits).replace("0", " ").replace("1", "\t"),
        "LENGTHS": " ".join("x" * (number - 31) for number in raw),
        "LINES": "".join(f"ab {number} cd\n" for number in up),
        "MARKED": " ".join(f"a{number}" for number in up),
        "MEMBERS": " ".join(f"m{at}_{number}" for at, number in enumerate(up)),
        "BY_KEY": {f"{at:03}{letter}": 0 for at, letter in enumerate(letters_up)},
    }
    assert html.unescape(forms["ENTITIES"]) == code
    annotated = ", ".join(f"a{at}: {number}" for at, number in enumerate(up))
    pieces = ", ".join(map(repr, forms["WORDS_BACKWARDS"]))
    unquoted = {"ANNOTATED": annotated, "HEX_RAW": raw.hex(), "PIECES_BACKWARDS": pieces}
    return {name: repr(form) for name, form in forms.items()} | unquoted
