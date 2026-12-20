"""Шифрование файлов алгоритмом «Кузнечик» и проверка целостности."""
import argparse
import secrets
from pathlib import Path

PI = bytes([
252,238,221,17,207,110,49,22,251,196,250,218,35,197,4,77,
233,119,240,219,147,46,153,186,23,54,241,187,20,205,95,193,
249,24,101,90,226,92,239,33,129,28,60,66,139,1,142,79,
5,132,2,174,227,106,143,160,6,11,237,152,127,212,211,31,
235,52,44,81,234,200,72,171,242,42,104,162,253,58,206,204,
181,112,14,86,8,12,118,18,191,114,19,71,156,183,93,135,
21,161,150,41,16,123,154,199,243,145,120,111,157,158,178,177,
50,117,25,61,255,53,138,126,109,84,198,128,195,189,13,87,
223,245,36,169,62,168,67,201,215,121,214,246,124,34,185,3,
224,15,236,222,122,148,176,188,220,232,40,80,78,51,10,74,
167,151,96,115,30,0,98,68,26,184,56,130,100,159,38,65,
173,69,70,146,39,94,85,47,140,163,165,125,105,213,149,59,
7,88,179,64,134,172,29,247,48,55,107,228,136,217,231,137,
225,27,131,73,76,63,248,254,141,83,170,144,202,216,133,97,
32,113,103,164,45,43,9,91,203,155,37,208,190,229,108,82,
89,166,116,210,230,244,180,192,209,102,175,194,57,75,99,182])
INV = bytes(PI.index(i) for i in range(256))
COEF = [148,32,133,16,194,192,1,251,1,192,194,16,133,32,148,1]


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b, strict=True))


def mul(x, y):
    p = 0
    while y:
        if y & 1:
            p ^= x
        x = (x << 1) ^ (0x1c3 if x & 128 else 0)
        y >>= 1
    return p


def linear(data, reverse=False):
    a = list(data)
    for _ in range(16):
        if reverse:
            a = a[1:] + a[:1]
        z = 0
        for x, c in zip(a, COEF):
            z ^= mul(x, c)
        if reverse:
            a[-1] = z
        else:
            a = [z] + a[:-1]
    return bytes(a)


# Линейность позволяет заранее вычислить вклад каждого байта.
def tables(reverse):
    result = []
    for i in range(16):
        basis = [int.from_bytes(linear(bytes(i)+bytes([1 << j])+bytes(15-i),
                                       reverse), 'big') for j in range(8)]
        row = [0]
        for b in basis:
            row += [v ^ b for v in row]
        result.append(row)
    return result


LT, ILT = tables(False), tables(True)


def L(data, table=LT):
    z = 0
    for row, x in zip(table, data, strict=True):
        z ^= row[x]
    return z.to_bytes(16, 'big')


C = [L(i.to_bytes(16, 'big')) for i in range(1, 33)]


def schedule(key):
    if len(key) != 32:
        raise ValueError('Нужно 32 байта ключа')
    a, b = key[:16], key[16:]
    keys = [a, b]
    for i, c in enumerate(C, 1):
        a, b = xor(L(xor(a, c).translate(PI)), b), a
        if i % 8 == 0:
            keys.extend([a, b])
    return keys


def encrypt(block, keys):
    for k in keys[:9]:
        block = L(xor(block, k).translate(PI))
    return xor(block, keys[9])


def decrypt(block, keys):
    block = xor(block, keys[9])
    for k in reversed(keys[:9]):
        block = xor(L(block, ILT).translate(INV), k)
    return block


def digest(data):
    n = len(data)
    data += b'\x80' + bytes((23-n) % 32) + (8*n).to_bytes(8, 'big')
    h = bytes(16)
    for i in range(0, len(data), 32):
        h = xor(encrypt(h, schedule(data[i:i+32])), h)
    return h


def tag(key, data):
    inner = digest(xor(key, b'\x36'*32) + data)
    return digest(xor(key, b'\x5c'*32) + inner)


def seal(data, secret):
    keys = schedule(secret[:32])
    prev = secrets.token_bytes(16)
    out = bytearray(b'KZ01' + prev)
    p = 16 - len(data) % 16
    data += bytes([p])*p
    for i in range(0, len(data), 16):
        prev = encrypt(xor(data[i:i+16], prev), keys)
        out.extend(prev)
    return bytes(out) + tag(secret[32:], bytes(out))


def unseal(data, secret):
    if len(data) < 52 or len(data) % 16 != 4 or data[:4] != b'KZ01':
        raise ValueError('Неверный формат контейнера')
    if not secrets.compare_digest(tag(secret[32:], data[:-16]), data[-16:]):
        raise ValueError('Ошибка целостности: неверный ключ или файл изменён')
    keys = schedule(secret[:32])
    out = bytearray()
    for i in range(20, len(data)-16, 16):
        out.extend(xor(decrypt(data[i:i+16], keys), data[i-16:i]))
    p = out[-1]
    if not 1 <= p <= 16 or out[-p:] != bytes([p])*p:
        raise ValueError('Ошибка дополнения')
    return bytes(out[:-p])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['keygen', 'enc', 'dec', 'hash'])
    parser.add_argument('paths', nargs='+', type=Path)
    args = parser.parse_args()
    paths = args.paths
    try:
        if args.action in ('hash', 'keygen'):
            if len(paths) != 1:
                parser.error('Укажите один файл')
            if args.action == 'hash':
                print(digest(paths[0].read_bytes()).hex())
                return
            result = secrets.token_bytes(64)
        else:
            if len(paths) != 3:
                parser.error('Укажите ключ, входной и выходной файлы')
            key = paths[0].read_bytes()
            if len(key) != 64:
                raise ValueError('Файл ключей должен содержать 64 байта')
            fn = seal if args.action == 'enc' else unseal
            result = fn(paths[1].read_bytes(), key)
        with paths[-1].open('xb') as f:
            f.write(result)
        print('Создан файл', paths[-1])
    except (OSError, ValueError) as e:
        parser.exit(1, str(e)+'\n')


if __name__ == '__main__':
    main()

