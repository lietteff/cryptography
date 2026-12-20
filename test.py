import contextlib, io
import sys
import uuid
import time
import zipfile
from pathlib import Path
import kuznechik as k

def check(ok):
    if not ok:
        raise AssertionError('Тест не пройден')

def run():
    key = bytes.fromhex('8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef')
    a = bytes.fromhex('1122334455667700ffeeddccbbaa9988')
    keys = k.schedule(key)
    expected = '7f679d90bebc24305a468d42b9d4edcd'
    c = k.encrypt(a, keys)
    check(c.hex() == expected and k.decrypt(c, keys) == a)
    check([x.hex() for x in keys[2:]] == """
db31485315694343228d6aef8cc78c44
3d4553d8e9cfec6815ebadc40a9ffd04
57646468c44a5e28d3e59246f429f1ac
bd079435165c6432b532e82834da581b
51e640757e8745de705727265a0098b1
5a7925017b9fdd3ed72a91a22286f984
bb44e25378c73123a5f32f73cdb6e517
72e9dd7416bcf45b755dbaa88e4a4043""".split())
    print('RFC 7801 | OK | 10/10 |', c.hex())
    for name, result in [('text', k.encrypt(k.xor(a, bytes(15)+b'\x01'), keys)),
                         ('key', k.encrypt(a, k.schedule(k.xor(key, bytes(31)+b'\x01'))))]:
        n = sum(b.bit_count() for b in k.xor(c, result))
        print(name, result.hex(), n, f'{100*n/128:.2f}%')
    d = Path.cwd() / ('test-' + uuid.uuid4().hex[:8])
    d.mkdir()
    with contextlib.chdir(d):
        folder = d
        def cli(*args):
            saved = sys.argv
            sys.argv = ['kuznechik.py', *args]
            try:
                k.main()
                return 0
            except SystemExit as e:
                return e.code
            finally:
                sys.argv = saved
        check(cli('keygen','key') == 0)
        secret = (folder/'key').read_bytes()
        for size in (0,1,15,16,17,23,24,31,32,33):
            sample = bytes(size)
            check(k.unseal(k.seal(sample, secret), secret) == sample)
        (folder/'demo.txt').write_bytes('Проверка шифрования.'.encode())
        (folder/'demo.ppm').write_bytes(b'P6\n16 16\n255\n'+bytes(range(256))*3)
        with zipfile.ZipFile(folder/'demo.zip','w') as archive:
            for ext in ['txt','ppm']:
                name = 'demo.'+ext
                archive.writestr(zipfile.ZipInfo(name), (folder/name).read_bytes())
        for ext in ['txt','ppm','zip']:
            name = 'demo.'+ext
            check(cli('enc','key',name,name+'.kz') == 0)
            check(cli('dec','key',name+'.kz',name+'.out') == 0)
            src, dst = [(folder/x).read_bytes() for x in (name,name+'.out')]
            check(src == dst and k.digest(src) == k.digest(dst))
            print(name, len(src), k.digest(src).hex(), 'OK')
        data = bytearray((folder/'demo.zip.kz').read_bytes())
        data[20] ^= 1
        (folder/'bad.kz').write_bytes(data)
        print('demo.zip.kz | byte[20] XOR 01 -> bad.kz')
        print('> python kuznechik.py dec key bad.kz out.zip')
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            p = cli('dec','key','bad.kz','out.zip')
        print(err.getvalue().strip())
        check(p == 1 and 'целостности' in err.getvalue() and not (folder/'out.zip').exists())
        print('exit = 1 | out.zip отсутствует')
        t = time.perf_counter()
        encrypted = k.seal(bytes(16384), secret)
        mid = time.perf_counter()
        check(k.unseal(encrypted, secret) == bytes(16384))
        print('16 KiB | enc %.3f s | dec %.3f s' % (mid-t,time.perf_counter()-mid))

if __name__ == '__main__':
    run()


