# SLH-DSA-SHA2-128s (FIPS 205), pure Python: key generation, signing and verification.
#
# The pq_v2 outputs of Ravencoin and Evrmore (feat/pq-outputs, docs/proposals/pq-outputs.md) commit to
# two leaves: ML-DSA-44 (the spending key) and SLH-DSA-SHA2-128s (the backup). The wallet needs the
# SLH-DSA public key to compute every output's root, and signs with it only when the backup leaf is
# chosen. The Python `cryptography` package has ML-DSA but no SLH-DSA, so this module implements the one
# parameter set the chains use, checked against NIST's ACVP vectors and the node's pq_vectors.json
# (electrum/tests/test_pq.py).
#
# Not constant time: Python cannot promise that. A signature takes a few seconds; key generation
# about one second.

import hashlib
import hmac
from typing import Optional, Sequence

# Parameters of SLH-DSA-SHA2-128s
N = 16
H_TOTAL = 63
D = 7
HP = 9            # h' = h / d
A = 12
K = 14
LG_W = 4
W = 16
M = 30
LEN1 = 32         # 8n / lg_w
LEN2 = 3
LEN = LEN1 + LEN2

PK_BYTES = 2 * N
SK_BYTES = 4 * N
SIG_BYTES = N + K * (1 + A) * N + (H_TOTAL + D * LEN) * N   # 7,856

# ADRS types
WOTS_HASH = 0
WOTS_PK = 1
TREE = 2
FORS_TREE = 3
FORS_ROOTS = 4
WOTS_PRF = 5
FORS_PRF = 6


class SLHDSAError(Exception):
    pass


class _Adrs:
    __slots__ = ('b',)

    def __init__(self, b: Optional[bytes] = None):
        self.b = bytearray(b if b is not None else 32)

    def copy(self) -> '_Adrs':
        return _Adrs(self.b)

    def set_layer(self, x: int):
        self.b[0:4] = x.to_bytes(4, 'big')

    def set_tree(self, x: int):
        self.b[4:16] = x.to_bytes(12, 'big')

    def set_type_and_clear(self, t: int):
        self.b[16:20] = t.to_bytes(4, 'big')
        self.b[20:32] = bytes(12)

    def set_keypair(self, x: int):
        self.b[20:24] = x.to_bytes(4, 'big')

    def get_keypair(self) -> int:
        return int.from_bytes(self.b[20:24], 'big')

    def set_chain(self, x: int):          # also the tree height
        self.b[24:28] = x.to_bytes(4, 'big')

    set_tree_height = set_chain

    def set_hash(self, x: int):           # also the tree index
        self.b[28:32] = x.to_bytes(4, 'big')

    set_tree_index = set_hash

    def get_tree_index(self) -> int:
        return int.from_bytes(self.b[28:32], 'big')

    def compressed(self) -> bytes:
        b = self.b
        return bytes(b[3:4]) + bytes(b[8:16]) + bytes(b[19:20]) + bytes(b[20:32])


class _Ctx:
    '''The hash functions of the SHA2 instantiation for n = 16, bound to PK.seed.'''

    def __init__(self, pk_seed: bytes):
        self.pk_seed = pk_seed
        self._mid = hashlib.sha256(pk_seed + bytes(64 - N))

    def _h(self, adrs: _Adrs, data: bytes) -> bytes:
        h = self._mid.copy()
        h.update(adrs.compressed())
        h.update(data)
        return h.digest()[:N]

    F = _h
    H = _h
    T = _h

    def prf(self, sk_seed: bytes, adrs: _Adrs) -> bytes:
        return self._h(adrs, sk_seed)


def _mgf1_sha256(seed: bytes, length: int) -> bytes:
    out = b''
    c = 0
    while len(out) < length:
        out += hashlib.sha256(seed + c.to_bytes(4, 'big')).digest()
        c += 1
    return out[:length]


def _h_msg(r: bytes, pk_seed: bytes, pk_root: bytes, msg: bytes) -> bytes:
    return _mgf1_sha256(r + pk_seed + hashlib.sha256(r + pk_seed + pk_root + msg).digest(), M)


def _prf_msg(sk_prf: bytes, opt_rand: bytes, msg: bytes) -> bytes:
    return hmac.new(sk_prf, opt_rand + msg, hashlib.sha256).digest()[:N]


def _base_2b(x: bytes, b: int, out_len: int) -> list:
    out = []
    bits = 0
    total = 0
    i = 0
    for _ in range(out_len):
        while bits < b:
            total = (total << 8) | x[i]
            i += 1
            bits += 8
        bits -= b
        out.append((total >> bits) & ((1 << b) - 1))
    return out


# ------------------------------------------------------------------ WOTS+

def _chain(ctx: _Ctx, x: bytes, i: int, s: int, adrs: _Adrs) -> bytes:
    if s <= 0:
        return x
    # hot loop: only the hash address (the last 4 bytes of ADRSc) changes
    prefix = adrs.compressed()[:-4]
    mid = ctx._mid
    for j in range(i, i + s):
        h = mid.copy()
        h.update(prefix + j.to_bytes(4, 'big') + x)
        x = h.digest()[:N]
    adrs.set_hash(i + s - 1)
    return x


def _wots_msg(m: bytes) -> list:
    msg = _base_2b(m, LG_W, LEN1)
    csum = sum(W - 1 - v for v in msg)
    csum <<= (8 - ((LEN2 * LG_W) % 8)) % 8
    return msg + _base_2b(csum.to_bytes((LEN2 * LG_W + 7) // 8, 'big'), LG_W, LEN2)


def _wots_pkgen(ctx: _Ctx, sk_seed: bytes, adrs: _Adrs) -> bytes:
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(WOTS_PRF)
    sk_adrs.set_keypair(adrs.get_keypair())
    tmp = []
    for i in range(LEN):
        sk_adrs.set_chain(i)
        sk = ctx.prf(sk_seed, sk_adrs)
        adrs.set_chain(i)
        tmp.append(_chain(ctx, sk, 0, W - 1, adrs))
    pk_adrs = adrs.copy()
    pk_adrs.set_type_and_clear(WOTS_PK)
    pk_adrs.set_keypair(adrs.get_keypair())
    return ctx.T(pk_adrs, b''.join(tmp))


def _wots_sign(ctx: _Ctx, m: bytes, sk_seed: bytes, adrs: _Adrs) -> bytes:
    msg = _wots_msg(m)
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(WOTS_PRF)
    sk_adrs.set_keypair(adrs.get_keypair())
    sig = []
    for i in range(LEN):
        sk_adrs.set_chain(i)
        sk = ctx.prf(sk_seed, sk_adrs)
        adrs.set_chain(i)
        sig.append(_chain(ctx, sk, 0, msg[i], adrs))
    return b''.join(sig)


def _wots_pk_from_sig(ctx: _Ctx, sig: bytes, m: bytes, adrs: _Adrs) -> bytes:
    msg = _wots_msg(m)
    tmp = []
    for i in range(LEN):
        adrs.set_chain(i)
        tmp.append(_chain(ctx, sig[i * N:(i + 1) * N], msg[i], W - 1 - msg[i], adrs))
    pk_adrs = adrs.copy()
    pk_adrs.set_type_and_clear(WOTS_PK)
    pk_adrs.set_keypair(adrs.get_keypair())
    return ctx.T(pk_adrs, b''.join(tmp))


# ------------------------------------------------------------------ XMSS

def _xmss_tree(ctx: _Ctx, sk_seed: bytes, adrs: _Adrs) -> list:
    '''All levels of one XMSS tree: levels[z][i] is xmss_node(i, z).'''
    leaves = []
    for i in range(1 << HP):
        a = adrs.copy()
        a.set_type_and_clear(WOTS_HASH)
        a.set_keypair(i)
        leaves.append(_wots_pkgen(ctx, sk_seed, a))
    levels = [leaves]
    for z in range(1, HP + 1):
        prev = levels[-1]
        cur = []
        for i in range(len(prev) // 2):
            a = adrs.copy()
            a.set_type_and_clear(TREE)
            a.set_tree_height(z)
            a.set_tree_index(i)
            cur.append(ctx.H(a, prev[2 * i] + prev[2 * i + 1]))
        levels.append(cur)
    return levels


def _xmss_sign(ctx: _Ctx, m: bytes, sk_seed: bytes, idx: int, adrs: _Adrs) -> bytes:
    levels = _xmss_tree(ctx, sk_seed, adrs)
    auth = b''.join(levels[j][(idx >> j) ^ 1] for j in range(HP))
    a = adrs.copy()
    a.set_type_and_clear(WOTS_HASH)
    a.set_keypair(idx)
    return _wots_sign(ctx, m, sk_seed, a) + auth


def _xmss_pk_from_sig(ctx: _Ctx, idx: int, sig: bytes, m: bytes, adrs: _Adrs) -> bytes:
    a = adrs.copy()
    a.set_type_and_clear(WOTS_HASH)
    a.set_keypair(idx)
    node = _wots_pk_from_sig(ctx, sig[:LEN * N], m, a)
    auth = sig[LEN * N:]
    a.set_type_and_clear(TREE)
    a.set_tree_index(idx)
    for k in range(HP):
        a.set_tree_height(k + 1)
        ak = auth[k * N:(k + 1) * N]
        if (idx >> k) & 1 == 0:
            a.set_tree_index(a.get_tree_index() // 2)
            node = ctx.H(a, node + ak)
        else:
            a.set_tree_index((a.get_tree_index() - 1) // 2)
            node = ctx.H(a, ak + node)
    return node


def _ht_sign(ctx: _Ctx, m: bytes, sk_seed: bytes, idx_tree: int, idx_leaf: int) -> bytes:
    adrs = _Adrs()
    adrs.set_tree(idx_tree)
    sig_tmp = _xmss_sign(ctx, m, sk_seed, idx_leaf, adrs)
    out = [sig_tmp]
    root = _xmss_pk_from_sig(ctx, idx_leaf, sig_tmp, m, adrs)
    for j in range(1, D):
        idx_leaf = idx_tree % (1 << HP)
        idx_tree >>= HP
        adrs.set_layer(j)
        adrs.set_tree(idx_tree)
        sig_tmp = _xmss_sign(ctx, root, sk_seed, idx_leaf, adrs)
        out.append(sig_tmp)
        if j < D - 1:
            root = _xmss_pk_from_sig(ctx, idx_leaf, sig_tmp, root, adrs)
    return b''.join(out)


def _ht_verify(ctx: _Ctx, m: bytes, sig: bytes, idx_tree: int, idx_leaf: int, pk_root: bytes) -> bool:
    step = (HP + LEN) * N
    adrs = _Adrs()
    adrs.set_tree(idx_tree)
    node = _xmss_pk_from_sig(ctx, idx_leaf, sig[:step], m, adrs)
    for j in range(1, D):
        idx_leaf = idx_tree % (1 << HP)
        idx_tree >>= HP
        adrs.set_layer(j)
        adrs.set_tree(idx_tree)
        node = _xmss_pk_from_sig(ctx, idx_leaf, sig[j * step:(j + 1) * step], node, adrs)
    return node == pk_root


# ------------------------------------------------------------------ FORS

def _fors_sk(ctx: _Ctx, sk_seed: bytes, adrs: _Adrs, idx: int) -> bytes:
    a = adrs.copy()
    a.set_type_and_clear(FORS_PRF)
    a.set_keypair(adrs.get_keypair())
    a.set_tree_index(idx)
    return ctx.prf(sk_seed, a)


def _fors_tree(ctx: _Ctx, sk_seed: bytes, adrs: _Adrs, t: int) -> list:
    '''Levels of FORS tree t: levels[z][i] is fors_node(t * 2^(a-z) + i, z).'''
    base = t << A
    leaves = []
    a = adrs.copy()
    for i in range(1 << A):
        sk = _fors_sk(ctx, sk_seed, adrs, base + i)
        a.set_tree_height(0)
        a.set_tree_index(base + i)
        leaves.append(ctx.F(a, sk))
    levels = [leaves]
    for z in range(1, A + 1):
        prev = levels[-1]
        cur = []
        off = t << (A - z)
        for i in range(len(prev) // 2):
            a.set_tree_height(z)
            a.set_tree_index(off + i)
            cur.append(ctx.H(a, prev[2 * i] + prev[2 * i + 1]))
        levels.append(cur)
    return levels


def _fors_sign(ctx: _Ctx, md: bytes, sk_seed: bytes, adrs: _Adrs) -> bytes:
    indices = _base_2b(md, A, K)
    out = []
    for t in range(K):
        idx = indices[t]
        out.append(_fors_sk(ctx, sk_seed, adrs, (t << A) + idx))
        levels = _fors_tree(ctx, sk_seed, adrs, t)
        for j in range(A):
            out.append(levels[j][(idx >> j) ^ 1])
    return b''.join(out)


def _fors_pk_from_sig(ctx: _Ctx, sig: bytes, md: bytes, adrs: _Adrs) -> bytes:
    indices = _base_2b(md, A, K)
    roots = []
    a = adrs.copy()
    step = (A + 1) * N
    for t in range(K):
        part = sig[t * step:(t + 1) * step]
        idx = indices[t]
        a.set_tree_height(0)
        a.set_tree_index((t << A) + idx)
        node = ctx.F(a, part[:N])
        for j in range(A):
            aj = part[(j + 1) * N:(j + 2) * N]
            a.set_tree_height(j + 1)
            if (idx >> j) & 1 == 0:
                a.set_tree_index(a.get_tree_index() // 2)
                node = ctx.H(a, node + aj)
            else:
                a.set_tree_index((a.get_tree_index() - 1) // 2)
                node = ctx.H(a, aj + node)
        roots.append(node)
    pk_adrs = adrs.copy()
    pk_adrs.set_type_and_clear(FORS_ROOTS)
    pk_adrs.set_keypair(adrs.get_keypair())
    return ctx.T(pk_adrs, b''.join(roots))


# ------------------------------------------------------------------ SLH-DSA

def keygen_from_seed(seed: bytes) -> tuple:
    '''seed = SK.seed || SK.prf || PK.seed (48 bytes). Returns (sk 64 bytes, pk 32 bytes).'''
    if len(seed) != 3 * N:
        raise SLHDSAError('seed must be 48 bytes')
    sk_seed, sk_prf, pk_seed = seed[:N], seed[N:2 * N], seed[2 * N:]
    ctx = _Ctx(pk_seed)
    adrs = _Adrs()
    adrs.set_layer(D - 1)
    pk_root = _xmss_tree(ctx, sk_seed, adrs)[HP][0]
    return sk_seed + sk_prf + pk_seed + pk_root, pk_seed + pk_root


def _split_digest(digest: bytes):
    md = digest[:(K * A + 7) // 8]
    o = (K * A + 7) // 8
    tb = (H_TOTAL - H_TOTAL // D + 7) // 8
    lb = (H_TOTAL // D + 7) // 8
    idx_tree = int.from_bytes(digest[o:o + tb], 'big') % (1 << (H_TOTAL - H_TOTAL // D))
    idx_leaf = int.from_bytes(digest[o + tb:o + tb + lb], 'big') % (1 << (H_TOTAL // D))
    return md, idx_tree, idx_leaf


def sign_internal(msg: bytes, sk: bytes, addrnd: Optional[bytes] = None) -> bytes:
    '''FIPS 205 slh_sign_internal; addrnd None means the deterministic variant (opt_rand = PK.seed).'''
    if len(sk) != SK_BYTES:
        raise SLHDSAError('bad secret key')
    sk_seed, sk_prf, pk_seed, pk_root = sk[:N], sk[N:2 * N], sk[2 * N:3 * N], sk[3 * N:]
    ctx = _Ctx(pk_seed)
    opt_rand = pk_seed if addrnd is None else addrnd
    r = _prf_msg(sk_prf, opt_rand, msg)
    md, idx_tree, idx_leaf = _split_digest(_h_msg(r, pk_seed, pk_root, msg))
    adrs = _Adrs()
    adrs.set_tree(idx_tree)
    adrs.set_type_and_clear(FORS_TREE)
    adrs.set_keypair(idx_leaf)
    sig_fors = _fors_sign(ctx, md, sk_seed, adrs)
    pk_fors = _fors_pk_from_sig(ctx, sig_fors, md, adrs)
    return r + sig_fors + _ht_sign(ctx, pk_fors, sk_seed, idx_tree, idx_leaf)


def verify_internal(msg: bytes, sig: bytes, pk: bytes) -> bool:
    if len(sig) != SIG_BYTES or len(pk) != PK_BYTES:
        return False
    pk_seed, pk_root = pk[:N], pk[N:]
    ctx = _Ctx(pk_seed)
    r = sig[:N]
    fors_len = K * (A + 1) * N
    sig_fors = sig[N:N + fors_len]
    sig_ht = sig[N + fors_len:]
    md, idx_tree, idx_leaf = _split_digest(_h_msg(r, pk_seed, pk_root, msg))
    adrs = _Adrs()
    adrs.set_tree(idx_tree)
    adrs.set_type_and_clear(FORS_TREE)
    adrs.set_keypair(idx_leaf)
    pk_fors = _fors_pk_from_sig(ctx, sig_fors, md, adrs)
    return _ht_verify(ctx, pk_fors, sig_ht, idx_tree, idx_leaf, pk_root)


def _pure_message(msg: bytes, context: bytes) -> bytes:
    if len(context) > 255:
        raise SLHDSAError('context longer than 255 bytes')
    return bytes([0, len(context)]) + context + msg


def sign(msg: bytes, sk: bytes, context: bytes = b'', *, addrnd: Optional[bytes] = None,
         deterministic: bool = False) -> bytes:
    '''Pure SLH-DSA signature with a context string (FIPS 205 algorithm 22). Hedged by default
    (fresh randomness), deterministic on request.'''
    if not deterministic and addrnd is None:
        import os
        addrnd = os.urandom(N)
    return sign_internal(_pure_message(msg, context), sk, None if deterministic else addrnd)


def verify(msg: bytes, sig: bytes, pk: bytes, context: bytes = b'') -> bool:
    try:
        return verify_internal(_pure_message(msg, context), sig, pk)
    except SLHDSAError:
        return False
