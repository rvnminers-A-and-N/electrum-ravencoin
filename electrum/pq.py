# Post-quantum outputs (pq_v2) of Ravencoin and Evrmore: addresses, keys and signatures.
#
# The rules are the node's (branch feat/pq-outputs, docs/proposals/pq-outputs.md, vectors
# src/test/data/pq_vectors.json, the same file on both chains):
#   scriptPubKey  OP_2 <32-byte root>
#   leaf          TaggedHash("PQLeaf/v1",   scheme || pubkey)        scheme 1 ML-DSA-44, 2 SLH-DSA-SHA2-128s
#   root          TaggedHash("PQBranch/v1", min(a,b) || max(a,b))    or the leaf itself (one leaf)
#   witness       [signature (|| 0x83 for SINGLE|ANYONECANPAY), pubkey, control]
#   control       scheme || sibling leaf hash (0 or 32 bytes)
#   message       the BIP143 digest with the full spent scriptPubKey as script code, signed with the
#                 FIPS 204/205 context "PQSig/v1/" + genesis hash (hex, display order)
#   keys          ML-DSA: m/25'/coin'/0'/0'/i', seed SHA256("RVN/ML-DSA-44/keygen/v1" || leaf privkey)
#                 SLH-DSA: m/25'/coin'/1'/0'/i', seed SHA512("PQ/SLH-DSA-SHA2-128s/keygen/v1" || privkey)[:48]
# Addresses are Bech32m with witness version 2 ("z"): rvn1z.../evr1z..., and every program is also
# usable as a P2SH-wrapped address (redeem script = the program), which is how assets go to PQ holders.

import hashlib
from typing import Optional, Tuple, NamedTuple

from . import constants, segwit_addr
from .bitcoin import hash_160, hash160_to_p2sh, construct_script, opcodes
from .util import UserFacingException

SCHEME_MLDSA = 0x01
SCHEME_SLHDSA = 0x02

MLDSA_PK_BYTES = 1312
MLDSA_SIG_BYTES = 2420
SLHDSA_PK_BYTES = 32
SLHDSA_SIG_BYTES = 7856

WITNESS_VERSION = 2
PROGRAM_SIZE = 32
HASHTYPE_SINGLE_ANYONECANPAY = 0x83

TAG_LEAF = 'PQLeaf/v1'
TAG_BRANCH = 'PQBranch/v1'
CONTEXT_PREFIX = 'PQSig/v1/'

PURPOSE = 25
ML_ACCOUNT = 0
SLH_ACCOUNT = 1
KEYGEN_DOMAIN = b'RVN/ML-DSA-44/keygen/v1'
SLH_KEYGEN_DOMAIN = b'PQ/SLH-DSA-SHA2-128s/keygen/v1'

# Serialized witness of an ML-DSA spend of a two-leaf output: count, sig, pubkey, control.
WITNESS_SIZE_MLDSA = 1 + (3 + MLDSA_SIG_BYTES) + (3 + MLDSA_PK_BYTES) + (1 + 33)       # 3,773
WITNESS_SIZE_SLHDSA = 1 + (3 + SLHDSA_SIG_BYTES) + (1 + SLHDSA_PK_BYTES) + (1 + 33)    # 7,927

HARDENED = 0x80000000


class PQError(UserFacingException):
    pass


def tagged_hash(tag: str, data: bytes) -> bytes:
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + data).digest()


def leaf_hash(scheme: int, pubkey: bytes) -> bytes:
    return tagged_hash(TAG_LEAF, bytes([scheme]) + pubkey)


def branch_hash(a: bytes, b: bytes) -> bytes:
    lo, hi = (a, b) if a <= b else (b, a)
    return tagged_hash(TAG_BRANCH, lo + hi)


def program_script(root: bytes) -> bytes:
    '''OP_2 <32-byte root>'''
    assert len(root) == PROGRAM_SIZE
    return bytes([opcodes.OP_2, PROGRAM_SIZE]) + root


def p2sh_wrapped_script(root: bytes) -> bytes:
    return bytes.fromhex(construct_script([opcodes.OP_HASH160, hash_160(program_script(root)), opcodes.OP_EQUAL]))


def program_to_address(root: bytes, *, net=None) -> str:
    if net is None: net = constants.net
    addr = segwit_addr.encode_segwit_address(net.SEGWIT_HRP, WITNESS_VERSION, root)
    assert addr is not None
    return addr


def program_to_p2sh_address(root: bytes, *, net=None) -> str:
    return hash160_to_p2sh(hash_160(program_script(root)), net=net)


def decode_address(addr: str, *, net=None) -> Optional[bytes]:
    '''The 32-byte program of a native PQ address of this chain, or None.'''
    if net is None: net = constants.net
    try:
        witver, witprog = segwit_addr.decode_segwit_address(net.SEGWIT_HRP, addr)
    except Exception:
        return None
    if witprog is None or witver != WITNESS_VERSION or len(witprog) != PROGRAM_SIZE:
        return None
    return bytes(witprog)


def is_pq_address(addr: str, *, net=None) -> bool:
    return decode_address(addr, net=net) is not None


def program_of_script(script: bytes) -> Optional[bytes]:
    '''The root of an OP_2 <32> script (also with asset data after it), or None.'''
    if script and len(script) >= 34 and script[0] == opcodes.OP_2 and script[1] == PROGRAM_SIZE:
        return bytes(script[2:34])
    return None


def chain_context(*, net=None) -> bytes:
    if net is None: net = constants.net
    return (CONTEXT_PREFIX + net.GENESIS).encode()


def activation_height(*, net=None) -> Optional[int]:
    '''First height whose blocks are under pq_v2, or None where it is not scheduled.'''
    if net is None: net = constants.net
    return getattr(net, 'PQ_V2_ACTIVATION_HEIGHT', None)


def is_active_for_next_block(local_height: int, *, net=None) -> bool:
    h = activation_height(net=net)
    return h is not None and local_height is not None and local_height + 1 >= h


# ------------------------------------------------------------------ keys

def _bip32_hardened_priv(root_seed: bytes, path) -> bytes:
    from .bip32 import BIP32Node
    node = BIP32Node.from_rootseed(root_seed, xtype='standard')
    node = node.subkey_at_private_derivation([p | HARDENED for p in path])
    return node.eckey.get_secret_bytes()


def mldsa_seed(root_seed: bytes, coin_type: int, index: int) -> bytes:
    k = _bip32_hardened_priv(root_seed, [PURPOSE, coin_type, ML_ACCOUNT, 0, index])
    return hashlib.sha256(KEYGEN_DOMAIN + k).digest()


def slhdsa_seed(root_seed: bytes, coin_type: int, index: int) -> bytes:
    k = _bip32_hardened_priv(root_seed, [PURPOSE, coin_type, SLH_ACCOUNT, 0, index])
    return hashlib.sha512(SLH_KEYGEN_DOMAIN + k).digest()[:48]


def mldsa_key(seed: bytes):
    from cryptography.hazmat.primitives.asymmetric import mldsa
    return mldsa.MLDSA44PrivateKey.from_seed_bytes(seed)


def mldsa_pubkey(seed: bytes) -> bytes:
    return mldsa_key(seed).public_key().public_bytes_raw()


def slhdsa_keypair(seed: bytes) -> Tuple[bytes, bytes]:
    from . import slhdsa
    return slhdsa.keygen_from_seed(seed)


class PQKeyInfo(NamedTuple):
    index: int
    leaf_ml: bytes
    leaf_sl: bytes
    root: bytes

    def to_json(self) -> dict:
        return {'leaf_ml': self.leaf_ml.hex(), 'leaf_sl': self.leaf_sl.hex(), 'root': self.root.hex()}

    @classmethod
    def from_json(cls, index: int, d: dict) -> 'PQKeyInfo':
        return cls(index, bytes.fromhex(d['leaf_ml']), bytes.fromhex(d['leaf_sl']), bytes.fromhex(d['root']))


def derive_key_info(root_seed: bytes, coin_type: int, index: int) -> PQKeyInfo:
    '''The two leaves and the root of output index i (about a second: SLH-DSA key generation).'''
    ml_pub = mldsa_pubkey(mldsa_seed(root_seed, coin_type, index))
    _sk, sl_pub = slhdsa_keypair(slhdsa_seed(root_seed, coin_type, index))
    leaf_ml = leaf_hash(SCHEME_MLDSA, ml_pub)
    leaf_sl = leaf_hash(SCHEME_SLHDSA, sl_pub)
    return PQKeyInfo(index, leaf_ml, leaf_sl, branch_hash(leaf_ml, leaf_sl))


# ------------------------------------------------------------------ signing

def make_witness(scheme: int, sig: bytes, pubkey: bytes, sibling: Optional[bytes]) -> bytes:
    from .bitcoin import construct_witness
    control = bytes([scheme]) + (sibling or b'')
    return bytes.fromhex(construct_witness([sig, pubkey, control]))


def sign_digest(root_seed: bytes, coin_type: int, info: PQKeyInfo, digest: bytes, *,
                scheme: int = SCHEME_MLDSA, net=None) -> bytes:
    '''Witness for a spend of output `info` signing the 32-byte BIP143 digest (SIGHASH_ALL).'''
    ctx = chain_context(net=net)
    if scheme == SCHEME_MLDSA:
        key = mldsa_key(mldsa_seed(root_seed, coin_type, info.index))
        pub = key.public_key().public_bytes_raw()
        if leaf_hash(SCHEME_MLDSA, pub) != info.leaf_ml:
            raise PQError('PQ key does not match the stored leaf (wrong seed?)')
        sig = key.sign(digest, ctx)
        return make_witness(SCHEME_MLDSA, sig, pub, info.leaf_sl)
    elif scheme == SCHEME_SLHDSA:
        from . import slhdsa
        sk, pub = slhdsa_keypair(slhdsa_seed(root_seed, coin_type, info.index))
        if leaf_hash(SCHEME_SLHDSA, pub) != info.leaf_sl:
            raise PQError('PQ backup key does not match the stored leaf (wrong seed?)')
        sig = slhdsa.sign(digest, sk, ctx)
        return make_witness(SCHEME_SLHDSA, sig, pub, info.leaf_ml)
    raise PQError(f'unknown PQ scheme {scheme}')


def verify_witness(witness_items, program: bytes, digest: bytes, *, net=None) -> bool:
    '''The node's VerifyPQWitness rules, for checks before broadcasting and in tests.'''
    if len(witness_items) != 3:
        return False
    sig, pubkey, control = witness_items
    if len(control) not in (1, 33):
        return False
    scheme = control[0]
    sizes = {SCHEME_MLDSA: (MLDSA_PK_BYTES, MLDSA_SIG_BYTES), SCHEME_SLHDSA: (SLHDSA_PK_BYTES, SLHDSA_SIG_BYTES)}
    if scheme not in sizes or len(pubkey) != sizes[scheme][0]:
        return False
    if len(sig) == sizes[scheme][1] + 1:
        if sig[-1] != HASHTYPE_SINGLE_ANYONECANPAY:
            return False
        sig = sig[:-1]
    elif len(sig) != sizes[scheme][1]:
        return False
    root = leaf_hash(scheme, pubkey)
    if len(control) == 33:
        root = branch_hash(root, control[1:])
    if root != program:
        return False
    ctx = chain_context(net=net)
    if scheme == SCHEME_MLDSA:
        from cryptography.hazmat.primitives.asymmetric import mldsa
        try:
            mldsa.MLDSA44PublicKey.from_public_bytes(pubkey).verify(sig, digest, ctx)
            return True
        except Exception:
            return False
    from . import slhdsa
    return slhdsa.verify(digest, sig, pubkey, ctx)


def root_seed_from_keystore(keystore, password) -> bytes:
    '''The BIP32 root seed of a software keystore with seed words (BIP39 or Electrum seeds).'''
    from .keystore import bip39_to_seed
    from .mnemonic import Mnemonic
    if not getattr(keystore, 'has_seed', lambda: False)():
        raise PQError('Post-quantum addresses need a wallet with seed words.')
    seed = keystore.get_seed(password)
    passphrase = keystore.get_passphrase(password) or ''
    st = keystore.get_seed_type() if hasattr(keystore, 'get_seed_type') else None
    if st == 'bip39':
        return bip39_to_seed(seed, passphrase)
    if st in ('standard', 'segwit'):
        return Mnemonic.mnemonic_to_seed(seed, passphrase)
    raise PQError(f'Post-quantum addresses are not available for seeds of type {st!r}.')
