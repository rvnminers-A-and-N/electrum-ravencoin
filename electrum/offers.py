# Asset trade offers (envelope v1, offers-spec.md) and HTLC swap templates (evrlight, sisyphus),
# with the same bytes, checks and words as the node's feat/asset-offers (src/offers.cpp).
#
# An offer is a BIP174 PSBT of one input and one output: the maker signs its input with
# SIGHASH_SINGLE|ANYONECANPAY (0x83); the taker adds its own inputs and outputs, signs them ALL
# and broadcasts. The global map carries the chain field (fc 06 'ASSETS' 00, the genesis hash)
# and the envelope (fc 06 'ASSETS' 01: version, flags, expiry, created height, rung, and a
# recoverable signature by the maker's key over the prevout and the chain).
#
# Light-wallet differences from the node: the previous output comes from the server (the
# transaction and listunspent of its address); asset rules that need the node's restriction
# index (verifier strings, frozen addresses) are reported as warnings, not checked.

import hashlib
import io
import os
import struct
import time
from dataclasses import dataclass, field
from decimal import Decimal
from typing import TYPE_CHECKING, Dict, List, Optional, Sequence, Tuple

from . import bitcoin, constants, ecc
from .bitcoin import opcodes, push_script, add_number_to_script, var_int, address_to_script, hash_160
from .crypto import sha256, sha256d
from .transaction import (Transaction, PartialTransaction, PartialTxInput, PartialTxOutput, TxOutpoint, get_address_from_output_script,
                          TxOutput)
from .util import UserFacingException, NotEnoughFunds, bfh

if TYPE_CHECKING:
    from .wallet import Abstract_Wallet
    from .network import Network


COIN = 100_000_000
OFFER_SIGHASH = 0x83          # SIGHASH_SINGLE | SIGHASH_ANYONECANPAY
SIGHASH_ALL = 0x01
PSBT_MAGIC = b'psbt\xff'
PSBT_CHAIN_KEY = bytes.fromhex('fc0641535345545300')    # fc 06 'ASSETS' 00: genesis hash
PSBT_OFFER_KEY = bytes.fromhex('fc0641535345545301')    # fc 06 'ASSETS' 01: the envelope
ENVELOPE_VERSION = 1
ENVELOPE_BODY_SIZE = 12
ENVELOPE_SIZE = ENVELOPE_BODY_SIZE + 65
FLAG_EXPIRY, FLAG_LADDER, FLAGS_KNOWN = 1, 2, 3
MAX_RUNGS = 100
DEFAULT_EXPIRY_BLOCKS = 1440
ENVELOPE_MAGIC = b'Asset offer envelope:\n'
DUST = 546

HTLC_SECRET_SIZE = 32
HTLC_DEFAULT_BLOCKS = 2880
HTLC_TEMPLATES = ('evrlight', 'sisyphus')
LOCKTIME_THRESHOLD = 500_000_000


class OfferError(UserFacingException):
    pass


# ------------------------------------------------------------------ small helpers

def _ser_string(b: bytes) -> bytes:
    return bytes.fromhex(var_int(len(b))) + b


def _le32(x: int) -> bytes:
    return struct.pack('<I', x)


def to_sats(x) -> int:
    d = Decimal(str(x))
    v = d * COIN
    if v != v.to_integral_value():
        raise OfferError(f'{x} has more than 8 decimals')
    return int(v)


def fmt(sats: int) -> str:
    s = f'{Decimal(sats) / COIN:f}'
    if '.' in s:
        s = s.rstrip('0').rstrip('.')
    return s


def genesis_internal() -> bytes:
    '''The chain field's bytes: the genesis hash in internal (serialized uint256) order.'''
    return constants.net.rev_genesis_bytes()


def script_pushes(script: bytes) -> Optional[List[Tuple[int, bytes]]]:
    '''(opcode, data) of every op; None if the script doesn't parse.'''
    out = []
    i = 0
    n = len(script)
    while i < n:
        op = script[i]
        i += 1
        data = b''
        if 1 <= op <= 75:
            ln = op
        elif op == opcodes.OP_PUSHDATA1:
            if i + 1 > n:
                return None
            ln = script[i]
            i += 1
        elif op == opcodes.OP_PUSHDATA2:
            if i + 2 > n:
                return None
            ln = struct.unpack('<H', script[i:i + 2])[0]
            i += 2
        elif op == opcodes.OP_PUSHDATA4:
            if i + 4 > n:
                return None
            ln = struct.unpack('<I', script[i:i + 4])[0]
            i += 4
        else:
            ln = 0
        if ln:
            if i + ln > n:
                return None
            data = script[i:i + ln]
            i += ln
        out.append((op, data))
    return out


def push(data: bytes) -> bytes:
    return bytes.fromhex(push_script(data.hex())) if data else bytes([opcodes.OP_0])


def push_data_minimal(data: bytes) -> bytes:
    '''A data push the way CScript << vector does it (never OP_N for one byte).'''
    ln = len(data)
    if ln < opcodes.OP_PUSHDATA1:
        return bytes([ln]) + data
    if ln <= 0xff:
        return bytes([opcodes.OP_PUSHDATA1, ln]) + data
    if ln <= 0xffff:
        return bytes([opcodes.OP_PUSHDATA2]) + struct.pack('<H', ln) + data
    return bytes([opcodes.OP_PUSHDATA4]) + struct.pack('<I', ln) + data


# ------------------------------------------------------------------ legacy signature hashes

def legacy_sighash(tx: Transaction, index: int, script_code: bytes, hashtype: int) -> bytes:
    '''The pre-segwit signature hash (SignatureHash of the node) for ALL and
    SINGLE|ANYONECANPAY, the two types offers and HTLC spends use.'''
    inputs = tx.inputs()
    outputs = tx.outputs()
    base = hashtype & 0x1f
    anyone = bool(hashtype & 0x80)
    s = _le32(tx.version)
    if anyone:
        ins = [inputs[index]]
        s += bytes.fromhex(var_int(1))
        s += inputs[index].prevout.serialize_to_network() + _ser_string(script_code) + _le32(inputs[index].nsequence)
    else:
        s += bytes.fromhex(var_int(len(inputs)))
        for k, txin in enumerate(inputs):
            seq = txin.nsequence
            if base in (2, 3) and k != index:
                seq = 0
            s += txin.prevout.serialize_to_network() + (_ser_string(script_code) if k == index else b'\x00') + _le32(seq)
    if base == 2:
        s += bytes.fromhex(var_int(0))
    elif base == 3:
        if index >= len(outputs):
            raise OfferError('SIGHASH_SINGLE without a matching output')
        s += bytes.fromhex(var_int(index + 1))
        for k in range(index):
            s += b'\xff' * 8 + b'\x00'
        s += outputs[index].serialize_to_network()
    else:
        s += bytes.fromhex(var_int(len(outputs)))
        for o in outputs:
            s += o.serialize_to_network()
    s += _le32(tx.locktime) + _le32(hashtype)
    return sha256d(s)


def sign_hash(privkey: bytes, h: bytes, hashtype: int) -> bytes:
    return ecc.ECPrivkey(privkey).sign_transaction(h) + bytes([hashtype])


def is_low_der_signature(sig: bytes) -> bool:
    '''Strict DER (BIP66) with a low S, as the node's standard flags require.'''
    if len(sig) < 8 or len(sig) > 72 or sig[0] != 0x30 or sig[1] != len(sig) - 2:
        return False
    lr = sig[3]
    if sig[2] != 0x02 or lr == 0 or 5 + lr >= len(sig):
        return False
    ls = sig[5 + lr]
    if sig[4 + lr] != 0x02 or ls == 0 or lr + ls + 6 != len(sig):
        return False
    r = sig[4:4 + lr]
    s = sig[6 + lr:6 + lr + ls]
    for v in (r, s):
        if v[0] & 0x80 or (len(v) > 1 and v[0] == 0 and not v[1] & 0x80):
            return False
    order = ecc.CURVE_ORDER
    return 0 < int.from_bytes(s, 'big') <= order // 2


def verify_sig(pubkey: bytes, der_sig: bytes, h: bytes) -> bool:
    try:
        r, s = ecc.get_r_and_s_from_der_sig(der_sig)
        return ecc.ECPubkey(pubkey).verify_message_hash(ecc.sig_string_from_r_and_s(r, s), h)
    except Exception:
        return False


# ------------------------------------------------------------------ PSBT (the subset an offer uses)

def _read_compact(f: io.BytesIO) -> int:
    b = f.read(1)
    if not b:
        raise OfferError('not an offer: the PSBT ends early')
    n = b[0]
    if n < 0xfd:
        return n
    size = {0xfd: 2, 0xfe: 4, 0xff: 8}[n]
    raw = f.read(size)
    if len(raw) != size:
        raise OfferError('not an offer: the PSBT ends early')
    return int.from_bytes(raw, 'little')


def _read_map(f: io.BytesIO) -> Dict[bytes, bytes]:
    m = {}
    while True:
        kl = _read_compact(f)
        if kl == 0:
            return m
        key = f.read(kl)
        vl = _read_compact(f)
        val = f.read(vl)
        if len(key) != kl or len(val) != vl:
            raise OfferError('not an offer: the PSBT ends early')
        if key in m:
            raise OfferError('not an offer: a PSBT key repeats')
        m[key] = val


def _write_map(m: Dict[bytes, bytes]) -> bytes:
    out = b''
    for k, v in m.items():
        out += bytes.fromhex(var_int(len(k))) + k + bytes.fromhex(var_int(len(v))) + v
    return out + b'\x00'


def parse_psbt(raw: bytes) -> Tuple[Dict[bytes, bytes], List[Dict[bytes, bytes]], List[Dict[bytes, bytes]], Transaction]:
    if not raw.startswith(PSBT_MAGIC):
        raise OfferError('not an offer: no PSBT magic')
    f = io.BytesIO(raw[len(PSBT_MAGIC):])
    glob = _read_map(f)
    utx = glob.get(b'\x00')
    if utx is None:
        raise OfferError('not an offer: the PSBT has no unsigned transaction')
    tx = Transaction(utx.hex())
    tx.deserialize()
    if any(i.script_sig for i in tx.inputs()):
        raise OfferError('not an offer: the unsigned transaction has a scriptSig')
    ins = [_read_map(f) for _ in tx.inputs()]
    outs = [_read_map(f) for _ in tx.outputs()]
    if f.read(1):
        raise OfferError('not an offer: bytes after the PSBT')
    return glob, ins, outs, tx


def write_psbt(utx: bytes, glob: Dict[bytes, bytes], ins: List[Dict[bytes, bytes]], outs: List[Dict[bytes, bytes]]) -> bytes:
    g = {b'\x00': utx}
    g.update(glob)
    return PSBT_MAGIC + _write_map(g) + b''.join(_write_map(m) for m in ins) + b''.join(_write_map(m) for m in outs)


# ------------------------------------------------------------------ envelope

@dataclass
class Envelope:
    version: int = ENVELOPE_VERSION
    flags: int = 0
    expiry_height: int = 0
    created_height: int = 0
    rung_index: int = 0
    rung_count: int = 1
    signature: bytes = b''

    def has_expiry(self) -> bool:
        return bool(self.flags & FLAG_EXPIRY)

    def is_rung(self) -> bool:
        return bool(self.flags & FLAG_LADDER)

    def body(self) -> bytes:
        return (bytes([self.version, self.flags]) + _le32(self.expiry_height) + _le32(self.created_height)
                + bytes([self.rung_index, self.rung_count]))

    def serialize(self) -> bytes:
        return self.body() + self.signature

    @classmethod
    def parse(cls, data: bytes) -> 'Envelope':
        if not data:
            raise OfferError('empty offer envelope')
        if data[0] != ENVELOPE_VERSION:
            raise OfferError(f'offer envelope version {data[0]} is not known')
        if len(data) != ENVELOPE_SIZE:
            raise OfferError(f'offer envelope has {len(data)} bytes, not {ENVELOPE_SIZE}')
        e = cls(version=data[0], flags=data[1], expiry_height=struct.unpack('<I', data[2:6])[0],
                created_height=struct.unpack('<I', data[6:10])[0], rung_index=data[10], rung_count=data[11],
                signature=data[ENVELOPE_BODY_SIZE:])
        if e.flags & ~FLAGS_KNOWN:
            raise OfferError(f'offer envelope has unknown flags 0x{e.flags:02x}')
        if not e.has_expiry() and e.expiry_height != 0:
            raise OfferError('offer envelope has an expiry height without the expiry flag')
        if e.has_expiry() and e.expiry_height == 0:
            raise OfferError('offer envelope has the expiry flag and expiry height 0')
        if (e.rung_count < 2 or e.rung_count > MAX_RUNGS or e.rung_index >= e.rung_count) if e.is_rung() \
                else (e.rung_count != 1 or e.rung_index != 0):
            raise OfferError('offer envelope has a bad rung index or count')
        return e

    def preimage(self, genesis: bytes, prevout: TxOutpoint) -> bytes:
        return _ser_string(ENVELOPE_MAGIC) + genesis + prevout.serialize_to_network() + self.body()

    def hash(self, genesis: bytes, prevout: TxOutpoint) -> bytes:
        return sha256d(self.preimage(genesis, prevout))

    def sign(self, privkey: bytes, genesis: bytes, prevout: TxOutpoint) -> None:
        self.signature = ecc.ECPrivkey(privkey).sign_message(self.preimage(genesis, prevout), True, algo=sha256d)

    def verify(self, genesis: bytes, prevout: TxOutpoint, pubkey: bytes) -> bool:
        if len(self.signature) != 65:
            return False
        try:
            rec, compressed, _ = ecc.ECPubkey.from_signature65(self.signature, self.hash(genesis, prevout))
        except Exception:
            return False
        return rec.get_public_key_bytes(compressed=True) == pubkey


# ------------------------------------------------------------------ trade legs

@dataclass
class Leg:
    asset: Optional[str] = None      # None: coins
    amount: int = 0                  # asset amount, or coins
    coins: int = 0                   # coins on an asset output

    def is_asset(self) -> bool:
        return self.asset is not None

    def to_dict(self) -> dict:
        if self.asset is None:
            return {'coins': fmt(self.amount)}
        d = {'asset': self.asset, 'kind': asset_kind(self.asset), 'quantity': fmt(self.amount)}
        if self.coins:
            d['coins'] = fmt(self.coins)
        return d

    def __str__(self):
        if self.asset is None:
            return f'{fmt(self.amount)} coins'
        s = f'{fmt(self.amount)} {self.asset}'
        if self.coins:
            s += f' (+{fmt(self.coins)} coins)'
        return s


def leg_from_dict(d) -> Leg:
    if isinstance(d, str):
        import json
        d = json.loads(d)
    if not isinstance(d, dict):
        raise OfferError('a side of the trade is {"asset":"NAME","quantity":n} or {"coins":x}')
    if 'asset' in d:
        if 'quantity' not in d:
            raise OfferError('an asset side needs "quantity"')
        return Leg(asset=str(d['asset']), amount=to_sats(d['quantity']))
    if 'coins' in d:
        return Leg(amount=to_sats(d['coins']))
    raise OfferError('a side of the trade is {"asset":"NAME","quantity":n} or {"coins":x}')


def leg_from_txout(spk: bytes, value: int) -> Optional[Leg]:
    from .asset import get_asset_info_from_script, TransferAssetVoutInformation, NoAssetVoutInformation
    info = get_asset_info_from_script(spk)
    if isinstance(info, TransferAssetVoutInformation):
        return Leg(asset=info.asset, amount=info.amount, coins=value)
    if not isinstance(info, NoAssetVoutInformation):
        return None          # another asset script (issue, reissue, owner, tag)
    if not spk or spk[0] == opcodes.OP_RETURN:
        return None
    return Leg(amount=value)


def leg_txout(leg: Leg, script_hex: str) -> PartialTxOutput:
    from .asset import generate_transfer_script_from_base
    if leg.asset is None:
        return PartialTxOutput(scriptpubkey=bfh(script_hex), value=leg.amount)
    return PartialTxOutput(scriptpubkey=bfh(generate_transfer_script_from_base(leg.asset, leg.amount, script_hex)),
                           value=leg.coins)


def asset_kind(name: str) -> str:
    if name.endswith('!'):
        return 'owner token'
    if name.startswith('$'):
        return 'restricted'
    if name.startswith('#'):
        return 'sub qualifier' if '/#' in name else 'qualifier'
    if name.startswith('&'):
        return 'mineable'
    if name.startswith('^') or '^' in name:
        return 'vault' if name.startswith('^') else 'vote token'
    if '#' in name:
        return 'unique'
    if '~' in name:
        return 'message channel'
    if '/' in name:
        return 'sub'
    return 'root'


def amount_fits_units(amount: int, divisions: int) -> bool:
    return amount > 0 and amount % (10 ** (8 - divisions)) == 0


def base_script(spk: bytes) -> bytes:
    '''The script before the asset part (what the server's scripthash covers).'''
    ops = script_pushes(spk)
    if ops is None:
        return spk
    i = 0
    for op, data in ops:
        if op in (0xc0,):     # OP_ASSET (OP_RVN_ASSET / OP_EVR_ASSET)
            return spk[:i]
        i += 1 + len(data) + (1 if op == opcodes.OP_PUSHDATA1 else 2 if op == opcodes.OP_PUSHDATA2
                              else 4 if op == opcodes.OP_PUSHDATA4 else 0)
    return spk


def is_p2pkh(spk: bytes) -> bool:
    return len(spk) == 25 and spk[:3] == b'\x76\xa9\x14' and spk[23:] == b'\x88\xac'


def is_p2ah(spk: bytes) -> bool:
    return len(spk) >= 25 and spk[:3] == b'\x76\xa9\x14' and spk[23:25] == b'\x87\x77'


def is_p2sh(spk: bytes) -> bool:
    return len(spk) >= 23 and spk[:2] == b'\xa9\x14' and spk[22] == 0x87


# ------------------------------------------------------------------ decoding and checking an offer

@dataclass
class OfferInfo:
    text: str = ''
    legacy: bool = False
    tx: Optional[Transaction] = None
    script_sig: bytes = b''
    psbt_prev_tx: Optional[bytes] = None
    sighash_type: Optional[int] = None
    chain: Optional[bytes] = None
    envelope: Optional[Envelope] = None
    outpoint: Optional[TxOutpoint] = None
    prev_tx: Optional[Transaction] = None
    prevout_spk: bytes = b''
    prevout_value: int = 0
    maker_key: bytes = b''
    give: Optional[Leg] = None
    want: Optional[Leg] = None
    kind: str = ''
    spent: bool = False
    prev_from_server: bool = False
    confirmations: int = 0
    tip: int = 0
    expired: bool = False
    mine: bool = False
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    def is_valid(self) -> bool:
        return not self.errors

    def state(self) -> str:
        if self.spent:
            return 'spent'
        if not self.is_valid():
            return 'invalid'
        if self.expired:
            return 'expired'
        if self.confirmations == 0:
            return 'unconfirmed'
        return 'open'

    def price(self) -> str:
        c = self.give if self.give and not self.give.is_asset() else (self.want if self.want and not self.want.is_asset() else None)
        a = self.give if self.give and self.give.is_asset() and not (self.want and self.want.is_asset()) else \
            (self.want if self.want and self.want.is_asset() and not (self.give and self.give.is_asset()) else None)
        if not c or not a or a.amount <= 0:
            return ''
        return fmt(c.amount * COIN // a.amount)

    def maker_input_address(self) -> Optional[str]:
        b = base_script(self.prevout_spk)
        return get_address_from_output_script(b) if b else None

    def maker_receive_address(self) -> Optional[str]:
        if not self.tx:
            return None
        return get_address_from_output_script(base_script(self.tx.outputs()[0].scriptpubkey))

    def to_dict(self) -> dict:
        d = {'valid': self.is_valid(), 'state': self.state(), 'kind': self.kind, 'legacy': self.legacy,
             'outpoint': self.outpoint.to_str() if self.outpoint else None,
             'give': self.give.to_dict() if self.give else None, 'want': self.want.to_dict() if self.want else None,
             'taker_gives': self.want.to_dict() if self.want else None,
             'taker_receives': self.give.to_dict() if self.give else None}
        p = self.price()
        if p:
            d['price'] = p
        if self.prevout_spk:
            d['maker_input_address'] = self.maker_input_address()
        if self.tx:
            d['maker_receive_address'] = self.maker_receive_address()
        if self.chain is not None:
            d['chain'] = self.chain[::-1].hex()
            d['this_chain'] = self.chain == genesis_internal()
        if self.envelope:
            d['envelope_version'] = self.envelope.version
            d['created_height'] = self.envelope.created_height
            if self.envelope.has_expiry():
                d['expiry_height'] = self.envelope.expiry_height
                d['blocks_left'] = max(0, self.envelope.expiry_height - self.tip - 1)
            else:
                d['expiry_height'] = None
            if self.envelope.is_rung():
                d['rung'] = {'index': self.envelope.rung_index, 'count': self.envelope.rung_count}
        d['confirmations'] = self.confirmations
        d['mine'] = self.mine
        d['errors'] = list(self.errors)
        d['warnings'] = list(self.warnings)
        return d


def _strip(text: str) -> str:
    return (text or '').strip()


def decode_offer_text(text: str) -> OfferInfo:
    '''Form only (step 1 of 1.4 without the chain check): a version 1 offer (base64 PSBT) or a
    legacy RIP-15 signed partial (hex).'''
    import base64
    import binascii
    info = OfferInfo(text=_strip(text))
    t = info.text
    if not t:
        raise OfferError('empty offer')
    try:
        is_hex = all(c in '0123456789abcdefABCDEF' for c in t) and len(t) % 2 == 0
    except Exception:
        is_hex = False
    if is_hex:
        try:
            tx = Transaction(t)
            tx.deserialize()
        except Exception:
            raise OfferError('the hex is not a transaction')
        if len(tx.inputs()) != 1 or len(tx.outputs()) != 1:
            raise OfferError('a signed partial order has exactly one input and one output')
        info.script_sig = tx.inputs()[0].script_sig or b''
        info.tx = tx
        info.legacy = True
    else:
        try:
            raw = base64.b64decode(t, validate=True)
        except (binascii.Error, ValueError):
            raise OfferError('not an offer: neither base64 nor hex')
        glob, ins, outs, tx = parse_psbt(raw)
        if len(tx.inputs()) != 1 or len(tx.outputs()) != 1:
            raise OfferError('an offer has exactly one input and one output')
        info.tx = tx
        info.chain = glob.get(PSBT_CHAIN_KEY)
        if info.chain is not None and len(info.chain) != 32:
            raise OfferError('not an offer: the chain field is not 32 bytes')
        env = glob.get(PSBT_OFFER_KEY)
        if env is not None:
            info.envelope = Envelope.parse(env)
        else:
            info.legacy = True
        m = ins[0]
        info.psbt_prev_tx = m.get(b'\x00')
        if b'\x03' in m:
            if len(m[b'\x03']) != 4:
                raise OfferError('not an offer: a bad sighash type field')
            info.sighash_type = struct.unpack('<I', m[b'\x03'])[0]
        info.script_sig = m.get(b'\x07', b'')
        if b'\x08' in m:
            info.errors.append("the maker's input has a witness")
    info.outpoint = info.tx.inputs()[0].prevout
    return info


def _parse_keyhash_scriptsig(script_sig: bytes) -> Optional[Tuple[bytes, bytes]]:
    ops = script_pushes(script_sig)
    if not ops or len(ops) != 2:
        return None
    for op, data in ops:
        if op > opcodes.OP_PUSHDATA4 or op == 0:
            return None
    sig, pub = ops[0][1], ops[1][1]
    if len(pub) != 33 or pub[0] not in (2, 3) or not sig:
        return None
    try:
        ecc.ECPubkey(pub)
    except Exception:
        return None
    # minimal pushes
    if push_data_minimal(sig) + push_data_minimal(pub) != script_sig:
        return None
    return sig, pub


async def check_offer(network: 'Network', info: OfferInfo, *, wallet: 'Abstract_Wallet' = None) -> OfferInfo:
    '''Steps 1 to 8 of 1.4, with the previous output from the server.'''
    info.errors = [e for e in info.errors if e == "the maker's input has a witness"]
    info.warnings = []
    tx = info.tx
    gen = genesis_internal()
    info.tip = network.get_local_height()

    # 1. Form
    if tx.locktime != 0:
        info.errors.append('the lock time is not 0 (the maker could keep the option open until then)')
    if info.chain is not None and info.chain != gen:
        info.errors.append(f'the offer is for another chain (genesis block {info.chain[::-1].hex()})')
    if not info.legacy and info.chain is None:
        info.errors.append("the offer doesn't name its chain")
    if info.legacy:
        info.warnings.append('no offer envelope (a legacy signed partial): no expiry; the maker can only end it by spending the input')
    if tx.inputs()[0].nsequence != 0xffffffff:
        info.errors.append("the maker's input sequence is not final (0xffffffff)")

    # 2. The scriptSig
    sig = b''
    if not info.script_sig:
        info.errors.append("the maker's input is not signed and finalized")
    else:
        parsed = _parse_keyhash_scriptsig(info.script_sig)
        if parsed is None:
            info.errors.append("the maker's input is not <signature> <compressed public key>")
        else:
            sig, info.maker_key = parsed
            if sig[-1] != OFFER_SIGHASH:
                info.errors.append(f"the maker's signature has hash type 0x{sig[-1]:02x}, not SINGLE|ANYONECANPAY")
            elif not is_low_der_signature(sig[:-1]):
                info.errors.append("the maker's signature is not strict DER with a low S")
    if info.sighash_type not in (None, 0, OFFER_SIGHASH):
        info.errors.append('the input asks for a hash type other than SINGLE|ANYONECANPAY')

    # 3. The previous output, from the server
    op = info.outpoint
    prev_raw = None
    try:
        prev_raw = await network.get_transaction(op.txid.hex())
    except Exception:
        prev_raw = None
    psbt_prev = None
    if info.psbt_prev_tx:
        try:
            psbt_prev = Transaction(info.psbt_prev_tx.hex())
            psbt_prev.deserialize()
            if psbt_prev.txid() != op.txid.hex():
                info.errors.append("the offer's copy of the previous transaction is not the one it spends")
                psbt_prev = None
        except Exception:
            info.errors.append("the offer's copy of the previous transaction doesn't parse")
            psbt_prev = None
    if prev_raw:
        info.prev_tx = Transaction(prev_raw)
        info.prev_tx.deserialize()
        info.prev_from_server = True
        if psbt_prev is not None and psbt_prev.serialize_to_network() != info.prev_tx.serialize_to_network():
            info.errors.append('the previous output in the offer is not the one the server has')
    elif psbt_prev is not None:
        info.prev_tx = psbt_prev
    if info.prev_tx is None or op.out_idx >= len(info.prev_tx.outputs()):
        info.spent = True
        info.errors.append('the previous output is not known (spent, or never existed)')
        return info
    prev_out = info.prev_tx.outputs()[op.out_idx]
    info.prevout_spk = prev_out.scriptpubkey
    info.prevout_value = prev_out.value
    if info.prev_from_server:
        sh = bitcoin.script_to_scripthash(base_script(info.prevout_spk).hex())
        utxos = await network.listunspent_for_scripthash(sh, asset=True)
        found = next((u for u in utxos if u['tx_hash'] == op.txid.hex() and u['tx_pos'] == op.out_idx), None)
        if found is None:
            info.spent = True
        else:
            h = found['height']
            info.confirmations = 0 if h <= 0 else max(0, info.tip - h + 1)
    else:
        info.spent = True
    if info.spent:
        info.errors.append("the maker's input is spent (taken or cancelled) or doesn't exist")

    # 4. Script of the previous output
    spk = info.prevout_spk
    leg_check = leg_from_txout(spk, info.prevout_value)
    if is_p2ah(spk):
        info.errors.append("the input is at a token-controlled address: every signature there has to be ALL, so it can't be offered")
    elif len(spk) < 25 or not is_p2pkh(spk[:25]) or (len(spk) > 25 and (leg_check is None or not leg_check.is_asset())):
        info.errors.append('the offered output is not at a key hash address (version 1 offers need one)')
    elif info.maker_key and hash_160(info.maker_key) != spk[3:23]:
        info.errors.append('the signing key is not the key of the offered output')

    # 5. The maker's signature
    if sig and info.maker_key and (not info.errors or (info.spent and len(info.errors) == 1)):
        try:
            h = legacy_sighash(tx, 0, spk, sig[-1])
            if not verify_sig(info.maker_key, sig[:-1], h):
                info.errors.append("the maker's signature doesn't verify")
        except Exception as e:
            info.errors.append(f"the maker's signature doesn't verify ({e})")

    # 6. Envelope
    if info.envelope:
        if not info.maker_key or not info.envelope.verify(gen, op, info.maker_key):
            info.errors.append('the offer envelope is not signed by the maker\'s key (altered or moved)')
        if info.envelope.has_expiry() and info.tip + 1 >= info.envelope.expiry_height:
            info.expired = True
        if info.envelope.is_rung() and info.envelope.rung_index != op.out_idx:
            info.errors.append('the rung index is not the output index of the offered input')

    # 7. Terms
    out0 = tx.outputs()[0]
    info.give = leg_from_txout(spk, info.prevout_value)
    if info.give is None:
        info.errors.append('the offered output is neither coins nor one asset transfer')
        return info
    info.want = leg_from_txout(out0.scriptpubkey, out0.value)
    if info.want is None:
        info.errors.append('output 0 is neither coins nor one asset transfer')
        return info
    if not get_address_from_output_script(base_script(out0.scriptpubkey)):
        info.errors.append('output 0 has no address')
    if not info.give.is_asset() and not info.want.is_asset():
        info.errors.append('coins for coins: nothing to trade')
        return info
    info.kind = 'swap' if info.give.is_asset() and info.want.is_asset() else ('sell' if info.give.is_asset() else 'buy')
    if info.give.is_asset() and info.want.is_asset() and info.give.asset == info.want.asset:
        info.errors.append('the same asset on both sides')
    for leg, side in ((info.give, 'offered'), (info.want, 'asked')):
        await _check_leg(network, info, leg, side)
    if info.want.is_asset() and is_p2sh(out0.scriptpubkey) and not assets_on_script_hash(network):
        info.errors.append("output 0 sends an asset to a script hash address, which this chain doesn't allow yet")

    # 8. Asset rules (what a light wallet can see)
    for leg in (info.give, info.want):
        if leg.is_asset() and leg.asset.startswith('$'):
            info.warnings.append(f'{leg.asset} is a restricted asset: its verifier and freezes are checked by the network, '
                                 'not by this wallet (the taker\'s receiving address has to pass its verifier)')
    if info.give.is_asset() and info.give.asset.endswith('!'):
        info.warnings.append(f'the offer gives away the owner token {info.give.asset}: the right to reissue '
                             f'{info.give.asset[:-1]} and to spend from token-controlled addresses that name it')
    if info.want.is_asset() and info.want.asset.endswith('!'):
        info.warnings.append(f'the offer asks for the owner token {info.want.asset}')
    for leg in (info.give, info.want):
        if leg.is_asset() and asset_kind(leg.asset) == 'unique':
            info.warnings.append(f'{leg.asset} is a unique asset')
    if is_p2ah(out0.scriptpubkey):
        info.warnings.append('output 0 pays a token-controlled address')
    if info.expired:
        info.warnings.append(f'the offer expired at height {info.envelope.expiry_height}')
    if info.prev_from_server and not info.spent and info.confirmations == 0:
        info.warnings.append('the offered input is not confirmed yet')
    if wallet is not None:
        a = info.maker_input_address()
        info.mine = bool(a and wallet.is_mine(a))
    return info


def assets_on_script_hash(network) -> bool:
    '''Ravencoin: assets on P2SH need assets_v2 (a 1.13+ server reports it); Evrmore: always.'''
    if constants.net.__name__.startswith('Evrmore'):
        return True
    try:
        return bool(network.interface and network.interface.supports_assets_v2())
    except Exception:
        return False


async def _check_leg(network, info: OfferInfo, leg: Leg, side: str):
    if not leg.is_asset():
        if leg.amount <= 0 or leg.amount < DUST:
            info.errors.append(f'{side}: {fmt(leg.amount)} is dust')
        return
    name = leg.asset[:-1] if leg.asset.endswith('!') else leg.asset
    try:
        meta = await network.get_asset_metadata(name)
    except Exception:
        meta = None
    if not meta:
        info.errors.append(f"{side}: the asset {leg.asset} doesn't exist")
        return
    units = 0 if leg.asset.endswith('!') or name.startswith('#') or '~' in name else int(meta.get('divisions', 0))
    if not amount_fits_units(leg.amount, units):
        info.errors.append(f'{side}: {fmt(leg.amount)} is not an amount of {leg.asset} (units {units})')
    if leg.coins:
        info.warnings.append(f'{side}: the asset output also carries {fmt(leg.coins)} coins')


async def decode_offer(network, text: str, *, wallet=None) -> OfferInfo:
    info = decode_offer_text(text)
    return await check_offer(network, info, wallet=wallet)


# ------------------------------------------------------------------ wallet keys

def privkey_for_address(wallet: 'Abstract_Wallet', address: str, password) -> bytes:
    wif = wallet.export_private_key(address, password)
    txin_type, secret, compressed = bitcoin.deserialize_privkey(wif)
    if not compressed:
        raise OfferError(f'the key of {address} is not compressed')
    return secret


def pubkey_for_address(wallet: 'Abstract_Wallet', address: str) -> bytes:
    pks = wallet.get_public_keys(address)
    if len(pks) != 1:
        raise OfferError(f'{address} is not a single-key address of this wallet')
    return bytes.fromhex(pks[0])


def address_of_pubkey(wallet: 'Abstract_Wallet', pubkey: bytes) -> Optional[str]:
    a = bitcoin.public_key_to_p2pkh(pubkey)
    return a if wallet.is_mine(a) else None


def fresh_address(wallet: 'Abstract_Wallet') -> str:
    a = wallet.get_unused_address()
    if a:
        return a
    try:
        return wallet.create_new_address(False)
    except Exception:
        return wallet.get_receiving_address()


def change_address(wallet: 'Abstract_Wallet', near: Sequence[PartialTxInput] = ()) -> str:
    addrs = wallet.get_change_addresses_for_new_transaction()
    if addrs:
        return addrs[0]
    for i in near:
        if i.address and wallet.is_mine(i.address):
            return i.address
    return wallet.get_receiving_address()


# ------------------------------------------------------------------ building transactions

def _fee_estimator(wallet, fee):
    if fee is None:
        return wallet.config.estimate_fee
    if callable(fee):
        return fee
    return lambda size: fee


def build_tx(wallet: 'Abstract_Wallet', *, fixed_inputs: Sequence[PartialTxInput], outputs: Sequence[PartialTxOutput],
             locktime: int = 0, version: int = 2, fee=None, change_addr: str = None, rbf: bool = True,
             coins: Sequence[PartialTxInput] = None, exclude: Sequence[str] = (),
             coin_change: bool = True, fee_from_fixed: bool = False) -> PartialTransaction:
    '''Fixed inputs and outputs first, in this order; then the wallet's asset inputs and asset change
    for every asset the outputs need beyond the fixed inputs, then coin inputs and coin change.
    Fixed inputs keep their sequence (an offer's input is signed with it).'''
    estimator = _fee_estimator(wallet, fee)
    fixed = list(fixed_inputs)
    used = {i.prevout.to_str() for i in fixed} | set(exclude)
    pool = [c for c in (coins if coins is not None else wallet.get_spendable_coins(None, nonlocal_only=False))
            if c.prevout.to_str() not in used and not wallet.is_frozen_coin(c)]
    plain = sorted([c for c in pool if not c.asset], key=lambda c: -c.value_sats())
    # asset side
    need_assets = {}
    for o in outputs:
        if o.asset:
            need_assets[o.asset] = need_assets.get(o.asset, 0) + o.asset_aware_value()
    for i in fixed:
        if i.asset:
            need_assets[i.asset] = need_assets.get(i.asset, 0) - i.value_sats(asset_aware=True)
    asset_ins, asset_change = [], []
    ch_addr = change_addr or change_address(wallet, fixed)
    for asset, need in need_assets.items():
        if need <= 0:
            continue
        cands = sorted([c for c in pool if c.asset == asset], key=lambda c: -c.value_sats(asset_aware=True))
        got = 0
        for c in cands:
            if got >= need:
                break
            asset_ins.append(c)
            got += c.value_sats(asset_aware=True)
        if got < need:
            raise NotEnoughFunds()
        if got > need:
            asset_change.append(PartialTxOutput.from_address_and_value(ch_addr, got - need, asset=asset))
    for c in asset_ins:
        wallet.add_input_info(c)
    change_script = bfh(address_to_script(ch_addr))
    dust = wallet.dust_threshold()
    fee_needed = 0
    for _ in range(25):
        ins = fixed + asset_ins
        outs = [PartialTxOutput(scriptpubkey=o.scriptpubkey, value=o.value) for o in outputs] + \
               [PartialTxOutput(scriptpubkey=o.scriptpubkey, value=o.value) for o in asset_change]
        if fee_from_fixed:
            # the fee comes out of the first coin output (claims and refunds of an HTLC)
            k = next((n for n, o in enumerate(outs) if not o.asset), None)
            if k is not None and outs[k].value - fee_needed > dust:
                outs[k].value -= fee_needed
                need = sum(o.value for o in outs)
            else:
                need = sum(o.value for o in outs) + fee_needed
        else:
            need = sum(o.value for o in outs) + fee_needed
        in_sum = sum(i.value_sats() for i in ins)
        for c in plain:
            if in_sum >= need:
                break
            wallet.add_input_info(c)
            ins.append(c)
            in_sum += c.value_sats()
        if in_sum < need:
            raise NotEnoughFunds()
        change = in_sum - need
        if coin_change and change > dust:
            outs.append(PartialTxOutput(scriptpubkey=change_script, value=change))
        tx = PartialTransaction.from_io(ins, outs, locktime=locktime, version=version, BIP69_sort=False)
        if rbf:
            tx.set_rbf(True)
        size = tx.estimated_size()
        fee_min = estimator(size)
        paid = in_sum - sum(o.value for o in outs)
        if paid >= fee_min:
            return tx
        fee_needed = fee_min
    raise OfferError('could not settle the fee')


def _fixed_input(prev_tx: Transaction, idx: int, *, script_sig: Optional[bytes], nsequence: int) -> PartialTxInput:
    txin = PartialTxInput(prevout=TxOutpoint(txid=bfh(prev_tx.txid()), out_idx=idx), nsequence=nsequence)
    txin.utxo = prev_tx
    txin.script_sig = script_sig
    txin._fixed_nsequence = True
    return txin


# ------------------------------------------------------------------ making an offer (maker)

def _find_exact_coin(wallet, leg: Leg, utxo: Optional[str]) -> Optional[PartialTxInput]:
    coins = wallet.get_spendable_coins(None, nonlocal_only=False)
    for c in coins:
        if wallet.is_frozen_coin(c):
            continue
        if utxo and c.prevout.to_str() != utxo:
            continue
        if not is_p2pkh(base_script(c.scriptpubkey)) or len(c.scriptpubkey) > 25 and not c.asset:
            continue
        if leg.is_asset():
            if c.asset == leg.asset and c.value_sats(asset_aware=True) == leg.amount and c.value_sats() == 0:
                return c
        elif not c.asset and c.value_sats() == leg.amount:
            return c
    return None


def make_setup_tx(wallet, give: Leg, parts: int, *, fee=None) -> Tuple[PartialTransaction, List[int], str]:
    '''A transaction whose first `parts` outputs hold the offered amount in equal parts at a fresh
    address of this wallet (a rung per output).'''
    addr = fresh_address(wallet)
    each = give.amount // parts
    outs = []
    for _ in range(parts):
        if give.is_asset():
            outs.append(PartialTxOutput.from_address_and_value(addr, each, asset=give.asset))
        else:
            outs.append(PartialTxOutput.from_address_and_value(addr, each))
    tx = build_tx(wallet, fixed_inputs=[], outputs=outs, locktime=wallet.adb.get_local_height(), fee=fee)
    tx.add_info_from_wallet(wallet)
    return tx, list(range(parts)), addr


def sign_offer(wallet, prev_tx: Transaction, idx: int, want: Leg, receive_address: str, password, *,
               expiry_height: int = 0, created_height: int = 0, rung: Tuple[int, int] = (0, 1),
               version: int = 2) -> str:
    '''The offer text: input = prev_tx:idx (a key-hash output of this wallet), output 0 = `want` to
    `receive_address`, signed 0x83, with the envelope.'''
    prev_out = prev_tx.outputs()[idx]
    addr = get_address_from_output_script(base_script(prev_out.scriptpubkey))
    priv = privkey_for_address(wallet, addr, password)
    pub = ecc.ECPrivkey(priv).get_public_key_bytes(compressed=True)
    out0 = leg_txout(want, address_to_script(receive_address))
    txin = PartialTxInput(prevout=TxOutpoint(txid=bfh(prev_tx.txid()), out_idx=idx), nsequence=0xffffffff)
    utx = PartialTransaction.from_io([txin], [out0], locktime=0, version=version, BIP69_sort=False)
    h = legacy_sighash(utx, 0, prev_out.scriptpubkey, OFFER_SIGHASH)
    sig = sign_hash(priv, h, OFFER_SIGHASH)
    script_sig = push_data_minimal(sig) + push_data_minimal(pub)
    env = Envelope(flags=(FLAG_EXPIRY if expiry_height else 0) | (FLAG_LADDER if rung[1] > 1 else 0),
                   expiry_height=expiry_height, created_height=created_height,
                   rung_index=rung[0], rung_count=rung[1])
    env.sign(priv, genesis_internal(), txin.prevout)
    unsigned = _unsigned_bytes(utx)
    raw = write_psbt(unsigned, {PSBT_CHAIN_KEY: genesis_internal(), PSBT_OFFER_KEY: env.serialize()},
                     [{b'\x00': bfh(prev_tx.serialize_to_network()), b'\x07': script_sig}], [{}])
    import base64
    return base64.b64encode(raw).decode('ascii')


def _unsigned_bytes(tx: Transaction) -> bytes:
    s = _le32(tx.version) + bytes.fromhex(var_int(len(tx.inputs())))
    for i in tx.inputs():
        s += i.prevout.serialize_to_network() + b'\x00' + _le32(i.nsequence)
    s += bytes.fromhex(var_int(len(tx.outputs())))
    for o in tx.outputs():
        s += o.serialize_to_network()
    return s + _le32(tx.locktime)


def offers_db(wallet) -> dict:
    return wallet.db.get_dict('asset_offers')


def htlc_db(wallet) -> dict:
    return wallet.db.get_dict('htlc_contracts')


def check_terms(give: Leg, want: Leg, *, allow_owner_token=False) -> List[str]:
    warnings = []
    if not give.is_asset() and not want.is_asset():
        raise OfferError('coins for coins: nothing to trade')
    if give.is_asset() and want.is_asset() and give.asset == want.asset:
        raise OfferError('the same asset on both sides')
    if give.is_asset() and give.asset.endswith('!'):
        if not allow_owner_token:
            raise OfferError(f'{give.asset} is an owner token (the right to reissue and to spend from token-controlled '
                             'addresses that name it): offering it needs allow_owner_token')
        warnings.append(f'the offer gives away the owner token {give.asset}')
    if want.is_asset() and want.asset.endswith('!'):
        warnings.append(f'the offer asks for the owner token {want.asset}')
    for leg in (give, want):
        if not leg.is_asset() and leg.amount < DUST:
            raise OfferError(f'{fmt(leg.amount)} coins is dust')
        if leg.amount <= 0:
            raise OfferError('amounts must be positive')
    return warnings


async def create_offer(wallet, network, give: Leg, want: Leg, *, password=None, expiry_blocks: int = None,
                       expiry_height: int = None, address: str = None, parts: int = 1, utxo: str = None,
                       setup: bool = True, allow_owner_token: bool = False, fee=None) -> dict:
    warnings = check_terms(give, want, allow_owner_token=allow_owner_token)
    for leg, side in ((give, 'offered'), (want, 'asked')):
        if leg.is_asset():
            info = OfferInfo()
            await _check_leg(network, info, leg, side)
            if info.errors:
                raise OfferError(info.errors[0])
    if not (1 <= parts <= MAX_RUNGS):
        raise OfferError(f'parts is 1 to {MAX_RUNGS}')
    if parts > 1 and (give.amount % parts or want.amount % parts):
        raise OfferError(f'{give} and {want} do not divide into {parts} equal parts')
    tip = wallet.adb.get_local_height()
    if expiry_height is None:
        expiry_height = tip + (DEFAULT_EXPIRY_BLOCKS if expiry_blocks is None else int(expiry_blocks))
        if expiry_blocks == 0:
            expiry_height = 0
    if expiry_height and expiry_height <= tip + 1:
        raise OfferError('the expiry height must be above the next block')
    if want.is_asset() and address and is_p2sh(bfh(address_to_script(address))) and not assets_on_script_hash(network):
        raise OfferError("this chain doesn't allow assets on script hash addresses yet")
    receive = address or fresh_address(wallet)
    setup_txid = None
    setup_fee = 0
    outpoints = []
    if parts == 1 and (c := _find_exact_coin(wallet, give, utxo)) is not None:
        prev_tx = wallet.db.get_transaction(c.prevout.txid.hex())
        idxs = [c.prevout.out_idx]
    else:
        if utxo:
            raise OfferError(f'{utxo} does not hold exactly {give} at a key hash address of this wallet')
        if not setup:
            raise OfferError(f'no output holds exactly {give} and setup is false')
        stx, idxs, _ = make_setup_tx(wallet, give, parts, fee=fee)
        wallet.sign_transaction(stx, password)
        if not stx.is_complete():
            raise OfferError('could not sign the setup transaction')
        await network.broadcast_transaction(stx)
        wallet.adb.add_transaction(stx)
        prev_tx = stx
        setup_txid = stx.txid()
        setup_fee = stx.get_fee() or 0
    each_want = Leg(asset=want.asset, amount=want.amount // parts)
    offers = []
    for k, idx in enumerate(idxs):
        text = sign_offer(wallet, prev_tx, idx, each_want, receive, password, expiry_height=expiry_height or 0,
                          created_height=tip, rung=(idx, parts) if parts > 1 else (0, 1))
        op = f'{prev_tx.txid()}:{idx}'
        outpoints.append(op)
        offers.append(text)
        offers_db(wallet)[op] = {'offer': text, 'created': int(time.time()), 'give': Leg(give.asset, give.amount // parts).to_dict(),
                                 'want': each_want.to_dict(), 'expiry_height': expiry_height or None,
                                 'state': 'open'}
    # O-8: offered outputs are locked (frozen) until taken or cancelled
    froze = [c for c in wallet.get_utxos(None, nonlocal_only=False) if c.prevout.to_str() in outpoints]
    if froze:
        wallet.set_frozen_state_of_coins([c.prevout.to_str() for c in froze], True)
    else:
        wallet.set_frozen_state_of_coins(outpoints, True)
    wallet.save_db()
    res = {'offers': offers, 'outpoints': outpoints, 'needs_setup': setup_txid is not None, 'warnings': warnings}
    if len(offers) == 1:
        res['offer'] = offers[0]
    if setup_txid:
        res['setup_txid'] = setup_txid
        res['setup_fee'] = fmt(setup_fee)
    return res


# ------------------------------------------------------------------ taking an offer (taker)

def make_take_tx(wallet, info: OfferInfo, *, address: str = None, fee=None) -> Tuple[PartialTransaction, str]:
    '''Step 9 of 1.4: the offer's input and output 0 first, then the taker's output, then the
    taker's inputs, asset change and coin change.'''
    if not info.is_valid():
        raise OfferError('the offer is not valid: ' + '; '.join(info.errors))
    recv = address or fresh_address(wallet)
    txin0 = _fixed_input(info.prev_tx, info.outpoint.out_idx, script_sig=info.script_sig, nsequence=0xffffffff)
    out0 = info.tx.outputs()[0]
    out0 = PartialTxOutput(scriptpubkey=out0.scriptpubkey, value=out0.value)
    if info.give.is_asset():
        mine_out = leg_txout(info.give, address_to_script(recv))
    else:
        mine_out = PartialTxOutput.from_address_and_value(recv, info.give.amount)
    tx = build_tx(wallet, fixed_inputs=[txin0], outputs=[out0, mine_out], locktime=0, version=info.tx.version, fee=fee,
                  exclude=[info.outpoint.to_str()])
    # The checks of step 9, again on the result
    ins, outs = tx.inputs(), tx.outputs()
    if ins[0].prevout != info.outpoint or ins[0].nsequence != 0xffffffff or ins[0].script_sig != info.script_sig:
        raise OfferError("the offer's input is not input 0 as signed")
    if outs[0].scriptpubkey != info.tx.outputs()[0].scriptpubkey or outs[0].value != info.tx.outputs()[0].value:
        raise OfferError("the offer's output is not output 0 as signed")
    if tx.locktime != 0 or tx.version != info.tx.version:
        raise OfferError('the lock time or version differ from the offer')
    if any(not wallet.is_mine(i.address or '') for i in ins[1:]):
        raise OfferError('an input of the taker is not of this wallet')
    tx.add_info_from_wallet(wallet)
    return tx, recv


def verify_offer_input_in(tx: Transaction, info: OfferInfo) -> bool:
    sig, pub = _parse_keyhash_scriptsig(tx.inputs()[0].script_sig)
    h = legacy_sighash(tx, 0, info.prevout_spk, sig[-1])
    return verify_sig(pub, sig[:-1], h)


async def take_offer(wallet, network, text: str, *, password=None, address: str = None, minconf: int = 1,
                     allow_owner_token: bool = False, fee=None, dry_run: bool = False) -> dict:
    info = await decode_offer(network, text, wallet=wallet)
    if not info.is_valid():
        raise OfferError('the offer is not valid: ' + '; '.join(info.errors))
    if info.expired:
        raise OfferError(f'the offer expired at height {info.envelope.expiry_height}')
    if info.mine:
        raise OfferError('this is an offer of this wallet: cancel it instead of taking it')
    if info.confirmations < minconf:
        raise OfferError(f'the offered input has {info.confirmations} confirmations, fewer than minconf {minconf}')
    if info.want.is_asset() and info.want.asset.endswith('!') and not allow_owner_token:
        raise OfferError(f'taking this offer gives away the owner token {info.want.asset}: needs allow_owner_token')
    tx, recv = make_take_tx(wallet, info, address=address, fee=fee)
    res = {'fee': fmt(tx.get_fee() or 0), 'you_give': info.want.to_dict(), 'you_receive': info.give.to_dict(),
           'address': recv, 'warnings': list(info.warnings)}
    if dry_run:
        res['hex'] = tx.serialize()
        return res
    wallet.sign_transaction(tx, password)
    if not tx.is_complete():
        raise OfferError('could not sign the taker\'s inputs')
    if not verify_offer_input_in(tx, info):
        raise OfferError("the maker's signature doesn't verify in the final transaction")
    await network.broadcast_transaction(tx)
    wallet.adb.add_transaction(tx)
    wallet.save_db()
    res['txid'] = tx.txid()
    res['hex'] = tx.serialize()
    return res


# ------------------------------------------------------------------ the wallet's own offers

async def offer_states(wallet, network, *, include_closed=False) -> List[dict]:
    out = []
    tip = wallet.adb.get_local_height()
    for op, rec in sorted(offers_db(wallet).items(), key=lambda kv: kv[1].get('created', 0)):
        txid, idx = op.split(':')
        spent_by = wallet.adb.db.get_spent_outpoint(txid, int(idx))
        state = rec.get('state', 'open')
        if spent_by:
            if state != 'cancelled':
                state = 'taken'
        elif state == 'open' and rec.get('expiry_height') and tip + 1 >= rec['expiry_height']:
            state = 'expired'
        if state in ('taken', 'cancelled') and not include_closed:
            continue
        d = {'outpoint': op, 'state': state, 'give': rec.get('give'), 'want': rec.get('want'),
             'expiry_height': rec.get('expiry_height'), 'created': rec.get('created'), 'offer': rec.get('offer')}
        if spent_by:
            d['spent_by'] = spent_by
        out.append(d)
    return out


async def cancel_offer(wallet, network, what: str, *, password=None, fee=None) -> dict:
    db = offers_db(wallet)
    if what == 'expired':
        ops = [o['outpoint'] for o in await offer_states(wallet, network) if o['state'] == 'expired']
    elif ':' in what and what in db:
        ops = [what]
    else:
        info = decode_offer_text(what)
        ops = [info.outpoint.to_str()]
    if not ops:
        return {'cancelled': []}
    coins = {c.prevout.to_str(): c for c in wallet.get_utxos(None, nonlocal_only=False)}
    missing = [o for o in ops if o not in coins]
    if missing:
        raise OfferError(f'not an unspent output of this wallet: {", ".join(missing)}')
    wallet.set_frozen_state_of_coins(ops, False)
    ins = [coins[o] for o in ops]
    for i in ins:
        wallet.add_input_info(i)
    addr = fresh_address(wallet)
    outs = []
    for i in ins:
        if i.asset:
            outs.append(PartialTxOutput.from_address_and_value(addr, i.value_sats(asset_aware=True), asset=i.asset))
    coin_in = sum(i.value_sats() for i in ins if not i.asset)
    if coin_in:
        outs.append(PartialTxOutput.from_address_and_value(addr, coin_in))
    tx = build_tx(wallet, fixed_inputs=ins, outputs=outs, locktime=wallet.adb.get_local_height(), fee=fee,
                  fee_from_fixed=coin_in > 0)
    tx.add_info_from_wallet(wallet)
    wallet.sign_transaction(tx, password)
    if not tx.is_complete():
        wallet.set_frozen_state_of_coins(ops, True)
        raise OfferError('could not sign the cancel transaction')
    await network.broadcast_transaction(tx)
    wallet.adb.add_transaction(tx)
    for o in ops:
        if o in db:
            rec = dict(db[o])
            rec['state'] = 'cancelled'
            rec['spent_by'] = tx.txid()
            db[o] = rec
    wallet.save_db()
    return {'txid': tx.txid(), 'fee': fmt(tx.get_fee() or 0), 'cancelled': ops}


# ------------------------------------------------------------------ HTLC templates

def htlc_hash(secret: bytes) -> bytes:
    return sha256(secret)


ZERO_SECRET_HASH = sha256(bytes(32))


@dataclass
class HTLC:
    template: str
    hash: bytes
    recipient: bytes
    refund: bytes
    locktime: int

    def check(self):
        for k in (self.recipient, self.refund):
            if len(k) != 33 or k[0] not in (2, 3):
                raise OfferError('the keys must be valid compressed public keys')
            try:
                ecc.ECPubkey(k)
            except Exception:
                raise OfferError('the keys must be valid compressed public keys')
        if self.recipient == self.refund:
            raise OfferError('the recipient and the refund key are the same')
        if not (0 < self.locktime <= 0xffffffff):
            raise OfferError('the locktime must be a height or a Unix time between 1 and 4294967295')
        if len(self.hash) != 32:
            raise OfferError('the hash must be 32 bytes')
        if self.hash == ZERO_SECRET_HASH:
            raise OfferError('the hash is SHA256 of 32 zero bytes, which the refund path uses')
        if self.template not in HTLC_TEMPLATES:
            raise OfferError(f'unknown template {self.template} (evrlight or sisyphus)')

    def lock_kind(self) -> str:
        return 'time' if self.locktime >= LOCKTIME_THRESHOLD else 'height'

    def script(self) -> bytes:
        size = push_data_minimal(bytes([HTLC_SECRET_SIZE]))
        h = push_data_minimal(self.hash)
        r = push_data_minimal(self.recipient)
        f = push_data_minimal(self.refund)
        lock = add_number_to_script(self.locktime)
        O = opcodes
        if self.template == 'sisyphus':
            return (bytes([O.OP_IF, O.OP_SIZE]) + size + bytes([O.OP_EQUALVERIFY, O.OP_SHA256]) + h
                    + bytes([O.OP_EQUALVERIFY]) + r + bytes([O.OP_ELSE]) + lock
                    + bytes([O.OP_CHECKLOCKTIMEVERIFY, O.OP_DROP]) + f + bytes([O.OP_ENDIF, O.OP_CHECKSIG]))
        return (bytes([O.OP_SIZE]) + size + bytes([O.OP_EQUALVERIFY, O.OP_SHA256]) + h + bytes([O.OP_EQUAL, O.OP_IF]) + r
                + bytes([O.OP_ELSE]) + lock + bytes([O.OP_CHECKLOCKTIMEVERIFY, O.OP_DROP]) + f
                + bytes([O.OP_ENDIF, O.OP_CHECKSIG]))

    def p2sh_script(self) -> bytes:
        return b'\xa9\x14' + hash_160(self.script()) + b'\x87'

    def address(self) -> str:
        return bitcoin.hash160_to_p2sh(hash_160(self.script()))

    @classmethod
    def parse(cls, script: bytes) -> 'HTLC':
        ops = script_pushes(script)
        if ops is None:
            raise OfferError("the script doesn't parse")
        O = opcodes
        if len(ops) != 15:
            raise OfferError('not an HTLC template')
        if ops[0][0] == O.OP_IF:
            tmpl = 'sisyphus'
            want = [O.OP_IF, O.OP_SIZE, 1, O.OP_EQUALVERIFY, O.OP_SHA256, 32, O.OP_EQUALVERIFY, 33,
                    O.OP_ELSE, None, O.OP_CHECKLOCKTIMEVERIFY, O.OP_DROP, 33, O.OP_ENDIF, O.OP_CHECKSIG]
            ih, ir, il, iF, isz = 5, 7, 9, 12, 2
        elif ops[0][0] == O.OP_SIZE:
            tmpl = 'evrlight'
            want = [O.OP_SIZE, 1, O.OP_EQUALVERIFY, O.OP_SHA256, 32, O.OP_EQUAL, O.OP_IF, 33,
                    O.OP_ELSE, None, O.OP_CHECKLOCKTIMEVERIFY, O.OP_DROP, 33, O.OP_ENDIF, O.OP_CHECKSIG]
            ih, ir, il, iF, isz = 4, 7, 9, 12, 1
        else:
            raise OfferError('not an HTLC template')
        for k, w in enumerate(want):
            if w is not None and ops[k][0] != w:
                raise OfferError('not an HTLC template')
        if ops[isz][1] != bytes([HTLC_SECRET_SIZE]):
            raise OfferError('the size check is not 32')
        op, data = ops[il]
        if O.OP_1 <= op <= O.OP_16:
            lock = op - O.OP_1 + 1
        elif 1 <= op <= 5:
            if data[-1] & 0x7f == 0 and (len(data) == 1 or not data[-2] & 0x80):
                raise OfferError('the locktime is not a minimal number')
            lock = int.from_bytes(data, 'little')
            if data[-1] & 0x80:
                lock = -(lock & ~(0x80 << (8 * (len(data) - 1))))
        else:
            raise OfferError('the locktime is not a number')
        c = cls(template=tmpl, hash=ops[ih][1], recipient=ops[ir][1], refund=ops[iF][1], locktime=lock)
        c.check()
        if c.script() != script:
            raise OfferError('the script is not encoded as the template is')
        return c

    def claim_script_sig(self, sig: bytes, secret: bytes) -> bytes:
        s = push_data_minimal(sig) + push_data_minimal(secret)
        if self.template == 'sisyphus':
            s += bytes([opcodes.OP_1])
        return s + push_data_minimal(self.script())

    def refund_script_sig(self, sig: bytes) -> bytes:
        s = push_data_minimal(sig)
        s += bytes([opcodes.OP_0]) if self.template == 'sisyphus' else push_data_minimal(bytes(HTLC_SECRET_SIZE))
        return s + push_data_minimal(self.script())

    def _pushes(self, script_sig: bytes) -> Optional[List[bytes]]:
        ops = script_pushes(script_sig)
        if ops is None:
            return None
        out = []
        for op, data in ops:
            if op > opcodes.OP_16:
                return None
            if opcodes.OP_1 <= op <= opcodes.OP_16:
                data = bytes([op - opcodes.OP_1 + 1])
            out.append(data)
        return out

    def extract_secret(self, script_sig: bytes) -> Optional[bytes]:
        p = self._pushes(script_sig)
        if not p or p[-1] != self.script():
            return None
        for d in p:
            if len(d) == HTLC_SECRET_SIZE and htlc_hash(d) == self.hash:
                return d
        return None

    def is_refund(self, script_sig: bytes) -> bool:
        p = self._pushes(script_sig)
        return bool(p) and p[-1] == self.script() and self.extract_secret(script_sig) is None

    def to_dict(self, wallet=None) -> dict:
        d = {'template': self.template, 'script': self.script().hex(), 'address': self.address(),
             'hash': self.hash.hex(), 'recipient_pubkey': self.recipient.hex(),
             'recipient_address': bitcoin.public_key_to_p2pkh(self.recipient),
             'refund_pubkey': self.refund.hex(), 'refund_address': bitcoin.public_key_to_p2pkh(self.refund),
             'locktime': self.locktime, 'locktime_type': self.lock_kind()}
        if wallet is not None:
            d['mine'] = {'recipient': address_of_pubkey(wallet, self.recipient) is not None,
                         'refund': address_of_pubkey(wallet, self.refund) is not None}
        return d


def htlc_from_contract(wallet, contract: str) -> HTLC:
    '''Script hex, or the HTLC address of a contract stored in this wallet.'''
    contract = (contract or '').strip()
    db = htlc_db(wallet) if wallet is not None else {}
    for rec in db.values():
        if rec.get('address') == contract:
            return HTLC.parse(bfh(rec['script']))
    try:
        return HTLC.parse(bfh(contract))
    except (ValueError, TypeError):
        raise OfferError('the contract is neither a script nor the address of a stored contract')


def _store_htlc(wallet, c: HTLC, **extra):
    db = htlc_db(wallet)
    key = c.script().hex()
    rec = dict(db.get(key, {}))
    rec.update({'script': key, 'address': c.address(), 'template': c.template, 'hash': c.hash.hex(),
                'locktime': c.locktime})
    for k, v in extra.items():
        if v is not None:
            rec[k] = v
    rec.setdefault('created', int(time.time()))
    db[key] = rec
    wallet.save_db()


async def htlc_outputs(network, c: HTLC) -> List[dict]:
    sh = bitcoin.script_to_scripthash(c.p2sh_script().hex())
    return await network.listunspent_for_scripthash(sh, asset=True)


async def find_revealed_secret(network, c: HTLC) -> Tuple[Optional[bytes], Optional[str], Optional[str]]:
    '''(secret, claim txid, refund txid) from the history of the HTLC address.'''
    sh = bitcoin.script_to_scripthash(c.p2sh_script().hex())
    hist = await network.get_history_for_scripthash(sh)
    refund_txid = None
    script = c.script()
    for item in hist:
        raw = await network.get_transaction(item['tx_hash'])
        tx = Transaction(raw)
        tx.deserialize()
        for txin in tx.inputs():
            ss = txin.script_sig or b''
            if script not in ss:
                continue
            s = c.extract_secret(ss)
            if s is not None:
                return s, tx.txid(), None
            if c.is_refund(ss):
                refund_txid = tx.txid()
    return None, None, refund_txid


def secret_from_wallet(wallet, c: HTLC) -> Optional[bytes]:
    for rec in htlc_db(wallet).values():
        if rec.get('hash') == c.hash.hex() and rec.get('secret'):
            s = bfh(rec['secret'])
            if htlc_hash(s) == c.hash:
                return s
    return None


async def create_htlc(wallet, network, *, recipient_pubkey: str, refund_pubkey: str = None, hash_hex: str = None,
                      locktime: int = None, blocks: int = None, template: str = 'evrlight', fund: dict = None,
                      password=None, fee=None) -> dict:
    template = template or 'evrlight'
    if refund_pubkey:
        refund = bfh(refund_pubkey)
    else:
        refund = pubkey_for_address(wallet, fresh_address(wallet))
    secret = None
    if hash_hex:
        h = bfh(hash_hex)
    else:
        secret = os.urandom(HTLC_SECRET_SIZE)
        h = htlc_hash(secret)
    if locktime is None:
        locktime = wallet.adb.get_local_height() + (HTLC_DEFAULT_BLOCKS if blocks is None else int(blocks))
    c = HTLC(template=template, hash=h, recipient=bfh(recipient_pubkey), refund=refund, locktime=int(locktime))
    c.check()
    if address_of_pubkey(wallet, c.recipient) is None and address_of_pubkey(wallet, c.refund) is None:
        raise OfferError('neither key of the contract is of this wallet')
    res = c.to_dict(wallet)
    res['hash'] = h.hex()
    if secret:
        res['secret'] = secret.hex()
    role = 'initiator' if secret else ('refund' if address_of_pubkey(wallet, c.refund) else 'recipient')
    _store_htlc(wallet, c, secret=secret.hex() if secret else None, role=role)
    if fund:
        if isinstance(fund, str):
            import json
            fund = json.loads(fund)
        outs = []
        p2sh = c.p2sh_script().hex()
        coins = to_sats(fund['coins']) if fund.get('coins') else 0
        if fund.get('asset'):
            if not fund.get('quantity'):
                raise OfferError('fund with an asset needs "quantity"')
            if not assets_on_script_hash(network):
                raise OfferError("this chain doesn't allow assets on script hash addresses yet")
            outs.append(leg_txout(Leg(asset=fund['asset'], amount=to_sats(fund['quantity'])), p2sh))
        if coins:
            outs.append(PartialTxOutput(scriptpubkey=bfh(p2sh), value=coins))
        if not outs:
            raise OfferError('fund is {"coins":x} or {"asset":"NAME","quantity":n,"coins":x}')
        tx = build_tx(wallet, fixed_inputs=[], outputs=outs, locktime=wallet.adb.get_local_height(), fee=fee)
        tx.add_info_from_wallet(wallet)
        wallet.sign_transaction(tx, password)
        if not tx.is_complete():
            raise OfferError('could not sign the funding transaction')
        await network.broadcast_transaction(tx)
        wallet.adb.add_transaction(tx)
        res['txid'] = tx.txid()
        res['fee'] = fmt(tx.get_fee() or 0)
        _store_htlc(wallet, c, funding_txid=tx.txid())
    return res


def _select_outpoints(utxos: List[dict], outpoints) -> List[dict]:
    if outpoints is None:
        return utxos
    if isinstance(outpoints, str):
        outpoints = outpoints.strip()
        if outpoints.startswith('['):
            import json
            outpoints = json.loads(outpoints)
        else:
            return [u for u in utxos if u['tx_hash'] == outpoints]
    if isinstance(outpoints, dict):
        outpoints = [outpoints]
    txids = {o for o in outpoints if isinstance(o, str)}
    want = {(o['txid'], int(o['vout'])) for o in outpoints if isinstance(o, dict)}
    return [u for u in utxos if (u['tx_hash'], u['tx_pos']) in want or u['tx_hash'] in txids]


async def _spend_htlc(wallet, network, c: HTLC, *, claim: bool, secret: bytes = None, outpoints=None,
                      address: str = None, fee=None, password=None) -> dict:
    key_pub = c.recipient if claim else c.refund
    key_addr = address_of_pubkey(wallet, key_pub)
    if key_addr is None:
        raise OfferError(f"this wallet doesn't have the {'recipient' if claim else 'refund'} key of the contract")
    if not claim:
        tip = wallet.adb.get_local_height()
        if c.lock_kind() == 'height' and tip + 1 <= c.locktime:
            raise OfferError(f'the refund opens in block {c.locktime + 1} ({c.locktime + 1 - tip - 1} blocks from now)')
    utxos = _select_outpoints(await htlc_outputs(network, c), outpoints)
    if not utxos:
        raise OfferError(f'no unspent output at {c.address()}')
    ins = []
    outs = []
    to = address or fresh_address(wallet)
    to_script = address_to_script(to)
    coins_total = 0
    for u in utxos:
        raw = await network.get_transaction(u['tx_hash'])
        ptx = Transaction(raw)
        ptx.deserialize()
        spk = ptx.outputs()[u['tx_pos']].scriptpubkey
        if base_script(spk) != c.p2sh_script():
            continue
        ins.append(_fixed_input(ptx, u['tx_pos'], script_sig=None,
                                nsequence=0xffffffff if claim else 0xfffffffe))
        leg = leg_from_txout(spk, ptx.outputs()[u['tx_pos']].value)
        if leg is not None and leg.is_asset():
            outs.append(leg_txout(Leg(asset=leg.asset, amount=leg.amount), to_script))
            coins_total += leg.coins
        else:
            coins_total += ptx.outputs()[u['tx_pos']].value
    if not ins:
        raise OfferError(f'no output of {c.address()} found')
    if coins_total:
        outs.append(PartialTxOutput(scriptpubkey=bfh(to_script), value=coins_total))
    locktime = 0 if claim else c.locktime
    # size of the scriptSigs that will be added, for the fee: a dummy of the right length
    dummy_sig = b'\x30' + b'\x00' * 71
    for i in ins:
        i.script_sig = c.claim_script_sig(dummy_sig, bytes(32)) if claim else c.refund_script_sig(dummy_sig)
    tx = build_tx(wallet, fixed_inputs=ins, outputs=outs, locktime=locktime, fee=fee, rbf=False,
                  fee_from_fixed=coins_total > 0, change_addr=to)
    priv = privkey_for_address(wallet, key_addr, password)
    n_htlc = len(ins)
    for k in range(n_htlc):
        tx.inputs()[k].script_sig = None
    for k in range(n_htlc):
        h = legacy_sighash(tx, k, c.script(), SIGHASH_ALL)
        sig = sign_hash(priv, h, SIGHASH_ALL)
        tx.inputs()[k].script_sig = c.claim_script_sig(sig, secret) if claim else c.refund_script_sig(sig)
    tx.invalidate_ser_cache()
    if len(tx.inputs()) > n_htlc:
        tx.add_info_from_wallet(wallet)
        wallet.sign_transaction(tx, password)
    if not tx.is_complete():
        raise OfferError('could not sign the transaction')
    await network.broadcast_transaction(tx)
    try:
        wallet.adb.add_transaction(tx)
    except Exception:
        pass
    received = [leg_from_txout(o.scriptpubkey, o.value).to_dict() for o in tx.outputs()
                if base_script(o.scriptpubkey).hex() == to_script]
    return {'txid': tx.txid(), 'hex': tx.serialize(), 'fee': fmt(tx.get_fee() or 0), 'address': to,
            'received': received}


async def claim_htlc(wallet, network, contract: str, secret_hex: str = None, outpoints=None, *, address=None,
                     fee=None, password=None) -> dict:
    c = htlc_from_contract(wallet, contract)
    secret = bfh(secret_hex) if secret_hex else secret_from_wallet(wallet, c)
    if secret is None:
        # a counter-HTLC of this wallet with the same hash whose claim revealed the secret
        for rec in htlc_db(wallet).values():
            if rec.get('hash') == c.hash.hex() and rec['script'] != c.script().hex():
                s, _, _ = await find_revealed_secret(network, HTLC.parse(bfh(rec['script'])))
                if s:
                    secret = s
                    break
    if secret is None:
        raise OfferError('no secret: give it, or wait until the other side claims and reveals it')
    if len(secret) != HTLC_SECRET_SIZE or htlc_hash(secret) != c.hash:
        raise OfferError('the secret does not match the contract hash')
    _store_htlc(wallet, c, secret=secret.hex())
    res = await _spend_htlc(wallet, network, c, claim=True, secret=secret, outpoints=outpoints, address=address,
                            fee=fee, password=password)
    _store_htlc(wallet, c, claim_txid=res['txid'])
    return res


async def refund_htlc(wallet, network, contract: str, outpoints=None, *, address=None, fee=None, password=None) -> dict:
    c = htlc_from_contract(wallet, contract)
    res = await _spend_htlc(wallet, network, c, claim=False, outpoints=outpoints, address=address, fee=fee,
                            password=password)
    _store_htlc(wallet, c, refund_txid=res['txid'])
    return res


async def decode_htlc(wallet, network, contract: str, funding_txid: str = None) -> dict:
    contract = (contract or '').strip()
    c = None
    if len(contract) == 64 and network is not None:
        # the txid of a claim or refund
        try:
            raw = await network.get_transaction(contract)
            tx = Transaction(raw)
            tx.deserialize()
            for txin in tx.inputs():
                ops = script_pushes(txin.script_sig or b'')
                if ops:
                    try:
                        c = HTLC.parse(ops[-1][1])
                        break
                    except OfferError:
                        pass
        except Exception:
            c = None
        if c is None:
            raise OfferError(f'{contract} spends no HTLC')
    if c is None:
        c = htlc_from_contract(wallet, contract)
    d = c.to_dict(wallet)
    tip = network.get_local_height() if network is not None else 0
    if c.lock_kind() == 'height':
        d['refund_opens_in'] = max(0, c.locktime - tip)
    outs = []
    if network is not None:
        for u in await htlc_outputs(network, c):
            if funding_txid and u['tx_hash'] != funding_txid:
                continue
            raw = await network.get_transaction(u['tx_hash'])
            ptx = Transaction(raw)
            ptx.deserialize()
            o = ptx.outputs()[u['tx_pos']]
            e = {'txid': u['tx_hash'], 'vout': u['tx_pos'], 'coins': fmt(o.value)}
            leg = leg_from_txout(o.scriptpubkey, o.value)
            if leg is not None and leg.is_asset():
                e['asset'] = leg.asset
                e['quantity'] = fmt(leg.amount)
            e['confirmations'] = 0 if u['height'] <= 0 else max(0, tip - u['height'] + 1)
            outs.append(e)
        secret, claim_txid, refund_txid = await find_revealed_secret(network, c)
    else:
        secret = claim_txid = refund_txid = None
    d['outputs'] = outs
    if claim_txid:
        d['claim_txid'] = claim_txid
    if refund_txid:
        d['refund_txid'] = refund_txid
    if secret is None and wallet is not None:
        secret = secret_from_wallet(wallet, c)
    if secret:
        d['secret'] = secret.hex()
    if claim_txid:
        state = 'claimed'
    elif refund_txid and not outs:
        state = 'refunded'
    elif outs:
        state = 'refundable' if c.lock_kind() == 'height' and tip + 1 > c.locktime else 'funded'
    else:
        state = 'unfunded'
    d['state'] = state
    if wallet is not None and claim_txid and secret:
        key = c.script().hex()
        if key in htlc_db(wallet):
            _store_htlc(wallet, c, secret=secret.hex(), claim_txid=claim_txid)
    return d


def list_htlcs(wallet) -> List[dict]:
    out = []
    for rec in htlc_db(wallet).values():
        r = {k: v for k, v in rec.items() if k != 'secret'}
        r['has_secret'] = bool(rec.get('secret'))
        out.append(r)
    return sorted(out, key=lambda r: r.get('created', 0))
