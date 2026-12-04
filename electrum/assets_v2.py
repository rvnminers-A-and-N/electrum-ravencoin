# Copyright (c) 2026, the Ravencoin and Evrmore developers
#
# All rights reserved.
#
# The MIT License (MIT)
#
# Permission is hereby granted, free of charge, to any person obtaining
# a copy of this software and associated documentation files (the
# "Software"), to deal in the Software without restriction, including
# without limitation the rights to use, copy, modify, merge, publish,
# distribute, sublicense, and/or sell copies of the Software, and to
# permit persons to whom the Software is furnished to do so, subject to
# the following conditions:
#
# The above copyright notice and this permission notice shall be
# included in all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
# EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
# MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
# NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE
# LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
# OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
# WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

'''Byte formats of the shared asset upgrade (assets_v2) and the deployments built on it.

The same module as electrumx/lib/assets_v2.py of the server; keep the two in step.

Everything here is a pure function of bytes, the same on Ravencoin and Evrmore (only the
three-byte marker differs, and it is not read here). The node has already validated every
block the server sees, so these parsers decode; they check the structure strictly (exact
length, known version and flags) so that a malformed or pre-activation output is never
mistaken for a valid one, but they do not repeat consensus checks that need chain state.

Formats:
  - letters Q (issue, version 2 or 3) and R (update, version 2 or 3);
  - hash fields: CIDv0 (12 20 <32>), txid (54 20 <32>), CIDv1 (01 24 01 <codec> <mh> 20 <32>);
  - typed tag and freeze outputs (c0 15 <02|03> <20> push(str(name) flag));
  - output bases K (P2PKH), S (P2SH), A (P2AH, token-controlled addresses);
  - OP_RETURN payloads: mineable registration (MNBL), vote token registration (VTKN),
    vault assets (VLT);
  - P2AH preimages.
'''

import hashlib
import struct


MAX_MONEY = 21_000_000_000 * 100_000_000
COIN = 100_000_000

OP_ASSET = 0xc0
OP_DROP = 0x75
OP_RETURN = 0x6a

LETTER_ISSUE_V2 = b'Q'
LETTER_UPDATE_V2 = b'R'

MAGIC_MINEABLE = bytes.fromhex('4d4e424c')   # "MNBL"
MAGIC_VOTE = bytes.fromhex('56544b4e')       # "VTKN"
MAGIC_VAULT = b'VLT'

# Holder types of the typed tag form and of the address index.
HOLDER_K = 1
HOLDER_S = 2
HOLDER_A = 3
HOLDER_NAMES = {HOLDER_K: 'pubkeyhash', HOLDER_S: 'scripthash', HOLDER_A: 'assetauth'}

UPDATE_REISSUE = 1
UPDATE_METADATA = 2
UPDATE_REMINT = 3

FLAG_REISSUABLE = 0x01
FLAG_METADATA_MUTABLE = 0x02
FLAG_REMINTABLE = 0x04
FLAG_HAS_METADATA = 0x08
FLAG_HAS_PERMANENT = 0x10


class AssetV2Error(Exception):
    '''Raised for bytes that are not a well-formed object of the expected kind.'''


class _Reader:
    def __init__(self, data: bytes):
        self.data = bytes(data)
        self.pos = 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise AssetV2Error('short data')
        b = self.data[self.pos:self.pos + n]
        self.pos += n
        return b

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return struct.unpack('<H', self.take(2))[0]

    def u32(self) -> int:
        return struct.unpack('<I', self.take(4))[0]

    def i32(self) -> int:
        return struct.unpack('<i', self.take(4))[0]

    def i64(self) -> int:
        return struct.unpack('<q', self.take(8))[0]

    def u64(self) -> int:
        return struct.unpack('<Q', self.take(8))[0]

    def str(self) -> bytes:
        n = self.u8()
        if n > 252:
            raise AssetV2Error('string length')
        return self.take(n)

    def done(self) -> bool:
        return self.pos == len(self.data)

    def end(self):
        if not self.done():
            raise AssetV2Error('trailing bytes')


# ---------------------------------------------------------------- hash fields

CIDV1_CODECS = (0x55, 0x70)
CIDV1_MULTIHASHES = (0x12, 0x1e)


def read_hash_field(rd: _Reader, allow_cidv1: bool = True) -> bytes:
    '''Read one hash field (H-1) and return its complete bytes (34 or 38).'''
    kind = rd.u8()
    if kind in (0x12, 0x54):
        if rd.u8() != 0x20:
            raise AssetV2Error('hash length')
        return bytes([kind, 0x20]) + rd.take(32)
    if kind == 0x01 and allow_cidv1:
        if rd.u8() != 0x24:
            raise AssetV2Error('CIDv1 length')
        body = rd.take(36)
        if body[0] != 0x01 or body[1] not in CIDV1_CODECS or body[2] not in CIDV1_MULTIHASHES \
                or body[3] != 0x20:
            raise AssetV2Error('CIDv1 form')
        return bytes([0x01, 0x24]) + body
    raise AssetV2Error('hash type')


_B32 = 'abcdefghijklmnopqrstuvwxyz234567'


def _base32_lower(b: bytes) -> str:
    bits = int.from_bytes(b, 'big')
    nbits = len(b) * 8
    pad = (5 - nbits % 5) % 5
    bits <<= pad
    nbits += pad
    return ''.join(_B32[(bits >> (nbits - 5 * (i + 1))) & 31] for i in range(nbits // 5))


def hash_field_text(field: bytes) -> str:
    '''Text form of a hash field (H-3): Qm... for CIDv0, b... for CIDv1, hex for a txid.'''
    if not field:
        return ''
    if field[0] == 0x12:
        from .bitcoin import base_encode
        return base_encode(field, base=58)
    if field[0] == 0x54:
        return field[2:].hex()
    if field[0] == 0x01:
        # CIDv1: version 01, codec, multihash code, length, digest
        return 'b' + _base32_lower(field[2:])
    raise AssetV2Error('hash type')


def hash_field_kind(field: bytes) -> str:
    if not field:
        return ''
    return {0x12: 'ipfs', 0x54: 'txid', 0x01: 'cidv1'}[field[0]]


# ---------------------------------------------------------------- Q and R

def _name_kind(name: bytes) -> str:
    if not name:
        raise AssetV2Error('empty name')
    if name[0:1] == b'$':
        return 'restricted'
    if b'#' in name:
        return 'unique'
    if name[0:1] in (b'&', b'^') or name[-1:] == b'!' or b'~' in name or b'^' in name:
        raise AssetV2Error('name type')
    return 'root' if b'/' not in name else 'sub'


def _read_toll(rd: _Reader, is_update: bool) -> dict:
    amount = rd.i64()
    if amount < (0 if is_update else 1) or amount > MAX_MONEY:
        raise AssetV2Error('toll amount')
    holder = rd.str()
    if base_of(holder) is None or len(holder) != {HOLDER_K: 25, HOLDER_S: 23, HOLDER_A: 25}[base_of(holder)]:
        raise AssetV2Error('toll holder')
    flags = rd.u8()
    if flags & ~0x03:
        raise AssetV2Error('toll flags')
    return {'toll_amount': amount, 'toll_holder': holder,
            'toll_amount_mutable': bool(flags & 1), 'toll_holder_mutable': bool(flags & 2)}


def parse_issue(data: bytes) -> dict:
    '''Data of a Q output (after marker and letter): version 2, or 3 with tolls.'''
    rd = _Reader(data)
    version = rd.u8()
    if version not in (2, 3):
        raise AssetV2Error('version')
    flags = rd.u8()
    if flags & 0xe0:
        raise AssetV2Error('flags')
    name = rd.str()
    kind = _name_kind(name)
    amount = rd.i64()
    units = rd.u8()
    if units > 8 or amount < 1 or amount > MAX_MONEY or amount % (10 ** (8 - units)):
        raise AssetV2Error('amount')
    metadata = read_hash_field(rd) if flags & FLAG_HAS_METADATA else b''
    permanent = read_hash_field(rd) if flags & FLAG_HAS_PERMANENT else b''
    res = {'version': version, 'flags': flags, 'name': name, 'kind': kind, 'amount': amount,
           'units': units, 'reissuable': bool(flags & FLAG_REISSUABLE),
           'metadata_mutable': bool(flags & FLAG_METADATA_MUTABLE),
           'remintable': bool(flags & FLAG_REMINTABLE),
           'metadata': metadata, 'permanent': permanent, 'toll': None}
    if kind == 'unique' and (amount != COIN or units != 0 or flags & (FLAG_REISSUABLE | FLAG_REMINTABLE)):
        raise AssetV2Error('unique')
    if version == 3:
        res['toll'] = _read_toll(rd, False)
    rd.end()
    return res


def parse_update(data: bytes) -> dict:
    '''Data of an R output (after marker and letter): version 2, or 3 with tolls.'''
    rd = _Reader(data)
    version = rd.u8()
    if version not in (2, 3):
        raise AssetV2Error('version')
    op = rd.u8()
    if op not in (UPDATE_REISSUE, UPDATE_METADATA, UPDATE_REMINT):
        raise AssetV2Error('operation')
    flags = rd.u8()
    if flags & 0xe0:
        raise AssetV2Error('flags')
    name = rd.str()
    kind = _name_kind(name)
    amount = rd.i64()
    units = rd.u8()
    if amount < 0 or amount > MAX_MONEY or (units > 8 and units != 0xff):
        raise AssetV2Error('amount')
    metadata = read_hash_field(rd) if flags & FLAG_HAS_METADATA else b''
    permanent = read_hash_field(rd) if flags & FLAG_HAS_PERMANENT else b''
    if op == UPDATE_METADATA and (amount != 0 or units != 0xff):
        raise AssetV2Error('operation')
    if op == UPDATE_REMINT and (amount < 1 or units != 0xff or metadata or permanent or version == 3):
        raise AssetV2Error('operation')
    if kind == 'unique' and (op != UPDATE_METADATA or flags & (FLAG_REISSUABLE | FLAG_REMINTABLE)):
        raise AssetV2Error('unique')
    res = {'version': version, 'op': op, 'flags': flags, 'name': name, 'kind': kind,
           'amount': amount, 'units': units, 'reissuable': bool(flags & FLAG_REISSUABLE),
           'metadata_mutable': bool(flags & FLAG_METADATA_MUTABLE),
           'remintable': bool(flags & FLAG_REMINTABLE),
           'metadata': metadata, 'permanent': permanent, 'toll': None}
    if version == 3:
        res['toll'] = _read_toll(rd, True)
    rd.end()
    return res


# ---------------------------------------------------------------- bases and envelopes

def base_of(script: bytes):
    '''Holder type of the first bytes of a script (K, S or A), or None.'''
    s = script
    if len(s) >= 25 and s[0] == 0x76 and s[1] == 0xa9 and s[2] == 0x14:
        if s[23] == 0x88 and s[24] == 0xac:
            return HOLDER_K
        if s[23] == 0x87 and s[24] == 0x77:
            return HOLDER_A
    if len(s) >= 23 and s[0] == 0xa9 and s[1] == 0x14 and s[22] == 0x87:
        return HOLDER_S
    return None


def base_len(holder_type: int) -> int:
    return 23 if holder_type == HOLDER_S else 25


def base_script(holder_type: int, h160: bytes) -> bytes:
    if holder_type == HOLDER_K:
        return b'\x76\xa9\x14' + h160 + b'\x88\xac'
    if holder_type == HOLDER_S:
        return b'\xa9\x14' + h160 + b'\x87'
    if holder_type == HOLDER_A:
        return b'\x76\xa9\x14' + h160 + b'\x87\x77'
    raise AssetV2Error('holder type')


def holder_of_script(script: bytes):
    '''(holder type, hash160) of an output script with a K, S or A base, else None.'''
    t = base_of(script)
    if t is None:
        return None
    return t, (script[2:22] if t == HOLDER_S else script[3:23])


def _push_data(script: bytes, pos: int):
    '''Decode the push at pos; return (data, next position, minimal).'''
    if pos >= len(script):
        raise AssetV2Error('no push')
    op = script[pos]
    if 1 <= op <= 75:
        n, start = op, pos + 1
    elif op == 0x4c:
        if pos + 2 > len(script):
            raise AssetV2Error('short push')
        n, start = script[pos + 1], pos + 2
    elif op == 0x4d:
        if pos + 3 > len(script):
            raise AssetV2Error('short push')
        n, start = struct.unpack('<H', script[pos + 1:pos + 3])[0], pos + 3
    else:
        raise AssetV2Error('not a push')
    if start + n > len(script):
        raise AssetV2Error('short push')
    minimal = (op <= 75) or (op == 0x4c and n > 75) or (op == 0x4d and n > 255)
    return script[start:start + n], start + n, minimal


def parse_envelope(script: bytes, marker: bytes):
    '''Strict envelope of an asset output on base K, S or A (S-1):

        base || c0 || push(M || letter || data) || 75

    Returns (holder type, letter, data) or None when the script is not in that form.
    '''
    t = base_of(script)
    if t is None:
        return None
    pos = base_len(t)
    if len(script) <= pos or script[pos] != OP_ASSET:
        return None
    try:
        payload, nxt, minimal = _push_data(script, pos + 1)
    except AssetV2Error:
        return None
    if not minimal or nxt != len(script) - 1 or script[-1] != OP_DROP:
        return None
    if len(payload) < 4 or payload[:3] != marker:
        return None
    letter, data = payload[3:4], payload[4:]
    if letter not in KNOWN_LETTERS:
        return None
    if letter in (b't', b'o') and not _legacy_data_ok(letter, data):
        return None
    return t, letter, data


KNOWN_LETTERS = (b't', b'q', b'o', b'r', b'Q', b'R')


def _legacy_data_ok(letter: bytes, data: bytes) -> bool:
    '''S-3: t is str(name) i64 [hash field (legacy forms)] [i64 expiry]; o is str(name).'''
    rd = _Reader(data)
    try:
        rd.str()
        if letter == b'o':
            rd.end()
            return True
        rd.i64()
        if not rd.done():
            read_hash_field(rd, allow_cidv1=False)
        if not rd.done():
            rd.i64()
        rd.end()
        return True
    except AssetV2Error:
        return False


def parse_typed_null(script: bytes):
    '''Typed tag or freeze output (N-1): c0 15 <type> <20> push(str(name) flag).

    Returns (holder type, hash160, name, flag) or None.
    '''
    if len(script) < 2 + 22 or script[0] != OP_ASSET or script[1] != 0x15:
        return None
    holder_type = script[2]
    if holder_type not in (HOLDER_S, HOLDER_A):
        return None
    h160 = script[3:23]
    try:
        nd, nxt, minimal = _push_data(script, 23)
    except AssetV2Error:
        return None
    if not minimal or nxt != len(script) or script[23] > 75:
        return None
    rd = _Reader(nd)
    try:
        name = rd.str()
        flag = rd.u8()
        rd.end()
    except AssetV2Error:
        return None
    if flag not in (0, 1) or name[0:1] not in (b'#', b'$') or len(name) < 2:
        return None
    return holder_type, h160, name, flag


def op_return_payload(script: bytes):
    '''Data of a script that is exactly OP_RETURN followed by one minimal push, else None.'''
    if len(script) < 2 or script[0] != OP_RETURN:
        return None
    try:
        data, nxt, minimal = _push_data(script, 1)
    except AssetV2Error:
        return None
    if not minimal or nxt != len(script):
        return None
    return data


# ---------------------------------------------------------------- mineable registration

def parse_mineable(payload: bytes) -> dict:
    '''Mineable registration payload (MNBL, version 1), section 9.1 and mineable-assets-format.md.'''
    rd = _Reader(payload)
    if rd.take(4) != MAGIC_MINEABLE or rd.u8() != 1:
        raise AssetV2Error('magic or version')
    flags = rd.u8()
    if flags & ~1:
        raise AssetV2Error('flags')
    total = rd.u64()
    per_block = rd.u64()
    fund = rd.u64()
    nth = rd.u16()
    units = rd.u8()
    name = rd.str()
    if not (4 <= len(name) <= 31) or name[0:1] != b'&':
        raise AssetV2Error('name')
    hash_field = read_hash_field(rd, allow_cidv1=False) if flags & 1 else b''
    rd.end()
    if not (COIN <= total <= MAX_MONEY // 1) or per_block == 0 or total % per_block or fund >= per_block \
            or not (1 <= nth <= 10080) or units > 8:
        raise AssetV2Error('parameters')
    step = 10 ** (8 - units)
    if total % step or per_block % step or fund % step:
        raise AssetV2Error('amount units')
    return {'name': name, 'total': total, 'per_block': per_block, 'fund_amount': fund,
            'nth_block': nth, 'units': units, 'hash': hash_field}


def mineable_state(reg: dict, start_height: int, minted: int, height: int) -> dict:
    '''Schedule numbers of section 9.2 at a given chain height (the next block is height + 1).'''
    payouts = reg['total'] // reg['per_block']
    claimed = minted // reg['per_block']
    nxt = height + 1
    # As the node's getmineableinfo: matured at the tip, backlog for the next block.
    matured = min(payouts, max(0, (height - start_height) // reg['nth_block']))
    matured_next = min(payouts, max(0, (nxt - start_height) // reg['nth_block']))
    backlog = max(0, matured_next - claimed)
    claimable = min(backlog, 10)
    complete = claimed >= payouts
    if complete:
        next_payout = None
    elif backlog == 0:
        next_payout = start_height + (matured_next + 1) * reg['nth_block']
    else:
        next_payout = nxt
    return {'payouts': payouts, 'payouts_matured': matured, 'payouts_claimed': claimed,
            'minted': minted, 'remaining': reg['total'] - minted, 'backlog': backlog,
            'backlog_amount': backlog * reg['per_block'], 'claimable': claimable,
            'claimable_amount': claimable * reg['per_block'], 'complete': complete,
            'start_height': start_height,
            'last_height': start_height + payouts * reg['nth_block'],
            'next_payout_height': next_payout}


# ---------------------------------------------------------------- vote tokens

def parse_vote_registration(payload: bytes) -> dict:
    '''Vote token registration payload (VTKN, version 1), vote-tokens spec section 4.'''
    rd = _Reader(payload)
    if rd.take(4) != MAGIC_VOTE or rd.u8() != 1:
        raise AssetV2Error('magic or version')
    flags = rd.u8()
    if flags & ~3:
        raise AssetV2Error('flags')
    options = rd.u8()
    units = rd.u8()
    num = rd.u32()
    den = rd.u32()
    snapshot = rd.u32()
    end = rd.u32()
    quorum = rd.u16()
    threshold = rd.u16()
    name = rd.str()
    source = rd.str()
    doc = read_hash_field(rd, allow_cidv1=False) if flags & 1 else b''
    proposal = rd.take(32) if flags & 2 else b''
    rd.end()
    if not (1 <= options <= 15) or units > 8 or num == 0 or den == 0 or not (1 <= end < 2 ** 31) \
            or quorum > 10000 or threshold > 10000 or b'^' not in name[1:] or name[0:1] == b'^':
        raise AssetV2Error('fields')
    return {'name': name, 'source': source, 'options': options, 'units': units,
            'ratio_num': num, 'ratio_den': den, 'snapshot_height': snapshot, 'end_height': end,
            'quorum': quorum, 'threshold': threshold, 'document': doc, 'proposal': proposal}


def vote_tally_hash160(vote_name: bytes, option: int) -> bytes:
    '''tally(V, i) = K(RIPEMD160(SHA256("VOTETALLY" || str(V) || u8(i)))).'''
    pre = b'VOTETALLY' + bytes([len(vote_name)]) + vote_name + bytes([option])
    return hashlib.new('ripemd160', hashlib.sha256(pre).digest()).digest()


# ---------------------------------------------------------------- vault assets

VAULT_OPS = {1: 'mint', 2: 'topup', 3: 'melt', 4: 'unmelt', 5: 'remint', 6: 'reserve',
             7: 'withdraw', 8: 'execute'}


def parse_vault(payload: bytes) -> dict:
    '''Vault asset payload (VLT, version 1), vault-assets spec section 4.'''
    rd = _Reader(payload)
    if rd.take(3) != MAGIC_VAULT or rd.u8() != 1:
        raise AssetV2Error('magic or version')
    op = rd.u8()
    if op not in VAULT_OPS:
        raise AssetV2Error('operation')
    name = rd.str()
    if len(name) < 4 or len(name) > 31 or name[0:1] != b'^' or b'^' in name[1:]:
        raise AssetV2Error('name')
    res = {'op': op, 'op_name': VAULT_OPS[op], 'name': name}
    if op == 1:
        flags = rd.u8()
        if flags & 0xc0:
            raise AssetV2Error('flags')
        res.update(flags=flags, units=rd.u8(), amount=rd.i64(), fund=rd.i64(), reserve=rd.i64(),
                   period=rd.u32(), rate=rd.i32(), fixed=rd.i64())
        # Field order as written by the reference vectors (interest_script before the vote bounds).
        res.update(interest_script=rd.str(), quorum_min=rd.u16(), threshold_min=rd.u16())
        res['metadata'] = read_hash_field(rd) if flags & 0x20 else b''
        if res['units'] > 8:
            raise AssetV2Error('units')
    elif op in (2, 6):
        res['deposit'] = rd.i64()
    elif op == 3:
        res.update(amount=rd.i64(), payout=rd.i64())
    elif op == 4:
        res.update(amount=rd.i64(), deposit=rd.i64())
    elif op == 5:
        res.update(amount=rd.i64(), deposit=rd.i64())
        flags = rd.u8()
        if flags & 0xc0:
            raise AssetV2Error('flags')
        res.update(flags=flags, units=rd.u8())
        res['metadata'] = read_hash_field(rd) if flags & 0x20 else b''
    elif op == 7:
        res['amount'] = rd.i64()
    elif op == 8:
        res['proposal'] = rd.take(32)
        action = rd.u8()
        res['action'] = action
        if action in (1, 2, 4):          # unmelt, zero-value remint, withdraw
            res['amount'] = rd.i64()
        elif action == 3:                # new interest terms
            res.update(period=rd.u32(), rate=rd.i32(), fixed=rd.i64(), interest_script=rd.str())
        else:
            raise AssetV2Error('action')
        res['deposit'] = rd.i64()
    rd.end()
    return res


# ---------------------------------------------------------------- P2AH preimages

def parse_assetauth_preimage(preimage: bytes) -> dict:
    '''m || n || n x str(name), names ascending, owner or unique names (P-2, structure only).'''
    rd = _Reader(preimage)
    m = rd.u8()
    n = rd.u8()
    if not (1 <= m <= n <= 15) or len(preimage) > 520:
        raise AssetV2Error('m or n')
    names = [rd.str() for _ in range(n)]
    rd.end()
    for a, b in zip(names, names[1:]):
        if not a < b:
            raise AssetV2Error('order')
    for nm in names:
        if len(nm) > 31 or not (nm.endswith(b'!') or b'#' in nm) or nm[0:1] in (b'$', b'#', b'&', b'^'):
            raise AssetV2Error('name')
    h = hashlib.new('ripemd160', hashlib.sha256(preimage).digest()).digest()
    return {'m': m, 'names': names, 'hash160': h, 'script': base_script(HOLDER_A, h)}


def assetauth_preimage(m: int, names) -> bytes:
    names = sorted(n if isinstance(n, bytes) else n.encode() for n in names)
    return bytes([m, len(names)]) + b''.join(bytes([len(n)]) + n for n in names)


# ---------------------------------------------------------------- the server's own v2 record

V2_KIND_PLAIN = 0
V2_KIND_MINEABLE = 1
V2_KIND_VOTE = 2
V2_KIND_VAULT = 3
V2_KIND_NAMES = {V2_KIND_PLAIN: 'asset', V2_KIND_MINEABLE: 'mineable', V2_KIND_VOTE: 'vote_token',
                 V2_KIND_VAULT: 'vault'}


def _vb(b: bytes) -> bytes:
    if len(b) > 0xffff:
        raise AssetV2Error('too long')
    return struct.pack('<H', len(b)) + b


def _rvb(rd: _Reader) -> bytes:
    return rd.take(rd.u16())


def new_record(**kw) -> dict:
    rec = {'issue_version': 1, 'record_version': 1, 'metadata_mutable': False, 'remintable': False,
           'metadata': b'', 'permanent': b'', 'burned_total': 0, 'currently_burned': 0,
           'kind': V2_KIND_PLAIN, 'toll': b'', 'extra': b'', 'height': 0}
    rec.update(kw)
    return rec


def encode_record(rec: dict) -> bytes:
    '''The server's database form of the version 2 part of an asset record (format 1).'''
    flags = (1 if rec['metadata_mutable'] else 0) | (2 if rec['remintable'] else 0)
    return (bytes([1, rec['issue_version'], rec['record_version'], flags, rec['kind']])
            + _vb(rec['metadata']) + _vb(rec['permanent'])
            + struct.pack('<QQI', rec['burned_total'], rec['currently_burned'], rec['height'])
            + _vb(rec['toll']) + _vb(rec['extra']))


def decode_record(b: bytes) -> dict:
    rd = _Reader(b)
    if rd.u8() != 1:
        raise AssetV2Error('record format')
    iv, rv, flags, kind = rd.u8(), rd.u8(), rd.u8(), rd.u8()
    meta, perm = _rvb(rd), _rvb(rd)
    burned, current, height = struct.unpack('<QQI', rd.take(20))
    toll, extra = _rvb(rd), _rvb(rd)
    rd.end()
    return new_record(issue_version=iv, record_version=rv, metadata_mutable=bool(flags & 1),
                      remintable=bool(flags & 2), kind=kind, metadata=meta, permanent=perm,
                      burned_total=burned, currently_burned=current, height=height,
                      toll=toll, extra=extra)


def encode_toll(toll: dict) -> bytes:
    if not toll:
        return b''
    return (struct.pack('<q', toll['toll_amount']) + bytes([len(toll['toll_holder'])]) + toll['toll_holder']
            + bytes([(1 if toll['toll_amount_mutable'] else 0) | (2 if toll['toll_holder_mutable'] else 0)]))


def decode_toll(b: bytes):
    if not b:
        return None
    rd = _Reader(b)
    amount = rd.i64()
    holder = rd.str()
    flags = rd.u8()
    rd.end()
    return {'toll_amount': amount, 'toll_holder': holder, 'toll_amount_mutable': bool(flags & 1),
            'toll_holder_mutable': bool(flags & 2)}


def calculate_toll(tollable: int, toll_amount: int) -> int:
    '''CalculateToll (T-5): min(MAX_TOLL, max(MIN_TOLL, floor(t * a / 10^8))).'''
    if tollable <= 0 or toll_amount <= 0:
        return 0
    return min(10 ** 17, max(5000, tollable * toll_amount // COIN))


# ---------------------------------------------------------------- pruned vote coins (protocol 1.14)

VOTE_PRUNE_TAG = b'electrumx vote token pruning'


def vote_prune_txid(coin_txid: str, tx_pos: int, height: int) -> str:
    """The pseudo txid (display hex) a 1.14 server gives the history entry of a vote coin VT-7
    pruned at `height`: sha256d(tag || txid (internal order) || index LE32 || height LE32),
    shown reversed like any txid. No transaction has it."""
    h = hashlib.sha256(hashlib.sha256(
        VOTE_PRUNE_TAG + bytes.fromhex(coin_txid)[::-1] + tx_pos.to_bytes(4, 'little') + height.to_bytes(4, 'little')
    ).digest()).digest()
    return h[::-1].hex()


# ---------------------------------------------------------------- encoders (wallet side)
#
# The inverse of the parsers above: every encoder's output parses back to the same fields,
# and the reference vectors re-encode byte for byte (tests/test_asset_issue.py).

def _s(b) -> bytes:
    b = b.encode() if isinstance(b, str) else bytes(b)
    if len(b) > 252:
        raise AssetV2Error('string length')
    return bytes([len(b)]) + b


def _check_hash_field(field: bytes, allow_cidv1: bool = True) -> bytes:
    if not field:
        return b''
    rd = _Reader(field)
    read_hash_field(rd, allow_cidv1)
    rd.end()
    return bytes(field)


def hash_field_from_text(text: str, allow_cidv1: bool = True) -> bytes:
    '''Hash field (H-1) of the text forms users give: Qm... (CIDv0), b... (CIDv1, base32),
    64 hex digits (a txid). Empty text: no hash.'''
    text = (text or '').strip()
    if not text:
        return b''
    if len(text) == 64 and all(c in '0123456789abcdefABCDEF' for c in text):
        return b'\x54\x20' + bytes.fromhex(text)
    if text.startswith('Qm'):
        from .bitcoin import base_decode
        raw = base_decode(text, base=58)
        if raw is None or len(raw) != 34 or raw[:2] != b'\x12\x20':
            raise AssetV2Error('bad CIDv0 hash')
        return raw
    if text[0] == 'b' and allow_cidv1:
        s = text[1:].lower()
        bits, nbits, out = 0, 0, bytearray()
        for ch in s:
            i = _B32.find(ch)
            if i < 0:
                raise AssetV2Error('bad CIDv1 hash')
            bits = (bits << 5) | i
            nbits += 5
            if nbits >= 8:
                nbits -= 8
                out.append((bits >> nbits) & 0xff)
        field = b'\x01\x24' + bytes(out)
        try:
            return _check_hash_field(field)
        except AssetV2Error:
            raise AssetV2Error('bad CIDv1 hash (raw or dag-pb codec, sha2-256 or blake2b-256 digest)')
    raise AssetV2Error('a hash is Qm... (CIDv0), b... (CIDv1) or a 64-digit txid')


def _flags(reissuable, metadata_mutable, remintable, metadata, permanent) -> int:
    return ((FLAG_REISSUABLE if reissuable else 0) | (FLAG_METADATA_MUTABLE if metadata_mutable else 0)
            | (FLAG_REMINTABLE if remintable else 0) | (FLAG_HAS_METADATA if metadata else 0)
            | (FLAG_HAS_PERMANENT if permanent else 0))


def encode_issue(name: str, amount: int, units: int, *, reissuable: bool = False, metadata_mutable: bool = False,
                 remintable: bool = False, metadata: bytes = b'', permanent: bytes = b'') -> bytes:
    '''Data of a Q output, version 2 (6.1).'''
    metadata, permanent = _check_hash_field(metadata), _check_hash_field(permanent)
    data = (bytes([2, _flags(reissuable, metadata_mutable, remintable, metadata, permanent)]) + _s(name)
            + struct.pack('<q', amount) + bytes([units]) + metadata + permanent)
    parse_issue(data)
    return data


def encode_update(op: int, name: str, *, amount: int = 0, units: int = 0xff, reissuable: bool = False,
                  metadata_mutable: bool = False, remintable: bool = False, metadata: bytes = b'',
                  permanent: bytes = b'') -> bytes:
    '''Data of an R output, version 2 (6.2). The three flags are the new values.'''
    metadata, permanent = _check_hash_field(metadata), _check_hash_field(permanent)
    data = (bytes([2, op, _flags(reissuable, metadata_mutable, remintable, metadata, permanent)]) + _s(name)
            + struct.pack('<q', amount) + bytes([units]) + metadata + permanent)
    parse_update(data)
    return data


def encode_mineable(name: str, total: int, per_block: int, *, fund_amount: int = 0, nth_block: int = 10,
                    units: int = 0, hash_field: bytes = b'') -> bytes:
    '''Mineable registration payload (MNBL, version 1, section 9.1).'''
    hash_field = _check_hash_field(hash_field, allow_cidv1=False)
    data = (MAGIC_MINEABLE + bytes([1, 1 if hash_field else 0])
            + struct.pack('<QQQHB', total, per_block, fund_amount, nth_block, units) + _s(name) + hash_field)
    parse_mineable(data)
    return data


def encode_vote_registration(name: str, source: str, options: int, *, units: int = 0, ratio_num: int = 1,
                             ratio_den: int = 1, snapshot_height: int = 0, end_height: int,
                             quorum: int = 1000, threshold: int = 5000, document: bytes = b'',
                             proposal: bytes = b'') -> bytes:
    '''Vote token registration payload (VTKN, version 1, vote-tokens spec section 4).'''
    document = _check_hash_field(document, allow_cidv1=False)
    if proposal and len(proposal) != 32:
        raise AssetV2Error('proposal txid')
    flags = (1 if document else 0) | (2 if proposal else 0)
    data = (MAGIC_VOTE + bytes([1, flags, options, units])
            + struct.pack('<IIIIHH', ratio_num, ratio_den, snapshot_height, end_height, quorum, threshold)
            + _s(name) + _s(source) + document + bytes(proposal))
    parse_vote_registration(data)
    return data


VAULT_REMINTABLE = 0x01
VAULT_UNMELT_BY_VOTE = 0x02
VAULT_ZERO_REMINT_BY_VOTE = 0x04
VAULT_TERMS_BY_VOTE = 0x08
VAULT_METADATA_MUTABLE = 0x10
VAULT_HAS_METADATA = 0x20


def encode_vault_mint(name: str, amount: int, *, units: int = 0, fund: int = 0, reserve: int = 0,
                      flags: int = VAULT_REMINTABLE, period: int = 1440, rate: int = 0, fixed: int = 0,
                      interest_script: bytes = b'', quorum_min: int = 5000, threshold_min: int = 5001,
                      metadata: bytes = b'') -> bytes:
    '''Vault MINT payload (VLT op 1, vault-assets spec section 4), in the field order of the
    reference vectors. The payload output's value is fund + reserve.'''
    metadata = _check_hash_field(metadata)
    flags = (flags & 0x1f) | (VAULT_HAS_METADATA if metadata else 0)
    if not (60 <= period <= 525600) or abs(rate) > 100_000_000 or (rate < 0 < fixed) or (fixed < 0 < rate) \
            or not (1 <= quorum_min <= 10000) or not (5001 <= threshold_min <= 10000) or amount < 1 \
            or fund < 0 or reserve < 0 or units > 8:
        raise AssetV2Error('vault terms')
    if (rate or fixed) and len(interest_script) not in (23, 25):
        raise AssetV2Error('interest address')
    if not (rate or fixed):
        interest_script = b''
    data = (MAGIC_VAULT + bytes([1, 1]) + _s(name) + bytes([flags, units])
            + struct.pack('<qqqIiq', amount, fund, reserve, period, rate, fixed)
            + _s(interest_script) + struct.pack('<HH', quorum_min, threshold_min) + metadata)
    if parse_vault(data)['op'] != 1:
        raise AssetV2Error('vault payload')
    return data
