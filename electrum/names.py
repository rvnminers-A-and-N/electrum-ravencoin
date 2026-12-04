'''Names, phase 1 (names-spec.md; the node's src/assets/names.cpp of feat/names).

A name is a root asset LABEL.RVN (LABEL.EVR on Evrmore) or a sub-asset of one. It resolves to the
address of its record, if the record counts, else to the holder of its owner token NAME!. A record
is one OP_RETURN "NMR" 01 entries... in the transaction that made the current NAME! output, and it
counts only if that transaction spent the previous NAME! output from the same address it pays the
new one to (C-1, the holder sent the token to itself).

The wallet asks the server (protocol 1.15, blockchain.name.resolve), then checks what it can itself:
the owner token output is in a block (SPV) and pays NAME! to the holder, and a record the server
calls valid is in that transaction and passes C-1 against the spent output. Sending to a name needs
the resolved address confirmed (W-1, W-2) and resolves again right before signing.
'''
import unicodedata
from typing import TYPE_CHECKING, Dict, List, Optional, Tuple

from . import bitcoin, constants
from .bitcoin import COIN, construct_script, opcodes
from .transaction import PartialTxOutput, Transaction, script_GetOp
from .util import UserFacingException

if TYPE_CHECKING:
    from .wallet import Abstract_Wallet

RECORD_MAGIC = b'NMR'
RECORD_VERSION = 1
RECORD_ADDR, RECORD_XADDR, RECORD_HASH = 1, 2, 3
MAX_RECORD_BYTES = 80
MAX_NAME_ROOT_LENGTH = 30
RECENT_MOVE_BLOCKS = 60


class NameError_(UserFacingException):
    pass


def suffix() -> str:
    return '.' + constants.net.ASSET_PREFIX.decode().upper()


def _label_text(s: str) -> bool:
    if not s or s[0] == '_' or s[-1] == '_' or '__' in s:
        return False
    return all('A' <= c <= 'Z' or '0' <= c <= '9' or c == '_' for c in s)


def looks_like_name(text: str) -> bool:
    t = (text or '').strip().upper()
    root = t.split('/', 1)[0]
    return len(root) > len(suffix()) and root.endswith(suffix())


_LOOKALIKE = {
    0x0410: 'A', 0x0412: 'B', 0x0415: 'E', 0x041A: 'K', 0x041C: 'M', 0x041D: 'H', 0x041E: 'O', 0x0420: 'P',
    0x0421: 'C', 0x0422: 'T', 0x0423: 'Y', 0x0425: 'X', 0x0405: 'S', 0x0406: 'I', 0x0408: 'J', 0x04AE: 'Y',
    0x04C0: 'I', 0x0417: '3', 0x0430: 'A', 0x0432: 'B', 0x0435: 'E', 0x043A: 'K', 0x043C: 'M', 0x043D: 'H',
    0x043E: 'O', 0x0440: 'P', 0x0441: 'C', 0x0442: 'T', 0x0443: 'Y', 0x0445: 'X', 0x0455: 'S', 0x0456: 'I',
    0x0458: 'J', 0x04CF: 'L', 0x0501: 'D', 0x051B: 'Q', 0x051D: 'W', 0x0391: 'A', 0x0392: 'B', 0x0395: 'E',
    0x0396: 'Z', 0x0397: 'H', 0x0399: 'I', 0x039A: 'K', 0x039C: 'M', 0x039D: 'N', 0x039F: 'O', 0x03A1: 'P',
    0x03A4: 'T', 0x03A5: 'Y', 0x03A7: 'X', 0x03B1: 'A', 0x03B9: 'I', 0x03BA: 'K', 0x03BD: 'V', 0x03BF: 'O',
    0x03C1: 'P', 0x03C4: 'T', 0x03C5: 'U', 0x03C7: 'X', 0x0131: 'I', 0x0130: 'I', 0x01C0: 'L', 0x0261: 'G',
    0x1E9E: 'B', 0x00DF: 'B', 0x2160: 'I', 0x2164: 'V', 0x2169: 'X', 0x216C: 'L', 0x216D: 'C', 0x216E: 'D',
    0x216F: 'M', 0x2170: 'I', 0x2174: 'V', 0x2179: 'X', 0x217C: 'L', 0x217D: 'C', 0x217E: 'D', 0x217F: 'M',
    0x2024: '.', 0xFF0E: '.', 0x3002: '.', 0x2215: '/', 0x2044: '/', 0xFF0F: '/', 0x2010: '_', 0x2011: '_',
    0x2013: '_', 0xFF3F: '_',
}


def ascii_lookalike(text: str) -> Tuple[str, int]:
    '''The ASCII text a string with look-alike characters imitates, and how many there are ('' if none
    or if a character is not in the table): the node's AsciiLookalike.'''
    out, n = [], 0
    for ch in text:
        cp = ord(ch)
        if cp < 0x80:
            out.append(ch)
            continue
        n += 1
        if 0xFF01 <= cp <= 0xFF5E:
            out.append(chr(cp - 0xFF01 + 0x21))
            continue
        if cp not in _LOOKALIKE:
            return '', n
        out.append(_LOOKALIKE[cp])
    if n == 0:
        return '', 0
    return ''.join(out).upper(), n


def parse_name(text: str) -> str:
    '''The canonical form, or NameError_ with the node's texts (N-1, N-2, H-3).'''
    from .asset import get_error_for_asset_typed, AssetType
    t = (text or '').strip()
    if any(ord(c) >= 0x80 for c in t):
        look, n = ascii_lookalike(t)
        if look:
            raise NameError_(f'Not a name: {n} character(s) are not A-Z, 0-9 or _ although they look like it; the text looks like {look}')
        raise NameError_('Not a name: only A-Z, 0-9, _ and one suffix are allowed')
    t = t.upper()
    sfx = suffix()
    if not looks_like_name(t):
        raise NameError_(f'Not a name: names end in {sfx} (like ALICE{sfx})')
    root = t.split('/', 1)[0]
    label = root[:-len(sfx)]
    if not _label_text(label):
        raise NameError_(f'Not a name: the part before {sfx} is A-Z, 0-9 and _ only (no dot, no _ at either end, no __)')
    if len(label) > MAX_NAME_ROOT_LENGTH - len(sfx):
        raise NameError_(f'Not a name: at most {MAX_NAME_ROOT_LENGTH - len(sfx)} characters before {sfx}')
    err = get_error_for_asset_typed(root, AssetType.ROOT)
    if err:
        raise NameError_(f'Not a name: {root} is not a valid root asset name ({err})')
    if len(t) > len(root):
        for part in t[len(root) + 1:].split('/'):
            if not _label_text(part):
                raise NameError_('Not a name: each part after / is A-Z, 0-9 and _ only (no dot, no _ at either end, no __)')
        err = get_error_for_asset_typed(t, AssetType.SUB)
        if err:
            raise NameError_(f'Not a name: {t} is not a valid sub-asset name ({err})')
    return t


def is_name_owner_token(asset: Optional[str]) -> bool:
    if not asset or not asset.endswith('!'):
        return False
    try:
        return parse_name(asset[:-1]) == asset[:-1]
    except NameError_:
        return False


def skeleton(text: str) -> str:
    '''H-1: 0->O, 1->I, L->I, 5->S, 2->Z, 8->B, 6->G, RN->M, VV->W, left to right.'''
    t, s, i = text.upper(), [], 0
    table = {'0': 'O', '1': 'I', 'L': 'I', '5': 'S', '2': 'Z', '8': 'B', '6': 'G'}
    while i < len(t):
        if t[i:i + 2] == 'RN':
            s.append('M'); i += 2; continue
        if t[i:i + 2] == 'VV':
            s.append('W'); i += 2; continue
        s.append(table.get(t[i], t[i])); i += 1
    return ''.join(s)


def are_confusable(a: str, b: str) -> bool:
    return a.upper() != b.upper() and skeleton(a) == skeleton(b)


# ---------------------------------------------------------------- records

def _chain_code(s: str) -> bool:
    return 2 <= len(s) <= 10 and all('A' <= c <= 'Z' or '0' <= c <= '9' for c in s)


def _foreign_text(s: str) -> bool:
    return bool(s) and all(0x21 <= ord(c) <= 0x7e for c in s)


def encode_record(record: dict) -> bytes:
    '''Record bytes for {"address", "xaddr": {CHAIN: address}, "ipfs_hash" or "txid"}; {} is the empty record.'''
    unknown = set(record) - {'address', 'xaddr', 'ipfs_hash', 'txid'}
    if unknown:
        raise NameError_(f'Record: unknown keys {", ".join(sorted(unknown))}')
    if 'ipfs_hash' in record and 'txid' in record:
        raise NameError_('Record: ipfs_hash or txid, not both')
    data = bytearray(RECORD_MAGIC + bytes([RECORD_VERSION]))
    if record.get('address'):
        a = record['address']
        if not bitcoin.is_address(a):
            raise NameError_('Record: not an address of this chain: ' + a)
        t, h = bitcoin.b58_address_to_hash160(a)
        net = constants.net
        kind = 0 if t == net.ADDRTYPE_P2PKH else 1 if t == net.ADDRTYPE_P2SH else 2 if t == net.ADDRTYPE_P2AH else None
        if kind is None:
            raise NameError_('Record: not an address of this chain: ' + a)
        data += bytes([RECORD_ADDR, 21, kind]) + h
    for chain, addr in sorted((record.get('xaddr') or {}).items()):
        if not _chain_code(chain):
            raise NameError_('Record: a chain code is 2 to 10 of A-Z and 0-9: ' + chain)
        if not _foreign_text(addr):
            raise NameError_(f'Record: the address for {chain} must be printable ASCII without spaces')
        v = f'{chain}:{addr}'.encode()
        if len(v) > 255:
            raise NameError_('Record: entry too long')
        data += bytes([RECORD_XADDR, len(v)]) + v
    h = record.get('ipfs_hash') or record.get('txid')
    if h:
        if record.get('txid'):
            raw = bytes.fromhex(h) if len(h) == 64 else b''
        else:
            from .bitcoin import base_decode
            try:
                raw = base_decode(h, base=58)
            except Exception:
                raw = b''
            if len(raw) == 34 and raw[:2] != b'\x12\x20':
                raw = b''
        if len(raw) not in (32, 34):
            raise NameError_('Record: hash must be an IPFS CIDv0 (Qm...) or a txid')
        data += bytes([RECORD_HASH, len(raw)]) + raw
    if len(data) > MAX_RECORD_BYTES:
        raise NameError_(f'Record: {len(data)} bytes, at most {MAX_RECORD_BYTES} fit in one transaction; '
                         'put the rest in an IPFS record and give its hash')
    return bytes(data)


def decode_record(data: bytes) -> dict:
    if len(data) < 4 or data[:3] != RECORD_MAGIC:
        raise NameError_('no record magic')
    if data[3] != RECORD_VERSION:
        raise NameError_(f'record version {data[3]} not known')
    if len(data) > MAX_RECORD_BYTES:
        raise NameError_('record too long')
    rec, seen, unknown, i = {}, set(), [], 4
    net = constants.net
    while i < len(data):
        if i + 2 > len(data):
            raise NameError_('entry cut short')
        typ, ln = data[i], data[i + 1]
        i += 2
        if i + ln > len(data):
            raise NameError_('entry longer than the record')
        v = data[i:i + ln]
        i += ln
        if typ == RECORD_ADDR:
            if typ in seen:
                raise NameError_('two address entries')
            if ln != 21 or v[0] > 2:
                raise NameError_('bad address entry')
            at = [net.ADDRTYPE_P2PKH, net.ADDRTYPE_P2SH, net.ADDRTYPE_P2AH][v[0]]
            if at is None:
                raise NameError_('bad address entry')
            rec['address'] = bitcoin.hash160_to_b58_address(bytes(v[1:]), at)
        elif typ == RECORD_XADDR:
            s = bytes(v).decode('ascii', 'replace')
            chain, _, addr = s.partition(':')
            if not _ or not _chain_code(chain) or not _foreign_text(addr):
                raise NameError_('bad other-chain entry')
            x = rec.setdefault('xaddr', {})
            if chain in x:
                raise NameError_('two entries for chain ' + chain)
            x[chain] = addr
        elif typ == RECORD_HASH:
            if typ in seen:
                raise NameError_('two hash entries')
            if ln == 34 and v[:2] == b'\x12\x20':
                from .bitcoin import base_encode
                rec['ipfs_hash'] = base_encode(bytes(v), base=58)
            elif ln == 32:
                rec['txid'] = bytes(v).hex()
            else:
                raise NameError_('bad hash entry')
        else:
            unknown.append(typ)
        seen.add(typ)
    if unknown:
        rec['unknown_entry_types'] = unknown
    return rec


def record_script(record: dict) -> bytes:
    return bytes.fromhex(construct_script([opcodes.OP_RETURN, encode_record(record)]))


def record_from_script(spk: bytes) -> Optional[bytes]:
    '''The record bytes of an OP_RETURN "NMR"... output, or None.'''
    if len(spk) < 2 or spk[0] != opcodes.OP_RETURN:
        return None
    try:
        ops = list(script_GetOp(spk[1:]))
    except Exception:
        return None
    if len(ops) != 1 or ops[0][0] > opcodes.OP_PUSHDATA4 or not ops[0][1] or ops[0][1][:3] != RECORD_MAGIC:
        return None
    return ops[0][1]


# ---------------------------------------------------------------- resolution

def _owner_output(tx: Transaction, owner_token: str):
    outs = [(i, o) for i, o in enumerate(tx.outputs()) if o.asset == owner_token]
    return outs


async def verify_resolution(network, res: dict) -> List[str]:
    '''Check a server's resolve result: the owner-token output is in a block of our chain (SPV) and
    pays NAME! to the holder; a record called valid is in that transaction and passes C-1 (the
    spent NAME! output was at the same address). Returns the problems found; empty if none.'''
    from .verifier import verify_tx_is_in_block
    problems = []
    owner = res.get('owner_token')
    txid, _, vout = (res.get('owner_outpoint') or '').partition(':')
    height = int(res.get('owner_height') or 0)
    if not txid or not vout:
        return ['the server gave no owner-token outpoint']
    raw = await network.get_transaction(txid)
    tx = Transaction(raw)
    if tx.txid() != txid:
        return ['the owner-token transaction does not match its txid']
    try:
        o = tx.outputs()[int(vout)]
    except IndexError:
        return ['the owner-token output does not exist']
    if o.asset != owner or o.address != res.get('holder'):
        problems.append(f'the owner-token output is not {owner} at {res.get("holder")}')
    if height > 0:
        try:
            merkle = await network.get_merkle_for_transaction(txid, height)
            header = network.blockchain().read_header(height)
            if header is None:
                problems.append(f'no header at {height} yet')
            else:
                verify_tx_is_in_block(txid, merkle['merkle'], merkle['pos'], header, height)
        except Exception as e:
            problems.append(f'the owner-token transaction is not proven in block {height}: {e}')
    else:
        problems.append('the owner-token output is not confirmed')
    if res.get('record_status') == 'valid':
        recs = [record_from_script(x.scriptpubkey) for x in tx.outputs()]
        recs = [r for r in recs if r is not None]
        if len(recs) != 1:
            problems.append('the record the server calls valid is not in the owner-token transaction')
        else:
            mine = decode_record(recs[0])
            srv = dict(res.get('record') or {})
            if (mine.get('address') or None) != (srv.get('address') or None) or (mine.get('xaddr') or {}) != (srv.get('xaddr') or {}):
                problems.append('the record differs from the one in the transaction')
            spent = None
            for txin in tx.inputs():
                ptx = Transaction(await network.get_transaction(txin.prevout.txid.hex()))
                po = ptx.outputs()[txin.prevout.out_idx]
                if po.asset == owner:
                    spent = po
                    break
            if spent is None:
                problems.append('the record transaction spends no owner token')
            elif spent.address != o.address:
                problems.append('C-1: the owner token came from another address, so the record does not count')
    elif res.get('record_status') == 'none' and res.get('source') == 'record':
        problems.append('a record source without a record')
    addr = (res.get('record') or {}).get('address') if res.get('source') == 'record' else res.get('holder')
    if addr != res.get('address'):
        problems.append('the address does not follow from the holder and the record')
    return problems


async def resolve(network, name: str, *, verify: bool = True) -> dict:
    canonical = parse_name(name)
    try:
        res = await network.name_resolve(canonical)
    except Exception as e:
        raise _not_registered_error(canonical, e) from e
    res = dict(res)
    if verify:
        problems = await verify_resolution(network, res)
        res['checked'] = not problems
        if problems:
            res['warnings'] = list(res.get('warnings') or []) + ['Not confirmed by the wallet: ' + p for p in problems]
    return res


def _not_registered_error(canonical: str, e: Exception) -> Exception:
    '''The server's "Name not registered" error, rebuilt from checked parts only (its text is untrusted):
    the look-alikes it names are kept if they are names and do look like this one.'''
    from .network import UntrustedServerReturnedError
    orig = getattr(e, 'original_exception', None) if isinstance(e, UntrustedServerReturnedError) else None
    text = str(getattr(orig, 'message', '') or '')
    if not text.startswith('Name not registered'):
        return e
    look = []
    if '(registered names that look alike: ' in text:
        for part in text.split('(registered names that look alike: ', 1)[1].rstrip(')').split(','):
            try:
                n = parse_name(part.strip())
            except Exception:
                continue
            if are_confusable(n.split('.')[0], canonical.split('.')[0]) and n != canonical:
                look.append(n)
    msg = f'Name not registered: {canonical}'
    if look:
        msg += f' (registered names that look alike: {", ".join(look[:10])})'
    return NameError_(msg)


def confirm_text(res: dict) -> str:
    src = 'record' if res.get('source') == 'record' else 'owner-token holder'
    lines = [f'{res["name"]} -> {res["address"]} ({src})']
    for w in res.get('warnings') or []:
        lines.append('Warning: ' + w)
    if res.get('confusable_with'):
        lines.append('Registered names that look alike: ' + ', '.join(res['confusable_with']))
    return '\n'.join(lines)


def address_book_lookalikes(wallet: 'Abstract_Wallet', name: str) -> List[str]:
    '''H-5: names sent to before (address book labels) that look like this one.'''
    out = []
    for key, (typ, label) in list(wallet.contacts.items()):
        if looks_like_name(label) and label.upper() != name.upper() and are_confusable(label.split('.')[0], name.split('.')[0]):
            out.append(label)
    return out


async def resolve_for_send(network, wallet: 'Abstract_Wallet', name: str, expected_address: Optional[str]) -> dict:
    '''W-1: the resolved address, if it equals expected_address; else NameError_ naming the resolved
    address and the warnings (nothing is sent).'''
    res = await resolve(network, name)
    look = address_book_lookalikes(wallet, res['name']) if wallet else []
    if look:
        res['warnings'] = list(res.get('warnings') or []) + [f'You sent to {", ".join(look)} before; this is {res["name"]}']
    if not res.get('checked'):
        raise NameError_(confirm_text(res) + '\nThe wallet could not confirm the server\'s answer: not sending.')
    if expected_address is None or expected_address != res['address']:
        raise NameError_(f'Refused to send: {res["name"]} resolves to {res["address"]}; give it as expected_address '
                         f'to confirm.\n' + confirm_text(res))
    return res


def remember_send(wallet: 'Abstract_Wallet', txid: str, name: str, address: str) -> None:
    '''W-3: the name with the transaction and as the address book label.'''
    wallet.set_label(txid, f'{name} ({address})')
    try:
        wallet.contacts[address] = ('address', name)
    except Exception:
        pass


# ---------------------------------------------------------------- transactions

def held_names(wallet: 'Abstract_Wallet') -> Dict[str, object]:
    '''Names whose owner token the wallet holds: name -> the coin.'''
    out = {}
    for c in wallet.get_utxos():
        if is_name_owner_token(c.asset):
            out[c.asset[:-1]] = c
    return out


def make_record_tx(wallet: 'Abstract_Wallet', name: str, record: dict, *, fee=None):
    '''setnamerecord: NAME! back to the same address (C-1) with the record in an OP_RETURN.'''
    from .vote_vault import make_custom_tx
    name = parse_name(name)
    coin = held_names(wallet).get(name)
    if coin is None:
        raise NameError_(f'This wallet does not hold {name}!')
    spk = record_script(record)
    outs = [PartialTxOutput.from_address_and_value(coin.address, coin.value_sats(asset_aware=True), asset=name + '!'),
            PartialTxOutput(scriptpubkey=spk, value=0)]
    return make_custom_tx(wallet, inputs=[coin], outputs=outs, fee=fee)


def make_register_tx(wallet: 'Abstract_Wallet', name: str, *, to_address: str = None, fee=None):
    '''registername: issue LABEL.RVN with 1 unit, 0 decimals, not reissuable, no IPFS (N-5), or a
    sub-name with the parent's owner token spent and sent back to where it was (N-5a).'''
    from .asset import generate_create_script, generate_owner_script
    from .vote_vault import make_custom_tx
    from .transaction import PartialTransaction
    name = parse_name(name)
    net = constants.net
    sub = '/' in name
    to_address = to_address or wallet.get_receiving_address()
    if sub:
        parent = name.rsplit('/', 1)[0]
        pcoin = held_names(wallet).get(parent)
        if pcoin is None:
            raise NameError_(f'This wallet does not hold {parent}!, which a sub-name needs')
        burn_addr, burn = net.BURN_ADDRESSES.IssueSubAssetBurnAddress, net.BURN_AMOUNTS.IssueSubAssetBurnAmount
        fixed_in = [pcoin]
        fixed_out = [PartialTxOutput(scriptpubkey=bytes.fromhex(bitcoin.address_to_script(burn_addr)), value=int(burn * COIN)),
                     PartialTxOutput.from_address_and_value(pcoin.address, pcoin.value_sats(asset_aware=True), asset=parent + '!')]
    else:
        burn_addr, burn = net.BURN_ADDRESSES.IssueAssetBurnAddress, net.BURN_AMOUNTS.IssueAssetBurnAmount
        fixed_in = []
        fixed_out = [PartialTxOutput(scriptpubkey=bytes.fromhex(bitcoin.address_to_script(burn_addr)), value=int(burn * COIN))]
    tail = [PartialTxOutput(scriptpubkey=bytes.fromhex(generate_owner_script(to_address, name)), value=0),
            PartialTxOutput(scriptpubkey=bytes.fromhex(generate_create_script(to_address, name, COIN, 0, False, None)), value=0)]
    # the issue outputs must come last: build with room for them, then move the change before them
    extra = sum(len(o.serialize_to_network()) for o in tail)
    from .vote_vault import _fee_rate_estimator
    est = _fee_rate_estimator(wallet, fee)
    tx = make_custom_tx(wallet, inputs=fixed_in, outputs=fixed_out, fee=lambda size: est(size + extra))
    tx = PartialTransaction.from_io(list(tx.inputs()), list(tx.outputs()) + tail, locktime=tx.locktime, BIP69_sort=False)
    tx.set_rbf(True)
    tx.add_info_from_wallet(wallet)
    return tx
