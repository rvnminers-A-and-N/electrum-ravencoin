'''The count of an asset holder vote, versions 1 and 2, exactly as the node (doc/asset-voting.md of core
feat/qt-voting-v2, sections 3 to 6 and 10; the reference counter contrib/assetvote/assetvote.py).

Pure functions of bytes and numbers, the same on Ravencoin and Evrmore. A light wallet uses them to read its
own holdings at a snapshot (which outputs belong to which holder, and with which weight), to check the
count a server passes through from its node (the tally text and its hash), and for the vectors.

Holders are (type, hash160) with type KEY (1, key hash), SCRIPT (2, script hash) or AUTH (3, token-controlled
P2AH address; version 2 only, for outputs made with assets_v2).
'''
import hashlib
import struct
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from . import bitcoin, constants

KEY, SCRIPT, AUTH = 1, 2, 3
TYPE_NAMES = {KEY: 'key', SCRIPT: 'script', AUTH: 'token_controlled'}
MATURITY = 60
ABSTAIN = 0xffff
COIN = 100_000_000
MAX_MONEY = 21_000_000_000 * COIN

Holder = Tuple[int, bytes]


def _net():
    return constants.net


def is_evrmore() -> bool:
    return _net().__name__.startswith('Evrmore')


def marker() -> bytes:
    return bytes(_net().ASSET_PREFIX)


def assets_on_p2sh_without_v2() -> bool:
    '''Before assets_v2, assets sit on P2SH on Evrmore only (section 3.1).'''
    return is_evrmore()


# ---------------------------------------------------------------- holders and addresses

def holder_address(holder: Optional[Holder]) -> str:
    if holder is None:
        return 'unknown'
    t, h = holder
    if t == KEY:
        return bitcoin.hash160_to_p2pkh(h)
    if t == SCRIPT:
        return bitcoin.hash160_to_p2sh(h)
    return bitcoin.hash160_to_p2ah(h)


def holder_of_address(address: str) -> Optional[Holder]:
    try:
        ver, h = bitcoin.b58_address_to_hash160(address)
    except Exception:
        return None
    net = _net()
    kinds = {net.ADDRTYPE_P2PKH: KEY, net.ADDRTYPE_P2SH: SCRIPT}
    if net.ADDRTYPE_P2AH is not None:
        kinds[net.ADDRTYPE_P2AH] = AUTH
    if ver not in kinds or len(h) != 20:
        return None
    return kinds[ver], bytes(h)


def burn_addresses() -> set:
    '''The burn addresses whose units never vote nor count (section 4): the issue, tag and global burns.'''
    return set(_net().BURN_ADDRESSES)


def eligible(holder: Optional[Holder]) -> bool:
    return holder is not None and holder_address(holder) not in burn_addresses()


def _marker_at(script: bytes, base: int) -> int:
    if len(script) < base + 7 or script[base] != 0xc0:
        return 0
    for start in (base + 2, base + 3):
        if script[start:start + 3] == marker():
            return start
    return 0


def script_holder(script: bytes, v2: bool = False, version: int = 1) -> Optional[Holder]:
    '''The holder of an output script. v2: the output was made in a block with assets_v2; version: the
    payload version of the vote (a token-controlled holder exists only for version 2).'''
    script = bytes(script)
    if (version >= 2 and v2 and script[:3] == b'\x76\xa9\x14' and script[23:25] == b'\x87\x77'
            and (len(script) == 25 or _marker_at(script, 25))):
        return AUTH, script[3:23]
    if script[:3] == b'\x76\xa9\x14' and script[23:25] == b'\x88\xac' and (len(script) == 25 or _marker_at(script, 25)):
        return KEY, script[3:23]
    if script[:2] == b'\xa9\x14' and script[22:23] == b'\x87' and \
            (len(script) == 23 or ((assets_on_p2sh_without_v2() or v2) and _marker_at(script, 23))):
        return SCRIPT, script[2:22]
    return None


def asset_output(script: bytes, v2: bool = False, version: int = 1) -> Optional[Tuple[Optional[Holder], str, int]]:
    '''(holder, name, amount) of an asset output, or None. With assets_v2 the records Q (issue, version 2)
    and R (update, version 2) count too.'''
    script = bytes(script)
    at = 0
    if (assets_on_p2sh_without_v2() or v2) and script[:2] == b'\xa9\x14' and script[22:23] == b'\x87':
        at = _marker_at(script, 23)
    at = at or _marker_at(script, 25)
    if not at or len(script) <= at + 4:
        return None
    letter = script[at + 3:at + 4]
    data = script[at + 4:]
    if v2 and letter in (b'Q', b'R'):
        header = 2 if letter == b'Q' else 3
        if len(data) <= header or data[0] != 2:
            return None
        data = data[header:]
    elif letter not in (b'q', b't', b'r', b'o'):
        return None
    n = data[0]
    if n >= 253 or len(data) < 1 + n:
        return None
    name = data[1:1 + n].decode('latin-1')
    if letter == b'o':
        amount = COIN
    else:
        if len(data) < 9 + n:
            return None
        amount = struct.unpack('<q', data[1 + n:9 + n])[0]
    if not 0 <= amount <= MAX_MONEY:
        return None
    return script_holder(script, v2, version), name, amount


def freeze_output(script: bytes, v2: bool = False) -> Optional[Tuple[Optional[Holder], str, bool]]:
    '''(holder or None for a global freeze, restricted asset, flag) of a freeze output, or None. With
    assets_v2 the typed forms c0 15 02 (script hash) and c0 15 03 (token-controlled) count too.'''
    script = bytes(script)
    if len(script) > 23 and script[:2] == b'\xc0\x14':
        who, data = (KEY, script[2:22]), script[23:]
    elif v2 and len(script) > 24 and script[:2] == b'\xc0\x15' and script[2] in (2, 3):
        who, data = (SCRIPT if script[2] == 2 else AUTH, script[3:23]), script[24:]
    elif len(script) > 6 and script[:3] == b'\xc0\x50\x50':
        who, data = None, script[4:]
    else:
        return None
    n = data[0]
    if n >= 253 or len(data) < n + 2 or data[n + 1] > 1 or data[1:2] != b'$' or n < 1:
        return None
    return who, data[1:1 + n].decode('latin-1'), data[n + 1] == 1


# ---------------------------------------------------------------- choices

def version_of(p: dict) -> int:
    return int(p.get('version', 1))


def is_abstain(p: dict, choice: int) -> bool:
    return choice == (0 if p['method'] == 'approval' else ABSTAIN)


def choice_valid(p: dict, choice: int) -> bool:
    if is_abstain(p, choice):
        return True
    return choice >> p['options'] == 0 if p['method'] == 'approval' else choice < p['options']


def approves(p: dict, choice: int, option: int) -> bool:
    if is_abstain(p, choice):
        return False
    return bool(choice >> option & 1) if p['method'] == 'approval' else choice == option


# ---------------------------------------------------------------- the count

def count(p: dict, holders: Dict[Optional[Holder], int], votes: List[list], frozen: Iterable[Holder] = (),
          global_freeze: bool = False) -> dict:
    '''votes: [holder, choice, id, status or None] in chain order; the statuses are filled in.'''
    frozen = set(frozen)
    weight = {h: a for h, a in holders.items() if a and eligible(h)}
    stopped = {h for h in weight if global_freeze or h in frozen}
    frozen_total = sum(weight.pop(h) for h in stopped)
    last = {}
    for v in votes:
        if v[3] is not None:
            continue
        if v[0] not in weight:
            v[3] = 'frozen' if v[0] in stopped else 'no-weight'
            continue
        if v[0] in last:
            last[v[0]][3] = 'superseded'
        v[3] = 'counted'
        last[v[0]] = v
    options, abstain, cast = [0] * p['options'], 0, 0
    for h, v in last.items():
        cast += weight[h]
        if is_abstain(p, v[1]):
            abstain += weight[h]
        for i in range(p['options']):
            if approves(p, v[1], i):
                options[i] += weight[h]
    total_eligible = sum(weight.values())
    quorum = cast > 0 and cast * 10000 >= total_eligible * p['quorum']
    passed = [quorum and o > 0 and o * 10000 >= (cast - abstain) * p['threshold'] for o in options]
    best = max(options)
    winner = options.index(best) if best > 0 and options.count(best) == 1 else None
    return {'weight': weight, 'eligible': total_eligible, 'total': sum(holders.values()), 'frozen': frozen_total,
            'votes': last, 'options': options, 'abstain': abstain, 'cast': cast, 'quorum': quorum,
            'passed': passed, 'winner': winner, 'result': winner is not None and passed[winner]}


def snapshot_hash(weight: Dict[Holder, int]) -> str:
    lines = sorted((holder_address(h), a) for h, a in weight.items())
    return hashlib.sha256(''.join('%s %d\n' % x for x in lines).encode()).hexdigest()


def tally_text(genesis: str, rec: dict, p: dict, snapshot_block: str, t: dict) -> str:
    '''The node's tally text; its first line names the payload version ("assetvote-tally 2").'''
    out = ['assetvote-tally %d' % version_of(p), 'genesis ' + genesis,
           'proposal %s %d %s' % (rec['txid'], rec['height'], rec['hash']),
           'asset ' + p['asset_name'], 'snapshot %d %s' % (p['snapshot_height'], snapshot_block),
           'window %d %d' % (max(rec['height'], p['snapshot_height']) + MATURITY, p['end_height']),
           'supply %d %d %d' % (t['total'], t['eligible'], t['frozen']),
           'holders %d %s' % (len(t['weight']), snapshot_hash(t['weight']))]
    for address, h in sorted((holder_address(h), h) for h in t['votes']):
        v = t['votes'][h]
        out.append('vote %s %d %d %s' % (address, t['weight'][h], v[1], v[2]))
    for i, o in enumerate(t['options']):
        out.append('option %d %d %s' % (i, o, 'passed' if t['passed'][i] else 'not-passed'))
    out += ['abstain %d' % t['abstain'], 'cast %d %d' % (t['cast'], len(t['votes'])),
            'quorum ' + ('yes' if t['quorum'] else 'no'),
            'winner ' + ('none' if t['winner'] is None else str(t['winner'])),
            'result ' + ('passed' if t['result'] else 'not-passed')]
    return '\n'.join(out) + '\n'


def tally_hash(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def tally_version(text: str) -> Optional[int]:
    '''The payload version a tally text is of (its first line), or None.'''
    first = (text or '').split('\n', 1)[0]
    if first.startswith('assetvote-tally '):
        try:
            return int(first.split()[1])
        except ValueError:
            return None
    return None
