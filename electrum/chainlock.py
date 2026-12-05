# ChainLocks of native masternodes (core feat/native-masternodes).
#
# The wallet trusts a ChainLock only when it is carried in a coinbase it has checked against its own
# headers: consensus checks a coinbase ChainLock (exactly one OP_RETURN "clsg" + CLSIG output, exact
# encoding, an ancestor at most 576 blocks below, signed by that period's signing set), so such a lock is
# backed by work. The node's best lock that the server reports (newer, from P2P) is shown, never trusted.

import struct
from typing import Optional, Sequence, NamedTuple, TYPE_CHECKING

from .bitcoin import opcodes
from .util import bfh

if TYPE_CHECKING:
    from .interface import Interface


CBCHAINLOCK_MAGIC = b'clsg'
CBCHAINLOCK_MAX_DEPTH = 576
BLS_SIGNATURE_SIZE = 96
MAX_SIGNERS = 400


class ChainLockError(Exception):
    pass


class ChainLock(NamedTuple):
    height: int
    block_hash: str
    base_hash: str
    signers: int
    set_size: int


def _read_compact_size(b: bytes, i: int):
    n = b[i]
    if n < 253:
        return n, i + 1
    if n == 253:
        return struct.unpack_from('<H', b, i + 1)[0], i + 3
    if n == 254:
        return struct.unpack_from('<I', b, i + 1)[0], i + 5
    return struct.unpack_from('<Q', b, i + 1)[0], i + 9


def decode_clsig(data: bytes) -> ChainLock:
    '''Decode a serialized CLSIG; ChainLockError unless it decodes exactly (as core requires).'''
    data = bytes(data)
    try:
        height, = struct.unpack_from('<i', data, 0)
        block_hash, base_hash = data[4:36], data[36:68]
        if len(base_hash) != 32:
            raise ChainLockError('short CLSIG')
        n, i = _read_compact_size(data, 68)
    except (struct.error, IndexError):
        raise ChainLockError('short CLSIG') from None
    if n > MAX_SIGNERS:
        raise ChainLockError('CLSIG signer bitmap too large')
    nbytes = (n + 7) // 8
    bitmap, sig = data[i:i + nbytes], data[i + nbytes:]
    if len(bitmap) != nbytes or len(sig) != BLS_SIGNATURE_SIZE:
        raise ChainLockError('CLSIG does not decode exactly')
    signers = sum(1 for k in range(n) if bitmap[k // 8] >> (k % 8) & 1)
    return ChainLock(height, block_hash[::-1].hex(), base_hash[::-1].hex(), signers, n)


def _single_push(script: bytes):
    if len(script) < 2 or script[0] != opcodes.OP_RETURN:
        return None
    op, i = script[1], 2
    if 0 < op < opcodes.OP_PUSHDATA1:
        n = op
    elif op == opcodes.OP_PUSHDATA1 and len(script) >= 3:
        n, i = script[2], 3
    elif op == opcodes.OP_PUSHDATA2 and len(script) >= 4:
        n, i = struct.unpack_from('<H', script, 2)[0], 4
    elif op == opcodes.OP_PUSHDATA4 and len(script) >= 6:
        n, i = struct.unpack_from('<I', script, 2)[0], 6
    else:
        return None
    data = script[i:i + n]
    if len(data) != n:
        return None
    return data, i + n == len(script)


def coinbase_clsig(scripts: Sequence[bytes]) -> Optional[ChainLock]:
    '''The ChainLock carried by a coinbase with these output scripts, None if none. ChainLockError for a
    carrier core refuses (two of them, bytes after the push, a CLSIG that does not decode exactly).'''
    found = None
    for script in scripts:
        push = _single_push(bytes(script))
        if push is None:
            continue
        data, exact = push
        if len(data) < 4 or data[:4] != CBCHAINLOCK_MAGIC:
            continue
        if found is not None:
            raise ChainLockError('more than one coinbase ChainLock')
        if not exact:
            raise ChainLockError('bytes after the coinbase ChainLock')
        found = decode_clsig(data[4:])
    return found


def _check_hash(v, what):
    if not isinstance(v, str) or len(v) != 64:
        raise ChainLockError(f'{what}: not a hash')
    bfh(v)
    return v


def _check_int(v, what, minimum=0):
    if not isinstance(v, int) or isinstance(v, bool) or v < minimum:
        raise ChainLockError(f'{what}: not an integer')
    return v


def parse_reported(res) -> tuple:
    '''Check a blockchain.clsig result: (node lock dict or None, coinbase dict or None).'''
    if not isinstance(res, dict):
        raise ChainLockError('blockchain.clsig: not an object')
    node, cb = res.get('node'), res.get('coinbase')
    if node is not None:
        if not isinstance(node, dict):
            raise ChainLockError('node: not an object')
        _check_int(node.get('height'), 'node.height')
        _check_hash(node.get('block_hash'), 'node.block_hash')
    if cb is not None:
        if not isinstance(cb, dict):
            raise ChainLockError('coinbase: not an object')
        _check_int(cb.get('height'), 'coinbase.height')
        _check_hash(cb.get('block_hash'), 'coinbase.block_hash')
        _check_int(cb.get('carrier_height'), 'coinbase.carrier_height', 1)
        _check_hash(cb.get('tx_hash'), 'coinbase.tx_hash')
        if not (0 < cb['carrier_height'] - cb['height'] <= CBCHAINLOCK_MAX_DEPTH):
            raise ChainLockError('coinbase: the lock is not 1..576 blocks below its carrier')
    return node, cb


async def verify_coinbase_lock(interface: 'Interface', cb: dict) -> ChainLock:
    '''Check a coinbase lock the server named against our headers: the coinbase is in the carrier block
    (merkle proof at position 0), it carries exactly that lock, and the locked block is our header.'''
    from .verifier import verify_tx_is_in_block
    from .transaction import Transaction
    chain = interface.blockchain
    carrier_height, tx_hash = cb['carrier_height'], cb['tx_hash']
    header = chain.read_header(carrier_height)
    if header is None:
        raise ChainLockError(f'no header at the carrier height {carrier_height}')
    merkle = await interface.get_merkle_for_transaction(tx_hash, carrier_height)
    if merkle['pos'] != 0 or merkle['block_height'] != carrier_height:
        raise ChainLockError('the carrier is not the coinbase of that block')
    verify_tx_is_in_block(tx_hash, merkle['merkle'], 0, header, carrier_height)
    tx = Transaction(await interface.get_transaction(tx_hash))
    lock = coinbase_clsig([o.scriptpubkey for o in tx.outputs()])
    if lock is None:
        raise ChainLockError('the coinbase carries no ChainLock')
    if lock.height != cb['height'] or lock.block_hash != cb['block_hash']:
        raise ChainLockError('the coinbase carries another ChainLock than the server named')
    if not (0 < carrier_height - lock.height <= CBCHAINLOCK_MAX_DEPTH):
        raise ChainLockError('the lock is not 1..576 blocks below its carrier')
    if chain.get_hash(lock.height) != lock.block_hash:
        raise ChainLockError('the locked block is not in our chain')
    return lock
