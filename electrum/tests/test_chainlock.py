import asyncio
import struct
import threading
import time
from types import SimpleNamespace

from electrum import chainlock as cl
from electrum.address_synchronizer import AddressSynchronizer
from electrum.network import Network
from electrum.transaction import Transaction
from electrum.util import TxMinedInfo
from electrum.wallet import Abstract_Wallet

from . import ElectrumTestCase

LOCKED = bytes(range(32))           # internal byte order
BASE = b'\xbb' * 32


def clsig(height=30, block=LOCKED, base=BASE, signers=(1, 1, 1, 1, 0)):
    bitmap = bytearray((len(signers) + 7) // 8)
    for i, s in enumerate(signers):
        if s:
            bitmap[i // 8] |= 1 << (i % 8)
    return struct.pack('<i', height) + block + base + bytes([len(signers)]) + bytes(bitmap) + b'\x11' * 96


def carrier(data):
    payload = b'clsg' + data
    return bytes([0x6a, 0x4c, len(payload)]) + payload


def coinbase(scripts):
    '''A serialized coinbase (non-segwit) with these output scripts.'''
    out = struct.pack('<i', 1) + b'\x01' + bytes(32) + b'\xff\xff\xff\xff' + b'\x03\x01\x02\x03' + b'\xff\xff\xff\xff'
    out += bytes([len(scripts)])
    for s in scripts:
        out += struct.pack('<q', 0) + bytes([len(s)]) + s
    return (out + bytes(4)).hex()


P2PKH = bytes.fromhex('76a914' + '22' * 20 + '88ac')


class TestDecoding(ElectrumTestCase):

    def test_decode_clsig(self):
        lock = cl.decode_clsig(clsig())
        self.assertEqual(lock, cl.ChainLock(30, LOCKED[::-1].hex(), BASE.hex(), 4, 5))
        for bad in (clsig() + b'\x00', clsig()[:-1], clsig()[:50],
                    struct.pack('<i', 1) + bytes(64) + b'\xfd' + struct.pack('<H', 401) + bytes(51) + bytes(96)):
            with self.assertRaises(cl.ChainLockError):
                cl.decode_clsig(bad)

    def test_coinbase_rules_as_core(self):
        self.assertIsNone(cl.coinbase_clsig([P2PKH]))
        self.assertEqual(cl.coinbase_clsig([P2PKH, carrier(clsig())]).height, 30)
        for scripts in ([carrier(clsig()), carrier(clsig())], [carrier(clsig() + b'\x00')],
                        [carrier(clsig()[:-1])], [carrier(clsig()) + b'\x51']):
            with self.assertRaises(cl.ChainLockError):
                cl.coinbase_clsig(scripts)
        self.assertIsNone(cl.coinbase_clsig([bytes([0x6a, 5]) + b'clsx\x01']))

    def test_parse_reported(self):
        good = {'node': {'height': 40, 'block_hash': 'ab' * 32, 'enforced': True},
                'coinbase': {'height': 30, 'block_hash': 'cd' * 32, 'carrier_height': 32, 'tx_hash': 'ef' * 32}}
        node, cb = cl.parse_reported(good)
        self.assertEqual((node['height'], cb['carrier_height']), (40, 32))
        self.assertEqual(cl.parse_reported({'node': None, 'coinbase': None}), (None, None))
        for bad in ([], {'node': {'height': -1, 'block_hash': 'ab' * 32}},
                    {'coinbase': dict(good['coinbase'], carrier_height=30)},          # not below its carrier
                    {'coinbase': dict(good['coinbase'], carrier_height=30 + 577)},    # deeper than 576
                    {'coinbase': dict(good['coinbase'], tx_hash='zz')}):
            with self.assertRaises(cl.ChainLockError):
                cl.parse_reported(bad)


class FakeChain:
    def __init__(self, headers, hashes):
        self.headers, self.hashes = headers, hashes

    def read_header(self, h):
        return self.headers.get(h)

    def get_hash(self, h):
        return self.hashes.get(h)

    def height(self):
        return max(self.headers)


class FakeInterface:
    def __init__(self, raw, pos=0, chain=None):
        self.raw = raw
        self.txid = Transaction(raw).txid()
        self.pos = pos
        self.blockchain = chain or FakeChain({32: {'merkle_root': self.txid}}, {30: LOCKED[::-1].hex()})

    async def get_merkle_for_transaction(self, tx_hash, height):
        return {'block_height': height, 'merkle': [], 'pos': self.pos}

    async def get_transaction(self, tx_hash):
        assert tx_hash == self.txid
        return self.raw


class TestVerify(ElectrumTestCase):

    def cb(self, iface, **kw):
        d = {'height': 30, 'block_hash': LOCKED[::-1].hex(), 'carrier_height': 32, 'tx_hash': iface.txid}
        d.update(kw)
        return d

    def test_a_coinbase_lock_checked_against_our_headers(self):
        iface = FakeInterface(coinbase([P2PKH, carrier(clsig())]))
        lock = asyncio.run(cl.verify_coinbase_lock(iface, self.cb(iface)))
        self.assertEqual((lock.height, lock.signers), (30, 4))

    def test_refused(self):
        iface = FakeInterface(coinbase([P2PKH, carrier(clsig())]))
        cases = [
            (FakeInterface(iface.raw, pos=1), {}),                                       # not the coinbase
            (FakeInterface(iface.raw, chain=FakeChain({32: {'merkle_root': '00' * 32}},
                                                      {30: LOCKED[::-1].hex()})), {}),   # proof does not match
            (FakeInterface(iface.raw, chain=FakeChain({32: {'merkle_root': iface.txid}},
                                                      {30: 'ee' * 32})), {}),            # locked block not ours
            (iface, {'block_hash': 'ee' * 32}),                                          # server named another lock
            (FakeInterface(coinbase([P2PKH])), {}),                                      # no lock in the coinbase
            (FakeInterface(iface.raw, chain=FakeChain({31: {}}, {})), {}),               # no carrier header
        ]
        from electrum.verifier import MerkleVerificationFailure
        for fi, kw in cases:
            with self.assertRaises((cl.ChainLockError, MerkleVerificationFailure)):
                asyncio.run(cl.verify_coinbase_lock(fi, self.cb(fi, **kw)))


class TestLockAwareConfirmations(ElectrumTestCase):

    def adb(self, lock_height, local=20):
        verified = {'aa' * 32: TxMinedInfo(height=12, timestamp=1, txpos=1, header_hash='00' * 32),
                    'bb' * 32: TxMinedInfo(height=18, timestamp=1, txpos=1, header_hash='00' * 32)}
        return SimpleNamespace(lock=threading.RLock(), db=SimpleNamespace(get_verified_tx=verified.get),
                               get_local_height=lambda: local, get_chainlock_height=lambda: lock_height,
                               unverified_tx={}, unconfirmed_tx={}, future_tx={})

    def test_tx_height_flags_txs_at_or_below_the_lock(self):
        adb = self.adb(lock_height=15)
        a = AddressSynchronizer.get_tx_height(adb, 'aa' * 32)
        b = AddressSynchronizer.get_tx_height(adb, 'bb' * 32)
        self.assertEqual((a.conf, a.chainlocked), (9, True))
        self.assertEqual((b.conf, b.chainlocked), (3, False))
        none = AddressSynchronizer.get_tx_height(self.adb(lock_height=None), 'aa' * 32)
        self.assertFalse(none.chainlocked)

    def test_status_of_a_chainlocked_tx_is_final(self):
        w = SimpleNamespace()
        st, text = Abstract_Wallet.get_tx_status(w, 'aa' * 32, TxMinedInfo(height=18, conf=2, timestamp=int(time.time()),
                                                                           chainlocked=True))
        self.assertEqual(st, 9)
        self.assertIn('ChainLocked', text)
        st, text = Abstract_Wallet.get_tx_status(w, 'aa' * 32, TxMinedInfo(height=18, conf=2, timestamp=int(time.time())))
        self.assertEqual(st, 5)
        self.assertNotIn('ChainLocked', text)

    def test_network_trusts_only_a_verified_lock_still_in_our_chain(self):
        lock = cl.ChainLock(30, 'ab' * 32, 'cd' * 32, 4, 5)
        iface = SimpleNamespace(chainlock=(lock, {'height': 33, 'block_hash': 'ef' * 32}))
        hashes = {30: 'ab' * 32}
        net = SimpleNamespace(interface=iface, blockchain=lambda: SimpleNamespace(get_hash=hashes.get))
        net.get_chainlock = lambda: Network.get_chainlock(net)
        self.assertEqual(Network.get_chainlock_height(net), 30)
        info = Network.get_chainlock_info(net)
        self.assertEqual((info['verified']['height'], info['reported_by_server']['height']), (30, 33))
        hashes[30] = '00' * 32              # reorged out
        self.assertIsNone(Network.get_chainlock_height(net))
        iface.chainlock = (None, {'height': 33, 'block_hash': 'ef' * 32})   # the server's word only
        self.assertIsNone(Network.get_chainlock_height(net))
