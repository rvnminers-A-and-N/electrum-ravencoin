'''Special transactions of native masternodes: version 3 with the type (1..4) in the high 16 bits. They serialize as
any transaction (nothing after nLockTime, the usual txid); the payload is in exactly one zero-value output
OP_RETURN <"MNPL" || payload> (doc/native-masternodes.md, "Transaction format").'''
import struct

from electrum.crypto import sha256d
from electrum.transaction import Transaction, SerializationError, has_extra_payload, mnpl_payload

from . import ElectrumTestCase


def push(data):
    if len(data) < 0x4c:
        return bytes([len(data)]) + data
    if len(data) <= 0xff:
        return b'\x4c' + bytes([len(data)]) + data
    return b'\x4d' + struct.pack('<H', len(data)) + data


def out(value, script):
    n = bytes([len(script)]) if len(script) < 0xfd else b'\xfd' + struct.pack('<H', len(script))
    return struct.pack('<q', value) + n + script


def raw_tx(version, outs, segwit=False):
    tin = bytes(32) + struct.pack('<I', 0) + b'\x01\x51' + struct.pack('<I', 0xffffffff)
    body = b'\x01' + tin + bytes([len(outs)]) + b''.join(outs)
    locktime = struct.pack('<I', 0)
    v = struct.pack('<i', version)
    stripped = v + body + locktime
    if not segwit:
        return stripped, stripped
    return v + b'\x00\x01' + body + b'\x01\x01\x00' + locktime, stripped


class TestSpecialTx(ElectrumTestCase):

    def test_payload_in_the_mnpl_output(self):
        for size in (70, 300):
            payload = bytes(i % 256 for i in range(size))
            for typ, name in ((1, 'ProRegTx'), (2, 'ProUpServTx'), (3, 'ProUpRegTx'), (4, 'ProUpRevTx')):
                for segwit in (False, True):
                    full, stripped = raw_tx(3 | (typ << 16), [out(5000, b'\x51'),
                                                              out(0, b'\x6a' + push(b'MNPL' + payload))], segwit)
                    tx = Transaction(full.hex())
                    self.assertEqual(tx.extra_payload, payload)
                    self.assertEqual(tx.special_type, typ)
                    self.assertEqual(tx.txid(), sha256d(stripped)[::-1].hex())       # the usual txid
                    self.assertEqual(tx.serialize_to_network(), full.hex())          # nothing after nLockTime
                    d = tx.to_json()
                    self.assertEqual((d['special_type'], d['special_type_name'], d['extra_payload']),
                                     (typ, name, payload.hex()))

    def test_not_a_payload(self):
        p = b'MNPL' + b'\x01' * 10
        for outs in ([out(5000, b'\x51')],
                     [out(0, b'\x6a' + push(p)), out(0, b'\x6a' + push(p))],  # two
                     [out(0, b'\x6a' + push(p)), out(7, b'\x6a' + push(p))],  # a second, not zero-value
                     [out(1, b'\x6a' + push(p))],
                     [out(0, b'\x6a' + push(p) + b'\x51')],
                     [out(0, b'\x6a' + push(b'MNPX' + b'\x01' * 10))],
                     [out(0, b'\x6a' + push(b'MNPL' + bytes(10001)))]):
            tx = Transaction(raw_tx(3 | (1 << 16), outs)[0].hex())
            self.assertEqual(tx.special_type, 1)
            self.assertIsNone(tx.extra_payload)
        tx = Transaction(raw_tx(2, [out(0, b'\x6a' + push(p))])[0].hex())    # ordinary transaction: means nothing
        self.assertEqual(tx.special_type, 0)
        self.assertIsNone(tx.extra_payload)
        self.assertNotIn('special_type', tx.to_json())
        for version in (1, 2, 3, 4 | (1 << 16)):
            self.assertFalse(has_extra_payload(version))

    def test_bytes_after_locktime_refused(self):
        full, _ = raw_tx(3 | (1 << 16), [out(0, b'\x6a' + push(b'MNPL\x01'))])
        with self.assertRaises(SerializationError):
            Transaction((full + b'\x01\x00').hex()).deserialize()   # the old layout (payload after nLockTime)

    def test_pushes(self):
        p = b'\x07' * 300
        self.assertEqual(p, mnpl_payload(b'\x6a' + push(b'MNPL' + p)))
        self.assertEqual(p, mnpl_payload(b'\x6a\x4e' + struct.pack('<I', 304) + b'MNPL' + p))
        self.assertEqual(b'\x09', mnpl_payload(b'\x6a\x4c\x05MNPL\x09'))
        self.assertIsNone(mnpl_payload(b'\x6a\x06MNPL\x09'))
        self.assertIsNone(mnpl_payload(b'\x51\x05MNPL\x09'))
