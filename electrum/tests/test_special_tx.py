'''Special transactions of native masternodes: version 3 with the type in the high 16 bits carries
vExtraPayload (CompactSize length + bytes) after nLockTime, as part of the txid.'''
import struct

from electrum.crypto import sha256d
from electrum.transaction import Transaction, SerializationError, has_extra_payload

from . import ElectrumTestCase


def raw_tx(version, payload=None, segwit=False):
    tin = bytes(32) + struct.pack('<I', 0) + b'\x01\x51' + struct.pack('<I', 0xffffffff)
    tout = struct.pack('<q', 5000) + b'\x01\x51'
    body = b'\x01' + tin + b'\x01' + tout
    locktime = struct.pack('<I', 0)
    tail = (bytes([len(payload)]) + payload) if payload is not None else b''
    v = struct.pack('<i', version)
    stripped = v + body + locktime + tail
    if not segwit:
        return stripped, stripped
    return v + b'\x00\x01' + body + b'\x01\x01\x00' + locktime + tail, stripped


class TestSpecialTx(ElectrumTestCase):

    def test_payload_parsed_and_in_txid(self):
        payload = bytes(range(70))
        for typ, name in ((1, 'ProRegTx'), (2, 'ProUpServTx'), (3, 'ProUpRegTx'), (4, 'ProUpRevTx')):
            for segwit in (False, True):
                full, stripped = raw_tx(3 | (typ << 16), payload, segwit)
                tx = Transaction(full.hex())
                self.assertEqual(tx.extra_payload, payload)
                self.assertEqual(tx.special_type, typ)
                self.assertEqual(tx.txid(), sha256d(stripped)[::-1].hex())
                self.assertEqual(tx.serialize_to_network(), full.hex())
                d = tx.to_json()
                self.assertEqual((d['special_type'], d['special_type_name'], d['extra_payload']),
                                 (typ, name, payload.hex()))

    def test_ordinary_versions_have_no_payload(self):
        for version in (1, 2, 3, 4 | (1 << 16)):
            self.assertFalse(has_extra_payload(version))
            full, stripped = raw_tx(version)
            tx = Transaction(full.hex())
            self.assertIsNone(tx.extra_payload)
            self.assertEqual(tx.special_type, 0)
            self.assertNotIn('special_type', tx.to_json())
            self.assertEqual(tx.txid(), sha256d(stripped)[::-1].hex())

    def test_truncated_or_padded_payload_refused(self):
        full, _ = raw_tx(3 | (1 << 16), bytes(10))
        with self.assertRaises(SerializationError):
            Transaction(full[:-3].hex()).inputs()
        with self.assertRaises(SerializationError):
            Transaction((full + b'\x00').hex()).inputs()
