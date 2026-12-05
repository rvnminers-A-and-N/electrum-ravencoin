'''The script code of an asset input is its real locking script when the funding tx is known, not
a transfer script rebuilt from the asset and amount (an issue output differs from that guess).'''
import struct

from electrum import descriptor, ecc
from electrum.crypto import hash_160 as hash160
from electrum.transaction import PartialTxInput, Transaction, TxOutpoint

from . import ElectrumTestCase

# BUMP issued, 1000 units, 0 decimals, reissuable, no IPFS (the tail after the P2PKH part).
ISSUE_TAIL = bytes.fromhex('c01472766e710442554d5000e876481700000000010075')


class TestAssetPreimage(ElectrumTestCase):
    TESTNET = True

    def test_issue_output_signed_with_its_real_script(self):
        pub = ecc.ECPrivkey(bytes([7]) * 32).get_public_key_bytes(compressed=True)
        base = bytes([0x76, 0xa9, 0x14]) + hash160(pub) + bytes([0x88, 0xac])
        spk = base + ISSUE_TAIL
        funding = (struct.pack('<i', 2) + b'\x01' + bytes(32) + struct.pack('<I', 0) + b'\x01\x51'
                   + struct.pack('<I', 0xffffffff) + b'\x01' + struct.pack('<q', 0) + bytes([len(spk)]) + spk
                   + struct.pack('<I', 0))
        ftx = Transaction(funding.hex())
        txin = PartialTxInput(prevout=TxOutpoint(txid=bytes.fromhex(ftx.txid()), out_idx=0))
        txin.utxo = ftx
        txin.script_descriptor = descriptor.get_singlesig_descriptor_from_legacy_leaf(pubkey=pub.hex(), script_type='p2pkh')
        self.assertEqual(txin.asset, 'BUMP')
        self.assertEqual(Transaction.get_preimage_script(txin, None), spk.hex())
