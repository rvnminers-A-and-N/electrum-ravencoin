from electrum import bitcoin, constants
from electrum.assetauth import (AssetAuthError, address_for, check_consent, is_authority_name, preimage_info,
                                scriptsig_for, token_controlled_inputs, AssetAuthConsentRequired)
from electrum.names import (NameError_, are_confusable, decode_record, encode_record, parse_name, record_from_script,
                            record_script, skeleton, is_name_owner_token)
from electrum.transaction import PartialTransaction, PartialTxInput, PartialTxOutput, TxOutpoint, Transaction

from . import ElectrumTestCase

SFX = '.' + constants.net.ASSET_PREFIX.decode().upper()  # the chain's name suffix (.RVN, .EVR)
OTHER = '.EVR' if SFX == '.RVN' else '.RVN'


class TestAssetAuth(ElectrumTestCase):
    TESTNET = True
    # p2ah-design.md 3.12 (main net, testnet / regtest)
    VECTORS = [
        (1, ['ACME!'], '01010541434d4521', '7330f8b5ef077d8a3b16c0c62f5b531c5c9bab56',
         {'rvn': 'HH2Cm1Jm6qRLRm6KAG8R6KuaetVeGfGTzu', 'evr': 'ASGx2AEs2mYSXPiqk8TzrCHCxK7cBcQ5pp'},
         'JV31iLCdENoxt4WaEX8NYhiwYQGUSmsDE9'),
        (2, ['GAMMA!', 'ALPHA!', 'BETA!'], '020306414c504841210542455441210647414d4d4121',
         'a9d32ea003ca0651ecef94530a1a7bc6a1801d8e',
         {'rvn': 'HN15ZxMdY1KXEfDk7Y5YGg2nVjrbk7vWjo', 'evr': 'AXFpq7HjTwSdLHrGhQR82YQQoAUZencXcW'}, None),
        (1, ['ACME#CFO'], '01010841434d452343464f', 'eafbd108c5e30b3aec169194786ccdc4ca2f4717',
         {'rvn': 'HTwcAkbupvRsSKuGhkzvYhgVevb4Y5Wdrw', 'evr': 'AdCMRuY1krYyXxXoHdLWJa47xMD2QyMpPa'}, None),
        (2, ['ACME!', 'ACME#CFO', 'ACME#CTO'], '02030541434d45210841434d452343464f0841434d452343544f',
         '4cbaea8424acf82f2e47066753e3da8b11d85520',
         {'rvn': 'HDWqf5cG8cRieAb7fkVvKUECKdRy2iUa2j', 'evr': 'ANmavEYN4YYpjoDeFcqW5Lbpd43vzqdWee'}, None),
    ]

    def test_vectors(self):
        for m, names, pre, h, main, test in self.VECTORS:
            constants.set_mainnet()
            try:
                a, p = address_for(m, names)
                self.assertEqual(pre, p.hex())
                self.assertEqual(main[constants.net.ASSET_PREFIX.decode()], a)
                info = preimage_info(p)
                self.assertEqual(h, info['hash160'].hex())
                self.assertEqual(sorted(names, key=str.encode), info['names'])
                self.assertEqual('76a914' + h + '8777', bitcoin.address_to_script(a))
            finally:
                constants.set_testnet()
            if test and constants.net.ADDRTYPE_P2AH == 43:
                self.assertEqual(test, address_for(m, names)[0])

    def test_scriptsig_is_one_minimal_push(self):
        self.assertEqual('0801010541434d4521', scriptsig_for(bytes.fromhex('01010541434d4521')).hex())
        big = bytes([1, 3]) + b''.join(bytes([31]) + (b'A' * 30 + bytes([0x21 + i])) for i in range(3))
        self.assertEqual(b'\x4c' + bytes([len(big)]) + big, scriptsig_for(big))

    def test_refused_names(self):
        for bad in (['ACME'], ['$ACME'], ['#TAG'], ['ACME&MINE!'], []):
            with self.assertRaises(AssetAuthError):
                address_for(1, bad)
        with self.assertRaises(AssetAuthError):
            address_for(2, ['ACME!'])
        self.assertTrue(is_authority_name('ACME!') and is_authority_name('ACME#CFO'))
        self.assertFalse(is_authority_name('ACME') or is_authority_name('^VAULT!'))

    @staticmethod
    def _funding():
        i = PartialTxInput(prevout=TxOutpoint(txid=b'\x11' * 32, out_idx=0))
        i.script_sig = b''
        return i

    def _p2ah_input(self, names, m, value=10 ** 8, asset=None):
        a, pre = address_for(m, names)
        prev = PartialTxOutput.from_address_and_value(a, value, asset=asset)
        ptx = PartialTransaction.from_io([self._funding()], [prev], BIP69_sort=False)
        txin = PartialTxInput(prevout=TxOutpoint(txid=bytes.fromhex(ptx.txid()), out_idx=0))
        txin.utxo = Transaction(ptx.serialize_to_network(include_sigs=True))
        txin.assetauth_preimage = pre
        return txin, a

    def _token_input(self, name, addr='mfWxJ45yp2SFn7UciZyNpvDKrzbhyfKrY8'):
        prev = PartialTxOutput.from_address_and_value(addr, 10 ** 8, asset=name)
        ptx = PartialTransaction.from_io([self._funding()], [prev], BIP69_sort=False)
        txin = PartialTxInput(prevout=TxOutpoint(txid=bytes.fromhex(ptx.txid()), out_idx=0))
        txin.utxo = Transaction(ptx.serialize_to_network(include_sigs=True))
        return txin

    def test_psbt_field_round_trip_and_completeness(self):
        txin, a = self._p2ah_input(['ACME!', 'TOKB!'], 2)
        out = PartialTxOutput.from_address_and_value('mfWxJ45yp2SFn7UciZyNpvDKrzbhyfKrY8', 5 * 10 ** 7)
        tx = PartialTransaction.from_io([txin, self._token_input('ACME!'), self._token_input('TOKB!')], [out], BIP69_sort=False)
        self.assertTrue(tx.inputs()[0].is_complete())
        raw = tx.serialize_as_bytes()
        self.assertIn(bytes([21, 0x0c]) + bitcoin.hash_160(txin.assetauth_preimage), raw)
        tx2 = PartialTransaction.from_raw_psbt(raw)
        self.assertEqual(txin.assetauth_preimage, tx2.inputs()[0].assetauth_preimage)
        self.assertTrue(tx2.inputs()[0].is_complete())
        self.assertEqual(scriptsig_for(txin.assetauth_preimage).hex(), tx2.input_script(tx2.inputs()[0]))
        t = token_controlled_inputs(tx2)
        self.assertEqual(1, len(t))
        self.assertEqual((a, 2, ['ACME!', 'TOKB!'], True), (t[0]['address'], t[0]['required'], t[0]['names'], t[0]['authorised']))
        # one token only: not authorised
        tx3 = PartialTransaction.from_io([self._p2ah_input(['ACME!', 'TOKB!'], 2)[0], self._token_input('ACME!')], [out], BIP69_sort=False)
        self.assertFalse(token_controlled_inputs(tx3)[0]['authorised'])

    def test_wrong_preimage_is_refused(self):
        txin, a = self._p2ah_input(['ACME!'], 1)
        tx = PartialTransaction.from_io([txin, self._token_input('ACME!')], [PartialTxOutput.from_address_and_value(a, 1000)], BIP69_sort=False)
        raw = bytearray(tx.serialize_as_bytes())
        i = raw.index(txin.assetauth_preimage)
        raw[i + 2] ^= 1
        with self.assertRaises(Exception):
            PartialTransaction.from_raw_psbt(bytes(raw))

    def test_chained_authority(self):
        # ACME! authorises the 1-of-1 of ACME!, which holds BETA!, which authorises the 1-of-1 of BETA!
        inner, a1 = self._p2ah_input(['ACME!'], 1, asset='BETA!')
        outer, a2 = self._p2ah_input(['BETA!'], 1)
        out = PartialTxOutput.from_address_and_value('mfWxJ45yp2SFn7UciZyNpvDKrzbhyfKrY8', 5 * 10 ** 7)
        tx = PartialTransaction.from_io([outer, inner, self._token_input('ACME!')], [out], BIP69_sort=False)
        self.assertEqual([True, True], [t['authorised'] for t in token_controlled_inputs(tx)])


class TestNames(ElectrumTestCase):
    TESTNET = True

    def test_parse(self):
        self.assertEqual('ALICE_2' + SFX, parse_name('  alice_2' + SFX.lower() + ' '))
        self.assertEqual('ALICE' + SFX + '/PAY/X', parse_name('Alice' + SFX + '/pay/x'))
        for bad, text in [('ALICE', 'names end in ' + SFX), ('PAY.ALICE' + SFX, 'the part before ' + SFX),
                          ('_A' + SFX, 'the part before'), ('A__B' + SFX, 'the part before'),
                          ('ALICE' + SFX + '/_X', 'each part after /'), ('ALICE' + OTHER, 'names end in ' + SFX),
                          ('A' * 27 + SFX, 'at most 26 characters'),
                          ('АLICE' + SFX, 'the text looks like ALICE' + SFX),
                          ('☃' + SFX, 'only A-Z, 0-9, _ and one suffix')]:
            with self.assertRaises(NameError_) as cm:
                parse_name(bad)
            self.assertIn(text, str(cm.exception), bad)
        self.assertTrue(is_name_owner_token('ALICE' + SFX + '!'))
        self.assertFalse(is_name_owner_token('ALICE' + SFX) or is_name_owner_token('ALICE!'))

    def test_skeleton(self):
        for a, b in [('B0B', 'BOB'), ('AL1CE', 'ALICE'), ('ALlCE', 'AIICE'), ('RNA', 'MA'), ('VVX', 'WX'), ('5Z8G', 'S2B6')]:
            self.assertEqual(skeleton(a), skeleton(b))
        self.assertNotEqual(skeleton('BOB'), skeleton('ROB'))
        self.assertTrue(are_confusable('MONEY', 'RNONEY'))
        self.assertFalse(are_confusable('ALICE', 'alice'))

    def test_records(self):
        rec = {'address': 'mfWxJ45yp2SFn7UciZyNpvDKrzbhyfKrY8', 'xaddr': {'BTC': 'bc1qxyz'},
               'ipfs_hash': 'QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG'}
        b = encode_record(rec)
        self.assertEqual(b'NMR\x01', b[:4])
        self.assertEqual(rec, decode_record(b))
        self.assertEqual(b'NMR\x01', encode_record({}))
        self.assertEqual({}, decode_record(b'NMR\x01'))
        self.assertEqual(b, record_from_script(record_script(rec)))
        self.assertEqual({'unknown_entry_types': [9]}, decode_record(b'NMR\x01\x09\x01\x00'))
        tx = {'txid': '11' * 32}
        self.assertEqual(tx, decode_record(encode_record(tx)))
        for bad in [{'address': 'nope'}, {'xaddr': {'b': 'x'}}, {'xaddr': {'BTC': 'a b'}}, {'other': 1},
                    {'ipfs_hash': 'Qm', 'txid': '11' * 32}, {'xaddr': {f'C{i}': 'x' * 20 for i in range(4)}}]:
            with self.assertRaises(NameError_):
                encode_record(bad)
        for bad in [b'NMX\x01', b'NMR\x02', b'NMR\x01\x01\x15' + b'\x00' * 3, b'NMR\x01\x01\x15\x03' + b'\x00' * 20]:
            with self.assertRaises(NameError_):
                decode_record(bad)


class TestNamePaymentIdentifier(ElectrumTestCase):
    TESTNET = True

    def test_name_needs_resolve(self):
        from electrum.payment_identifier import PaymentIdentifier, PaymentIdentifierType
        from electrum.names import suffix
        pi = PaymentIdentifier(None, 'alice' + suffix().lower())
        self.assertEqual(PaymentIdentifierType.NAME, pi.type)
        self.assertTrue(pi.need_resolve())
        self.assertEqual('ALICE' + suffix(), pi.name_text)
        pi = PaymentIdentifier(None, 'example.com')
        self.assertNotEqual(PaymentIdentifierType.NAME, pi.type)
