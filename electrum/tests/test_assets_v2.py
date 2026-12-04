"""assets_v2 in the wallet: Q/R and typed tag parsing, token-controlled addresses, tolls.

The scripts come from a Ravencoin regtest node built from the assets_v2 branches.
"""
from electrum import constants
from electrum import bitcoin
from electrum.asset import (get_asset_info_from_script, V2MetadataAssetVoutInformation,
                            TypedNullTagAssetVoutInformation, TransferAssetVoutInformation,
                            AssetVoutType, toll_requirements, toll_outputs_for_transfer,
                            base_script_of, format_v2_details)
from electrum.assets_v2 import calculate_toll, UPDATE_METADATA, UPDATE_REMINT, UPDATE_REISSUE
from electrum.transaction import get_address_from_output_script

from . import ElectrumTestCase

SCRIPTS = {
    "issue_v2": "76a9143895cb1ff12f1305c80a220ca58ad3ff37b3683088acc04c5872766e51021f0441434d4500e87648170000000212205998d73f0b4dc8e2ba6ec706513a3f0d9fdfbca239906e50e39ba22295f892891220edae366d477aa9b46de5b292ab1711fca49a1b3813b5b68a35338335c4b95d3675",
    "updatemetadata": "76a91468528c26c05cb33070d98acdff06772b733a32ec88acc03772766e5202020f0441434d450000000000000000ff1220d2dbd791842433201e5e5697092ff1e4c67ae4032d85c8c46bc2e868117909f375",
    "remint": "76a9148778df578f9a21ec986d726575d86745780c631b88acc01572766e520203070441434d450084d71700000000ff75",
    "reissue_v2": "76a9143895cb1ff12f1305c80a220ca58ad3ff37b3683088acc01572766e520201070441434d4500e40b5402000000ff75",
    "issueunique_v2": "76a9143895cb1ff12f1305c80a220ca58ad3ff37b3683088acc04c5c72766e5102180841434d45234f4e4500e1f505000000000012207692c3ad3540bb803c020b3aee66cd8887123234ea0c6e7143c0add73ff431ed1220dc27bbd8803cd66dc87139ec05df78f8831740f693286ea8798baf406defb35275",
    "tag_p2sh": "c0150260cdec2a9c3f128a763b7d412d08a3fc8075b8ef0604234b594301",
    "tag_p2ah": "c015037330f8b5ef077d8a3b16c0c62f5b531c5c9bab560604234b594301",
    "freeze_p2sh": "c0150260cdec2a9c3f128a763b7d412d08a3fc8075b8ef07052441434d4501",
    "transfer_to_p2ah": "76a9147330f8b5ef077d8a3b16c0c62f5b531c5c9bab568777c01172766e740441434d45005ed0b20000000075",
    "transfer_to_p2sh": "a91460cdec2a9c3f128a763b7d412d08a3fc8075b8ef87c01172766e740441434d45009435770000000075",
}
P2AH_H160 = bytes.fromhex('7330f8b5ef077d8a3b16c0c62f5b531c5c9bab56')


def info(name):
    return get_asset_info_from_script(bytes.fromhex(SCRIPTS[name]))


class TestAssetsV2Regtest(ElectrumTestCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        constants.set_regtest()

    @classmethod
    def tearDownClass(cls):
        super().tearDownClass()
        constants.set_mainnet()

    def test_issue_v2(self):
        i = info('issue_v2')
        self.assertIsInstance(i, V2MetadataAssetVoutInformation)
        self.assertEqual(AssetVoutType.CREATE, i.get_type())
        self.assertEqual(('ACME', 100_000_000_000, 2, True), (i.asset, i.amount, i.divisions, i.reissuable))
        self.assertTrue(i.v2['metadata_mutable'])
        self.assertTrue(i.v2['remintable'])
        self.assertEqual(34, len(i.associated_data))  # CIDv0 keeps its legacy form
        self.assertEqual(34, len(i.v2['permanent']))
        self.assertTrue(i.is_transferable())

    def test_updates(self):
        meta = info('updatemetadata')
        self.assertEqual(AssetVoutType.REISSUE, meta.get_type())
        self.assertEqual((UPDATE_METADATA, 0, 0xff), (meta.update_op, meta.amount, meta.divisions))
        self.assertFalse(meta.is_transferable())  # amount 0: never a coin (F-6)
        remint = info('remint')
        self.assertEqual((UPDATE_REMINT, 4 * 10 ** 8), (remint.update_op, remint.amount))
        self.assertTrue(remint.is_transferable())
        reissue = info('reissue_v2')
        self.assertEqual((UPDATE_REISSUE, 100 * 10 ** 8, True), (reissue.update_op, reissue.amount, reissue.reissuable))

    def test_unique_v2(self):
        i = info('issueunique_v2')
        self.assertEqual(('ACME#ONE', 10 ** 8, 0, False), (i.asset, i.amount, i.divisions, i.reissuable))

    def test_typed_tags(self):
        t = info('tag_p2sh')
        self.assertIsInstance(t, TypedNullTagAssetVoutInformation)
        self.assertEqual(('#KYC', 2, True), (t.asset, t.holder_type, t.flag))
        a = info('tag_p2ah')
        self.assertEqual((3, P2AH_H160.hex()), (a.holder_type, a.h160))
        self.assertEqual('02' + t.h160, t.holder_key)
        self.assertEqual('2N255YSupoL9aAGwCaPBhUE16ovKXU11ibb', t.holder_address())
        self.assertEqual('JV31iLCdENoxt4WaEX8NYhiwYQGUSmsDE9', a.holder_address())
        f = info('freeze_p2sh')
        self.assertEqual(('$ACME', 2, True), (f.asset, f.holder_type, f.flag))

    def test_token_controlled_address(self):
        script = bytes.fromhex(SCRIPTS['transfer_to_p2ah'])
        addr = get_address_from_output_script(script)
        self.assertEqual('JV31iLCdENoxt4WaEX8NYhiwYQGUSmsDE9', addr)
        self.assertTrue(bitcoin.is_address(addr))
        self.assertTrue(bitcoin.is_p2ah_address(addr))
        self.assertEqual(script[:25].hex(), bitcoin.address_to_script(addr))
        self.assertEqual((bitcoin.OnchainOutputType.P2AH, P2AH_H160), bitcoin.address_to_payload(addr))
        t = get_asset_info_from_script(script)
        self.assertIsInstance(t, TransferAssetVoutInformation)
        self.assertEqual(('ACME', 30 * 10 ** 8), (t.asset, t.amount))
        self.assertEqual(script[:25], base_script_of(script))
        self.assertEqual(bytes.fromhex(SCRIPTS['transfer_to_p2sh'])[:23],
                         base_script_of(bytes.fromhex(SCRIPTS['transfer_to_p2sh'])))

    def test_p2ah_version_bytes(self):
        main = bitcoin.hash160_to_p2ah(P2AH_H160, net=constants.RavencoinMainnet)
        self.assertEqual((40, P2AH_H160), bitcoin.b58_address_to_hash160(main))
        self.assertEqual((43, P2AH_H160), bitcoin.b58_address_to_hash160('JV31iLCdENoxt4WaEX8NYhiwYQGUSmsDE9'))
        self.assertFalse(bitcoin.is_address(main))  # regtest is active
        self.assertTrue(bitcoin.is_address(main, net=constants.RavencoinMainnet))


class TestNames(ElectrumTestCase):

    def test_new_name_kinds(self):
        from electrum.asset import get_error_for_asset_name as err
        for ok in ('&GOLD', '&GOLD/SUB', '^VAULT', 'ACME^YES', 'ACME/SUB^NO_2'):
            self.assertIsNone(err(ok), ok)
        for bad in ('&#X', '^', 'ACME^', '&GOLD!', '&$X', 'ACME^yes', '^A^B'):
            self.assertIsNotNone(err(bad), bad)


class TestTolls(ElectrumTestCase):
    HOLDER = bytes.fromhex('76a914' + '11' * 20 + '88ac')
    ALICE = bytes.fromhex('76a914' + '22' * 20 + '88ac')
    BOB = bytes.fromhex('76a914' + '33' * 20 + '88ac')
    BURN = bytes.fromhex('76a914' + '44' * 20 + '88ac')
    TERMS = {'ART': (5 * 10 ** 7, HOLDER)}  # 0.5 coin per unit

    def test_calculate_toll_clamps(self):
        self.assertEqual(5000, calculate_toll(1, 1))
        self.assertEqual(10 ** 17, calculate_toll(21 * 10 ** 17, 21 * 10 ** 17))
        self.assertEqual(5 * 10 ** 8, calculate_toll(10 ** 9, 5 * 10 ** 7))

    def test_sale_and_change(self):
        # Alice sells 3 of her 10 units to Bob; change back to her own script is free.
        req = toll_requirements([('ART', self.ALICE, 10 * 10 ** 8)],
                                [('ART', self.BOB, 3 * 10 ** 8), ('ART', self.ALICE, 7 * 10 ** 8)],
                                self.TERMS, self.BURN)
        self.assertEqual({self.HOLDER: calculate_toll(3 * 10 ** 8, 5 * 10 ** 7)}, req)

    def test_change_to_fresh_script_pays(self):
        fresh = bytes.fromhex('76a914' + '55' * 20 + '88ac')
        req = toll_requirements([('ART', self.ALICE, 10 * 10 ** 8)],
                                [('ART', self.BOB, 3 * 10 ** 8), ('ART', fresh, 7 * 10 ** 8)],
                                self.TERMS, self.BURN)
        self.assertEqual({self.HOLDER: calculate_toll(3 * 10 ** 8, 5 * 10 ** 7)
                          + calculate_toll(7 * 10 ** 8, 5 * 10 ** 7)}, req)

    def test_dust_input_does_not_free_a_sale(self):
        # TX-006: a dust coin of the asset at the buyer's script gives credit only up to its amount.
        req = toll_requirements([('ART', self.ALICE, 10 * 10 ** 8), ('ART', self.BOB, 1)],
                                [('ART', self.BOB, 10 * 10 ** 8 + 1)], self.TERMS, self.BURN)
        self.assertEqual({self.HOLDER: calculate_toll(10 * 10 ** 8, 5 * 10 ** 7)}, req)

    def test_exempt(self):
        self.assertEqual({}, toll_requirements([], [('ART!', self.BOB, 10 ** 8)], self.TERMS, self.BURN))
        self.assertEqual({}, toll_requirements([], [('ART', self.BURN, 10 ** 8)], self.TERMS, self.BURN))
        self.assertEqual({}, toll_requirements([], [('OTHER', self.BOB, 10 ** 8)], self.TERMS, self.BURN))
        self.assertEqual({}, toll_requirements([], [('ART', self.BOB, 10 ** 8)], {'ART': (0, self.HOLDER)}, self.BURN))

    def test_toll_outputs_for_transfer(self):
        v2 = {'toll': {'toll_amount': 5 * 10 ** 7, 'toll_holder_address': 'mxyz', 'toll_holder_script': '00'}}
        self.assertEqual(('mxyz', calculate_toll(2 * 10 ** 8, 5 * 10 ** 7)), toll_outputs_for_transfer(v2, 2 * 10 ** 8))
        self.assertIsNone(toll_outputs_for_transfer({}, 10 ** 8))

    def test_format_v2_details(self):
        v2 = {'version': 2, 'issue_version': 2, 'kind': 'asset', 'metadata_mutable': True, 'remintable': True,
              'burned_total': 10 ** 9, 'currently_burned': 6 * 10 ** 8, 'reminted_total': 4 * 10 ** 8,
              'circulating': 1094 * 10 ** 8, 'permanent_hash': {'kind': 'cidv0', 'text': 'QmX'},
              'toll': {'toll_amount': 5000, 'toll_holder_address': 'mxyz', 'toll_amount_mutable': True,
                       'toll_holder_mutable': False}}
        rows = dict(format_v2_details(v2))
        self.assertEqual('10', rows['Burned to the burn-mint address'])
        self.assertEqual('1094', rows['Circulating'])
        self.assertEqual('QmX (cidv0)', rows['Permanent hash'])
        self.assertIn('mxyz', rows['Toll per unit transferred'])
        self.assertEqual([], format_v2_details(None))


class TestTollBreakdown(ElectrumTestCase):

    def test_breakdown_per_holder(self):
        from electrum.asset import toll_breakdown
        h1, h2, me, you = b'\x01' * 25, b'\x02' * 25, b'\x03' * 25, b'\x04' * 25
        terms = {'ACME': (10 ** 7, h1), 'GOLD': (2 * 10 ** 7, h1), 'TIN': (10 ** 7, h2)}
        ins = [('ACME', me, 10 * 10 ** 8), ('GOLD', me, 10 ** 8), ('TIN', me, 10 ** 8), (None, me, 10 ** 9)]
        outs = [('ACME', you, 3 * 10 ** 8), ('ACME', me, 7 * 10 ** 8),   # change at its own script: free
                ('GOLD', you, 10 ** 8), ('TIN', you, 10 ** 8),
                (None, h1, 3 * 10 ** 7 + 2 * 10 ** 7), (None, h2, 5000)]
        rows = {r['holder_script']: r for r in toll_breakdown(ins, outs, terms, None)}
        self.assertEqual({'amount': 3 * 10 ** 7 + 2 * 10 ** 7, 'paid': 5 * 10 ** 7, 'assets': ['ACME', 'GOLD']},
                         {k: rows[h1][k] for k in ('amount', 'paid', 'assets')})
        self.assertEqual(10 ** 7, rows[h2]['amount'])  # 1 TIN at 0.1 per unit
        self.assertEqual(5000, rows[h2]['paid'])       # short: the dialog refuses it
        self.assertEqual([], toll_breakdown(ins, outs, {}, None))


class TestPsbtChainField(ElectrumTestCase):
    # BIP174 test vector (first of test_psbt.py), with and without the chain field.
    RAW = ('70736274ff0100550200000001279a2323a5dfb51fc45f220fa58b0fc13e1e3342792a85d7e36cd6333b5cbc39'
           '0000000000ffffffff01a05aea0b000000001976a914ffe9c0061097cc3b636f2cb0460fa4fc427d2b4588ac00000000'
           '00010120955eea0b0000000017a9146345200f68d189e1adc0df1c4d16ea8f14c0dbeb870000')

    def _with_chain(self, genesis_le: bytes) -> bytes:
        raw = bytes.fromhex(self.RAW)
        # global map: insert <keylen><key><vallen><val> before the first separator after the tx
        from electrum.transaction import PSBT_ASSETS_CHAIN_KEY, PartialTransaction
        tx = PartialTransaction.from_raw_psbt(raw)
        tx._unknown[PSBT_ASSETS_CHAIN_KEY] = genesis_le
        return tx.serialize_as_bytes(force_psbt=True)

    def test_chain_field(self):
        from electrum.transaction import PartialTransaction, SerializationError, PSBT_ASSETS_CHAIN_KEY
        ours = self._with_chain(constants.net.rev_genesis_bytes())
        self.assertIn(PSBT_ASSETS_CHAIN_KEY, ours)
        tx = PartialTransaction.from_raw_psbt(ours)
        self.assertEqual(constants.net.rev_genesis_bytes(), tx._unknown[PSBT_ASSETS_CHAIN_KEY])
        from electrum.transaction import PSBT_KNOWN_CHAINS
        for gen, name in PSBT_KNOWN_CHAINS.items():
            if gen == constants.net.GENESIS:
                continue
            other = self._with_chain(bytes.fromhex(gen)[::-1])
            with self.assertRaisesRegex(SerializationError, f'for {name}; this wallet is on'):
                PartialTransaction.from_raw_psbt(other)
        PartialTransaction.from_raw_psbt(bytes.fromhex(self.RAW))  # no field: accepted


class TestRegistrationSource(ElectrumTestCase):
    # The OP_RETURN of `issuemineable &GOLD 100000000000 10 5` on a regtest node (units 0, no hash).
    MNBL = bytes.fromhex('6a274d4e424c010000e876481700000000ca9a3b0000000000c2eb0b000000000100000526474f4c44')

    def test_mineable_registration(self):
        from electrum.asset import registration_for_script
        reg = registration_for_script(self.MNBL)
        self.assertEqual({'name': '&GOLD', 'units': 0, 'field': b'', 'kind': 'mineable'}, reg)
        self.assertIsNone(registration_for_script(bytes.fromhex('6a0474657374')))
        self.assertIsNone(registration_for_script(self.MNBL[:-2]))


class TestAssetStatusV2(ElectrumTestCase):
    '''A protocol 1.13 server's asset status: the legacy string, then ':' and get_meta's
    v2.state_hash (so changes of the version 2 state notify); older servers send no state hash.'''

    def test_status(self):
        import hashlib
        from electrum.synchronizer import asset_status
        meta = {'sats_in_circulation': 100000000000, 'divisions': 0, 'reissuable': True, 'has_ipfs': False}
        legacy = hashlib.sha256(b'1000000000000TrueFalse').hexdigest()
        self.assertEqual(legacy, asset_status(meta))
        sh = 'ab' * 32
        v2 = dict(meta, v2={'state_hash': sh})
        self.assertEqual(hashlib.sha256(('1000000000000TrueFalse:' + sh).encode()).hexdigest(), asset_status(v2))
        self.assertEqual(asset_status(v2), asset_status(meta, sh))
