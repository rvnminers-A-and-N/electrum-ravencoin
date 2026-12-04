'''Encoders of the issue and update outputs and the registration payloads (asset_issue.py,
assets_v2.py) against the node's reference vectors.'''
import json
import os

from electrum import assets_v2 as av2, constants
from electrum.asset_issue import v2_script, op_return, mineable_cost, burn_addresses
from electrum.asset import get_asset_info_from_script

from . import ElectrumTestCase

with open(os.path.join(os.path.dirname(__file__), 'asset_issue_vectors.json')) as f:
    V = json.load(f)


class TestAssetIssueEncoders(ElectrumTestCase):

    def test_issue_vectors(self):
        n = 0
        for v in V['issue']:
            p = bytes.fromhex(v['payload'])
            try:
                f = av2.parse_issue(p)
            except av2.AssetV2Error:
                self.assertFalse(v['valid'], v['id'])
                continue
            if f['version'] != 2:
                continue
            e = av2.encode_issue(f['name'].decode(), f['amount'], f['units'], reissuable=f['reissuable'],
                                 metadata_mutable=f['metadata_mutable'], remintable=f['remintable'],
                                 metadata=f['metadata'], permanent=f['permanent'])
            self.assertEqual(p, e, v['id'])
            n += 1
        self.assertGreaterEqual(n, 5)

    def test_update_vectors(self):
        n = 0
        for v in V['update']:
            p = bytes.fromhex(v['payload'])
            try:
                f = av2.parse_update(p)
            except av2.AssetV2Error:
                self.assertFalse(v['valid'], v['id'])
                continue
            if f['version'] != 2:
                continue
            e = av2.encode_update(f['op'], f['name'].decode(), amount=f['amount'], units=f['units'],
                                  reissuable=f['reissuable'], metadata_mutable=f['metadata_mutable'],
                                  remintable=f['remintable'], metadata=f['metadata'], permanent=f['permanent'])
            self.assertEqual(p, e, v['id'])
            n += 1
        self.assertGreaterEqual(n, 5)

    def test_encoders_refuse(self):
        with self.assertRaises(av2.AssetV2Error):
            av2.encode_issue('ACME#X', 2 * 10 ** 8, 0)          # a unique has amount 1
        with self.assertRaises(av2.AssetV2Error):
            av2.encode_update(av2.UPDATE_REMINT, 'ACME', amount=0)  # remint of nothing
        with self.assertRaises(av2.AssetV2Error):
            av2.encode_update(av2.UPDATE_METADATA, 'ACME', amount=5)
        with self.assertRaises(av2.AssetV2Error):
            av2.encode_issue('ACME', 1, 0)                         # not a multiple of 10^8 at units 0

    def test_mineable_vectors(self):
        for v in V['mineable']:
            h = av2.hash_field_from_text(v['ipfs_hash'], allow_cidv1=False)
            e = av2.encode_mineable(v['name'], v['total'], v['per_block'], fund_amount=v['fund_amount'],
                                    nth_block=v['nth_block'], units=v['units'], hash_field=h)
            self.assertEqual(v['payload'], e.hex(), v['comment'])
            self.assertEqual(v['script'], op_return(e).scriptpubkey.hex())
            self.assertEqual(v['cost'], mineable_cost(v['total'], v['per_block']))

    def test_vote_vectors(self):
        for v in V['vote']:
            p = bytes.fromhex(v['payload'])
            f = av2.parse_vote_registration(p)
            e = av2.encode_vote_registration(f['name'].decode(), f['source'].decode(), f['options'], units=f['units'],
                                             ratio_num=f['ratio_num'], ratio_den=f['ratio_den'],
                                             snapshot_height=f['snapshot_height'], end_height=f['end_height'],
                                             quorum=f['quorum'], threshold=f['threshold'], document=f['document'],
                                             proposal=f['proposal'])
            self.assertEqual(p, e, v['comment'])
            self.assertEqual(v['script'], op_return(e).scriptpubkey.hex())

    def test_vault_mint_vectors(self):
        self.assertGreaterEqual(len(V['vault_mint']), 5)
        for v in V['vault_mint']:
            s = bytes.fromhex(v['script'])
            f = av2.parse_vault(av2.op_return_payload(s))
            e = av2.encode_vault_mint(f['name'].decode(), f['amount'], units=f['units'], fund=f['fund'],
                                      reserve=f['reserve'], flags=f['flags'], period=f['period'], rate=f['rate'],
                                      fixed=f['fixed'], interest_script=f['interest_script'],
                                      quorum_min=f['quorum_min'], threshold_min=f['threshold_min'],
                                      metadata=f['metadata'])
            self.assertEqual(s, op_return(e).scriptpubkey, v['id'])

    def test_hash_text(self):
        for t in ('QmRAQB6YaCyidP37UdDnjFY5vQuiBrcqdyoW1CuDgwxkD4',
                  'bafkreicrzb52bnprxqd7dfjqab7sf5fj3wjbcvqnifqjjtivlypcauhtce', 'ab' * 32):
            f = av2.hash_field_from_text(t)
            self.assertEqual(t, av2.hash_field_text(f))
        with self.assertRaises(av2.AssetV2Error):
            av2.hash_field_from_text('bafkreicrzb52bnprxqd7dfjqab7sf5fj3wjbcvqnifqjjtivlypcauhtce', allow_cidv1=False)
        with self.assertRaises(av2.AssetV2Error):
            av2.hash_field_from_text('not a hash')


class TestAssetIssueScripts(ElectrumTestCase):

    def setUp(self):
        super().setUp()
        constants.set_regtest()

    def tearDown(self):
        constants.set_mainnet()
        super().tearDown()

    def test_q_and_r_outputs(self):
        from electrum import bitcoin
        addr = bitcoin.hash160_to_b58_address(b'\x11' * 20, constants.net.ADDRTYPE_P2PKH)
        perm = av2.hash_field_from_text('QmRAQB6YaCyidP37UdDnjFY5vQuiBrcqdyoW1CuDgwxkD4')
        q = v2_script(addr, b'Q', av2.encode_issue('ACME', 1000 * 10 ** 8, 2, reissuable=True, remintable=True,
                                                    permanent=perm))
        env = av2.parse_envelope(q, constants.net.ASSET_PREFIX)
        self.assertEqual((av2.HOLDER_K, b'Q'), env[:2])
        self.assertEqual(perm, av2.parse_issue(env[2])['permanent'])
        info = get_asset_info_from_script(q)
        self.assertEqual('ACME', info.asset)
        r = v2_script(addr, b'R', av2.encode_update(av2.UPDATE_REMINT, 'ACME', amount=5 * 10 ** 8, reissuable=True,
                                                     remintable=True))
        self.assertEqual(av2.UPDATE_REMINT, av2.parse_update(av2.parse_envelope(r, constants.net.ASSET_PREFIX)[2])['op'])

    def test_burn_addresses(self):
        b = burn_addresses()
        self.assertEqual('n1issueMineabLeAssetXXXXXXXXYecPzM', b['issue_mineable_asset'])
        self.assertEqual('n1BurnMintXXXXXXXXXXXXXXXXXXbVTQiY', b['burn_mint_address'])
