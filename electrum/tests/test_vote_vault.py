import json
import os

from electrum import bitcoin, constants
from electrum.assets_v2 import vote_tally_hash160
from electrum.vote_vault import (
    attribute_claim, available_rights, ballot_payload, floor_units, op_return_script, vault_face_down,
    vault_face_up, vault_payload, vote_source_matches, vote_tallies, vote_tally_address, vote_window_state,
    VAULT_MELT, VAULT_TOPUP,
)

from . import ElectrumTestCase

with open(os.path.join(os.path.dirname(__file__), 'vote_vault_vectors.json')) as f:
    VECTORS = json.load(f)


class TestVoteTokens(ElectrumTestCase):

    def test_tally_addresses(self):
        for v in VECTORS['tally']:
            h = vote_tally_hash160(v['name'].encode(), v['option'])
            self.assertEqual(v['hash160'], h.hex())
            addr = vote_tally_address(v['name'], v['option'])
            self.assertEqual(v['script'], bitcoin.address_to_script(addr))

    def test_rights_rounding(self):
        for v in VECTORS['rights']:
            self.assertEqual(v['value'], available_rights(v['credited'], 0, v['num'], v['den'], v['units']), v)

    def test_claim_attribution(self):
        for v in VECTORS['claims']:
            q = 10 ** (8 - v['units'])
            if v.get('reject') == 'bad-vote-claim-amount':
                self.assertNotEqual(0, v['minted'] % q, v['comment'])
                continue
            res = attribute_claim(v['rights'], v['inputs'], v['minted'], v['num'], v['den'], v['units'])
            if v.get('reject'):
                self.assertEqual('bad-vote-claim-exceeds-rights', v['reject'])
                self.assertIsNone(res, v['comment'])
                continue
            self.assertIsNotNone(res, v['comment'])
            for holder, after in v['after'].items():
                before = v['rights'].get(holder, {'claimed': 0})['claimed']
                self.assertEqual(after['claimed'], before + res.get(holder, 0), v['comment'])

    def test_floor_units(self):
        self.assertEqual(500000000, floor_units(512345678, 0))
        self.assertEqual(512345678, floor_units(512345678, 8))
        self.assertEqual(512340000, floor_units(512345678, 4))

    def test_source_match(self):
        self.assertTrue(vote_source_matches('ACME', 'ACME'))
        self.assertFalse(vote_source_matches('ACME', 'ACME/SUB'))
        self.assertTrue(vote_source_matches('ART#', 'ART#ONE'))
        self.assertFalse(vote_source_matches('ART#', 'ART'))
        self.assertTrue(vote_source_matches('$ACME', '$ACME'))

    def test_window(self):
        info = {'snapshot_height': 100, 'end_height': 200}
        self.assertEqual('snapshot pending', vote_window_state(info, 100))
        self.assertEqual('open', vote_window_state(info, 101))
        self.assertEqual('open', vote_window_state(info, 200))
        self.assertEqual('closed', vote_window_state(info, 201))
        self.assertEqual('final', vote_window_state(info, 261))

    def test_tallies(self):
        t = vote_tallies([300, 100, 0], 500)
        self.assertEqual(400, t['cast'])
        self.assertEqual(100, t['not_cast'])
        self.assertEqual(0.75, t['options'][0]['share'])


class TestVaults(ElectrumTestCase):

    def test_payloads(self):
        for v in VECTORS['vault_payloads']:
            f = v['input']['fields']
            if f['op'] == 'topup':
                p = vault_payload(VAULT_TOPUP, f['name'], deposit=f['deposit'])
            else:
                p = vault_payload(VAULT_MELT, f['name'], amount=f['amount'], payout=f['payout'])
            self.assertEqual(v['input']['script'], op_return_script(p).hex(), v['id'])

    def test_face_values(self):
        for v in VECTORS['vault_face']:
            i, e = v['input'], v['expect']
            self.assertEqual(e['down'], vault_face_down(i['units_amount'], i['fund'], i['circulating']), v['id'])
            self.assertEqual(e['up'], vault_face_up(i['units_amount'], i['fund'], i['circulating']), v['id'])

    def test_ballots(self):
        for v in VECTORS['ballots']:
            b = v['ballot']
            p = ballot_payload(b['proposal'], VECTORS['ballot_snapshot_block'], b['choice'])
            self.assertEqual(v['script'], op_return_script(p).hex(), v['name'])


class TestVotePruneHistory(ElectrumTestCase):

    def test_pseudo_txid_as_the_server(self):
        from electrum.assets_v2 import vote_prune_txid
        # value from electrumx assets_v2.vote_prune_txid (feat/assets-v2-round3) for the same coin
        self.assertEqual('6b515fa907e4b775282ca6d82cdb5e05e9c5e718384bcc7da28a66b7c303beb6',
                         vote_prune_txid('d1fde61897517a6eb2f4120cb5a9c676cab8202ddcf13244b211a4e62fe7dcab', 3, 582))
