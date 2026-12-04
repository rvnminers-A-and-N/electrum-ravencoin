import json
import os

from electrum import asset_voting as av, constants
from electrum.vote_vault import vault_proposal

from . import ElectrumTestCase

VECTORS = os.path.join(os.path.dirname(__file__), 'asset_vote_vectors.json')


class TestAssetVoting(ElectrumTestCase):
    TESTNET = True

    def setUp(self):
        super().setUp()
        with open(VECTORS) as f:
            self.v = json.load(f)

    def test_payloads(self):
        for p in self.v['payloads']:
            spk = bytes.fromhex(p['script'])
            exp = p.get('proposal') or p.get('ballot')
            if exp is None:
                with self.assertRaises(av.AssetVoteError, msg=p['name']):
                    av.decode_vote_data(spk)
                continue
            dec = av.decode_vote_data(spk)
            for k, val in exp.items():
                self.assertEqual(val, dec[k], p['name'])
            if p.get('proposal'):
                q = p['proposal']
                enc = av.proposal_payload(q['asset_name'], q['document_hash'], q['options'], q['snapshot_height'],
                                          q['end_height'], q['quorum'], q['threshold'], q['method'] == 'approval',
                                          q['ballots'] == 'signed')
            else:
                enc = av.ballot_payload(exp['proposal'], self.v['snapshot'], exp['choice'])
            self.assertEqual(p['script'], av._op_return(enc).hex(), p['name'])

    def test_message_and_signed_ballots(self):
        v = self.v
        self.assertEqual(v['message'], av.ballot_message(v['txid'], v['snapshot'], 'mkSCKQDifXuFKYCK65a9JDXBryprHrVqCq', 1, 7))
        checked = 0
        for s in v['signed'][constants.net.ASSET_PREFIX.decode()]:
            b = s['ballot']
            if not b or len(b.get('signatures') or []) != 1 or b.get('redeem_script') or s['error'] == 'bad-address':
                continue
            if s['error'] in (None, 'bad-signature'):
                self.assertEqual(s['error'] is None, av.verify_ballot(v['txid'], v['snapshot'], b), s['name'])
                checked += 1
        self.assertGreaterEqual(checked, 7)

    def test_window_and_owner(self):
        self.assertEqual((1060, 2000, 2060), av.voting_window(990, 1000, 2000))
        self.assertEqual('VOTECO!', av.owner_token_of('$VOTECO'))
        self.assertEqual('VOTECO!', av.owner_token_of('VOTECO#'))
        self.assertEqual('VOTECO/BOARD!', av.owner_token_of('VOTECO/BOARD'))
        self.assertTrue(av.asset_matches('VOTECO#', 'VOTECO#A'))
        self.assertFalse(av.asset_matches('VOTECO#', 'VOTECO'))

    def test_vault_proposal_shapes(self):
        flat = {'txid': 'aa', 'snapshot_height': 5, 'yes': 1}
        self.assertEqual(flat, vault_proposal({'proposal': flat}))
        nested = {'proposal': {'proposal': {'txid': 'aa', 'snapshot_height': 5}, 'yes': 1}}
        self.assertEqual({'txid': 'aa', 'snapshot_height': 5, 'yes': 1}, vault_proposal(nested))
        self.assertIsNone(vault_proposal({'proposal': None}))
