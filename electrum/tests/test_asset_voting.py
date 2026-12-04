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
                                          q['ballots'] == 'signed', q.get('version', 1))
                self.assertEqual(q.get('version', 1), dec['version'], p['name'])
            else:
                enc = av.ballot_payload(exp['proposal'], self.v['snapshot'], exp['choice'], exp.get('version', 1))
                self.assertEqual(exp.get('version', 1), dec['version'], p['name'])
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


class TestAssetVoteCount(ElectrumTestCase):
    """The counter against the node's vectors (asset_vote_vectors.json of core feat/qt-voting-v2): holders of
    output scripts (versions 1 and 2, with and without assets_v2), freezes (typed forms), tallies (version 2
    with a token-controlled holder)."""
    TESTNET = True

    def setUp(self):
        super().setUp()
        with open(VECTORS) as f:
            self.v = json.load(f)

    def test_scripts(self):
        from electrum import asset_vote_count as avc
        rows = self.v['scripts'][constants.net.ASSET_PREFIX.decode()]
        self.assertGreaterEqual(len(rows), 40)
        for r in rows:
            script = bytes.fromhex(r['script'])
            v2, version = bool(r.get('assets_v2')), r.get('version', 1)
            a = avc.asset_output(script, v2, version)
            if r['asset'] is None:
                self.assertIsNone(a and a[1], r['name'])
                h = avc.script_holder(script, v2, version)
            else:
                self.assertEqual((r['asset'], r['amount']), (a[1], a[2]), r['name'])
                h = a[0]
            self.assertEqual(r['holder'], avc.holder_address(h) if h else None, r['name'])

    def test_freezes(self):
        from electrum import asset_vote_count as avc
        for r in self.v['freezes']:
            f = avc.freeze_output(bytes.fromhex(r['script']), bool(r.get('assets_v2')))
            self.assertEqual(r['asset'], f[1] if f else None, r['name'])
            self.assertEqual(r['freeze'], f[2] if f else None, r['name'])
            self.assertEqual(r['holder'], avc.holder_address(f[0]) if f and f[0] is not None else None, r['name'])

    def test_tallies(self):
        from electrum import asset_vote_count as avc
        v = self.v
        n2 = 0
        for t in v['tallies']:
            holders = {(avc.holder_of_address(a) if a != 'unknown' else None): w for a, w in t['holders']}
            votes = [[avc.holder_of_address(a), c, i, None] for a, c, i in t['votes']]
            frozen = {avc.holder_of_address(a) for a in t['frozen']}
            res = avc.count(t['proposal'], holders, votes, frozen, t['global_freeze'])
            self.assertEqual(t['status'], [x[3] for x in votes], t['name'])
            text = avc.tally_text(v['genesis'], {'txid': v['txid'], 'height': t['height'], 'hash': v['block']},
                                  t['proposal'], v['snapshot'], res)
            self.assertEqual(t['text'], text, t['name'])
            self.assertEqual(t['hash'], avc.tally_hash(text), t['name'])
            self.assertEqual(t['proposal'].get('version', 1), avc.tally_version(text), t['name'])
            n2 += t['proposal'].get('version', 1) == 2
        self.assertGreaterEqual(n2, 2)

    def test_default_version_and_holder_types(self):
        from electrum import asset_vote_count as avc
        self.assertEqual(1, av.default_version({}, 500))
        self.assertEqual(1, av.default_version({'assets_v2': None}, 500))
        self.assertEqual(1, av.default_version({'assets_v2': 501}, 500))
        self.assertEqual(2, av.default_version({'assets_v2': 500}, 500))
        auth = 'JJXxYhQ1s6y9Vc4H7j38SpMFANp5Sg8fA5'
        self.assertEqual(avc.AUTH, avc.holder_of_address(auth)[0])
        self.assertTrue(av.is_token_controlled(auth))
        self.assertFalse(av.is_token_controlled('mkSCKQDifXuFKYCK65a9JDXBryprHrVqCq'))
        with self.assertRaises(av.AssetVoteError):
            av.proposal_payload('VOTECO', '00' * 32, 2, 10, 100, version=3)
