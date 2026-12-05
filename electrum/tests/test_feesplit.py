import json
import os

from electrum import feesplit as fs
from electrum import bitcoin, constants
from electrum.commands import _feesplit_coins
from electrum.transaction import Transaction, PartialTransaction, PartialTxOutput, PartialTxInput, TxOutpoint

from . import ElectrumTestCase

VECTORS = json.load(open(os.path.join(os.path.dirname(__file__), 'fee_split_vectors.json')))


class TestFeeSplit(ElectrumTestCase):

    def test_split_vectors(self):
        shares = {'burn': VECTORS['params']['burn'], 'pool': VECTORS['params']['pool'], 'fund': VECTORS['params']['fund']}
        for v in VECTORS['SPLIT']:
            self.assertEqual(fs.split_amounts(v['amount'], shares),
                             {'amount': v['amount'], 'burn': v['burn'], 'pool': v['pool'], 'fund': v['fund']})

    def test_payload_vectors(self):
        for v in VECTORS['PAYLOAD']:
            script = bytes.fromhex(v['script'])
            if v['valid']:
                d = fs.decode_payload(script)
                self.assertIsNotNone(d, v['name'])
            else:
                with self.assertRaises(fs.FeeSplitError, msg=v['name']):
                    fs.decode_payload(script)

    def test_encoders_reproduce_the_vectors(self):
        by = {v['name']: v['script'] for v in VECTORS['PAYLOAD']}
        txid = bytes(range(32))[::-1].hex()
        self.assertEqual(fs.ballot_script(txid, 'yes').hex(), by['ballot yes'])
        self.assertEqual(fs.ballot_script(txid, 'abstain').hex(), by['ballot abstain'])
        self.assertEqual(fs.donate_script('pool').hex(), by['donate pool'])
        self.assertEqual(fs.donate_script('fund').hex(), by['donate fund'])
        ex = fs.decode_payload(bytes.fromhex(by['execute']))
        self.assertEqual(fs.execute_script(txid, ex['amount']).hex(), by['execute'])
        p = fs.decode_payload(bytes.fromhex(by['propose P2PKH']))
        self.assertEqual(fs.propose_script(p['amount'], p['payee'], p['title'], p['document_hash']).hex(),
                         by['propose P2PKH'])
        p2 = fs.decode_payload(bytes.fromhex(by['propose P2SH 64-char title']))
        self.assertEqual(len(p2['title']), 64)
        self.assertEqual(fs.propose_script(p2['amount'], p2['payee'], p2['title'], p2['document_hash']).hex(),
                         by['propose P2SH 64-char title'])
        for bad in (lambda: fs.ballot_script(txid, 'maybe'), lambda: fs.donate_script('miners'),
                    lambda: fs.execute_script(txid, 0), lambda: fs.propose_script(fs.COIN, p['payee'], '', '00' * 32),
                    lambda: fs.propose_script(fs.COIN, p['payee'], 'x' * 65, '00' * 32),
                    lambda: fs.propose_script(fs.COIN, p['payee'], 'ok', '00' * 31)):
            with self.assertRaises(fs.FeeSplitError):
                bad()

    def _tx(self, outputs):
        inp = PartialTxInput(prevout=TxOutpoint(txid=bytes(32), out_idx=0))
        return PartialTransaction.from_io([inp], outputs, locktime=0)

    def test_release_and_fee_outputs(self):
        txid = 'ab' * 32
        amount = 7 * fs.COIN
        payee = bitcoin.hash160_to_p2pkh(b'\x11' * 20)
        tx = self._tx([PartialTxOutput(scriptpubkey=fs.execute_script(txid, amount), value=0),
                       PartialTxOutput.from_address_and_value(payee, amount)])
        self.assertEqual(fs.tx_release(tx), amount)
        self.assertEqual(fs.tx_payload(tx)['op'], 'execute')
        self.assertEqual(fs.tx_release(self._tx([PartialTxOutput(scriptpubkey=fs.donate_script('fund'), value=5)])), 0)
        issue = constants.net.BURN_ADDRESSES.IssueAssetBurnAddress
        glob = constants.net.BURN_ADDRESSES.GlobalBurnAddress
        tx2 = self._tx([PartialTxOutput.from_address_and_value(issue, 500 * fs.COIN),
                        PartialTxOutput.from_address_and_value(glob, 3 * fs.COIN),
                        PartialTxOutput.from_address_and_value(payee, fs.COIN)])
        self.assertEqual(fs.fee_output_total(tx2), 500 * fs.COIN)       # the global burn is not a fee

    def test_split_line(self):
        info = {'active': True, 'shares': {'burn': 5000, 'pool': 3000, 'fund': 2000}}
        self.assertEqual(fs.split_line(500 * fs.COIN, info, 'RVN'),
                         '500 RVN fee: 250 burned, 150 to the miner pool, 100 to the community fund')
        self.assertIsNone(fs.split_line(500 * fs.COIN, dict(info, active=False), 'RVN'))
        self.assertIsNone(fs.split_line(500 * fs.COIN, None, 'RVN'))

    def test_command_amounts_in_coins(self):
        out = _feesplit_coins({'shares': {'burn': 5000, 'pool': 3000, 'fund': 2000}, 'pool': {'balance': 150000000},
                               'height': 7, 'active': True})
        self.assertEqual(out, {'shares': {'burn': 5000, 'pool': 3000, 'fund': 2000}, 'pool': {'balance': '1.5'},
                               'height': 7, 'active': True})
