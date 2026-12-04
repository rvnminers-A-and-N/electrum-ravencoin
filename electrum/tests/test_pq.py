"""Post-quantum outputs (pq_v2) against the node's vectors (feat/pq-outputs src/test/data/pq_vectors.json
and pq_acvp_kat.json, copied here unchanged; the same files on Ravencoin and Evrmore)."""
import hashlib
import json
import os
from unittest import mock

from electrum import bitcoin, constants, pq, segwit_addr, slhdsa, storage, keystore
from electrum.bitcoin import construct_script
from electrum.crypto import sha256d
from electrum.simple_config import SimpleConfig
from electrum.transaction import (PartialTxOutput, Transaction, TxOutput, PartialTransaction, TxOutpoint,
                                  PartialTxInput, get_address_from_output_script)
from electrum.util import bfh
from electrum.wallet import Standard_Wallet

from . import ElectrumTestCase

HERE = os.path.dirname(__file__)
with open(os.path.join(HERE, 'pq_vectors.json')) as f:
    V = json.load(f)
with open(os.path.join(HERE, 'pq_acvp_kat.json')) as f:
    KAT = json.load(f)

def _nets():
    """{chain: {network: net class}} of this tree's chain (the vectors cover both chains)."""
    names = {'Mainnet': 'main', 'Testnet': 'test', 'Regtest': 'regtest', 'Devnet': 'devnet'}
    out = {}
    for n in constants.NETS_LIST:
        for prefix, chain in (('Ravencoin', 'ravencoin'), ('Evrmore', 'evrmore')):
            if n.__name__.startswith(prefix) and n.__name__[len(prefix):] in names:
                out.setdefault(chain, {})[names[n.__name__[len(prefix):]]] = n
    return out


NETS = _nets()


class TestPQVectors(ElectrumTestCase):

    def test_tags_and_contexts(self):
        self.assertEqual((V['tags']['leaf'], V['tags']['branch'], V['tags']['context_prefix']),
                         (pq.TAG_LEAF, pq.TAG_BRANCH, pq.CONTEXT_PREFIX))
        seen = 0
        for n in V['networks']:
            net = NETS.get(n['chain'], {}).get(n['network'])
            if net is None:
                continue
            seen += 1
            self.assertEqual(n['genesis'], net.GENESIS)
            self.assertEqual(n['hrp'], net.SEGWIT_HRP)
            self.assertEqual(n['context'].encode(), pq.chain_context(net=net))
        self.assertEqual(len(next(iter(NETS.values()))), seen)
        self.assertGreaterEqual(seen, 3)

    def test_activation_per_network(self):
        # the node: main and test not scheduled, regtest BIP9 from 0 (active at 432), devnet from genesis
        want = {'main': None, 'test': None, 'regtest': 432, 'devnet': 0}
        for name, net in next(iter(NETS.values())).items():
            self.assertEqual(want[name], net.PQ_V2_ACTIVATION_HEIGHT, name)
            self.assertEqual(want[name] is not None, pq.is_active_for_next_block(999, net=net), name)

    def test_outputs(self):
        for o in V['outputs']:
            ml_pub = pq.mldsa_pubkey(bytes.fromhex(o['mldsa_seed']))
            self.assertEqual(o['mldsa_pubkey_sha256'], hashlib.sha256(ml_pub).hexdigest())
            lm = pq.leaf_hash(pq.SCHEME_MLDSA, ml_pub)
            ls = pq.leaf_hash(pq.SCHEME_SLHDSA, bytes.fromhex(o['slhdsa_pubkey']))
            self.assertEqual(o['leaf_mldsa'], lm.hex())
            self.assertEqual(o['leaf_slhdsa'], ls.hex())
            root = pq.branch_hash(lm, ls)
            self.assertEqual(o['root'], root.hex())
            self.assertEqual(root, pq.branch_hash(ls, lm))
            self.assertEqual(o['single_leaf']['root_mldsa_only'], lm.hex())
            self.assertEqual(o['script'], pq.program_script(root).hex())
            self.assertEqual(o['p2sh_hash160'], bitcoin.hash_160(pq.program_script(root)).hex())
            for hrp, addr in o['addresses'].items():
                self.assertEqual(addr, segwit_addr.encode_segwit_address(hrp, 2, root))
            for chain, nets in NETS.items():
                for name, net in nets.items():
                    addr = o['addresses'][net.SEGWIT_HRP]
                    self.assertEqual(addr, pq.program_to_address(root, net=net))
                    self.assertTrue(bitcoin.is_address(addr, net=net))
                    self.assertTrue(bitcoin.is_address(addr.upper(), net=net))
                    self.assertEqual(o['script'], bitcoin.address_to_script(addr, net=net))
                    self.assertEqual(addr, get_address_from_output_script(bfh(o['script']), net=net))
                    self.assertEqual(root, pq.decode_address(addr, net=net))
                    p2sh = pq.program_to_p2sh_address(root, net=net)
                    self.assertEqual(bitcoin.hash160_to_p2sh(bfh(o['p2sh_hash160']), net=net), p2sh)
            # the other chain's addresses are not addresses here
            other = [h for h in o['addresses'] if h not in {n.SEGWIT_HRP for ns in NETS.values() for n in ns.values()}]
            for net in [n for ns in NETS.values() for n in ns.values()]:
                for h in other:
                    self.assertFalse(bitcoin.is_address(o['addresses'][h], net=net))

    def test_invalid_addresses(self):
        nets = {n.SEGWIT_HRP: n for ns in NETS.values() for n in ns.values()}
        checked = 0
        for x in V['invalid_addresses']:
            net = nets.get(x['hrp'])
            checked += 1
            if net is None:  # the other chain's HRP: the PQ decoder alone, under that HRP
                self.assertIsNone(pq.decode_address(x['address'], net=type('Net', (), {'SEGWIT_HRP': x['hrp']})), x['why'])
                continue
            self.assertFalse(bitcoin.is_address(x['address'], net=net), x['why'])
            self.assertIsNone(pq.decode_address(x['address'], net=net), x['why'])
        self.assertGreater(checked, 0)

    def test_derivation(self):
        for d in V['derivation']:
            seed = bytes.fromhex(d['wallet_seed'])
            self.assertEqual(d['mldsa_path'], f"m/25'/{d['coin_type']}'/0'/0'/{d['index']}'")
            self.assertEqual(d['slhdsa_path'], f"m/25'/{d['coin_type']}'/1'/0'/{d['index']}'")
            self.assertEqual(d['mldsa_seed'], pq.mldsa_seed(seed, d['coin_type'], d['index']).hex())
            self.assertEqual(d['slhdsa_seed'], pq.slhdsa_seed(seed, d['coin_type'], d['index']).hex())
        d = V['derivation'][0]
        info = pq.derive_key_info(bytes.fromhex(d['wallet_seed']), d['coin_type'], d['index'])
        self.assertEqual(d['root'], info.root.hex())

    def test_slhdsa_vector_signature(self):
        # deterministic SLH-DSA under the main-net context of each chain, as the node's cross-check
        o = V['outputs'][0]
        sk, pk = slhdsa.keygen_from_seed(bytes.fromhex(o['slhdsa_seed']))
        self.assertEqual(o['slhdsa_pubkey'], pk.hex())
        ctx = {n['chain']: n['context'].encode() for n in V['networks'] if n['network'] == 'main'}
        chain = next(iter(NETS))
        sig = slhdsa.sign(bytes.fromhex(o['message']), sk, ctx[chain], deterministic=True)
        self.assertEqual(o['signatures'][chain]['slhdsa_sig_sha256'], hashlib.sha256(sig).hexdigest())
        self.assertTrue(slhdsa.verify(bytes.fromhex(o['message']), sig, pk, ctx[chain]))
        other = [c for c in ctx if c != chain][0]
        self.assertFalse(slhdsa.verify(bytes.fromhex(o['message']), sig, pk, ctx[other]))

    def test_mldsa_signature_roundtrip(self):
        # cryptography's ML-DSA signs hedged (no deterministic mode), so the vector signature hashes
        # can't be reproduced; signatures must verify under the right context and fail under another.
        from cryptography.hazmat.primitives.asymmetric import mldsa
        o = V['outputs'][0]
        key = pq.mldsa_key(bytes.fromhex(o['mldsa_seed']))
        ctx = {n['chain']: n['context'].encode() for n in V['networks'] if n['network'] == 'main'}
        sig = key.sign(bytes.fromhex(o['message']), ctx['ravencoin'])
        self.assertEqual(pq.MLDSA_SIG_BYTES, len(sig))
        pub = key.public_key()
        pub.verify(sig, bytes.fromhex(o['message']), ctx['ravencoin'])
        with self.assertRaises(Exception):
            pub.verify(sig, bytes.fromhex(o['message']), ctx['evrmore'])


class TestPQKat(ElectrumTestCase):

    def test_mldsa_keygen_and_sigver(self):
        from cryptography.hazmat.primitives.asymmetric import mldsa
        for v in KAT['mldsa44']['keygen']:
            self.assertEqual(v['pk'].lower(), pq.mldsa_pubkey(bytes.fromhex(v['seed'])).hex())
        for v in KAT['mldsa44']['sigver']:
            p = mldsa.MLDSA44PublicKey.from_public_bytes(bytes.fromhex(v['pk']))
            try:
                p.verify(bytes.fromhex(v['signature']), bytes.fromhex(v['message']), bytes.fromhex(v['context']))
                ok = True
            except Exception:
                ok = False
            self.assertEqual(v['valid'], ok)

    def test_slhdsa_keygen_sigver(self):
        for v in KAT['slhdsa_sha2_128s']['keygen'][:2]:
            sk, pk = slhdsa.keygen_from_seed(bytes.fromhex(v['seed']))
            self.assertEqual(v['sk'].lower(), sk.hex())
            self.assertEqual(v['pk'].lower(), pk.hex())
        for v in KAT['slhdsa_sha2_128s']['sigver']:
            self.assertEqual(v['valid'], slhdsa.verify(bytes.fromhex(v['message']), bytes.fromhex(v['signature']),
                                                       bytes.fromhex(v['pk']), bytes.fromhex(v['context'])))

    def test_slhdsa_siggen(self):
        v = KAT['slhdsa_sha2_128s']['siggen'][0]
        self.assertEqual('', v['addrnd'])
        sig = slhdsa.sign(bytes.fromhex(v['message']), bytes.fromhex(v['sk']), bytes.fromhex(v['context']),
                          deterministic=True)
        self.assertEqual(v['signature'].lower(), sig.hex())


class TestPQWallet(ElectrumTestCase):
    """A regtest HD wallet with PQ keys spends PQ coins (native and P2SH-wrapped)."""

    MNEMONIC = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about'

    def setUp(self):
        super().setUp()
        self._net = constants.net
        regtest = [n for n in NETS[next(iter(NETS))].values() if n.NET_NAME == 'regtest'][0]
        constants.net = regtest
        self.config = SimpleConfig({'electrum_path': self.electrum_path})

    def tearDown(self):
        constants.net = self._net
        super().tearDown()

    def _wallet(self):
        root = keystore.bip39_to_seed(self.MNEMONIC, '')
        ks = keystore.from_bip43_rootseed(root, "m/44'/1'/0'", xtype='standard', seed=self.MNEMONIC)
        db = storage.WalletDB('', storage=None, manual_upgrades=False)
        db.put('keystore', ks.dump())
        db.put('gap_limit', 2)
        w = Standard_Wallet(db, config=self.config)
        w.synchronize()
        return w

    @mock.patch.object(Standard_Wallet, 'save_db')
    async def test_keys_and_spend(self, _save):
        w = self._wallet()
        self.assertTrue(w.can_have_pq())
        self.assertEqual(2, w.pq_topup(None, gap=2))
        root_seed = keystore.bip39_to_seed(self.MNEMONIC, '')
        info0 = pq.derive_key_info(root_seed, constants.net.BIP44_COIN_TYPE, 0)
        native0 = pq.program_to_address(info0.root)
        wrapped0 = pq.program_to_p2sh_address(info0.root)
        self.assertEqual([native0, wrapped0], w.get_pq_addresses()[:2])
        self.assertTrue(w.is_mine(native0) and w.is_mine(wrapped0))
        self.assertEqual('pq', w.get_txin_type(native0))
        self.assertEqual('pq-p2sh', w.get_txin_type(wrapped0))
        self.assertFalse(w.is_change(native0))
        self.assertIn(native0, w.get_addresses())
        inf = w.get_pq_address_info(wrapped0)
        self.assertEqual((info0.root.hex(), native0, True, True, 0), (inf['program'], inf['native_address'],
                                                                     inf['wrapped'], inf['ismine'], inf['index']))
        self.assertEqual(f"m/25'/{constants.net.BIP44_COIN_TYPE}'/1'/0'/0'", inf['leaves'][1]['keypath'])
        with self.assertRaises(pq.PQError):
            w.create_new_pq_address(None)   # pq_v2 not active at height 0
        # fund both forms, then spend them with PQ change
        legacy = w.get_receiving_addresses()[0]
        funding = PartialTransaction.from_io(
            [PartialTxInput(prevout=TxOutpoint(txid=bytes(32), out_idx=0))],
            [PartialTxOutput.from_address_and_value(native0, 200_000_000),
             PartialTxOutput.from_address_and_value(wrapped0, 100_000_000),
             PartialTxOutput.from_address_and_value(legacy, 50_000_000)], locktime=0)
        funding_tx = Transaction(funding.serialize_to_network(include_sigs=False))
        from electrum.address_synchronizer import TX_HEIGHT_UNCONFIRMED
        w.adb.receive_tx_callback(funding_tx.txid(), funding_tx, TX_HEIGHT_UNCONFIRMED)
        coins = [c for c in w.get_utxos() if w.is_pq_address_mine(c.address)]
        self.assertEqual(2, len(coins))
        dest = 'mjSk1Ny9spzU2fouzYgLqGUD8U41iR35QN'
        with mock.patch.object(w.adb, 'get_local_height', return_value=1000):
            tx = w.make_unsigned_transaction(coins=coins, outputs=[PartialTxOutput.from_address_and_value(dest, 250_000_000)],
                                             fee=100_000)
        self.assertTrue(tx.is_segwit())
        change = [o for o in tx.outputs() if o.address != dest]
        self.assertEqual(1, len(change))
        self.assertTrue(pq.is_pq_address(change[0].address), change[0].address)
        self.assertTrue(w.is_pq_address_mine(change[0].address))
        w.sign_transaction(tx, None)
        self.assertTrue(tx.is_complete())
        raw = tx.serialize()
        parsed = Transaction(raw)
        # every PQ witness verifies under the node's rules against a recomputed digest
        ptx = PartialTransaction.from_tx(parsed)
        for i, txin in enumerate(parsed.inputs()):
            spk = funding_tx.outputs()[txin.prevout.out_idx].scriptpubkey
            pin = ptx.inputs()[i]
            pin.utxo = funding_tx
            if txin.prevout.out_idx == 1:
                pin.redeem_script = pq.program_script(info0.root)
                self.assertEqual(construct_script([pq.program_script(info0.root)]), txin.script_sig.hex())
            else:
                self.assertEqual(b'', txin.script_sig)
            pre = ptx.serialize_preimage(i, None, locking_script_overrides={txin.prevout.to_str(): spk.hex()})
            items = txin.witness_elements()
            self.assertTrue(pq.verify_witness(items, info0.root, sha256d(bfh(pre))))
            self.assertFalse(pq.verify_witness(items, info0.root, sha256d(bfh(pre + '00'))))
        # size: two ML-DSA witnesses of 3,773 bytes
        self.assertEqual(2 * pq.WITNESS_SIZE_MLDSA, sum(len(x.witness) for x in parsed.inputs()))

    def test_slhdsa_backup_leaf_witness(self):
        # the SLH-DSA leaf spends too (sibling = the ML-DSA leaf); about 15 s of pure Python
        root_seed = keystore.bip39_to_seed(self.MNEMONIC, '')
        info = pq.derive_key_info(root_seed, 1, 0)
        digest = bytes(range(32))
        witness = pq.sign_digest(root_seed, 1, info, digest, scheme=pq.SCHEME_SLHDSA)
        self.assertEqual(pq.WITNESS_SIZE_SLHDSA, len(witness))
        txin = PartialTxInput(prevout=TxOutpoint(txid=bytes(32), out_idx=0))
        txin.witness = witness
        items = txin.witness_elements()
        self.assertTrue(pq.verify_witness(items, info.root, digest))
        self.assertFalse(pq.verify_witness(items, info.root, bytes(32)))
