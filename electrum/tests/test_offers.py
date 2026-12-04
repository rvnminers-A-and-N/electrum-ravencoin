"""Offers (envelope v1) and HTLC templates against the node's vectors (src/test/data/htlc_vectors.json
of feat/asset-offers, copied as is; sha256 in the commit message) and offers_tests.cpp."""
import json
import os

from electrum import constants, ecc
from electrum import offers
from electrum.offers import (HTLC, Envelope, OfferError, legacy_sighash, push_data_minimal, script_pushes,
                             FLAG_EXPIRY, FLAG_LADDER, ENVELOPE_MAGIC)
from electrum.transaction import Transaction, PartialTransaction, PartialTxInput, PartialTxOutput, TxOutpoint
from electrum.crypto import sha256d, sha256
from electrum.util import bfh

from . import ElectrumTestCase

HERE = os.path.dirname(__file__)
with open(os.path.join(HERE, 'htlc_vectors.json')) as f:
    V = json.load(f)

IS_EVR = constants.RavencoinMainnet.__name__ != 'RavencoinMainnet' if hasattr(constants, 'RavencoinMainnet') else True
CHAIN = 'evr' if not hasattr(constants, 'RavencoinMainnet') else 'rvn'


def _key(b: int) -> bytes:
    return bytes(31) + bytes([b])


class TestHTLCVectors(ElectrumTestCase):
    TESTNET = True

    def _contract(self, v):
        return HTLC(template=v['template'], hash=bfh(V['hash']), recipient=bfh(V['recipient_pubkey']),
                    refund=bfh(V['refund_pubkey']), locktime=v['locktime'])

    def test_scripts_and_addresses(self):
        self.assertEqual(sha256(bfh(V['secret'])).hex(), V['hash'])
        for v in V['vectors']:
            c = self._contract(v)
            self.assertEqual(c.script().hex(), v['script'], v['template'])
            self.assertEqual(c.p2sh_script().hex(), v['p2sh_script'])
            self.assertEqual(c.lock_kind(), v['lock_kind'])
            self.assertEqual(c.address(), v['addresses']['regtest'])
            back = HTLC.parse(bfh(v['script']))
            self.assertEqual(back, c)

    def test_asset_locks(self):
        from electrum.asset import generate_transfer_script_from_base
        for v in V['vectors']:
            lock = generate_transfer_script_from_base('GOLD', 5 * offers.COIN, v['p2sh_script'])
            self.assertEqual(lock, v['asset_locks'][CHAIN])
            self.assertEqual(offers.base_script(bfh(lock)).hex(), v['p2sh_script'])
            leg = offers.leg_from_txout(bfh(lock), 0)
            self.assertEqual((leg.asset, leg.amount), ('GOLD', 5 * offers.COIN))

    def _spend(self, v, kind):
        c = self._contract(v)
        s = v[kind]
        txid, n = s['outpoint'].split(':')
        txin = PartialTxInput(prevout=TxOutpoint(txid=bfh(txid), out_idx=int(n)), nsequence=s['sequence'])
        out = PartialTxOutput(scriptpubkey=bfh(s['payout_script']), value=s['payout'])
        tx = PartialTransaction.from_io([txin], [out], locktime=s['locktime'], version=2, BIP69_sort=False)
        h = legacy_sighash(tx, 0, c.script(), 1)
        self.assertEqual(h[::-1].hex(), s['sighash'], f'{v["template"]} {kind}')
        # the node signs without R grinding, Electrum grinds for a low R: both are valid. The node's
        # signature verifies on our hash and our scriptSig layout gives its bytes; ours verifies too.
        node_sig = script_pushes(bfh(s['script_sig']))[0][1]
        key = bfh(V['recipient_pubkey'] if kind == 'claim' else V['refund_pubkey'])
        self.assertTrue(offers.verify_sig(key, node_sig[:-1], h))
        ss = c.claim_script_sig(node_sig, bfh(V['secret'])) if kind == 'claim' else c.refund_script_sig(node_sig)
        self.assertEqual(ss.hex(), s['script_sig'], f'{v["template"]} {kind}')
        tx.inputs()[0].script_sig = ss
        tx.invalidate_ser_cache()
        self.assertEqual(tx.serialize_to_network(), s['tx'])
        priv = bfh(V['private_keys']['recipient' if kind == 'claim' else 'refund'])
        sig = offers.sign_hash(priv, h, 1)
        self.assertTrue(offers.is_low_der_signature(sig[:-1]))
        self.assertTrue(offers.verify_sig(key, sig[:-1], h))
        return c

    def test_claims_and_refunds(self):
        for v in V['vectors']:
            c = self._spend(v, 'claim')
            self._spend(v, 'refund')
            self.assertEqual(c.extract_secret(bfh(v['claim']['script_sig'])).hex(), V['secret'])
            self.assertFalse(c.is_refund(bfh(v['claim']['script_sig'])))
            self.assertIsNone(c.extract_secret(bfh(v['refund']['script_sig'])))
            self.assertTrue(c.is_refund(bfh(v['refund']['script_sig'])))

    def test_wallet_spends(self):
        # claims and refunds signed by the Go sisyphus-wallet: the secret is found, the signature verifies
        n = 0
        for v in V['vectors']:
            if 'wallet_spends' not in v:
                continue
            n += 1
            c = self._contract(v)
            for kind in ('claim', 'refund'):
                tx = Transaction(v['wallet_spends'][kind])
                tx.deserialize()
                ss = tx.inputs()[0].script_sig
                ops = script_pushes(ss)
                sig = ops[0][1]
                h = legacy_sighash(tx, 0, c.script(), sig[-1])
                key = bfh(V['recipient_pubkey'] if kind == 'claim' else V['refund_pubkey'])
                self.assertTrue(offers.verify_sig(key, sig[:-1], h), f'{v["template"]} {kind}')
                if kind == 'claim':
                    self.assertEqual(c.extract_secret(ss).hex(), V['secret'])
                else:
                    self.assertTrue(c.is_refund(ss))
        self.assertGreater(n, 0)

    def test_refused_contracts(self):
        v = V['vectors'][0]
        c = self._contract(v)
        with self.assertRaises(OfferError):
            HTLC(c.template, sha256(bytes(32)), c.recipient, c.refund, c.locktime).check()
        with self.assertRaises(OfferError):
            HTLC(c.template, c.hash, c.recipient, c.recipient, c.locktime).check()
        with self.assertRaises(OfferError):
            HTLC(c.template, c.hash, c.recipient, c.refund, 0).check()
        # a non-minimal locktime push is "unknown"
        s = c.script()
        lock = offers.add_number_to_script(c.locktime)
        bad = s.replace(lock, bytes([len(lock) - 1 + 1]) + lock[1:] + b'\x00', 1) if len(lock) > 1 else None
        if bad:
            with self.assertRaises(OfferError):
                HTLC.parse(bad)
        with self.assertRaises(OfferError):
            HTLC.parse(s + b'\x00')

    def test_node_unit_scripts(self):
        # offers_tests.cpp htlc_scripts: keys of the private keys 1 and 2, secret 32 x 0x42, locktime 1000
        r = ecc.ECPrivkey(_key(1)).get_public_key_bytes()
        f = ecc.ECPrivkey(_key(2)).get_public_key_bytes()
        self.assertEqual(r.hex(), '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798')
        h = sha256(b'\x42' * 32)
        c = HTLC('evrlight', h, r, f, 1000)
        self.assertEqual(c.script().hex(), '82012088a820' + h.hex() + '876321' + r.hex() + '6702e803b17521' + f.hex() + '68ac')


class TestEnvelope(ElectrumTestCase):
    TESTNET = True

    def test_body_and_parse(self):
        e = Envelope(flags=FLAG_EXPIRY | FLAG_LADDER, expiry_height=500, created_height=400, rung_index=2, rung_count=5,
                     signature=b'\x1f' + b'\x01' * 64)
        b = e.serialize()
        self.assertEqual(len(b), 77)
        self.assertEqual(b[:12].hex(), '0103f4010000900100000205')
        self.assertEqual(Envelope.parse(b), e)
        for bad in (b'', b'\x02' + b[1:], b[:-1], bytes([1, 4]) + b[2:]):
            with self.assertRaises(OfferError):
                Envelope.parse(bad)
        bad = bytearray(b)
        bad[1] = FLAG_EXPIRY      # not a rung, but index 2 count 5
        with self.assertRaises(OfferError):
            Envelope.parse(bytes(bad))
        bad[10], bad[11] = 0, 1
        Envelope.parse(bytes(bad))

    def test_signature(self):
        # offers_tests.cpp envelope_signature: the hash assembled by hand, then sign and verify
        genesis = bytes.fromhex('aa') + bytes(31)       # uint256S("..aa") in internal order
        prevout = TxOutpoint(txid=bfh('11' * 32), out_idx=3)
        env = Envelope(flags=FLAG_EXPIRY, expiry_height=500, created_height=400)
        msg = bytes([len(ENVELOPE_MAGIC)]) + ENVELOPE_MAGIC + genesis + bfh('11' * 32)[::-1] + b'\x03\x00\x00\x00' + env.body()
        self.assertEqual(env.hash(genesis, prevout), sha256d(msg))
        k7, k8 = _key(7), _key(8)
        env.sign(k7, genesis, prevout)
        p7 = ecc.ECPrivkey(k7).get_public_key_bytes()
        self.assertTrue(env.verify(genesis, prevout, p7))
        self.assertFalse(env.verify(genesis, prevout, ecc.ECPrivkey(k8).get_public_key_bytes()))
        self.assertFalse(env.verify(bytes.fromhex('ab') + bytes(31), prevout, p7))
        self.assertFalse(env.verify(genesis, TxOutpoint(txid=prevout.txid, out_idx=4), p7))
        env.expiry_height = 501
        self.assertFalse(env.verify(genesis, prevout, p7))


class TestOfferForm(ElectrumTestCase):
    TESTNET = True

    def _offer(self, *, chain=None, locktime=0, sighash=0x83, envelope=True):
        """An offer of a 5 GOLD key-hash output asking 2 coins, signed like createoffer (offline form)."""
        from electrum.asset import generate_transfer_script_from_base
        k = _key(9)
        pub = ecc.ECPrivkey(k).get_public_key_bytes()
        spk = '76a914' + offers.hash_160(pub).hex() + '88ac'
        prev = PartialTransaction.from_io(
            [PartialTxInput(prevout=TxOutpoint(txid=bfh('22' * 32), out_idx=0))],
            [PartialTxOutput(scriptpubkey=bfh(generate_transfer_script_from_base('GOLD', 5 * offers.COIN, spk)), value=0)],
            locktime=0, version=2, BIP69_sort=False)
        prev_tx = Transaction(offers._unsigned_bytes(prev).hex())
        txin = PartialTxInput(prevout=TxOutpoint(txid=bfh(prev_tx.txid()), out_idx=0), nsequence=0xffffffff)
        out0 = PartialTxOutput(scriptpubkey=bfh(spk), value=2 * offers.COIN)
        utx = PartialTransaction.from_io([txin], [out0], locktime=locktime, version=2, BIP69_sort=False)
        h = legacy_sighash(utx, 0, prev_tx.outputs()[0].scriptpubkey, sighash)
        sig = offers.sign_hash(k, h, sighash)
        ss = push_data_minimal(sig) + push_data_minimal(pub)
        glob = {offers.PSBT_CHAIN_KEY: chain if chain is not None else offers.genesis_internal()}
        if envelope:
            env = Envelope(flags=FLAG_EXPIRY, expiry_height=1000, created_height=10)
            env.sign(k, glob[offers.PSBT_CHAIN_KEY], txin.prevout)
            glob[offers.PSBT_OFFER_KEY] = env.serialize()
        raw = offers.write_psbt(offers._unsigned_bytes(utx), glob,
                                [{b'\x00': bfh(prev_tx.serialize_to_network()), b'\x07': ss}], [{}])
        import base64
        return base64.b64encode(raw).decode(), prev_tx, pub

    def test_decode_roundtrip(self):
        text, prev_tx, pub = self._offer()
        self.assertTrue(text.startswith('cHNidP8'))
        info = offers.decode_offer_text(text)
        self.assertFalse(info.legacy)
        self.assertEqual(info.chain, offers.genesis_internal())
        self.assertEqual(info.envelope.expiry_height, 1000)
        self.assertTrue(info.envelope.verify(info.chain, info.outpoint, pub))
        sig, key = offers._parse_keyhash_scriptsig(info.script_sig)
        self.assertEqual(key, pub)
        self.assertTrue(offers.is_low_der_signature(sig[:-1]))
        h = legacy_sighash(info.tx, 0, prev_tx.outputs()[0].scriptpubkey, 0x83)
        self.assertTrue(offers.verify_sig(pub, sig[:-1], h))
        # the signature commits to output 0 only and its own input: adding inputs and outputs keeps it valid
        tx = PartialTransaction.from_io(
            [PartialTxInput(prevout=info.outpoint, nsequence=0xffffffff),
             PartialTxInput(prevout=TxOutpoint(txid=bfh('33' * 32), out_idx=1))],
            [info.tx.outputs()[0], PartialTxOutput(scriptpubkey=bfh('76a914' + '00' * 20 + '88ac'), value=1000)],
            locktime=0, version=2, BIP69_sort=False)
        self.assertEqual(legacy_sighash(tx, 0, prev_tx.outputs()[0].scriptpubkey, 0x83), h)

    def test_strict_reader(self):
        import base64
        text, _, _ = self._offer()
        raw = base64.b64decode(text)
        with self.assertRaises(OfferError):
            offers.decode_offer_text(base64.b64encode(raw + b'\x00').decode())
        with self.assertRaises(OfferError):
            offers.decode_offer_text(base64.b64encode(b'psbu' + raw[4:]).decode())
        with self.assertRaises(OfferError):
            offers.decode_offer_text('not an offer')
        info = offers.decode_offer_text(self._offer(envelope=False)[0])
        self.assertTrue(info.legacy)
        other = offers.decode_offer_text(self._offer(chain=b'\x01' * 32)[0])
        self.assertNotEqual(other.chain, offers.genesis_internal())
