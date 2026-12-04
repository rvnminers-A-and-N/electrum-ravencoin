import json
from typing import TYPE_CHECKING

from PyQt5.QtCore import Qt
from PyQt5.QtWidgets import (
    QComboBox, QGridLayout, QGroupBox, QHBoxLayout, QHeaderView, QLabel, QLineEdit, QPushButton, QSpinBox,
    QTreeWidget, QTreeWidgetItem, QVBoxLayout,
)

from electrum.i18n import _
from electrum import assetauth, names

from .asset_vote_vault_panel import _OpPanel, _amt, _parse_amount
from .util import ColorScheme, WWLabel

if TYPE_CHECKING:
    from .asset_tab import AssetTab


class NamesPanel(_OpPanel):
    '''Names (ALICE.RVN): look one up, the names this wallet holds, records, registering.'''

    def __init__(self, parent: 'AssetTab'):
        _OpPanel.__init__(self, parent)
        self.placeholder = 'ALICE' + names.suffix()
        self.name_e.setPlaceholderText(self.placeholder)
        self.load_button.setText(_('Look up'))
        self.result = None
        vbox = QVBoxLayout(self)
        vbox.addLayout(self._name_row(_('Name') + ':'))
        self.result_label = WWLabel('')
        self.result_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        vbox.addWidget(self.result_label)
        self.warn_label = WWLabel('')
        self.warn_label.setStyleSheet(ColorScheme.RED.as_stylesheet())
        vbox.addWidget(self.warn_label)
        vbox.addWidget(self.status)

        mine = QGroupBox(_('Your names'))
        ml = QVBoxLayout(mine)
        self.mine = QTreeWidget()
        self.mine.setHeaderLabels([_('Name'), _('Points to'), _('Source'), _('Record')])
        self.mine.setRootIsDecorated(False)
        self.mine.header().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.mine.setMaximumHeight(130)
        self.mine.itemSelectionChanged.connect(self._mine_selected)
        ml.addWidget(self.mine)
        refresh = QPushButton(_('Refresh'))
        refresh.clicked.connect(self.refresh_mine)
        ml.addWidget(refresh, 0, Qt.AlignRight)
        vbox.addWidget(mine)

        rec = QGroupBox(_('Record'))
        g = QGridLayout(rec)
        self.rec_name = QLineEdit()
        self.rec_name.setPlaceholderText(_('a name this wallet holds'))
        self.rec_addr = QLineEdit()
        self.rec_addr.setPlaceholderText(_('address of this chain (empty: the holder)'))
        self.rec_xaddr = QLineEdit()
        self.rec_xaddr.setPlaceholderText('BTC:bc1q... LTC:ltc1q...')
        self.rec_hash = QLineEdit()
        self.rec_hash.setPlaceholderText(_('IPFS hash (Qm...) or txid of a longer record'))
        for i, (lab, w) in enumerate([(_('Name'), self.rec_name), (_('Address'), self.rec_addr),
                                      (_('Other chains'), self.rec_xaddr), (_('Longer record'), self.rec_hash)]):
            g.addWidget(QLabel(lab + ':'), i, 0)
            g.addWidget(w, i, 1)
        self.rec_button = QPushButton(_('Set record'))
        self.rec_button.clicked.connect(self.set_record)
        g.addWidget(WWLabel(_('The owner token goes back to the same address with the record: only that way does the record '
                              'count, and a sale ends it. Costs only the fee.')), 4, 0, 1, 2)
        g.addWidget(self.rec_button, 5, 1, Qt.AlignRight)
        vbox.addWidget(rec)

        reg = QGroupBox(_('Register'))
        h = QHBoxLayout(reg)
        self.reg_name = QLineEdit()
        self.reg_name.setPlaceholderText('NEWNAME' + names.suffix() + ' ' + _('or') + ' ALICE' + names.suffix() + '/PAY')
        self.reg_button = QPushButton(_('Register'))
        self.reg_button.clicked.connect(self.register)
        h.addWidget(self.reg_name, 1)
        h.addWidget(self.reg_button)
        vbox.addWidget(reg)
        vbox.addStretch(1)

    def _server_ok(self) -> bool:
        net = self.window.network
        iface = net.interface if net else None
        if iface is None or not iface.supports_round4():
            self.status.setText(_('The server does not serve names (protocol 1.15).'))
            return False
        return True

    def load(self):
        self.result_label.setText('')
        self.warn_label.setText('')
        self.status.setText('')
        if not self._server_ok():
            return
        try:
            res = self._fetch(names.resolve(self.window.network, self.name_e.text()))
        except Exception as e:
            self.status.setText(str(e))
            return
        self.result = res
        src = _('record') if res['source'] == 'record' else _('owner-token holder')
        lines = [f'{res["name"]} → {res["address"]} ({src})',
                 _('Holder') + f': {res["holder"]}    ' + _('Record') + f': {res["record_status"]}    ' +
                 (_('checked by the wallet') if res.get('checked') else _('NOT checked by the wallet'))]
        x = (res.get('record') or {}).get('xaddr') or {}
        if x:
            lines.append(_('Other chains') + ': ' + ', '.join(f'{k} {v}' for k, v in sorted(x.items())))
        self.result_label.setText('\n'.join(lines))
        warns = list(res.get('warnings') or [])
        if res.get('confusable_with'):
            warns.append(_('Registered names that look alike') + ': ' + ', '.join(res['confusable_with']))
        self.warn_label.setText('\n'.join(warns))

    def refresh_mine(self):
        self.mine.clear()
        held = names.held_names(self.wallet)
        if held and not self._server_ok():
            for n in sorted(held):
                self.mine.addTopLevelItem(QTreeWidgetItem([n, held[n].address, '', '']))
            return
        for n in sorted(held):
            try:
                r = self._fetch(names.resolve(self.window.network, n, verify=False))
                self.mine.addTopLevelItem(QTreeWidgetItem([n, r['address'], r['source'], r['record_status']]))
            except Exception as e:
                self.mine.addTopLevelItem(QTreeWidgetItem([n, held[n].address, '', str(e)]))

    def _mine_selected(self):
        items = self.mine.selectedItems()
        if items:
            self.rec_name.setText(items[0].text(0))

    def _record_from_fields(self) -> dict:
        rec = {}
        if self.rec_addr.text().strip():
            rec['address'] = self.rec_addr.text().strip()
        x = {}
        for part in self.rec_xaddr.text().split():
            chain, _sep, addr = part.partition(':')
            if not _sep:
                raise names.NameError_(_('Other chains: CHAIN:address, separated by spaces'))
            x[chain.upper()] = addr
        if x:
            rec['xaddr'] = x
        h = self.rec_hash.text().strip()
        if h:
            rec['txid' if len(h) == 64 else 'ipfs_hash'] = h
        return rec

    def set_record(self):
        try:
            rec = self._record_from_fields()
            tx = names.make_record_tx(self.wallet, self.rec_name.text(), rec)
        except Exception as e:
            self.show_error(str(e))
            return
        n = names.parse_name(self.rec_name.text())
        self._send(tx, _('Set the record of {}').format(n) + ':\n' + (json.dumps(rec) if rec else _('empty (points to the holder)')),
                   on_done=self.refresh_mine)

    def register(self):
        try:
            n = names.parse_name(self.reg_name.text())
            if self._server_ok():
                try:
                    self._fetch(names.resolve(self.window.network, n, verify=False))
                    self.show_error(_('{} is registered already.').format(n))
                    return
                except Exception as e:
                    if 'look alike' in str(e) and not self.question(str(e) + '\n\n' + _('Register anyway?')):
                        return
            tx = names.make_register_tx(self.wallet, n)
        except Exception as e:
            self.show_error(str(e))
            return
        extra = ''
        if '/' in n:
            extra = '\n' + _('This spends the parent\'s owner token and sends it back, which clears the parent\'s record: set it again afterwards.')
        self._send(tx, _('Register {} (1 unit, not reissuable; the burn of a new asset)').format(n) + extra, on_done=self.refresh_mine)


class TokenControlledPanel(_OpPanel):
    '''Token-controlled addresses: the ones this wallet knows, adding one, spending, PSBTs for co-signers.'''

    def __init__(self, parent: 'AssetTab'):
        _OpPanel.__init__(self, parent)
        vbox = QVBoxLayout(self)
        vbox.addWidget(WWLabel(_('Coins and assets at a token-controlled address are spent by whoever moves enough of its '
                                 'tokens (owner tokens NAME! or unique assets) in the same transaction. The 1-of-1 address '
                                 'of every token this wallet holds is listed on its own.')))
        self.list = QTreeWidget()
        self.list.setHeaderLabels([_('Address'), _('Needs'), _('Names'), _('You hold'), _('Balance')])
        self.list.setRootIsDecorated(False)
        self.list.header().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.list.itemSelectionChanged.connect(self._selected)
        vbox.addWidget(self.list, 1)
        vbox.addWidget(self.status)
        h = QHBoxLayout()
        refresh = QPushButton(_('Refresh'))
        refresh.clicked.connect(self.load)
        h.addStretch(1)
        h.addWidget(refresh)
        vbox.addLayout(h)

        add = QGroupBox(_('Add an address'))
        ah = QHBoxLayout(add)
        self.add_m = QSpinBox()
        self.add_m.setRange(1, 15)
        self.add_names = QLineEdit()
        self.add_names.setPlaceholderText('ACME!, BETA!, ACME#CFO')
        self.add_button = QPushButton(_('Add'))
        self.add_button.clicked.connect(self.add)
        ah.addWidget(QLabel(_('Needs')))
        ah.addWidget(self.add_m)
        ah.addWidget(QLabel(_('of')))
        ah.addWidget(self.add_names, 1)
        ah.addWidget(self.add_button)
        vbox.addWidget(add)

        sp = QGroupBox(_('Spend'))
        g = QGridLayout(sp)
        self.from_e = QLineEdit()
        self.from_e.setPlaceholderText(_('token-controlled address'))
        self.to_e = QLineEdit()
        self.amount_e = QLineEdit()
        self.asset_e = QComboBox()
        self.asset_e.setEditable(True)
        self.roots_e = QLineEdit()
        self.roots_e.setPlaceholderText('BETA!=txid:vout  ' + _('(tokens of other holders: makes a PSBT for them)'))
        self.fee_wallet = QComboBox()
        self.fee_wallet.addItems([_('Fee from the address'), _('Fee from this wallet')])
        for i, (lab, w) in enumerate([(_('From'), self.from_e), (_('Pay to'), self.to_e), (_('Amount'), self.amount_e),
                                      (_('Asset'), self.asset_e), (_('Other holders'), self.roots_e), (_('Fee'), self.fee_wallet)]):
            g.addWidget(QLabel(lab + ':'), i, 0)
            g.addWidget(w, i, 1)
        self.spend_button = QPushButton(_('Spend'))
        self.spend_button.clicked.connect(self.spend)
        g.addWidget(self.spend_button, 6, 1, Qt.AlignRight)
        vbox.addWidget(sp)

    def load(self):
        self.list.clear()
        self.status.setText('')
        known = assetauth.watch(self.wallet)
        for a, pre in known.items():
            d = assetauth.describe(self.wallet, a, pre)
            bal = ', '.join(f'{_amt(v)} {k if k != "coin" else ""}'.strip() for k, v in d['balance'].items()) or '0'
            it = QTreeWidgetItem([a, str(d['required']), ', '.join(d['names']), ', '.join(d['held']), bal])
            self.list.addTopLevelItem(it)

    def _selected(self):
        items = self.list.selectedItems()
        if not items:
            return
        a = items[0].text(0)
        self.from_e.setText(a)
        self.asset_e.clear()
        self.asset_e.addItem('')
        for c in assetauth.utxos(self.wallet, a):
            if c.asset and self.asset_e.findText(c.asset) < 0:
                self.asset_e.addItem(c.asset)

    def add(self):
        try:
            names_ = [n.strip() for n in self.add_names.text().split(',') if n.strip()]
            d = assetauth.add_address(self.wallet, self.add_m.value(), names_)
        except Exception as e:
            self.show_error(str(e))
            return
        self.show_message(_('Added {}.').format(d['address']) + '\n\n' +
                          _('Back up its preimage, which the seed does not restore') + f':\n{d["preimage"]}')
        self.load()

    def spend(self):
        from electrum.transaction import PartialTxOutput
        try:
            asset = self.asset_e.currentText().strip() or None
            amount = _parse_amount(self.amount_e.text())
            out = PartialTxOutput.from_address_and_value(self.to_e.text().strip(), amount, asset=asset)
            roots = {}
            for part in self.roots_e.text().split():
                name, _sep, op = part.partition('=')
                txid, _s2, vout = op.partition(':')
                roots[name] = self._fetch(assetauth.fetch_root(self.window.network, txid, int(vout)))
            tx = assetauth.build_spend(self.wallet, self.from_e.text().strip(), [out], roots=roots,
                                       fee_from='wallet' if self.fee_wallet.currentIndex() == 1 else 'address')
            tx._assetauth_consented = True
        except Exception as e:
            self.show_error(str(e))
            return
        lines = [f'{t["address"]}: {t["spends"]}' for t in assetauth.token_controlled_inputs(tx)]
        what = _('Spend from a token-controlled address') + ':\n' + '\n'.join(lines)
        if roots:
            # the others sign their tokens: sign ours and show the PSBT to pass on
            def sign_done(success):
                if success:
                    self.window.show_transaction(tx)
            if self.question(what + '\n\n' + _('Other holders must sign too. Sign your part and show the PSBT?')):
                self.window.sign_tx(tx, callback=sign_done, external_keypairs=None)
            return
        self._send(tx, what, on_done=self.load)


class AssetVotingPanel(_OpPanel):
    '''Asset holder votes (phase 1): proposals of an asset, its ballots, voting, the count.'''

    placeholder = _('asset (empty: all proposals)')

    def __init__(self, parent: 'AssetTab'):
        _OpPanel.__init__(self, parent)
        from electrum import asset_voting as av
        self.av = av
        self.proposal = None
        vbox = QVBoxLayout(self)
        vbox.addLayout(self._name_row(_('Asset') + ':'))
        self.props = QTreeWidget()
        self.props.setHeaderLabels([_('Proposal'), _('Asset'), _('Status'), _('Options'), _('Snapshot'), _('Voting'), _('Official'),
                                    _('Version')])
        self.props.setRootIsDecorated(False)
        self.props.setMaximumHeight(140)
        self.props.itemSelectionChanged.connect(self._prop_selected)
        vbox.addWidget(self.props)
        self.detail = WWLabel('')
        self.detail.setTextInteractionFlags(Qt.TextSelectableByMouse)
        vbox.addWidget(self.detail)
        vbox.addWidget(self.status)

        bbox = QGroupBox(_('Ballots on the chain'))
        bl = QVBoxLayout(bbox)
        self.ballots = QTreeWidget()
        self.ballots.setHeaderLabels([_('Transaction'), _('Height'), _('Choice'), _('Holders'), _('Status'), _('Yours')])
        self.ballots.setRootIsDecorated(False)
        self.ballots.setMaximumHeight(120)
        bl.addWidget(self.ballots)
        vbox.addWidget(bbox)

        cbox = QGroupBox(_('Vote'))
        ch = QHBoxLayout(cbox)
        self.choice = QComboBox()
        self.holders_label = QLabel('')
        self.cast_button = QPushButton(_('Vote'))
        self.cast_button.clicked.connect(self.cast)
        self.tally_button = QPushButton(_('Count'))
        self.tally_button.clicked.connect(self.tally)
        ch.addWidget(QLabel(_('Choice')))
        ch.addWidget(self.choice)
        ch.addWidget(self.holders_label, 1)
        ch.addWidget(self.cast_button)
        ch.addWidget(self.tally_button)
        vbox.addWidget(cbox)
        self.tally_label = WWLabel('')
        self.tally_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        vbox.addWidget(self.tally_label)
        vbox.addStretch(1)
        self.cast_button.setEnabled(False)
        self.tally_button.setEnabled(False)

    def _server_ok(self) -> bool:
        net = self.window.network
        iface = net.interface if net else None
        if iface is None or not iface.supports_round4():
            self.status.setText(_('The server does not list asset votes (protocol 1.15).'))
            return False
        return True

    def load(self):
        self.props.clear()
        self.status.setText('')
        if not self._server_ok():
            return
        try:
            res = self._fetch(self.window.network.voting_list_proposals(self.name_e.text().strip()))
        except Exception as e:
            self.status.setText(str(e))
            return
        for p in res or []:
            it = QTreeWidgetItem([p['proposal'], p['asset_name'], p['status'], str(p['options']), str(p['snapshot_height']),
                                  f"{p['first_height']}-{p['end_height']}", _('yes') if p.get('official') else _('no'),
                                  str(p.get('version', 1))])
            it.setData(0, Qt.UserRole, p)
            self.props.addTopLevelItem(it)
        if not res:
            self.status.setText(_('No proposals.'))

    def _prop_selected(self):
        items = self.props.selectedItems()
        if not items:
            return
        p = self.proposal = items[0].data(0, Qt.UserRole)
        version = int(p.get('version', 1))
        self.detail.setText(
            _('Proposal') + f" {p['proposal']} ({_('official') if p.get('official') else _('not official')})\n"
            + _('Version') + f" {version}: " + (_('key, script and token-controlled addresses vote') if version >= 2
                                                else _('key and script addresses vote')) + '\n'
            + _('Method') + f": {p['method']}, {p['ballots']}    " + _('Quorum') + f": {p['quorum'] / 100:g}%    "
            + _('Threshold') + f": {p['threshold'] / 100:g}%\n" + _('Document SHA256') + f": {p['document_hash']}"
            + ('\n' + _('Token-controlled addresses are in the eligible supply but cannot sign ballots.')
               if version >= 2 and p['ballots'] == 'signed' else ''))
        self.choice.clear()
        for i in range(int(p['options'])):
            self.choice.addItem(_('Option') + f' {i}', i)
        self.choice.addItem(_('Abstain'), 'abstain')
        v2h = None
        if version >= 2:
            try:
                v2h = (self._fetch(self.window.network.get_deployments()) or {}).get('assets_v2')
            except Exception:
                v2h = None
        holders = self.holders = self.av.holders_at_snapshot(self.wallet, p['asset_name'], int(p['snapshot_height']),
                                                             version=version, assets_v2_height=v2h)
        n_auth = sum(1 for a in holders if self.av.is_token_controlled(a))
        self.holders_label.setText(_('Your holders') + f': {len(holders)}'
                                   + (f" ({n_auth} {_('token-controlled')})" if n_auth else ''))
        self.cast_button.setEnabled(not self.wallet.is_watching_only() and bool(holders) and p['status'] in ('pending', 'open')
                                    and p['ballots'] == 'chain')
        self.tally_button.setEnabled(True)
        self.tally_label.setText('')
        self.ballots.clear()
        try:
            for b in self._fetch(self.window.network.voting_get_ballots(p['proposal'])) or []:
                mine = any(self.wallet.is_mine(a) for a in b.get('holders') or [])
                self.ballots.addTopLevelItem(QTreeWidgetItem([b['txid'], str(b['height']), str(b['choice']),
                                                              ', '.join(b.get('holders') or []), b.get('status') or _('countable'),
                                                              _('yes') if mine else '']))
        except Exception as e:
            self.status.setText(str(e))

    def cast(self):
        from electrum.commands import _vote_choice
        p = self.proposal
        if not p:
            return
        try:
            c = _vote_choice(p, self.choice.currentData() if self.choice.currentData() == 'abstain' else int(self.choice.currentData()))
            snap = self.window.network.blockchain().get_hash(int(p['snapshot_height']))
            holders = list(getattr(self, 'holders', None) or [])
            auth = [a for a in holders if self.av.is_token_controlled(a)]
            keys = [a for a in holders if a not in auth]
            txs = []
            if keys:
                tx, keys = self.av.make_cast_tx(self.wallet, p, snap, c, addresses=keys)
                txs.append((tx, keys))
            for a in auth:
                txs.append((self.av.make_auth_ballot_tx(self.wallet, p, snap, c, a), [a]))
        except Exception as e:
            self.show_error(str(e))
            return
        for tx, who in txs:
            note = ''
            if who and self.av.is_token_controlled(who[0]):
                note = '\n\n' + _('A token-controlled address votes by moving its tokens back to where they are; the '
                                    'addresses that hold those tokens cast the same ballot in this transaction.')
            self._send(tx, _('Vote {} on {} with').format(self.choice.currentText(), p['proposal'][:16] + '…') + ':\n'
                       + '\n'.join(who) + note + '\n\n' + _('Your last ballot counts. Holdings and votes are public.'),
                       on_done=self._prop_selected)

    def tally(self):
        p = self.proposal
        if not p:
            return
        try:
            t = self._fetch(self.window.network.voting_get_tally(p['proposal'], []))
        except Exception as e:
            self.tally_label.setText(str(e))
            return
        opts = ', '.join(f"{o['option']}: {o['weight']}" + (' ' + _('passed') if o.get('passed') else '') for o in t.get('options') or [])
        self.tally_label.setText(
            (_('Final') if t.get('final') else _('Counted through block') + f" {t.get('counted_through')}") + '    '
            + _('Eligible') + f": {t.get('eligible_supply')}    " + _('Cast') + f": {t.get('cast')} ({t.get('voters')} " + _('ballots') + ')    '
            + _('Abstain') + f": {t.get('abstain')}\n" + opts + '\n'
            + _('Quorum met') + f": {_('yes') if t.get('quorum_met') else _('no')}    " + _('Winner') + f": {t.get('winner')}    "
            + _('Result') + f": {_('passed') if t.get('passed') else _('not passed')}\n" + 'tally_hash ' + str(t.get('tally_hash')))
