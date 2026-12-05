# Governance tab (fee_split): the miner pool and the community fund, the fund's proposals, and the wallet's
# actions on them (vote, propose, execute, donate). Every action builds a transaction that opens in the usual
# transaction dialog, where the user checks, signs and broadcasts it.

from typing import TYPE_CHECKING, Optional

from PyQt5.QtCore import Qt, pyqtSignal
from PyQt5.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QTreeWidget, QTreeWidgetItem,
                             QComboBox, QLineEdit, QGridLayout, QHeaderView)

from electrum.i18n import _
from electrum.logging import Logger
from electrum.feesplit import (make_ballot_txs, make_execute_tx, make_propose_tx, make_donate_tx, COIN)

from .util import qt_event_listener, QtEventListener, MessageBoxMixin

if TYPE_CHECKING:
    from .main_window import ElectrumWindow


class GovernanceTab(QWidget, MessageBoxMixin, QtEventListener, Logger):

    data_ready = pyqtSignal(object)

    def __init__(self, window: 'ElectrumWindow'):
        QWidget.__init__(self, window)
        Logger.__init__(self)
        self.window = window
        self.info = None          # blockchain.feesplit.info
        self.proposals = []       # blockchain.fund.proposals
        vbox = QVBoxLayout(self)
        self.summary = QLabel(_('The server serves no fee split.'))
        self.summary.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.summary.setWordWrap(True)
        vbox.addWidget(self.summary)

        self.tree = QTreeWidget()
        self.tree.setHeaderLabels([_('Title'), _('Amount'), _('Payee'), _('Status'), _('Yes'), _('No'),
                                   _('Abstain'), _('Ends'), _('Txid')])
        self.tree.header().setSectionResizeMode(0, QHeaderView.Stretch)
        self.tree.itemSelectionChanged.connect(self._update_buttons)
        vbox.addWidget(self.tree)

        row = QHBoxLayout()
        self.choice = QComboBox()
        self.choice.addItems(['yes', 'no', 'abstain'])
        self.vote_button = QPushButton(_('Vote'))
        self.vote_button.clicked.connect(self.do_vote)
        self.execute_button = QPushButton(_('Execute'))
        self.execute_button.clicked.connect(self.do_execute)
        refresh = QPushButton(_('Refresh'))
        refresh.clicked.connect(self.refresh)
        for w in (QLabel(_('Ballot')), self.choice, self.vote_button, self.execute_button, refresh):
            row.addWidget(w)
        row.addStretch(1)
        vbox.addLayout(row)

        grid = QGridLayout()
        self.p_amount, self.p_payee, self.p_title, self.p_doc = QLineEdit(), QLineEdit(), QLineEdit(), QLineEdit()
        self.p_title.setMaxLength(64)
        for i, (label, w) in enumerate([(_('Amount'), self.p_amount), (_('Payee'), self.p_payee),
                                        (_('Title'), self.p_title), (_('Document SHA256'), self.p_doc)]):
            grid.addWidget(QLabel(label), i, 0)
            grid.addWidget(w, i, 1)
        propose = QPushButton(_('Propose (the deposit goes to the fund)'))
        propose.clicked.connect(self.do_propose)
        grid.addWidget(propose, 4, 1)
        self.d_target, self.d_amount = QComboBox(), QLineEdit()
        self.d_target.addItems(['pool', 'fund'])
        donate = QPushButton(_('Donate'))
        donate.clicked.connect(self.do_donate)
        drow = QHBoxLayout()
        for w in (self.d_target, self.d_amount, donate):
            drow.addWidget(w)
        grid.addWidget(QLabel(_('Donation')), 5, 0)
        grid.addLayout(drow, 5, 1)
        vbox.addLayout(grid)

        self.data_ready.connect(self._show)
        self._update_buttons()
        self.register_callbacks()

    def clean_up(self):
        self.unregister_callbacks()

    @qt_event_listener
    def on_event_feesplit_updated(self, *args):
        self.refresh()

    def refresh(self):
        net = self.window.network
        if not net:
            return

        async def fetch():
            try:
                info = await net.feesplit_request('blockchain.feesplit.info', [])
                props = await net.feesplit_request('blockchain.fund.proposals', [])
                fund = await net.feesplit_request('blockchain.fund.info', [])
            except Exception as e:
                self.logger.info(f'fee split not served: {e!r}')
                return None
            return info, props, fund
        self.window.run_coroutine_from_thread(fetch(), _('Governance'), on_result=self.data_ready.emit)

    def fmt(self, v) -> str:
        return self.window.format_amount_and_units(int(v)) if v is not None else ''

    def _show(self, res):
        if not res:
            return
        self.info, self.proposals, self.fund = res
        i = self.info
        state = _('active') if i.get('active') else _('not active yet')
        s = i.get('shares', {})
        self.summary.setText(
            _('Fee split {state}: burn {b}%, miner pool {p}%, community fund {f}%.').format(
                state=state, b=s.get('burn', 0) / 100, p=s.get('pool', 0) / 100, f=s.get('fund', 0) / 100) + '\n' +
            _('Miner pool: {bal}, next block pays {nxt}.').format(bal=self.fmt(i['pool']['balance']),
                                                                 nxt=self.fmt(i['pool']['next_payout'])) + '\n' +
            _('Community fund: {bal}; this period may still pay {avail} (cap {cap}). Deposit {dep}, '
              '{open}/{max} proposals open.').format(
                bal=self.fmt(i['fund']['balance']), avail=self.fmt(i['fund']['available']), cap=self.fmt(i['fund']['cap']),
                dep=self.fmt(self.fund.get('deposit')), open=self.fund.get('open'), max=self.fund.get('max_open')))
        self.tree.clear()
        for p in self.proposals:
            ends = {'voting': p.get('vote_end'), 'objection': p.get('objection_end'),
                    'payable': p.get('execute_end')}.get(p.get('status'), '')
            item = QTreeWidgetItem([p.get('title', ''), self.fmt(p.get('amount')), p.get('payee', ''), p.get('status', ''),
                                    self.fmt(p.get('yes')), self.fmt(p.get('no')), self.fmt(p.get('abstain')),
                                    str(ends), p.get('txid', '')])
            item.setData(0, Qt.UserRole, p)
            self.tree.addTopLevelItem(item)
        self._update_buttons()

    def selected(self) -> Optional[dict]:
        items = self.tree.selectedItems()
        return items[0].data(0, Qt.UserRole) if items else None

    def _update_buttons(self):
        p = self.selected()
        self.vote_button.setEnabled(bool(p and p.get('status') == 'voting'))
        self.execute_button.setEnabled(bool(p and p.get('status') == 'payable'))

    def _amount(self, text: str) -> int:
        from decimal import Decimal
        return int(Decimal(text.strip()) * COIN)

    def _run(self, make):
        try:
            txs = make()
        except Exception as e:
            self.show_error(str(e))
            return
        for tx in (txs if isinstance(txs, list) else [txs]):
            self.window.show_transaction(tx)

    def do_vote(self):
        p = self.selected()
        if p:
            self._run(lambda: make_ballot_txs(self.window.wallet, p, self.choice.currentText()))

    def do_execute(self):
        p = self.selected()
        if p:
            self._run(lambda: make_execute_tx(self.window.wallet, p))

    def do_propose(self):
        deposit = int((getattr(self, 'fund', None) or {}).get('deposit') or 0)
        if not deposit:
            self.show_error(_('The server serves no fee split.'))
            return
        self._run(lambda: make_propose_tx(self.window.wallet, self._amount(self.p_amount.text()), self.p_payee.text().strip(),
                                          self.p_title.text(), self.p_doc.text().strip(), deposit))

    def do_donate(self):
        self._run(lambda: make_donate_tx(self.window.wallet, self.d_target.currentText(), self._amount(self.d_amount.text())))
