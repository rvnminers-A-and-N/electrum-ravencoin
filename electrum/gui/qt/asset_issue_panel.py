'''Issue and update (assets_v2): issue with the version 2 flags and a permanent hash, uniques,
reissue, update metadata, remint, mineable &NAME, vote tokens BASE^PART and vault assets ^NAME.
The same builders as the commands (electrum/asset_issue.py).'''
from decimal import Decimal
from typing import TYPE_CHECKING

from PyQt5.QtWidgets import (
    QCheckBox, QComboBox, QGridLayout, QLineEdit, QPushButton, QSpinBox, QStackedWidget, QVBoxLayout, QWidget,
    QLabel,
)

from electrum.i18n import _
from electrum import asset_issue as ai
from electrum import constants

from .asset_vote_vault_panel import _OpPanel, _parse_amount
from .util import WWLabel

if TYPE_CHECKING:
    from .asset_tab import AssetTab

COIN = 10 ** 8


def _opt_amount(text: str) -> int:
    t = text.strip()
    return int((Decimal(t) * COIN).to_integral_value()) if t else 0


class _Form(QWidget):
    def __init__(self, help_text: str):
        QWidget.__init__(self)
        self.grid = QGridLayout(self)
        self.row = 0
        self.grid.addWidget(WWLabel(help_text), self.row, 0, 1, 2)
        self.row += 1

    def add(self, label: str, w, placeholder: str = None):
        if placeholder and isinstance(w, QLineEdit):
            w.setPlaceholderText(placeholder)
        if isinstance(w, QCheckBox):
            self.grid.addWidget(w, self.row, 1)
        else:
            self.grid.addWidget(QLabel(label + ':'), self.row, 0)
            self.grid.addWidget(w, self.row, 1)
        self.row += 1
        return w

    def check(self, text: str, checked=False) -> QCheckBox:
        c = QCheckBox(text)
        c.setChecked(checked)
        return self.add('', c)

    def spin(self, label, lo, hi, val) -> QSpinBox:
        s = QSpinBox()
        s.setRange(lo, hi)
        s.setValue(val)
        return self.add(label, s)


class IssueUpdatePanel(_OpPanel):

    OPS = ('issue', 'unique', 'reissue', 'metadata', 'remint', 'mineable', 'vote', 'vault')

    def __init__(self, parent: 'AssetTab'):
        _OpPanel.__init__(self, parent)
        vbox = QVBoxLayout(self)
        self.op = QComboBox()
        self.op.addItems([_('Issue an asset'), _('Issue unique assets'), _('Reissue'), _('Update metadata or flags'),
                          _('Remint burnt units'), _('Register a mineable asset (&NAME)'),
                          _('Register a vote token (BASE^PART)'), _('Issue a vault asset (^NAME)')])
        vbox.addWidget(self.op)
        self.stack = QStackedWidget()
        vbox.addWidget(self.stack)
        self.op.currentIndexChanged.connect(self.stack.setCurrentIndex)
        hash_ph = _('Qm..., b... (CIDv1) or a txid')

        f = _Form(_('A root or sub-asset (the parent\'s owner token goes back where it was). Burns 500 coins, 100 for a '
                    'sub-asset. The permanent hash can never change; version 2 is used when a v2 option is chosen.'))
        self.i_name = f.add(_('Name'), QLineEdit(), 'ACME ' + _('or') + ' ACME/SUB')
        self.i_amount = f.add(_('Amount'), QLineEdit(), '1000')
        self.i_units = f.spin(_('Units (decimals)'), 0, 8, 0)
        self.i_reiss = f.check(_('Reissuable'), True)
        self.i_mut = f.check(_('Metadata can change later (metadata_mutable)'))
        self.i_remint = f.check(_('Burnt units can be reminted (remintable)'))
        self.i_ipfs = f.add(_('Metadata hash'), QLineEdit(), hash_ph)
        self.i_perm = f.add(_('Permanent hash'), QLineEdit(), hash_ph)
        self.stack.addWidget(f)

        f = _Form(_('ROOT#TAG, one unit each, with the root\'s owner token. Burns 5 coins per tag.'))
        self.u_root = f.add(_('Root'), QLineEdit(), 'ACME')
        self.u_tags = f.add(_('Tags'), QLineEdit(), 'ONE, TWO')
        self.u_mut = f.check(_('Metadata can change later (metadata_mutable)'))
        self.u_ipfs = f.add(_('Metadata hashes'), QLineEdit(), _('comma separated, in the order of the tags'))
        self.u_perm = f.add(_('Permanent hashes'), QLineEdit(), _('comma separated, in the order of the tags'))
        self.stack.addWidget(f)

        f = _Form(_('More units of an asset whose owner token this wallet holds. Burns 100 coins. Flags can only be '
                    'cleared, never set again.'))
        self.r_name = f.add(_('Name'), QLineEdit(), 'ACME')
        self.r_amount = f.add(_('Amount'), QLineEdit(), '0')
        self.r_units = f.spin(_('New units (-1: unchanged)'), -1, 8, -1)
        self.r_reiss = f.check(_('Stays reissuable'), True)
        self.r_ipfs = f.add(_('New metadata hash'), QLineEdit(), hash_ph)
        self.r_perm = f.add(_('Permanent hash (once)'), QLineEdit(), hash_ph)
        self.stack.addWidget(f)

        f = _Form(_('A new metadata hash, the permanent hash (once, never changed afterwards), or cleared flags. '
                    'Burns 1 coin.'))
        self.m_name = f.add(_('Name'), QLineEdit(), 'ACME')
        self.m_ipfs = f.add(_('New metadata hash'), QLineEdit(), hash_ph)
        self.m_perm = f.add(_('Permanent hash (once)'), QLineEdit(), hash_ph)
        self.m_clear_mut = f.check(_('Clear metadata_mutable (the metadata is then fixed)'))
        self.m_clear_remint = f.check(_('Clear remintable'))
        self.m_clear_reiss = f.check(_('Clear reissuable'))
        self.stack.addWidget(f)

        f = _Form(_('Units holders sent to the burn-mint address ({}) can be created again, up to the burnt amount not yet '
                    'reminted. Burns 0.1 coin.').format(constants.net.BURN_MINT_ADDRESS))
        self.x_name = f.add(_('Name'), QLineEdit(), 'ACME')
        self.x_amount = f.add(_('Amount'), QLineEdit(), '10')
        self.x_to = f.add(_('To'), QLineEdit(), _('address (empty: the owner token\'s)'))
        self.x_keep = f.check(_('Stays remintable'), True)
        self.stack.addWidget(f)

        f = _Form(_('Miners claim the payouts in their coinbases: per payout, every nth block, until the total is mined. '
                    'Spends the owner token (and the root\'s for a sub-asset) and sends it back; it receives the fund '
                    'share. Burns max(500, total / per payout) coins.'))
        self.n_name = f.add(_('Name'), QLineEdit(), '&ACME')
        self.n_total = f.add(_('Total'), QLineEdit(), '21000000')
        self.n_per = f.add(_('Per payout'), QLineEdit(), '50')
        self.n_nth = f.spin(_('Every nth block'), 1, 10080, 10)
        self.n_units = f.spin(_('Units'), 0, 8, 0)
        self.n_fund = f.add(_('Fund share per payout'), QLineEdit(), '0')
        self.n_ipfs = f.add(_('Metadata hash'), QLineEdit(), _('Qm... or a txid'))
        self.stack.addWidget(f)

        f = _Form(_('Holders of the source claim vote tokens for what they held at the snapshot, then send them to an '
                    'option\'s tally address. Spends base! and sends it back. Burns 100 coins.'))
        self.v_source = f.add(_('Source'), QLineEdit(), 'ACME, $ACME, ACME# ' + _('or') + ' &ACME')
        self.v_part = f.add(_('Part'), QLineEdit(), 'BOARD')
        self.v_options = f.spin(_('Options'), 1, 15, 2)
        self.v_end = f.spin(_('End height'), 1, 2 ** 31 - 1, 1)
        self.v_snap = f.spin(_('Snapshot height (0: this block)'), 0, 2 ** 31 - 1, 0)
        self.v_ratio = f.add(_('Ratio'), QLineEdit(), '1:1')
        self.v_quorum = f.spin(_('Quorum (1/10000)'), 0, 10000, 1000)
        self.v_threshold = f.spin(_('Threshold (1/10000)'), 0, 10000, 5000)
        self.v_doc = f.add(_('Document hash'), QLineEdit(), _('Qm... or a txid'))
        self.stack.addWidget(f)

        f = _Form(_('Units backed by coin in escrow: holders can melt them for their share of the fund. Spends NAME! and '
                    'sends it back. Burns 500 coins (100 for a sub-asset base). Flags can only become stricter.'))
        self.l_name = f.add(_('Name'), QLineEdit(), '^ACME')
        self.l_amount = f.add(_('Units to mint'), QLineEdit(), '1000')
        self.l_fund = f.add(_('Fund'), QLineEdit(), '100')
        self.l_reserve = f.add(_('Interest reserve'), QLineEdit(), '0')
        self.l_units = f.spin(_('Units (decimals)'), 0, 8, 0)
        self.l_remint = f.check(_('Remintable at face value'), True)
        self.l_unmelt = f.check(_('Unmelting needs a holder vote'))
        self.l_zero = f.check(_('Zero-value remint by holder vote'))
        self.l_terms = f.check(_('Holders may change the interest terms by vote'))
        self.l_mut = f.check(_('Metadata can change later'))
        self.l_ipfs = f.add(_('Metadata hash'), QLineEdit(), hash_ph)
        self.l_period = f.spin(_('Interest period (blocks)'), 60, 525600, 1440)
        self.l_rate = f.add(_('Rate per period, %'), QLineEdit(), '0')
        self.l_fixed = f.add(_('Fixed coin per period'), QLineEdit(), '0')
        self.l_iaddr = f.add(_('Interest address'), QLineEdit(), _('needed when a rate or a fixed amount is set'))
        self.stack.addWidget(f)

        self.go = QPushButton(_('Review and send'))
        self.go.clicked.connect(self.submit)
        vbox.addWidget(self.go)
        vbox.addWidget(self.status)
        vbox.addStretch(1)

    def load(self):
        pass

    def _meta(self, name):
        meta = self._fetch(self.window.network.get_asset_metadata(name))
        if not meta:
            raise ai.AssetIssueError(_('{} is not an asset the server knows').format(name))
        return meta

    def submit(self):
        try:
            tx, summary = getattr(self, '_build_' + self.OPS[self.op.currentIndex()])()
        except Exception as e:
            self.show_error(str(e))
            return
        self._send(tx, summary)

    def _build_issue(self):
        n = self.i_name.text().strip()
        mut, rem = self.i_mut.isChecked(), self.i_remint.isChecked()
        tx = ai.make_issue_tx(self.wallet, n, _parse_amount(self.i_amount.text()), units=self.i_units.value(),
                              reissuable=self.i_reiss.isChecked(), ipfs=self.i_ipfs.text(),
                              permanent_ipfs=self.i_perm.text(), metadata_mutable=mut or None,
                              remintable=rem or None)
        return tx, _('Issue {} {}').format(self.i_amount.text().strip(), n)

    def _build_unique(self):
        tags = [t.strip() for t in self.u_tags.text().split(',') if t.strip()]
        split = lambda s: [t.strip() for t in s.split(',')] if s.strip() else []
        tx = ai.make_issue_unique_tx(self.wallet, self.u_root.text().strip(), tags, ipfs=split(self.u_ipfs.text()),
                                     permanent_ipfs=split(self.u_perm.text()), metadata_mutable=self.u_mut.isChecked())
        return tx, _('Issue {} unique assets of {}').format(len(tags), self.u_root.text().strip())

    def _build_reissue(self):
        n = self.r_name.text().strip()
        units = self.r_units.value()
        amount = _opt_amount(self.r_amount.text())
        tx = ai.make_reissue_tx(self.wallet, n, amount, self._meta(n), reissuable=self.r_reiss.isChecked(),
                                new_units=None if units < 0 else units, ipfs=self.r_ipfs.text(),
                                permanent_ipfs=self.r_perm.text())
        return tx, _('Reissue {} more {}').format(self.r_amount.text().strip() or '0', n)

    def _build_metadata(self):
        n = self.m_name.text().strip()
        tx = ai.make_updatemetadata_tx(self.wallet, n, self._meta(n), ipfs=self.m_ipfs.text(),
                                       permanent_ipfs=self.m_perm.text(),
                                       metadata_mutable=False if self.m_clear_mut.isChecked() else None,
                                       remintable=False if self.m_clear_remint.isChecked() else None,
                                       reissuable=False if self.m_clear_reiss.isChecked() else None)
        return tx, _('Update the metadata or flags of {}').format(n)

    def _build_remint(self):
        n = self.x_name.text().strip()
        tx = ai.make_remint_tx(self.wallet, n, _parse_amount(self.x_amount.text()), self._meta(n),
                               to_address=self.x_to.text().strip() or None, remintable=self.x_keep.isChecked())
        return tx, _('Remint {} {}').format(self.x_amount.text().strip(), n)

    def _build_mineable(self):
        total, per = _parse_amount(self.n_total.text()), _parse_amount(self.n_per.text())
        tx = ai.make_mineable_tx(self.wallet, self.n_name.text().strip(), total, per, nth_block=self.n_nth.value(),
                                 units=self.n_units.value(), fund_amount=_opt_amount(self.n_fund.text()),
                                 ipfs=self.n_ipfs.text())
        cost = Decimal(ai.mineable_cost(total, per)) / COIN
        return tx, _('Register {} (burns {} coins)').format(self.n_name.text().strip(), cost)

    def _build_vote(self):
        src = self.v_source.text().strip()
        base = src.lstrip('$&').rstrip('#')
        units = 0 if src.endswith('#') else int(self._meta(base).get('divisions', 0))
        tx = ai.make_vote_token_tx(self.wallet, src, self.v_part.text().strip(), self.v_options.value(),
                                   self.v_end.value(), snapshot_height=self.v_snap.value(), units=units,
                                   ratio=self.v_ratio.text().strip() or '1:1', quorum=self.v_quorum.value(),
                                   threshold=self.v_threshold.value(), document=self.v_doc.text())
        return tx, _('Register the vote token {}^{}').format(base, self.v_part.text().strip())

    def _build_vault(self):
        rate = int(Decimal(self.l_rate.text().strip() or '0') * 10_000_000)
        tx = ai.make_vault_issue_tx(self.wallet, self.l_name.text().strip(), _parse_amount(self.l_amount.text()),
                                    _opt_amount(self.l_fund.text()), units=self.l_units.value(),
                                    reserve=_opt_amount(self.l_reserve.text()), remintable=self.l_remint.isChecked(),
                                    unmelt_by_vote=self.l_unmelt.isChecked(), zero_remint_by_vote=self.l_zero.isChecked(),
                                    terms_by_vote=self.l_terms.isChecked(), metadata_mutable=self.l_mut.isChecked(),
                                    ipfs=self.l_ipfs.text(), period=self.l_period.value(), rate=rate,
                                    fixed=_opt_amount(self.l_fixed.text()),
                                    interest_address=self.l_iaddr.text().strip() or None)
        return tx, _('Issue the vault asset {}: {} units, fund {}').format(
            self.l_name.text().strip(), self.l_amount.text().strip(), self.l_fund.text().strip() or '0')
