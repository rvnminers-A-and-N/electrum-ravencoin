# Version 2 assets in Electrum Ravencoin

This page lists what the wallet can do with the asset features of the Ravencoin node beyond
plain asset transfers: the commands, the screens of the Qt wallet, and the server protocol
version each feature needs. The same page, with the other chain's names, is in the
wallet of the sister chain; the commands and their options are identical.

A feature works only where the chain has activated it. The wallet says so when a
feature is not active yet.

## Server protocol versions

The wallet negotiates the highest version the server offers, from 1.11 to 1.15.

| Server protocol | Adds |
|---|---|
| 1.11, 1.12 | assets, tags, freezes, verifier strings, messages (as before) |
| 1.13 | version 2 asset records, mineable assets, vote tokens, vault state, token-controlled addresses, tags by address |
| 1.14 | pruned vote coins in the history |
| 1.15 | names, holder votes, the list of a vault's binding proposals and a holder's vault entry |

With an older server the commands that need a newer version say which version they need.
Offers, HTLC swaps, tolls and post-quantum addresses need no particular version above
1.13.

## Networks

`--testnet`, `--regtest` and `--devnet` select the test network, a local regression-test
chain and the development chain. Without one of them the wallet uses the main network.

## Commands

Run `run_electrum help <command>` for the options of a command. Commands that build a
transaction ask for the wallet password, broadcast it and print its id; most take an
`options` object with the same names as the node's command of the same name.

### Looking at assets

| Command | What it does |
|---|---|
| `getassetbalance` | balance of every asset in the wallet |
| `getassetmeta ASSET` | the asset's record, with the version 2 fields from a 1.13 server |
| `gettagsforaddress ADDRESS` | qualifier tags and freezes of an address |
| `getburnaddresses` | the burn addresses of this chain |

### Issuing and updating (Qt: Assets > Issue and update)

| Command | What it does |
|---|---|
| `issue ASSET AMOUNT` | issue a root asset or sub-asset; options choose units, reissuable, the metadata hash and the version 2 flags and permanent hash |
| `issueunique ROOT TAGS` | issue unique assets ROOT#TAG |
| `reissue ASSET AMOUNT` | create more units, change units or the metadata hash |
| `updatemetadata ASSET` | set a new metadata hash, set the permanent hash (once), or clear a flag (a cleared flag cannot be set again) |
| `remint ASSET AMOUNT` | re-create units that holders sent to the burn-mint address, up to the burned amount |
| `issuemineable ASSET AMOUNT PER_BLOCK` | register a mineable asset `&NAME` |
| `getmineableinfo ASSET` | the payout schedule of a mineable asset |

The wallet checks the one-way rules before it builds a transaction, and refuses with the
reason, for example a remint above the burned amount.

### Restricted and qualifier assets (Qt: Assets > Create, Qualifiers, Freezes)

As the node's commands of the same names:

| Command | What it does |
|---|---|
| `issuequalifierasset #NAME [--amount N]` | a qualifier (1000 coins burnt) or sub-qualifier `#PARENT/#SUB` (100), 1 to 10 units |
| `issuerestrictedasset $NAME AMOUNT VERIFIER` | a restricted asset with the owner token `NAME!` (1500 burnt); the receiving address must pass the verifier string |
| `addtagtoaddress #NAME ADDRESSES`, `removetagfromaddress` | tag or untag addresses (0.1 coin burnt per tag added) |
| `freezeaddress $NAME ADDRESSES`, `unfreezeaddress` | freeze the restricted asset at addresses |
| `freezerestrictedasset $NAME`, `unfreezerestrictedasset` | freeze it everywhere |

Tags and freezes of script-hash and token-controlled addresses use the typed form, which needs assets_v2.

### Tolls

An asset can carry a toll: a coin amount every transfer pays to the toll holder.
`payto --asset ASSET` adds the toll outputs by itself. The Qt wallet shows the toll in
the confirmation dialog before sending and on its own line in the transaction dialog.
Change back to the sender pays no toll.

### Token-controlled addresses (Qt: Assets > Token-controlled)

An address that the holders of named owner or unique tokens control (m of n).

| Command | What it does |
|---|---|
| `getassetauthaddress NUM ASSETS` | the address for NUM of the tokens ASSETS |
| `addassetauthaddress NREQUIRED OWNER_ASSETS` | watch such an address in this wallet |
| `listassetauthaddresses`, `listassetauthutxos ADDRESS`, `getassetauthinfo ADDRESS` | what the wallet knows about them |
| `spendassetauth FROM_ADDRESS OUTPUTS` | spend from one with the tokens this wallet holds |
| `createassetauthtx FROM_ADDRESS OUTPUTS` | a partially signed transaction (PSBT) for the other token holders to sign |
| `decodeassetauthtx TX` | the token-controlled inputs of a transaction or PSBT |

Signing someone else's PSBT with token-controlled inputs needs `signtransaction` with
`allow_assetauth`; the Qt wallet lists those inputs and asks first. A PSBT names its
chain, and the wallet refuses one made for the other chain.

### Names (Qt: Assets > Names, and the Send tab)

A name such as `ALICE.RVN` points to an address.

| Command | What it does |
|---|---|
| `resolvename NAME` | where a name points, with warnings about look-alike names |
| `getnamerecord NAME` | the record of a name and whether it counts |
| `listnames` | the names this wallet holds |
| `registername NAME` | register a name |
| `setnamerecord NAME RECORD` | set a name's record |
| `encodenamerecord`, `decodenamerecord` | the record's byte form |

Sending to a name: `payto NAME AMOUNT --expected_address ADDRESS`. The wallet resolves
the name, and again right before signing, and sends only if it still resolves to the
address you confirmed. Needs a 1.15 server.

### Holder votes (Qt: Assets > Holder votes)

Votes of an asset's holders, counted by balance at a snapshot height. Needs a 1.15 server.

| Command | What it does |
|---|---|
| `listvoteproposals`, `getvoteproposal PROPOSAL` | proposals and their state |
| `createvoteproposal ASSET_NAME DOCUMENT_HASH OPTIONS` | make a proposal (official when the wallet holds the owner token) |
| `castvote PROPOSAL CHOICE` | vote with every holding address of the wallet, in one transaction |
| `signvoteballot PROPOSAL CHOICE ADDRESS` | a signed ballot for proposals that take them off the chain |
| `listvoteballots PROPOSAL`, `tallyvote PROPOSAL` | the ballots and the count |
| `decodevotedata HEX` | decode a proposal or ballot |

### Vote tokens (Qt: Assets > Votes)

A vote token `BASE^PART` gives the holders of BASE at a snapshot height tokens they send
to an option's tally address.

| Command | What it does |
|---|---|
| `issuevotetoken SOURCE PART OPTIONS_COUNT END_HEIGHT` | register a vote token |
| `getvoteinfo ASSET`, `getvotetally ASSET` | its record and the tally |
| `getvoterights ASSET` | what this wallet may claim |
| `claimvotetokens ASSET` | claim them (and cast in the same transaction with `option`) |
| `castvotetoken ASSET OPTION AMOUNT` | cast held tokens |

Unused vote coins are removed by the chain at the pruning height; with a 1.14 server the
history shows them as "Vote coins pruned".

### Vault assets (Qt: Assets > Vaults)

A vault asset `^NAME` is backed by coin held in escrow; a unit can be melted for its
share.

| Command | What it does |
|---|---|
| `issuevault ASSET AMOUNT FUND` | issue a vault asset |
| `getvaultinfo ASSET` | fund, reserve, circulating units, face value, terms, open proposal |
| `topupvault ASSET AMOUNT` | add coin to the fund |
| `meltvault ASSET NUM` | melt units for their share of the fund |
| `votevault ASSET OPTION` | vote on the open binding proposal |
| `listvaultproposals ASSET`, `getvaultholder ASSET` | every proposal, and a holder's entry (1.15 server) |

### Offers and HTLC swaps (Qt: Assets > Offers)

| Command | What it does |
|---|---|
| `createoffer GIVE WANT` | make an offer to trade an asset or coin for another; the text can be passed on by any channel |
| `decodeoffer OFFER` | check an offer against the chain before taking it |
| `takeoffer OFFER`, `canceloffer OFFER`, `listoffers` | take, cancel, list |
| `createhtlc OPTIONS` | create and fund a hash time-locked contract |
| `claimhtlc CONTRACT`, `refundhtlc CONTRACT` | claim with the secret, or refund after the lock time |
| `decodehtlc CONTRACT`, `listhtlcs` | inspect, list |

### Post-quantum addresses (Qt: the Addresses and Receive tabs)

| Command | What it does |
|---|---|
| `getnewaddress pq` | a post-quantum address (bech32m, witness version 2) |
| `getnewaddress pq-p2sh` | a post-quantum program wrapped in P2SH, which can also hold assets |
| `getpqaddressinfo ADDRESS` | its program and both address forms |

They need a wallet with seed words. Asset change from a wrapped post-quantum address goes
back to that address, so the asset keeps its protection.

### Raising the fee

`bumpfee` on an asset transaction raises the fee from the coin change only and keeps
every asset output; if that is not possible it says why.
