"""Switch-trust ledger record (TE plan, Phase 10).

Every server trust update is committed to the ledger; with traffic
engineering the controller also keeps a trust score for each SPINE (the
per-hop witness, controller/hop_witness.py, folded into switch trust by
controller/te_state.py). A SwitchTrustRecord puts those changes -- and every
quarantine, probation and release of a spine -- on the same tamper-evident
chain, so the trust record covers the infrastructure as well as the servers.

It is a separate record kind, not a TrustUpdate with extra fields: a
TrustUpdate's dict is hashed into every Merkle leaf and batch key, and adding a
field to it would change the hash of every server record ever committed.
Records are told apart on the wire by `kind`, which only this type carries.

The replicas' TrustReplay (blockchain/verifier.py) re-verifies SERVER records
against the trust formula. It recognises this kind and skips it: neither
rejected as a forged server score nor fed into the server replay. Switch
trust is an EMA of witness verdicts whose evidence (port and rule counters)
the replicas do not hold, so it is recorded, not re-verified.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Dict, Optional, Union

from contracts.trust_update import TrustUpdate

KIND = 'switch_trust'
EVENTS = ('verdict', 'quarantine', 'requarantine', 'probation', 'release')


@dataclass
class SwitchTrustRecord:
    switch_id: str                       # the spine, e.g. 's5'
    event: str                           # one of EVENTS
    trust_before: float
    trust_after: float
    band: str                            # full | suspect | quarantined | probation
    verdict: Optional[str] = None        # the witness verdict behind it, if any
    loss: Optional[float] = None
    packets_in: Optional[int] = None
    confirmed: bool = False
    acted: bool = True                   # False in trust-blind TE modes
    timestamp: float = field(default_factory=time.time)
    kind: str = KIND

    def __post_init__(self) -> None:
        if self.kind != KIND:
            raise ValueError(f'SwitchTrustRecord.kind must be {KIND!r}')
        if self.event not in EVENTS:
            raise ValueError(f'event must be one of {EVENTS}, got {self.event!r}')

    def to_dict(self) -> Dict[str, Any]:
        return self.__dict__.copy()


LedgerRecord = Union[TrustUpdate, SwitchTrustRecord]


def is_switch_record(rec: Any) -> bool:
    return getattr(rec, 'kind', None) == KIND


def record_from_dict(d: Dict[str, Any]) -> LedgerRecord:
    """Rebuild either record kind from its to_dict() form. A dict without
    `kind` is a TrustUpdate, exactly as every record before this one was."""
    if d.get('kind') == KIND:
        return SwitchTrustRecord(**d)
    return TrustUpdate(**d)
