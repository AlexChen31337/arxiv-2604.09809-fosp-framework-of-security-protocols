"""
FoSP: Framework of Security Protocols
Implementation based on arXiv:2604.09809

A comprehensive Python framework covering:
- Authentication protocols
- Key agreement protocols
- Privacy protocols
- Anonymity protocols
- Fairness protocols
"""

from fosp.notation import (
    Participant,
    Message,
    SecurityProperty,
    ProtocolStep,
    Protocol,
)
from fosp import authentication, key_agreement, privacy, anonymity, fairness

__version__ = "0.1.0"
__paper__ = "arXiv:2604.09809"
__all__ = [
    "Participant",
    "Message",
    "SecurityProperty",
    "ProtocolStep",
    "Protocol",
    "authentication",
    "key_agreement",
    "privacy",
    "anonymity",
    "fairness",
]
