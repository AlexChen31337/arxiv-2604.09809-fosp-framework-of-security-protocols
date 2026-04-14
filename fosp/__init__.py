"""
FoSP: Framework of Security Protocols
======================================
Reference implementation of classical and modern security protocols,
organized into five categories:

  1. Authentication    — identity verification protocols
  2. Key Agreement     — shared-secret establishment
  3. Privacy           — confidentiality and integrity
  4. Anonymity         — unlinkability and untraceability
  5. Fairness          — non-repudiation and balanced exchange

Based on arXiv:2604.09809.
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
