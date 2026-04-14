"""
fosp.notation — Mathematical notation helpers and core primitives.

Provides the building blocks used across all FoSP protocol categories:
- Participant: principal in a protocol run
- Message: typed, attributed protocol message
- SecurityProperty: named security guarantee
- ProtocolStep: single step (send/receive/compute)
- Protocol: full protocol description
- Cryptographic helpers: XOR, nonce generation, hash, symmetric/asymmetric stubs
"""

from __future__ import annotations

import hashlib
import os
import secrets
import time
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Optional


# ---------------------------------------------------------------------------
# Atomic types
# ---------------------------------------------------------------------------

class StepType(Enum):
    SEND = auto()
    RECEIVE = auto()
    COMPUTE = auto()
    VERIFY = auto()


class PropertyType(Enum):
    """High-level security property categories from the paper."""
    # Authentication
    ENTITY_AUTHENTICATION = auto()
    MESSAGE_AUTHENTICATION = auto()
    # Key Agreement
    KEY_FRESHNESS = auto()
    KEY_SECRECY = auto()
    PERFECT_FORWARD_SECRECY = auto()
    # Privacy
    DATA_CONFIDENTIALITY = auto()
    DATA_INTEGRITY = auto()
    # Anonymity
    SENDER_ANONYMITY = auto()
    RECEIVER_ANONYMITY = auto()
    UNLINKABILITY = auto()
    # Fairness
    STRONG_FAIRNESS = auto()
    OPTIMISTIC_FAIRNESS = auto()
    TIMELINESS = auto()
    NON_REPUDIATION = auto()


# ---------------------------------------------------------------------------
# Core primitives
# ---------------------------------------------------------------------------

@dataclass
class Participant:
    """
    A protocol principal.

    Attributes
    ----------
    name : str
        Symbolic identifier (e.g. 'Alice', 'Bob', 'Trent').
    role : str
        Role in the protocol (e.g. 'Initiator', 'Responder', 'TTP').
    public_key : bytes | None
        Simulated public key material (random bytes).
    _private_key : bytes | None
        Simulated private key material (kept hidden from str repr).
    long_term_key : bytes | None
        Shared long-term symmetric key with a peer, if applicable.
    """

    name: str
    role: str = "Participant"
    public_key: Optional[bytes] = field(default=None, repr=True)
    _private_key: Optional[bytes] = field(default=None, repr=False)
    long_term_key: Optional[bytes] = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if self.public_key is None:
            # Simulate a key-pair with random bytes
            self._private_key = secrets.token_bytes(32)
            self.public_key = hashlib.sha256(self._private_key).digest()

    # ------------------------------------------------------------------
    # Notation helpers (mirroring mathematical notation in the paper)
    # ------------------------------------------------------------------

    def nonce(self, length: int = 16) -> bytes:
        """Generate a fresh nonce N_<name>."""
        return secrets.token_bytes(length)

    def encrypt(self, plaintext: bytes, key: bytes) -> bytes:
        """Symmetric encryption stub — XOR with key stream (demonstration only)."""
        return xor_bytes(plaintext, derive_keystream(key, len(plaintext)))

    def decrypt(self, ciphertext: bytes, key: bytes) -> bytes:
        """Symmetric decryption stub — XOR with key stream (demonstration only)."""
        return xor_bytes(ciphertext, derive_keystream(key, len(ciphertext)))

    def sign(self, data: bytes) -> bytes:
        """Digital signature stub — HMAC-SHA256 with private key."""
        import hmac
        return hmac.new(self._private_key, data, hashlib.sha256).digest()

    def verify_signature(self, data: bytes, sig: bytes, signer: "Participant") -> bool:
        """Verify a signature against a known participant's public key stub."""
        import hmac
        expected = hmac.new(signer._private_key, data, hashlib.sha256).digest()
        return hmac.compare_digest(sig, expected)

    def __str__(self) -> str:
        return f"{self.name}({self.role})"


@dataclass
class Message:
    """
    A typed protocol message M = (sender, receiver, payload, timestamp).

    Notation: A → B : M  is represented as Message(sender=A, receiver=B, payload=M)
    """

    sender: Participant
    receiver: Participant
    payload: Any
    timestamp: float = field(default_factory=time.time)
    label: str = ""

    def __str__(self) -> str:
        label = f"[{self.label}] " if self.label else ""
        return f"{label}{self.sender.name} → {self.receiver.name} : {self.payload!r}"


@dataclass
class SecurityProperty:
    """Named security property with optional formal description."""

    name: str
    property_type: PropertyType
    description: str = ""
    formal: str = ""  # e.g. "∀ A,B. auth(A,B) ⟹ session_key_secret"

    def __str__(self) -> str:
        return f"{self.property_type.name}: {self.name}"


@dataclass
class ProtocolStep:
    """A single step in a protocol run."""

    step_type: StepType
    actor: Participant
    description: str
    message: Optional[Message] = None
    result: Any = None

    def __str__(self) -> str:
        msg_str = f" | {self.message}" if self.message else ""
        return f"[{self.step_type.name}] {self.actor.name}: {self.description}{msg_str}"


@dataclass
class Protocol:
    """
    Full protocol description.

    Attributes
    ----------
    name : str
        Protocol name (e.g. 'Needham-Schroeder').
    category : str
        Category from the paper (authentication, key_agreement, …).
    participants : list[Participant]
        All principals involved.
    steps : list[ProtocolStep]
        Ordered protocol steps.
    security_properties : list[SecurityProperty]
        Security properties this protocol provides.
    paper_ref : str
        Section or theorem reference in arXiv:2604.09809.
    """

    name: str
    category: str
    participants: list[Participant] = field(default_factory=list)
    steps: list[ProtocolStep] = field(default_factory=list)
    security_properties: list[SecurityProperty] = field(default_factory=list)
    paper_ref: str = "arXiv:2604.09809"

    def summary(self) -> str:
        lines = [
            f"Protocol: {self.name}",
            f"Category: {self.category}",
            f"Participants: {', '.join(str(p) for p in self.participants)}",
            f"Steps ({len(self.steps)}):",
        ]
        for i, step in enumerate(self.steps, 1):
            lines.append(f"  {i}. {step}")
        lines.append(f"Security Properties:")
        for prop in self.security_properties:
            lines.append(f"  • {prop}")
        lines.append(f"Reference: {self.paper_ref}")
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Cryptographic primitives (demonstration stubs)
# ---------------------------------------------------------------------------

def xor_bytes(a: bytes, b: bytes) -> bytes:
    """XOR two byte strings (truncates to shorter)."""
    return bytes(x ^ y for x, y in zip(a, b))


def derive_keystream(key: bytes, length: int) -> bytes:
    """Derive a keystream from key using SHA-256 counter mode."""
    stream = b""
    counter = 0
    while len(stream) < length:
        stream += hashlib.sha256(key + counter.to_bytes(4, "big")).digest()
        counter += 1
    return stream[:length]


def hash_value(*parts: bytes) -> bytes:
    """H(m1 || m2 || …) — SHA-256 hash of concatenated parts."""
    h = hashlib.sha256()
    for part in parts:
        h.update(part)
    return h.digest()


def generate_session_key() -> bytes:
    """Generate a fresh 256-bit session key."""
    return secrets.token_bytes(32)


def dh_shared_secret(private_scalar: int, peer_public: int, prime: int) -> int:
    """
    Diffie-Hellman shared secret computation.
    g^(ab) mod p  (demonstration — not cryptographically secure parameters).
    """
    return pow(peer_public, private_scalar, prime)


# Standard DH parameters (small, for demonstration only)
DH_PRIME = (
    0xFFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1
    + 0x29024E088A67CC74020BBEA63B139B22514A08798E3404DD
)
DH_GENERATOR = 2


def dh_keypair() -> tuple[int, int]:
    """Generate a (private, public) DH key-pair."""
    private = secrets.randbelow(DH_PRIME - 2) + 2
    public = pow(DH_GENERATOR, private, DH_PRIME)
    return private, public
