# FoSP: Framework of Security Protocols

Python implementation of **"FoSP: Framework of Security Protocols"** (arXiv:2604.09809).

> Security protocols form the backbone of internet security. This framework provides a comprehensive collection covering authentication, key agreement, privacy, anonymity, and fairness protocols with formal security property annotations.

## 📄 Paper Reference

**FoSP: Framework of Security Protocols**
arXiv:2604.09809 — [https://arxiv.org/abs/2604.09809](https://arxiv.org/abs/2604.09809)

## 🚀 Quick Start

```bash
# Clone
git clone https://github.com/AlexChen31337/arxiv-2604.09809-fosp-framework-of-security-protocols.git
cd arxiv-2604.09809-fosp-framework-of-security-protocols

# Run demo
uv run python demo.py
```

## 📦 Installation

```bash
uv pip install -e .
# or
pip install -e .
```

## 🏗️ Architecture

```
fosp/
├── __init__.py          # Package entry point
├── notation.py          # Core primitives & mathematical notation helpers
├── authentication.py    # Authentication protocols
├── key_agreement.py     # Key agreement protocols
├── privacy.py           # Privacy protocols
├── anonymity.py         # Anonymity protocols
└── fairness.py          # Fairness protocols
```

## 📋 Protocol Catalog

### 1. Authentication (Section 2)

| Protocol | Description | Security Properties |
|----------|-------------|-------------------|
| Challenge-Response (Unilateral) | Nonce-based unilateral entity authentication | Entity auth, replay protection |
| Mutual Challenge-Response | ISO/IEC 9798-2 style mutual authentication | Mutual entity auth, message auth |
| Needham-Schroeder Symmetric | Classic 5-message symmetric key protocol with KDC | Entity auth, key secrecy, known replay vulnerability |
| Timestamp Authentication | Denning-Sacco timestamp enhancement | Replay protection via timestamps, entity auth |

### 2. Key Agreement (Section 3)

| Protocol | Description | Security Properties |
|----------|-------------|-------------------|
| Diffie-Hellman | Basic unauthenticated DH key exchange | Key secrecy, PFS, no MitM protection |
| Station-to-Station (STS) | Authenticated DH with signatures | Authenticated key agreement, PFS, key confirmation |
| MTI/A0 | Matsumoto-Takashima-Imai with static + ephemeral keys | Implicit key auth, PFS |
| SIGMA | Sign-and-MAC protocol (basis for IKEv2) | Identity protection, mutual auth, PFS, key confirmation |

### 3. Privacy (Section 4)

| Protocol | Description | Security Properties |
|----------|-------------|-------------------|
| 1-of-2 Oblivious Transfer | Bellare-Micali style DH-based OT | Receiver privacy, sender privacy |
| Private Information Retrieval | Trivial all-DB-return scheme with XOR-based concept | Query privacy, data integrity |
| Secure Multi-Party Sum | Additive secret sharing for distributed summation | Input privacy, correctness |
| Schnorr Identification | Zero-knowledge proof of discrete log knowledge | Completeness, soundness, zero-knowledge |

### 4. Anonymity (Section 5)

| Protocol | Description | Security Properties |
|----------|-------------|-------------------|
| Onion Routing | Tor-style layered encryption through relays | Sender anonymity, unlinkability |
| Mix Network | Chaum Mix with batch-shuffle-decrypt | Sender anonymity, untraceability |
| DC-Net | Dining Cryptographers network | Perfect sender anonymity, information-theoretic security |
| Ring Signature | Group-anonymous signature (Rivest-Shamir-Tauman) | Signer anonymity, unforgeability |

### 5. Fairness (Section 6)

| Protocol | Description | Security Properties |
|----------|-------------|-------------------|
| Optimistic Fair Exchange | TTP-assisted item exchange with optimistic path | Optimistic fairness, timeliness, NRO |
| Certified Email | TTP-mediated email with delivery proof | Strong fairness, NRR, timeliness |
| Contract Signing | Commit-then-open with TTP fallback | Strong fairness, non-repudiation, abuse-free |
| Non-Repudiation (Zhou-Gollmann) | NRO/NRR with TTP key publication | NRO, NRR, fairness, timeliness |

## 🔬 Usage Example

```python
from fosp.notation import Participant
from fosp.key_agreement import station_to_station

# Create participants
alice = Participant("Alice", "Initiator")
bob = Participant("Bob", "Responder")

# Run STS protocol
protocol = station_to_station(alice, bob)

# Print full protocol trace
print(protocol.summary())
```

## 🔐 Core Abstractions

### Participant
A protocol principal with key material, sign/verify, encrypt/decrypt stubs:
```python
alice = Participant("Alice", "Initiator")
nonce = alice.nonce()           # Fresh random nonce
sig = alice.sign(data)          # HMAC-SHA256 signature
ct = alice.encrypt(pt, key)     # XOR-based symmetric encryption (demo)
```

### Protocol
Each protocol function returns a `Protocol` object containing:
- **steps**: Ordered list of `ProtocolStep` (SEND, RECEIVE, COMPUTE, VERIFY)
- **security_properties**: Formal security property annotations
- **participants**: All involved principals

### Security Properties
Typed security guarantees with optional formal notation:
```python
SecurityProperty(
    "Perfect Forward Secrecy",
    PropertyType.PERFECT_FORWARD_SECRECY,
    "Ephemeral DH — long-term key compromise does not reveal K",
)
```

## ⚠️ Disclaimer

This is an **educational implementation** for understanding protocol structures and security properties. Cryptographic operations use demonstration stubs (XOR-based encryption, HMAC signatures, small DH parameters). **Do not use in production.**

## 📜 License

MIT License — see [LICENSE](LICENSE) for details.

## 🙏 Acknowledgments

- Paper authors: arXiv:2604.09809
- Protocol designers: Diffie & Hellman, Needham & Schroeder, Chaum, Rivest et al., Zhou & Gollmann, and many others
