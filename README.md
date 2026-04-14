# FoSP: Framework of Security Protocols

A reference implementation of classical and modern security protocols, based on the paper **arXiv:2604.09809**.

## Overview

FoSP implements five categories of security protocols:

### 1. Authentication (`fosp.authentication`)
- **Needham-Schroeder** (NS-SK) — symmetric key protocol with KDC
- **Kerberos-like** — ticket-granting authentication service
- **X.509 Certificate Auth** — PKI-based mutual authentication
- **Challenge-Response** — HMAC-based authentication
- **SIGMA** (Sign-and-MAC) — authenticated key agreement
- **Denning-Sacco** — timestamp-enhanced authentication

### 2. Key Agreement (`fosp.key_agreement`)
- **Diffie-Hellman** — classic unauthenticated key exchange
- **Station-to-Station (STS)** — authenticated DH with signatures
- **MTI/A0** — implicitly authenticated DH
- **SIGMA Key Agreement** — DH with signatures and MACs

### 3. Privacy (`fosp.privacy`)
- **1-of-2 Oblivious Transfer** — sender has two messages, receiver chooses one
- **Private Information Retrieval (PIR)** — query database without revealing index
- **Secure Multi-Party Computation** — additive secret sharing for sum
- **Schnorr Zero-Knowledge Proof** — prove knowledge without revealing secret

### 4. Anonymity (`fosp.anonymity`)
- **Onion Routing** (Tor-style) — layered encryption through relays
- **Mix Networks** (Chaum) — batched and shuffled message routing
- **DC-Net** (Dining Cryptographers) — unconditional sender anonymity
- **Ring Signatures** — signer anonymity within a group

### 5. Fairness (`fosp.fairness`)
- **Optimistic Fair Exchange** — fair exchange with TTP fallback
- **Certified Email** — non-repudiation of origin and receipt
- **Contract Signing** — gradual commitment protocol
- **Non-Repudiation Protocol** — evidence of origin and receipt

## Architecture

```
fosp/
├── __init__.py           # Package entry point
├── notation.py           # Core types: Participant, Message, Protocol, etc.
├── authentication.py     # Section 2: Authentication protocols
├── key_agreement.py      # Section 3: Key agreement protocols
├── privacy.py            # Section 4: Privacy protocols
├── anonymity.py          # Section 4: Anonymity protocols
└── fairness.py           # Section 5: Fairness protocols
demo.py                   # Interactive demonstration
```

All protocols use a shared type system from `notation.py`:
- **Participant** — protocol principal with simulated key pair
- **Message** — typed, attributed protocol message
- **Protocol** — complete protocol description with steps and security properties
- **SecurityProperty** — named guarantee with optional formal description

## Usage

```python
from fosp.notation import Participant
import fosp.authentication as auth
import fosp.key_agreement as ka

# Create participants
alice = Participant("Alice", "Initiator")
bob = Participant("Bob", "Responder")
trent = Participant("Trent", "KDC")

# Run Needham-Schroeder
protocol = auth.needham_schroeder(alice, bob, trent)
print(protocol.summary())

# Run Diffie-Hellman
protocol = ka.diffie_hellman(alice, bob)
print(protocol.summary())
```

## Running the Demo

```bash
pip install -e .
python demo.py
```

Or without installation:
```bash
python -c "exec(open('demo.py').read())"
```

## Disclaimer

This is a **reference framework** for educational purposes. All cryptographic
operations use standard library primitives (hashlib, hmac, secrets) and
simulate protocol message flows with dataclasses.

**NOT production-grade crypto.** Do not use this code for real security applications.

## License

MIT
