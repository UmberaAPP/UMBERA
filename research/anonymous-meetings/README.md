# Meetings the server cannot attribute to an account

A link meeting in Umbera is a paid feature, but the server does not receive an
account token when a room is created or joined. Premium is proven with a pass
signed blindly (Chaum's RSA blind signature).

## Run it

    python3 -I blind_pass_demo.py

Python 3.8+, no packages, no network. The script issues 16 passes, spends one and
shows that every issue record is equally consistent with the spent pass.

## The code

| What | Where |
|---|---|
| Blinding and unblinding on the phone | `BlindPass.kt` in this folder (the app file; meetings use it with their own domain and weekly exponent, as in the script) |
| Room key, encryption of the description and signals | `kotlin/src/commonMain/kotlin/app/umbera/core/meet/MeetCrypto.kt` |
| Meeting link, key in the fragment | `kotlin/src/commonMain/kotlin/app/umbera/core/meet/MeetLink.kt` |
| Second layer of media keys, X25519 + ML-KEM-1024 | `kotlin/src/commonMain/kotlin/app/umbera/core/webrtc/CallFrameE2ee.kt`, `core/src/callkey.rs` |

## What this covers

The pass breaks the cryptographic link between paying and meeting. Network
addresses are a separate layer: route the app through Tor to hide yours.
The server side is not published.
