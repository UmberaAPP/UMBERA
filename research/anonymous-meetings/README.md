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

## Meetings have their own exponent

`BlindPass.kt` is shared with Communities. Its `premiumExponent(epoch)` is the
Communities denomination, not the meeting one. Do not compare the script with it.

| Used for | Public exponent: first prime at or above | FDH domain |
|---|---|---|
| Communities | `65537 + 512*epoch` | the one in `BlindPass.kt` |
| Meetings (this script) | `65537 + 512*epoch + 256` | `UMBERA-MEET-PREMIUM-v1:<epoch>` |

`epoch` is the week number. The app and the server use the same meeting formula,
so a meeting pass is not accepted by Communities and the other way round. The
server accepts meeting passes of the current and the previous week.

## What this covers

The pass breaks the cryptographic link between paying and meeting. Network
addresses are a separate layer: route the app through Tor to hide yours.
The server side is not published.
