# Pingolin mobile SDK

The Rust code shared by the Pingolin Track and Note apps for Android and iOS.

## Build

Needs stable Rust and `protoc`, and pingolin-crypto beside this repository, under
these names:

```sh
git clone https://github.com/pingolindev/mobile-sdk-public.git mobile-sdk
git clone https://github.com/pingolindev/pingolin-crypto-public.git pingolin-crypto

cd mobile-sdk/crates/mobile-sdk && cargo test
cd ../note-collab-sdk && cargo test
```

`./build-android.sh` builds the libraries for Android (NDK r26 or newer). The iOS
apps have a `build-ios.sh`.

## Contributing and security

One snapshot per release, tagged with its version. Development happens
elsewhere, so there are no pull requests or issues here.

Report security problems to **security@mail.pingolin.com**, not in public.

## Licence

GNU General Public License, version 3 or later: [LICENSE](LICENSE). Third-party
crates have their own: [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).

The Pingolin name and logos are trademarks of Pingolin LLC, not covered by the
licence. A modified version you distribute must not use them.
