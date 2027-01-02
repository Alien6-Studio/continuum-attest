# Checking a supplier's delivery

A supplier builds `payment-service` and sends it with signed evidence. The
recipient decides whether to accept it, offline, without the supplier's sources
or workspace.

You need Linux or macOS, Python 3 (standard library only) and `attest`. From
the repository root, after `cargo build --locked`:

```sh
python3 examples/supplier-delivery/demo.py target/debug/attest
```

With an installed `attest`, omit the argument.

## Expected results

| Delivery | Exit code | Verdict | Why |
|---|---|---|---|
| Intact | `0` | `pass` | `signature` and `artifacts` pass |
| File altered after signing | `1` | `fail` | `artifacts` fails, `signature` still passes |
| Archive missing | `2` | `error` | operational error: nothing was verified |

Do not treat `2` as a refusal of the delivery: fix the problem and verify again.

The script checks these fields in the real JSON output and exits non-zero if
any differs. It takes under a second once `attest` is built (0.3 s with a debug
build on an Apple silicon Mac).

## Approving the supplier's key

The script hands the public key over in a separate `trust-channel` directory.
That only simulates the step that matters most. In an organisation, obtain the
key or its id through a channel the delivery cannot influence, such as a
contract annex, a call to a known contact or an authenticated supplier portal.
Someone accountable then approves it and runs `attest keys import`. A key found
next to the delivery proves nothing: whoever replaced the files could have
replaced the key as well.

## Limits

- The key is generated for the run, stored unprotected and deleted with the
  temporary directory. Do not reuse this handling for a real key.
- Both parties are directories on one machine, under one user account.
- A pass shows that the files are the ones signed by the approved key. It does
  not show that the supplier's build was honest or the software safe.
- The script does not block the network itself. To check that it needs none,
  run it with the network removed:

```sh
# Linux
sudo unshare --net -- python3 examples/supplier-delivery/demo.py target/debug/attest
# macOS
sandbox-exec -p '(version 1)(allow default)(deny network*)' \
  python3 examples/supplier-delivery/demo.py target/debug/attest
```

To use this in a pipeline, see the [CI guide](../../docs/ci-adoption.md).
