"""Cost of sign() and verify() by body size. Run: python benchmarks/bench_crypto.py"""

import hashlib

from common import FIELDS, CREDENTIAL, KIB, MIB, POLICY, RING, header, per_call, spread, token

from is_agent_mine import HEADER, Verifier, sign

REPEATS = 15
TARGET = "/v1/messages?x=1"


class NoStore:
    """Accepts every nonce, so that only the calculation is measured."""

    def use_nonce(self, nonce, expires, now):
        return True

    def min_generation(self, kind, id):
        return 1

    def revoke(self, kind, id, generation):
        pass


def main() -> None:
    header(f"sign and verify, microseconds per call: median [minimum - maximum] of {REPEATS} repeats, no store")
    print(f"{'body':>8}  {'sign':>32}  {'verify':>32}  {'SHA-256 of the body only':>32}")
    verifier = Verifier(RING, POLICY, NoStore())
    for label, size in (("0", 0), ("1 KiB", KIB), ("10 KiB", 10 * KIB), ("100 KiB", 100 * KIB),
                        ("1 MiB", MIB), ("10 MiB", 10 * MIB)):
        body = b"x" * size

        def run_sign(n):
            for _ in range(n):
                sign(CREDENTIAL, POLICY, "POST", TARGET, (), body, fields=FIELDS)

        def run_hash(n):
            for _ in range(n):
                hashlib.sha256(body).digest()

        signed = per_call(run_sign, repeats=REPEATS)
        # Signed after the sign measurement, so that it does not expire during this one
        headers = [("host", "127.0.0.1"), (HEADER, token("POST", TARGET, body))]
        assert verifier.verify("POST", TARGET, headers, body).verified

        def run_verify(n):
            for _ in range(n):
                verifier.verify("POST", TARGET, headers, body)

        verified = per_call(run_verify, repeats=REPEATS)
        assert verifier.verify("POST", TARGET, headers, body).verified
        hashed = per_call(run_hash, repeats=REPEATS)
        print(f"{label:>8}  {spread(signed):>32}  {spread(verified):>32}  {spread(hashed):>32}")


if __name__ == "__main__":
    main()
