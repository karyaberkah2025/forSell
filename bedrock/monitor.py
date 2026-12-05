from .ledger import Ledger
from .replay import replay

LIVE = ("ADMITTED", "RUNNING")


class Denied(Exception):
    pass


class Down(Exception):
    pass


class BadState(Exception):
    pass


def _valid_run(run):
    if not isinstance(run, str) or not run or run.startswith("_"):
        raise ValueError(f"nama run tidak valid: {run!r}")


class Monitor:
    def __init__(self, driver, ledger=None, verifier=None, policy_digest=None):
        self.driver = driver
        self.ledger = ledger or Ledger()
        self.verifier = verifier
        self.policy_digest = policy_digest
        self.state = {}   # run -> NEW | ADMITTED | RUNNING | DESTROYED
        self.cert = {}    # run -> (verdict, epoch)   [jalur lama, hanya untuk tes]
        self.caps = {}    # run -> capability dari sertifikat
        self.up = True
        self.epoch = 0

    @classmethod
    def boot(cls, driver, ledger, verifier=None, policy_digest=None):
        """Start dari ledger: state dibangun lewat replay ketat, semua VM dan run
        yang ambigu dihancurkan (I10), epoch dinaikkan secara persisten."""
        states, boots = replay(ledger.entries())   # inkonsisten: gagal sebelum menulis apa pun
        ledger.append("_monitor", "BOOT")
        m = cls(driver, ledger, verifier, policy_digest)
        m.state = states
        m.epoch = boots + 1
        for run in list(driver.list()):
            driver.destroy(run)
        for run, st in list(m.state.items()):
            if st in LIVE:
                ledger.append(run, "RECOVER")
                m.state[run] = "DESTROYED"
        return m

    def _check(self, run, expected):
        _valid_run(run)
        if not self.up:
            raise Down()
        cur = self.state.get(run, "NEW")
        if cur != expected:
            raise BadState(f"{run}: {cur} != {expected}")

    def issue(self, run, verdict):
        self._check(run, "NEW")
        if verdict not in ("VALID", "INVALID", "UNKNOWN"):
            raise ValueError(verdict)
        self.cert[run] = (verdict, self.epoch)

    def _reject(self, run, why):
        self.ledger.append(run, "REJECT")
        self.state[run] = "DESTROYED"
        raise Denied(why)

    def _admit(self, run):
        self.ledger.append(run, "ADMIT")   # niat dicatat SEBELUM efek (WAL)
        self.state[run] = "ADMITTED"
        try:
            self.driver.create(run)
        except Exception:
            self._destroy(run)
            raise

    def admit(self, run):
        self._check(run, "NEW")
        verdict, ep = self.cert.get(run, ("NONE", -1))
        if verdict != "VALID" or ep != self.epoch:   # I3: UNKNOWN = DENY
            self._reject(run, verdict)
        self._admit(run)

    def admit_certified(self, run, cert):
        self._check(run, "NEW")
        if self.verifier is None:
            self._reject(run, "NO_VERIFIER")
        if not self.verifier.check(cert, run, self.epoch):
            self._reject(run, "CERT")
        if self.policy_digest is not None and cert.policy_digest != self.policy_digest:
            self._reject(run, "POLICY")
        self.caps[run] = cert.caps
        self._admit(run)

    def start(self, run):
        self._check(run, "ADMITTED")
        self.ledger.append(run, "START")
        self.state[run] = "RUNNING"
        self.driver.start(run)

    def finish(self, run):
        if not self.up:
            raise Down()
        if self.state.get(run) not in LIVE:
            raise BadState(run)
        self._destroy(run)

    def _destroy(self, run):
        self.driver.destroy(run)   # idempotent
        self.ledger.append(run, "DESTROY")
        self.state[run] = "DESTROYED"

    def crash(self):
        self.up = False

    def recover(self):
        # I10: hancurkan SEMUA VM yang dikenal driver, termasuk yatim.
        for run in list(self.driver.list()):
            self.driver.destroy(run)
        for run, st in list(self.state.items()):
            if st in LIVE:
                self.ledger.append(run, "RECOVER")
                self.state[run] = "DESTROYED"
        self.epoch += 1   # sertifikat lama tidak berlaku lagi
        self.up = True
