"""Leases in an object store (`objstore.lease`): one holder at a time, whoever races."""

import threading
import time

import pytest

from trailgrep.objstore import lease as lease_module
from trailgrep.objstore.lease import Lease, Renewer, atomic_create, new_owner
from trailgrep.objstore import LocalStore

KEY = "job/parts/p0007"


class Clock(object):
    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now


@pytest.fixture
def store(tmp_path):
    return LocalStore(str(tmp_path / "store"))


def lease_of(store, owner, clock=None, **options):
    options.setdefault("seconds", 60.0)
    return Lease(store, KEY, owner, clock=clock or time.time, **options)


def names(store):
    return sorted(info.key for info in store.list(KEY))


# --------------------------------------------------------------------------- one holder


def test_the_first_taker_holds_and_the_second_does_not(store):
    clock = Clock()
    first, second = lease_of(store, "a", clock), lease_of(store, "b", clock)
    assert first.holder() is None
    assert first.take() is True and first.generation == 1
    assert second.take() is False and second.generation == 0
    assert second.holder()["owner"] == "a"
    assert names(store) == [KEY + ".lease.0000000001"]


def test_a_released_lease_is_taken_with_the_next_number(store):
    clock = Clock()
    first, second = lease_of(store, "a", clock), lease_of(store, "b", clock)
    assert first.take()
    first.release()
    assert first.generation == 0 and first.holder() is None
    assert names(store) == [KEY + ".lease.0000000001"], "the released one stays"
    assert second.take() is True and second.generation == 2
    assert names(store) == [KEY + ".lease.0000000002"], "and goes when the next is made"
    assert first.take() is False
    second.release()
    assert first.take() is True and first.generation == 3


def test_a_lease_runs_out_after_its_time_and_the_margin(store):
    clock = Clock()
    first = lease_of(store, "a", clock, seconds=60, margin=5)
    second = lease_of(store, "b", clock, seconds=60, margin=5)
    assert first.take()
    clock.now += 64.9
    assert second.take() is False
    clock.now += 0.2
    assert second.take() is True and second.generation == 2
    # The one that was held up finds out with its next renewal, and its release does
    # not touch what the new holder has.
    assert first.renew() is False and first.generation == 0
    first.release()
    assert second.holder()["owner"] == "b" and second.renew() is True


def test_renewing_moves_the_time(store):
    clock = Clock()
    first, second = lease_of(store, "a", clock), lease_of(store, "b", clock)
    assert first.take()
    for _ in range(5):
        clock.now += 40
        assert first.renew() is True
        assert second.take() is False
    assert first.holder()["expires"] == clock.now + 60


def test_the_holder_taking_again_keeps_what_it_has(store):
    clock = Clock()
    first = lease_of(store, "a", clock)
    assert first.take() and first.take()
    assert first.generation == 1
    again = lease_of(store, "a", clock)     # the same owner in another object
    assert again.take() is True and again.generation == 1


def test_a_lease_that_was_never_taken_cannot_be_renewed_or_released(store):
    lease = lease_of(store, "a")
    assert lease.renew() is False
    lease.release()
    assert names(store) == []


def test_of_many_takers_one_holds(store):
    for round_number in range(10):
        start = threading.Barrier(12)
        won = []

        def take(number):
            lease = Lease(LocalStore(store.root), "race/%d" % round_number,
                          "owner-%d" % number, atomic=True)
            start.wait()
            if lease.take():
                won.append(number)

        threads = [threading.Thread(target=take, args=(number,)) for number in range(12)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert len(won) == 1, won
        held = Lease(store, "race/%d" % round_number, "reader").holder()
        assert held["owner"] == "owner-%d" % won[0]


def test_a_taker_that_looked_long_ago_gives_way(store):
    """The generations before the newest are removed, so a number can be free again.
    A taker that saw an old state and finds its number free has not got the lease."""
    clock = Clock()
    first, slow = lease_of(store, "a", clock), lease_of(store, "slow", clock)
    assert first.take()
    first.release()
    seen = slow.generations()               # [1], released: the slow one wants 2
    assert seen == [1]
    second, third = lease_of(store, "b", clock), lease_of(store, "c", clock)
    assert second.take()                    # makes 2, removes 1
    second.release()
    assert third.take() and third.generation == 3   # makes 3, removes 2
    looks = [seen]
    real = slow.generations
    slow.generations = lambda: looks.pop() if looks else real()
    assert slow.take() is False and slow.generation == 0
    assert names(store) == [KEY + ".lease.0000000003"], "what it wrote is gone again"
    assert third.holder()["owner"] == "c" and third.renew() is True


def test_a_write_that_was_sent_twice_is_still_ours(store, monkeypatch):
    """A client sends a request again when no answer came. When the first try had
    arrived, the second is refused, by our own object."""
    lease = lease_of(store, "a", atomic=True)
    real = lease_module.put_if_absent

    def twice(target, key, data):
        assert real(target, key, data) is True
        return real(target, key, data)

    monkeypatch.setattr(lease_module, "put_if_absent", twice)
    assert lease.take() is True and lease.generation == 1


# --------------------------------------------------------------------------- stores that cannot


class Unconditional(object):
    """A store whose conditional write is taken and ignored."""

    def __init__(self, store):
        self.store = store

    def put_if_absent(self, key, data):
        self.store.put(key, data)
        return True

    def __getattr__(self, name):
        return getattr(self.store, name)


class Plain(object):
    """A store without the conditional write."""

    def __init__(self, store):
        self.inner = store

    def list(self, prefix=""):
        return self.inner.list(prefix)

    def open(self, key):
        return self.inner.open(key)

    def put(self, key, data):
        return self.inner.put(key, data)

    def exists(self, key):
        return self.inner.exists(key)

    def delete(self, key):
        return self.inner.delete(key)


def test_whether_a_store_keeps_the_promise_is_tried_once(store):
    assert atomic_create(store, "job/") is True
    assert atomic_create(Unconditional(store), "job/") is False
    assert atomic_create(Plain(store), "job/") is False
    assert list(store.list()) == [], "the probes are removed"
    counted = []

    class Counting(Plain):
        def put_if_absent(self, key, data):
            counted.append(key)
            return self.inner.put_if_absent(key, data)

    target = Counting(store)
    assert atomic_create(target, "job/") and atomic_create(target, "job/")
    assert len(counted) == 2, "two writes the first time, none after"


def test_a_store_without_the_conditional_write_is_written_and_read_back(store):
    clock = Clock()
    plain = Plain(store)
    first = Lease(plain, KEY, "a", settle=0, clock=clock)
    second = Lease(plain, KEY, "b", settle=0, clock=clock)
    assert first.atomic is False
    assert first.take() is True and second.take() is False
    first.release()
    assert second.take() is True and second.generation == 2
    assert first.take() is False


def test_the_one_who_wrote_last_holds_on_such_a_store(store, monkeypatch):
    clock = Clock()
    plain = Plain(store)
    first = Lease(plain, KEY, "a", settle=0.3, clock=clock)
    other = Lease(plain, KEY, "b", settle=0, clock=clock)

    def meanwhile(seconds):
        # While the first waits to read back, another taker writes the same number.
        plain.put(first._name(1), other._body())

    monkeypatch.setattr(lease_module.time, "sleep", meanwhile)
    assert first.take() is False and first.generation == 0
    assert first.holder()["owner"] == "b"


# --------------------------------------------------------------------------- kept in force


def test_a_renewer_keeps_the_lease_and_says_when_it_is_lost(store):
    lease = Lease(store, KEY, "a", seconds=0.3, margin=0)
    other = Lease(store, KEY, "b", seconds=0.3, margin=0)
    assert lease.take()
    with Renewer(lease) as kept:
        time.sleep(0.8)         # more than twice its time
        assert kept.lost is False and kept.held is True
        assert other.take() is False, "it was written again in time"
        # Someone takes it over all the same (as after a long halt of this process).
        store.put(lease._name(2), other._body())
        deadline = time.time() + 3
        while not kept.lost and time.time() < deadline:
            time.sleep(0.02)
        assert kept.lost is True and kept.held is False


def test_a_holder_that_was_held_up_does_not_believe_it_holds(store):
    clock = Clock()
    lease = Lease(store, KEY, "a", seconds=60, clock=clock)
    assert lease.take()
    kept = Renewer(lease)       # its thread is not started: nothing renews
    assert kept.held is True
    clock.now += 59.9
    assert kept.held is True
    clock.now += 0.2
    assert kept.held is False and kept.lost is False


def test_a_store_that_does_not_answer_loses_the_lease_only_after_its_time(store):
    clock = Clock()

    class Down(Plain):
        def list(self, prefix=""):
            raise OSError("no route to the store")

    lease = Lease(Down(store), KEY, "a", seconds=0.3, atomic=True, clock=clock)
    lease.generation = 1
    with Renewer(lease) as kept:
        time.sleep(0.35)
        assert kept.lost is False, "the clock of the lease has not moved"
        clock.now += 1
        deadline = time.time() + 3
        while not kept.lost and time.time() < deadline:
            time.sleep(0.02)
        assert kept.lost is True


def test_an_owner_is_a_name_of_its_own():
    one, two = new_owner(), new_owner()
    assert one != two and len(one) < 80


def test_a_slow_take_does_not_extend_the_deadline(store, monkeypatch):
    clock = Clock()
    lease = lease_of(store, "a", clock, atomic=True)
    original = lease_module.put_if_absent

    def delayed(*args):
        answer = original(*args)
        clock.now += 50
        return answer

    monkeypatch.setattr(lease_module, "put_if_absent", delayed)
    assert lease.take()
    kept = Renewer(lease)
    clock.now += 11
    assert not kept.held
    assert not lease.renew() and not lease.generation


def test_a_reply_after_takeover_cannot_reauthorize_the_first_holder(store, monkeypatch):
    clock = Clock()
    first, second = lease_of(store, "a", clock), lease_of(store, "b", clock)
    assert first.take()
    real_put = store.put

    def delayed(key, value):
        clock.now += 66
        assert second.take()
        real_put(key, value)  # late generation one is recreated after generation two

    monkeypatch.setattr(store, "put", delayed)
    assert not first.renew()
    assert first.generation == 0
    assert second.holder()["owner"] == "b"


def test_a_take_that_returns_after_its_own_expiry_is_refused(store, monkeypatch):
    clock = Clock()
    lease = lease_of(store, "a", clock, atomic=True)
    original = lease_module.put_if_absent

    def expired(*args):
        answer = original(*args)
        clock.now += 61
        return answer

    monkeypatch.setattr(lease_module, "put_if_absent", expired)
    assert not lease.take()
    assert lease.generation == 0


def test_slow_renewal_uses_request_expiry_in_lease_and_renewer(store, monkeypatch):
    clock = Clock()
    lease = lease_of(store, "a", clock)
    assert lease.take()
    kept = Renewer(lease)
    clock.now += 5
    expected = clock.now + lease.seconds
    put = store.put
    writes = []

    def delayed(key, body):
        writes.append(key)
        put(key, body)
        clock.now += 20
        kept._done.set()

    monkeypatch.setattr(store, "put", delayed)
    monkeypatch.setattr(kept._done, "wait", lambda seconds: kept._done.is_set())
    kept._run()  # Exactly one successful renewal, no wall-clock sleeps.
    assert lease.valid_until == expected
    clock.now = expected
    assert not kept.held
    assert not lease.renew()
    assert len(writes) == 1, "renewing an expired lease must not write to storage"
