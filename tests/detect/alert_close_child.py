"""A process that closes alerts through the detection service, next to another one or
until it is killed. Not a test: the helper of test_detect_alert_close_kill.py.

    python alert_close_child.py <folder> kill <moment>
    python alert_close_child.py <folder> reads
    python alert_close_child.py <folder> meets
    python alert_close_child.py <folder> races <name>
    python alert_close_child.py <folder> held <cause> <moment>

The data directory is <folder>, with the destination `one`. No worker runs, so this
process sends nothing by itself.

kill: the process raises an alert, sends it (its destination takes everything) and
closes it. At the chosen moment of the close it writes the file `ready` and does nothing
more, until it is killed:

    changed     the alert is written as closed and the resolve is not written down yet
    accepted    the resolve is written down as well
    submit      the resolve is handed to the deliverer

reads / meets: two closes of the one alert of the directory at the same moment. `meets`
is started first: it opens the directory, writes the file `ready-meets` and goes on when
the file `meet` is there. `reads` reads the alert, as the close does before it changes
it, writes the file `read` and goes on when the file `go` is there. `meets` runs
meanwhile. It first asks whether the store can be written at this moment and says what
it found in the file `met`: `free` after it closed the alert (the other one read it and
holds nothing), `waits` before it closes it (the other one holds the store, so this
close waits for it). Either way it ends after the file `go` is there.

races: closes every alert of the directory, as fast as it can, from the moment the file
`start` is there; `<name>` is `up` (oldest first) or `down`. It writes the file
`ready-<name>` when it is ready to.

held: the process raises an alert, sends it and closes it while its destination cannot
take the resolve, then writes the file `ready` and does nothing more, until it is
killed. `<cause>` says why the destination cannot: `limit` (it takes one message a
minute, and the alert was that one) or `circuit` (a second alert failed, which opened
its circuit). `<moment>` says when the process stops: `waiting` (the resolve is written
down for the destination, with its record) or `holding` (it is being written down, and
nothing of it is committed).

When a moment never comes, the process ends with an error and the test fails.
"""

import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from journal_fixtures import ONE, T0, Destination, key_rule, served, system_alert  # noqa: E402

LIFE_SECONDS = 120
CLOSED = {"status": "closed", "resolution": "true_positive"}
#: The destination of a process that holds a resolve, and what it answers, by cause.
HOLDS = {"limit": (dict(ONE, rate_limit_per_minute=1), []),
         "circuit": (dict(ONE, breaker_threshold=1, breaker_cooldown_seconds=60,
                          max_retries=0), [200, 503])}

folder, what = sys.argv[1], sys.argv[2]
clock = [T0]
one, answers = HOLDS[sys.argv[3]] if what == "held" else (ONE, [])
app, service = served(folder, lambda: clock[0], Destination(*answers), rules=[key_rule()],
                      destination=one)


def said(name, text=""):
    with open(os.path.join(folder, name + ".part"), "w") as out:
        out.write(text or "%d\n" % os.getpid())
        out.flush()
        os.fsync(out.fileno())
    os.rename(os.path.join(folder, name + ".part"), os.path.join(folder, name))


def waited_for(name):
    deadline = time.monotonic() + LIFE_SECONDS
    while not os.path.exists(os.path.join(folder, name)):
        if time.monotonic() > deadline:
            raise SystemExit("the file %r never came" % name)
        time.sleep(0.01)


def wait_to_be_killed(*_arguments, **_options):
    said("ready")
    time.sleep(LIFE_SECONDS)
    os._exit(3)


def only_alert():
    alerts = service.detections.all_alerts()
    if len(alerts) != 1:
        raise SystemExit("the directory has %d alerts, not one" % len(alerts))
    return alerts[0]["id"]


if what == "kill":
    moment = sys.argv[3]
    raised = service.raise_system(system_alert(T0))
    service.drain()
    if service.deliverer.pending:
        raise SystemExit("the alert was not sent before it is closed")
    if moment == "submit":
        service.deliverer.submit = wait_to_be_killed
    elif moment == "accepted":
        accept = service.deliverer.accept

        def accepted(*arguments, **options):
            accept(*arguments, **options)
            wait_to_be_killed()

        service.deliverer.accept = accepted
    elif moment == "changed":
        service.deliverer.accept = wait_to_be_killed
    else:
        raise SystemExit("unknown moment %r" % moment)
    service.update_alert(raised["alert_id"], dict(CLOSED), None)
    raise SystemExit("the alert was closed and the moment %r never came" % moment)

if what == "reads":
    get_alert = service.detections.get_alert
    seen = []

    def read(alert_id):
        found = get_alert(alert_id)
        if not seen:
            seen.append(found)
            said("read")
            waited_for("go")
        return found

    service.detections.get_alert = read
    closed = service.update_alert(only_alert(), dict(CLOSED), None)
    if not seen or seen[0]["status"] == "closed" or closed["status"] != "closed":
        raise SystemExit("the close did not read an alert that was still open")
    print("closed")
    raise SystemExit(0)

if what == "meets":
    from trailgrep.store.errors import BusyError
    alert_id = only_alert()
    said("ready-meets")
    waited_for("meet")
    try:
        with app.store.transaction(wait=False):
            pass
        free = True
    except BusyError:
        free = False
    if not free:
        said("met", "waits")
    closed = service.update_alert(alert_id, dict(CLOSED), None)
    if closed["status"] != "closed":
        raise SystemExit("the alert is not closed")
    if free:
        said("met", "free")
        waited_for("go")
    print("closed")
    raise SystemExit(0)

if what == "races":
    name = sys.argv[3]
    alerts = sorted(alert["id"] for alert in service.detections.all_alerts())
    if name == "down":
        alerts.reverse()
    said("ready-" + name)
    waited_for("start")
    for alert_id in alerts:
        if service.update_alert(alert_id, dict(CLOSED), None)["status"] != "closed":
            raise SystemExit("alert %s is not closed" % alert_id)
    print("closed %d" % len(alerts))
    raise SystemExit(0)

if what == "held":
    cause, moment = sys.argv[3], sys.argv[4]
    raised = service.raise_system(system_alert(T0, "con_01"))
    service.drain()
    if cause == "circuit":
        service.raise_system(system_alert(T0, "con_02"))
        service.drain()                     # it fails, and the circuit is open
    journal = service.deliverer.journal
    if moment == "holding":
        hold_once = journal.hold_once

        def holding(*arguments, **options):
            hold_once(*arguments, **options)
            wait_to_be_killed()

        journal.hold_once = holding
    elif moment != "waiting":
        raise SystemExit("unknown moment %r" % moment)
    service.update_alert(raised["alert_id"], dict(CLOSED), None)
    service.drain()
    if moment == "holding":
        raise SystemExit("the resolve was not written down for its destination")
    if [row["kind"] for row in journal.rows()] != ["resolve_held"]:
        raise SystemExit("the resolve does not wait for its destination: %r"
                         % [row["kind"] for row in journal.rows()])
    wait_to_be_killed()

raise SystemExit("unknown task %r" % what)
