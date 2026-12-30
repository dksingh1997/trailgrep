"""A process that raises an alert through the detection service and is killed at a
moment the test chooses. Not a test: the helper of test_detect_alert_kill.py.

    python alert_kill_child.py <folder> <how> <moment> [digest]

How the alert comes about:

    system      the server raises it about itself (`raise_system`)
    rule        a rule raises it when its window is evaluated
    backtest    a backtest of an active rule opens it and is asked to notify

The moment at which the process writes the file `ready` and then does nothing more,
until it is killed:

    opened      the detection and its alert are written
    accepted    the delivery is written down as well; nothing is committed yet
    submit      the alert is handed to the deliverer

The data directory is <folder>, with the destination `one` (with a digest window when
`digest` is given). No worker runs, so this process sends nothing. When the moment never
comes, the process ends with an error and the test fails.
"""

import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from journal_fixtures import (ONE, T0, backtest_found, key_made, key_rule,  # noqa: E402
                              served, system_alert)

LIFE_SECONDS = 120
#: The digest window of the destination, when the test asks for one.
DIGEST_SECONDS = 60

folder, how, moment = sys.argv[1], sys.argv[2], sys.argv[3]
clock = [T0]
destination = dict(ONE, digest_seconds=DIGEST_SECONDS) if "digest" in sys.argv[4:] else ONE
app, service = served(folder, lambda: clock[0], rules=[key_rule()], destination=destination)


def wait_to_be_killed(*_arguments, **_options):
    with open(os.path.join(folder, "ready"), "w") as out:
        out.write("%d\n" % os.getpid())
        out.flush()
        os.fsync(out.fileno())
    time.sleep(LIFE_SECONDS)
    os._exit(3)


if moment == "submit":
    service.deliverer.submit = wait_to_be_killed
elif moment == "accepted":
    accept = service.deliverer.accept       # an error where alerts are not accepted so

    def accepted(*arguments, **options):
        accept(*arguments, **options)
        wait_to_be_killed()

    service.deliverer.accept = accepted
elif moment == "opened":
    add_alerted = service.detections.add_alerted

    def opened(detection):
        alert = add_alerted(detection)
        if alert is not None:
            wait_to_be_killed()
        return alert

    service.detections.add_alerted = opened
else:
    raise SystemExit("unknown moment %r" % moment)

if how == "system":
    service.raise_system(system_alert(T0))
elif how == "rule":
    key_made(service, clock)
elif how == "backtest":
    service.open_backtest_alerts(service.rules()[0], backtest_found(), notify=True)
else:
    raise SystemExit("unknown way to raise an alert: %r" % how)
raise SystemExit("the alert was raised and the moment %r never came" % moment)
