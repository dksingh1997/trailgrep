"""Host and identity sources read from files and forwarders: syslog, auditd, the Windows
event logs, osquery, OSSEC, Wazuh, Falco, Teleport and Entra ID sign-ins."""

import copy

import pytest

from trailgrep.core import flatten
from trailgrep.sources import get_source, source_records
from trailgrep.sources import _syslog, _windows, linux_auditd
from trailgrep.sources.ossec_alerts import groups_outcome

SD = '[exampleSDID@32473 iut="3" eventSource="Application" eventID="1011"]'


def ecs_of(source_id, record):
    return {path: leaves[0] for path, leaves in
            flatten(get_source(source_id).normalize(record)).items()}


def parsed(source_id, index):
    source = get_source(source_id)
    records = list(source_records(source, [copy.deepcopy(source.samples[index])]))
    assert len(records) == 1
    return records[0]


# -- syslog ---------------------------------------------------------------------------


def test_rfc5424_examples_from_the_rfc():
    plain = _syslog.parse_5424("<34>1 2003-10-11T22:14:15.003Z mymachine.example.com su - "
                               "ID47 - \ufeff'su root' failed for lonvick on /dev/pts/8")
    assert plain == {
        "priority": 34, "facility": "auth", "severity": "crit", "version": 1,
        "timestamp": "2003-10-11T22:14:15.003Z", "hostname": "mymachine.example.com",
        "appname": "su", "msgid": "ID47",
        "message": "'su root' failed for lonvick on /dev/pts/8"}  # no BOM, no procid
    with_data = _syslog.parse_5424(
        "<165>1 2003-10-11T22:14:15.003Z mymachine.example.com evntslog - ID47 %s "
        "An application event log entry..." % SD)
    assert with_data["facility"] == "local4" and with_data["severity"] == "notice"
    assert with_data["structured_data"] == {
        "exampleSDID@32473": {"iut": "3", "eventSource": "Application", "eventID": "1011"}}
    assert with_data["message"] == "An application event log entry..."
    only_data = _syslog.parse_5424(
        "<165>1 2003-10-11T22:14:15.003Z mymachine.example.com evntslog - ID47 %s"
        '[examplePriority@32473 class="high"]' % SD)
    assert sorted(only_data["structured_data"]) == ["examplePriority@32473",
                                                    "exampleSDID@32473"]
    assert "message" not in only_data


def test_rfc5424_escapes_nil_values_and_broken_data():
    escaped = _syslog.parse_5424(
        r'<165>1 2003-10-11T22:14:15.003Z h a - - [x@1 k="a \"q\" \] \\ b"] m')
    assert escaped["structured_data"] == {"x@1": {"k": 'a "q" ] \\ b'}}
    assert _syslog.parse_5424("<165>1 - - - - - -") == {
        "priority": 165, "facility": "local4", "severity": "notice", "version": 1}
    for line in ("<165>1 2003-10-11T22:14:15.003Z h a - - [broken m",
                 "<165>1 2003-10-11T22:14:15.003Z h a - - x", "<165>1 too short", "", None):
        assert _syslog.parse_5424(line) is None
    # The flattened path of structured data needs backticks in a query, but exists.
    record = parsed("syslog:rfc5424", 2)
    assert flatten(record)["structured_data.exampleSDID@32473.eventID"] == ["1011"]


def test_rfc3164_line_shapes():
    full = _syslog.parse_3164("<34>Oct 11 22:14:15 mymachine su: 'su root' failed for lonvick")
    assert full["priority"] == 34 and full["hostname"] == "mymachine"
    assert full["appname"] == "su" and full["message"] == "'su root' failed for lonvick"
    from_file = _syslog.parse_3164("Dec 20 11:58:02 bastion-01 sshd[20114]: Failed password")
    assert "priority" not in from_file and from_file["procid"] == "20114"
    assert from_file["appname"] == "sshd" and from_file["message"] == "Failed password"
    no_tag = _syslog.parse_3164("<13>Feb  5 17:32:18 10.0.0.99 Use the BFG!")
    assert no_tag["hostname"] == "10.0.0.99" and no_tag["message"] == "Use the BFG!"
    assert "appname" not in no_tag and no_tag["facility"] == "user"
    no_host = _syslog.parse_3164("Dec 20 11:58:02 sshd[20114]: no host here")
    assert "hostname" not in no_host and no_host["appname"] == "sshd"
    assert _syslog.parse_3164("<999>Dec 20 11:58:02 h a: b")["priority"] == 999
    assert "facility" not in _syslog.parse_3164("<999>Dec 20 11:58:02 h a: b")
    for line in ("garbage", "<34>Xyz 11 22:14:15 h a: b", "Dec 41 11:58:02 h a: b",
                 "2026-13-45Tnonsense h a: b", "", None, 5):
        assert _syslog.parse_3164(line) is None


def test_syslog_sources_fall_back_to_the_other_format_and_to_text():
    bsd = "<34>Oct 11 22:14:15 mymachine su: 'su root' failed for lonvick on /dev/pts/8"
    ietf = "<34>1 2003-10-11T22:14:15.003Z mymachine.example.com su - ID47 - 'su root' failed"
    for source_id in ("syslog:rfc3164", "syslog:rfc5424"):
        parse = get_source(source_id).parse_line
        assert parse(bsd)["hostname"] == "mymachine" and "version" not in parse(bsd)
        assert parse(ietf)["version"] == 1 and parse(ietf)["msgid"] == "ID47"
        assert parse("not syslog at all") == {"message": "not syslog at all"}
        assert parse("") is None and parse("   \n") is None and parse(None) is None
        assert get_source(source_id).normalize({"message": "not syslog at all"}) == {}


def test_syslog_login_messages_fill_user_address_and_outcome():
    failed = ecs_of("syslog:rfc3164", parsed("syslog:rfc3164", 2))
    assert failed == {
        "event.action": "ssh.login", "event.outcome": "failure", "event.provider": "syslog",
        "user.name": "admin", "source.ip": "203.0.113.80", "source.port": 51822,
        "resource.name": "bastion-01", "resource.type": "host", "error.code": "Failed password",
        "error.message": "Failed password for invalid user admin from 203.0.113.80 port 51822 "
                         "ssh2"}
    accepted = ecs_of("syslog:rfc5424", parsed("syslog:rfc5424", 3))
    assert accepted["event.outcome"] == "success" and accepted["user.name"] == "alice"
    assert accepted["source.ip"] == "198.51.100.24" and "error.code" not in accepted
    sudo = ecs_of("syslog:rfc3164", parsed("syslog:rfc3164", 4))
    assert sudo["event.action"] == "sudo.command" and sudo["event.outcome"] == "success"
    assert sudo["user.name"] == "alice" and sudo["user.target.name"] == "root"
    su = ecs_of("syslog:rfc3164", parsed("syslog:rfc3164", 0))
    assert su["event.action"] == "su" and su["event.outcome"] == "failure"
    assert su["user.name"] == "lonvick" and su["user.target.name"] == "root"
    other = ecs_of("syslog:rfc3164", parsed("syslog:rfc3164", 1))
    assert other == {"event.provider": "syslog", "resource.name": "10.0.0.99",
                     "resource.type": "host"}


@pytest.mark.parametrize("line, expected", [
    ("Dec 20 11:58:40 h sudo:  mallory : user NOT in sudoers ; TTY=pts/1 ; PWD=/tmp ; "
     "USER=root ; COMMAND=/bin/bash",
     {"event.action": "sudo.command", "event.outcome": "failure", "user.name": "mallory",
      "user.target.name": "root", "error.message": "user NOT in sudoers"}),
    ("Dec 20 11:58:40 h sshd[9]: Invalid user oracle from 203.0.113.80 port 40112",
     {"event.action": "ssh.login", "event.outcome": "failure", "user.name": "oracle",
      "source.ip": "203.0.113.80", "source.port": 40112, "error.code": "Invalid user"}),
    ("Dec 20 11:58:40 h sshd[9]: pam_unix(sshd:auth): authentication failure; logname= uid=0 "
     "euid=0 tty=ssh ruser= rhost=203.0.113.80  user=root",
     {"event.action": "ssh.login", "event.outcome": "failure", "user.name": "root",
      "source.ip": "203.0.113.80", "error.code": "authentication failure"}),
    ("Dec 20 11:58:40 h cron[77]: (root) CMD (run-parts /etc/cron.hourly)",
     {"event.action": "cron"}),
])
def test_syslog_message_patterns(line, expected):
    ecs = ecs_of("syslog:rfc3164", {"message": line})
    for path, value in expected.items():
        assert ecs[path] == value, path
    if "event.outcome" not in expected:
        assert "event.outcome" not in ecs


# -- auditd ---------------------------------------------------------------------------


def test_auditd_record_fields():
    event = parsed("linux:auditd", 0)
    assert event["type"] == "SYSCALL" and event["serial"] == 5207
    assert event["timestamp"] == "2009-02-17T12:43:58.599000Z"
    assert event["syscall"] == 2 and event["success"] == "yes" and event["exit"] == 4
    assert event["pid"] == 25616 and event["auid"] == 0 and event["ses"] == 1164
    assert event["comm"] == "less" and event["exe"] == "/usr/bin/less"
    assert event["key"] == "doc_log" and event["arch"] == "c000003e" and event["a0"] == "62fb60"
    path = parsed("linux:auditd", 2)
    assert path["name"] == "/var/log/audit/audit.log" and path["inode"] == 1219041
    assert path["mode"] == "0100644" and path["dev"] == "08:06"  # not numbers
    assert parsed("linux:auditd", 1) == {"type": "CWD", "serial": 5207, "cwd": "/root",
                                         "timestamp": "2009-02-17T12:43:58.599000Z"}


def test_auditd_nested_message_hex_values_and_enriched_names():
    login = parsed("linux:auditd", 3)
    assert login["op"] == "PAM:authentication" and login["acct"] == "admin"
    assert login["res"] == "failed" and login["addr"] == "203.0.113.80"
    assert login["exe"] == "/usr/sbin/sshd" and "msg" not in login
    title = linux_auditd.parse_line("type=PROCTITLE msg=audit(1797767945.027:8850): "
                                    "proctitle=636174002F6574632F686F737473")
    assert title["proctitle"] == "cat /etc/hosts"
    execve = linux_auditd.parse_line('type=EXECVE msg=audit(1797767945.027:8850): argc=2 '
                                     'a0="cat" a1=2F746D702F612062')
    assert execve["a0"] == "cat" and execve["a1"] == "/tmp/a b" and execve["argc"] == 2
    enriched = parsed("linux:auditd", 4)
    assert enriched["syscall"] == 257 and enriched["SYSCALL"] == "openat"
    assert enriched["AUID"] == "alice" and enriched["exit"] == -13
    node = linux_auditd.parse_line("node=web-01 type=USER_LOGIN msg=audit(1797767945.027:8851): "
                                   "pid=1 uid=0 auid=1000 ses=3 msg='op=login id=1000 "
                                   'exe="/usr/sbin/sshd" hostname=? addr=198.51.100.24 '
                                   "terminal=ssh res=success'")
    assert node["node"] == "web-01" and node["res"] == "success" and node["auid"] == 1000


@pytest.mark.parametrize("line", [
    "garbage", "type=X msg=audit(abc)", "type=SYSCALL msg=audit(99999999999999.1:1): x",
    "type=SYSCALL", "\x00\x01\x02", "msg=audit(1.5:2): a=b",
])
def test_auditd_lines_that_are_not_records_are_kept_as_text(line):
    assert linux_auditd.parse_line(line) == {"message": line}
    assert get_source("linux:auditd").normalize({"message": line}) == {}


def test_auditd_damaged_records_and_blank_lines():
    assert linux_auditd.parse_line("") is None and linux_auditd.parse_line(None) is None
    damaged = linux_auditd.parse_line('type=SYSCALL msg=audit(1.5:2): a="unterminated b=1')
    assert damaged["type"] == "SYSCALL" and damaged["serial"] == 2 and damaged["b"] == "1"
    free_text = linux_auditd.parse_line("type=AVC msg=audit(1797767945.027:8852): avc:  denied "
                                        '{ read } for  pid=1 comm="x" name="shadow"')
    assert free_text["pid"] == 1 and free_text["comm"] == "x"


def test_auditd_normalises_syscalls_and_logins():
    opened = ecs_of("linux:auditd", parsed("linux:auditd", 0))
    assert opened == {"event.action": "SYSCALL", "event.outcome": "success",
                      "event.provider": "auditd", "user.id": "0",
                      "resource.name": "/usr/bin/less", "resource.type": "process"}
    file_record = ecs_of("linux:auditd", parsed("linux:auditd", 2))
    assert file_record["resource.name"] == "/var/log/audit/audit.log"
    assert file_record["resource.type"] == "file"
    login = ecs_of("linux:auditd", parsed("linux:auditd", 3))
    assert login["event.action"] == "PAM:authentication" and login["event.outcome"] == "failure"
    assert login["user.name"] == "admin" and login["source.ip"] == "203.0.113.80"
    assert "user.id" not in login  # uid 0 is sshd, not the account that failed
    denied = ecs_of("linux:auditd", parsed("linux:auditd", 4))
    assert denied["event.action"] == "openat" and denied["error.code"] == "-13"
    assert denied["user.name"] == "alice" and denied["user.id"] == "1000"


# -- Windows event logs ---------------------------------------------------------------


def logon_4625_layouts():
    data = {"TargetUserName": "Auditor", "TargetUserSid": "S-1-0-0", "SubjectUserName": "DC01$",
            "Status": "0xc000006d", "SubStatus": "0xc000006a", "IpAddress": "::ffff:203.0.113.80",
            "IpPort": "51822", "LogonType": "3"}
    winlogbeat = {"@timestamp": "2026-12-20T12:00:00Z",
                  "winlog": {"event_id": "4625", "computer_name": "dc01.example.com",
                             "provider_name": "Microsoft-Windows-Security-Auditing",
                             "keywords": ["Audit Failure"], "event_data": data}}
    nxlog = dict(data, EventTime="2026-12-20 12:00:00", EventID=4625,
                 Hostname="dc01.example.com", EventType="AUDIT_FAILURE",
                 SourceName="Microsoft-Windows-Security-Auditing")
    system = {"Provider": {"Name": "Microsoft-Windows-Security-Auditing"},
              "EventID": {"#text": "4625", "@Qualifiers": "0"},
              "Keywords": "0x8010000000000000", "Computer": "dc01.example.com",
              "TimeCreated": {"SystemTime": "2026-12-20T12:00:00Z"}}
    xml_dict = {"Event": {"System": system, "EventData": data}}
    xml_list = {"System": system, "EventData": {"Data": [
        {"@Name": name, "#text": value} for name, value in data.items()]}}
    return [winlogbeat, nxlog, xml_dict, xml_list]


def test_windows_security_layouts_give_the_same_ecs():
    results = [ecs_of("windows:security", event) for event in logon_4625_layouts()]
    assert results[0] == {
        "event.action": "logon", "event.outcome": "failure",
        "event.provider": "Microsoft-Windows-Security-Auditing", "user.name": "Auditor",
        "source.ip": "203.0.113.80", "source.port": 51822,
        "resource.name": "dc01.example.com", "resource.type": "host",
        "error.code": "0xc000006a"}  # the sub status is the more specific code
    assert all(result == results[0] for result in results)


def test_windows_accessors():
    for event in logon_4625_layouts():
        assert _windows.event_id(event) == 4625
        assert _windows.computer(event) == "dc01.example.com"
        assert _windows.provider(event) == "Microsoft-Windows-Security-Auditing"
        assert _windows.event_data(event)["LogonType"] == "3"
    assert _windows.event_id({}) is None and _windows.event_data({"winlog": 5}) == {"winlog": 5}
    assert _windows.short_user("EXAMPLE\\bob") == "bob" and _windows.short_user("bob") == "bob"
    assert _windows.short_user("-") is None and _windows.short_user(None) is None
    assert _windows.value({"a": "-", "b": "x"}, "a", "b") == "x"


@pytest.mark.parametrize("event, expected", [
    ({"Keywords": "0x8010000000000000"}, "failure"),
    ({"Keywords": "0x8020000000000000"}, "success"),
    ({"Keywords": "9232379236109516800"}, "success"),      # the same bits in decimal
    ({"Keywords": -9214364837600034816}, "success"),       # and as a signed 64-bit number
    ({"EventType": "AUDIT_FAILURE"}, "failure"),
    ({"winlog": {"keywords": ["Audit Success"]}}, "success"),
    ({"System": {"Keywords": "0x8000000000000000"}}, None),
    ({"Keywords": float("nan")}, None), ({"Keywords": [None, {}]}, None), ({}, None),
])
def test_windows_audit_outcome(event, expected):
    assert _windows.audit_outcome(event) == expected


def test_windows_security_actions_and_actors():
    logon = ecs_of("windows:security", get_source("windows:security").samples[0])
    assert logon["event.action"] == "logon" and logon["event.outcome"] == "success"
    assert logon["user.name"] == "PC1$" and logon["source.ip"] == "192.168.1.100"
    created = ecs_of("windows:security", get_source("windows:security").samples[2])
    assert created["event.action"] == "user-account-created"
    assert created["user.name"] == "alice" and created["user.target.name"] == "svc-backup2"
    unknown = ecs_of("windows:security", {"EventID": 4999, "Hostname": "h"})
    assert unknown["event.action"] == "4999" and "event.outcome" not in unknown
    process = ecs_of("windows:security", {
        "EventID": 4688, "Hostname": "h", "SubjectUserName": "bob",
        "NewProcessName": "C:\\Windows\\System32\\cmd.exe"})
    assert process["event.action"] == "process-created"
    assert process["resource.name"] == "C:\\Windows\\System32\\cmd.exe"
    assert process["resource.type"] == "process"
    assert get_source("windows:security").normalize({"no": "event id"}) == {}


def test_sysmon_events():
    samples = get_source("windows:sysmon").samples
    created = ecs_of("windows:sysmon", samples[0])
    assert created == {"event.action": "ProcessCreate",
                       "event.provider": "Microsoft-Windows-Sysmon", "user.name": "Administrator",
                       "resource.name": "c:\\Program Files (x86)\\nxlog\\nxlog.exe",
                       "resource.type": "process"}
    connection = ecs_of("windows:sysmon", samples[1])
    assert connection["event.action"] == "NetworkConnect"
    assert connection["source.ip"] == "10.0.4.142" and connection["source.port"] == 50412
    assert connection["destination.ip"] == "203.0.113.80"
    assert connection["destination.port"] == 8443 and connection["network.transport"] == "tcp"
    query = ecs_of("windows:sysmon", samples[2])
    assert query["event.action"] == "DnsQuery" and query["dns.response_code"] == "NXDOMAIN"
    assert query["dns.question.name"] == "x7f3k2q9.tunnel.example.com"
    assert query["event.outcome"] == "failure" and query["resource.type"] == "domain"
    answered = copy.deepcopy(samples[2])
    answered["winlog"]["event_data"]["QueryStatus"] = "0"
    assert ecs_of("windows:sysmon", answered)["event.outcome"] == "success"
    file_event = ecs_of("windows:sysmon", {"EventID": 11, "Image": "C:\\a.exe",
                                           "TargetFilename": "C:\\Users\\bob\\x.ps1"})
    assert file_event["event.action"] == "FileCreate" and file_event["resource.type"] == "file"


def test_defender_events():
    samples = get_source("windows:defender").samples
    detected = ecs_of("windows:defender", samples[0])
    assert detected["event.action"] == "MALWAREPROTECTION_STATE_MALWARE_DETECTED"
    assert "event.outcome" not in detected and detected["user.name"] == "bob"
    assert detected["resource.name"] == "file:_C:\\Users\\bob\\Downloads\\eicar.com"
    assert detected["resource.type"] == "file"
    failed = ecs_of("windows:defender", samples[1])
    assert failed["event.action"] == "MALWAREPROTECTION_STATE_MALWARE_ACTION_FAILED"
    assert failed["event.outcome"] == "failure" and failed["error.code"] == "0x80508023"
    disabled = ecs_of("windows:defender", samples[2])
    assert disabled["event.action"] == "MALWAREPROTECTION_RTP_DISABLED"
    assert disabled["resource.name"] == "ws-0142.example.com"
    taken = ecs_of("windows:defender", {"EventID": 1117, "Hostname": "h"})
    assert taken["event.outcome"] == "success"
    assert ecs_of("windows:defender", {"EventID": 9999})["event.action"] == "9999"


# -- osquery, OSSEC, Wazuh, Falco -----------------------------------------------------


def test_osquery_result_shapes():
    samples = get_source("osquery:results").samples
    actions = [ecs_of("osquery:results", sample)["event.action"] for sample in samples]
    assert actions == ["added", "snapshot", "batch", "added"]
    socket = ecs_of("osquery:results", samples[3])
    assert socket["source.ip"] == "10.0.1.25" and socket["destination.ip"] == "203.0.113.80"
    assert socket["destination.port"] == 443 and socket["user.id"] == "1000"
    assert socket["resource.name"] == "web-01.example.com"
    assert get_source("osquery:results").normalize({"unrelated": 1}) == {}


def test_ossec_and_wazuh_alerts():
    assert groups_outcome(["syslog", "sshd", "authentication_failed"]) == "failure"
    assert groups_outcome(["syslog", "authentication_success"]) == "success"
    assert groups_outcome(["syslog"]) is None and groups_outcome([]) is None
    ossec = get_source("ossec:alerts").samples
    restart = ecs_of("ossec:alerts", ossec[0])
    assert restart == {"event.action": "Syslogd restarted.", "event.provider": "ossec",
                       "resource.name": "ix", "resource.type": "host"}
    assert ecs_of("ossec:alerts", ossec[1])["resource.name"] == "junction"  # "(junction) ip->"
    sudo = ecs_of("ossec:alerts", ossec[2])
    assert sudo["user.name"] == "root" and sudo["user.target.name"] == "root"
    failed = ecs_of("ossec:alerts", ossec[3])
    assert failed["event.outcome"] == "failure" and failed["source.ip"] == "203.0.113.80"
    wazuh = get_source("wazuh:alerts").samples
    login = ecs_of("wazuh:alerts", wazuh[0])
    assert login["event.action"] == "sshd: authentication failed."
    assert login["event.outcome"] == "failure" and login["source.port"] == 44321
    assert login["resource.name"] == "web-01" and login["event.provider"] == "wazuh"
    assert ecs_of("wazuh:alerts", wazuh[1])["user.target.name"] == "root"


def test_falco_alerts():
    samples = get_source("falco:alerts").samples
    shell = ecs_of("falco:alerts", samples[0])
    assert shell == {"event.action": "Terminal shell in container", "event.provider": "falco",
                     "user.name": "root", "user.id": "-1", "resource.name": "kubecon",
                     "resource.type": "pod"}
    outbound = ecs_of("falco:alerts", samples[1])
    assert outbound["event.outcome"] == "failure" and outbound["error.code"] == "ECONNREFUSED"
    assert outbound["source.ip"] == "10.0.1.25" and outbound["destination.port"] == 8080
    assert outbound["resource.name"] == "worker-03" and outbound["resource.type"] == "host"
    assert get_source("falco:alerts").normalize({"output": "no rule"}) == {}


# -- Teleport and Entra ID sign-ins ---------------------------------------------------


def test_teleport_events():
    samples = get_source("teleport:audit").samples
    session = ecs_of("teleport:audit", samples[0])
    assert session["event.action"] == "session.start" and session["event.outcome"] == "success"
    assert session["user.name"] == "alice@example.com" and session["user.target.name"] == "root"
    assert session["source.ip"] == "198.51.100.24" and session["source.port"] == 42146
    assert session["destination.ip"] == "10.5.1.15" and session["destination.port"] == 3022
    login = ecs_of("teleport:audit", samples[1])
    assert login["event.outcome"] == "failure" and login["error.code"] == "T1000W"
    assert login["error.message"] == "invalid username, password or second factor"
    command = ecs_of("teleport:audit", samples[2])
    assert command["event.outcome"] == "failure" and command["resource.name"] == "db-01"
    assert get_source("teleport:audit").normalize({"no": "event"}) == {}


def test_azure_signin_records():
    source = get_source("azure:signin")
    ok = ecs_of("azure:signin", source.samples[0])
    assert ok["event.outcome"] == "success" and ok["user.email"] == "alice@example.com"
    assert ok["source.geo.country_iso_code"] == "US" and ok["cloud.provider"] == "azure"
    assert ok["resource.name"] == "Windows Azure Service Management API"
    failed = ecs_of("azure:signin", source.samples[1])
    assert failed["event.outcome"] == "failure" and failed["error.code"] == "50126"
    assert failed["source.ip"] == "203.0.113.80"
    principal = ecs_of("azure:signin", source.samples[2])
    assert principal["user.name"] == "ci-deployer" and "user.email" not in principal
    assert principal["error.message"] == "Invalid client secret provided."
    # An Event Hubs batch is unrolled into its records.
    batch = {"records": [copy.deepcopy(sample) for sample in source.samples]}
    out = list(source_records(source, [batch]))
    assert [ecs_of("azure:signin", record) for record in out] == [ok, failed, principal]
    assert source.normalize({"unrelated": 1}) == {}
