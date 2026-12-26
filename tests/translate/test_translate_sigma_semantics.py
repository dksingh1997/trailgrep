"""Sigma detections converted and checked for meaning.

Each case is a Sigma `detection` section with events that should and should not match.
For every event three answers must agree: the answer written in the case, a direct
evaluation of the Sigma rule (`translate_sigma_reference`, which shares no code with the
converter), and the converted query run with `compile_predicate` and `run_stages`.
"""

import base64
import os
import sys

import pytest
import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from translate_sigma_reference import sigma_matches  # noqa: E402

from trailgrep.query import compile_predicate, format_query, parse, run_stages  # noqa: E402
from trailgrep.translate.sigma import convert_sigma  # noqa: E402

SOURCE_TYPE = "test:generic"


def sigma_doc(detection_yaml, **extra):
    doc = {"title": "Semantic case", "logsource": {"product": "test", "service": "generic"},
           "detection": yaml.safe_load(detection_yaml), "level": "low"}
    doc.update(extra)
    return doc


def make_events(rows):
    events = []
    for number, row in enumerate(rows):
        event = dict(row)
        event.setdefault("_type", SOURCE_TYPE)
        event["_time"] = "2026-12-20T10:00:%02d.000Z" % (number % 60)
        event["_id"] = "e%d" % number
        events.append(event)
    return events


def run_query(text, events):
    """Which events the query keeps, as a list of booleans in event order."""
    query = parse(text)
    assert parse(format_query(query)) == query
    predicate = compile_predicate(query.filter)
    kept = [event for event in events if predicate(event)]
    result = run_stages(kept, query.stages)
    assert result.events is not None, "a rule without aggregation must return events"
    ids = set(event["_id"] for event in result.events)
    return [event["_id"] in ids for event in events]


def b64(data):
    return base64.b64encode(data if isinstance(data, bytes) else data.encode()).decode()


LONG_B64 = b64("A" * 300 + "http://evil.example.com/payload")
WIDE = "IEX (New-Object Net.WebClient)".encode("utf-16-le")

# (name, detection YAML, [(event fields, expected)])
CASES = [
    # ---- plain values -------------------------------------------------------------
    ("equals ignores case", r"""
sel: {User: alice}
condition: sel
""", [({"User": "alice"}, True), ({"User": "ALICE"}, True), ({"User": "alice2"}, False),
      ({"User": "bob alice"}, False), ({}, False)]),
    ("number", r"""
sel: {EventID: 4688}
condition: sel
""", [({"EventID": 4688}, True), ({"EventID": "4688"}, True), ({"EventID": 4689}, False),
      ({"EventID": "14688"}, False)]),
    ("text that looks like hex", r"""
sel: {Code: '0x17'}
condition: sel
""", [({"Code": "0x17"}, True), ({"Code": "0X17"}, True), ({"Code": "0x170"}, False)]),
    ("list of numbers is or", r"""
sel:
  EventID: [517, 1102]
condition: sel
""", [({"EventID": 517}, True), ({"EventID": 1102}, True), ({"EventID": 518}, False)]),
    ("list of strings is or", r"""
sel:
  Image: ['a.exe', 'B.EXE']
condition: sel
""", [({"Image": "A.exe"}, True), ({"Image": "b.exe"}, True), ({"Image": "c.exe"}, False)]),
    ("map is and", r"""
sel:
  EventLog: Security
  EventID: 4769
condition: sel
""", [({"EventLog": "security", "EventID": 4769}, True), ({"EventLog": "Security"}, False),
      ({"EventLog": "System", "EventID": 4769}, False)]),
    ("null value", r"""
sel: {EventID: 4738}
filter: {PasswordLastSet: null}
condition: sel and not filter
""", [({"EventID": 4738, "PasswordLastSet": "2020-01-01"}, True), ({"EventID": 4738}, False),
      ({"EventID": 4738, "PasswordLastSet": None}, False)]),
    ("empty string", r"""
sel: {FieldB: ''}
condition: sel
""", [({"FieldB": ""}, True), ({"FieldB": "x"}, False), ({}, False)]),
    ("boolean", r"""
sel: {Enabled: true}
condition: sel
""", [({"Enabled": True}, True), ({"Enabled": "true"}, True), ({"Enabled": "True"}, True),
      ({"Enabled": False}, False), ({}, False)]),
    ("boolean false", r"""
sel: {Enabled: false}
condition: sel
""", [({"Enabled": False}, True), ({"Enabled": "FALSE"}, True), ({"Enabled": True}, False)]),
    ("address as text", r"""
sel: {Ip: '10.1.2.3'}
condition: sel
""", [({"Ip": "10.1.2.3"}, True), ({"Ip": "10.1.2.30"}, False)]),
    ("text in network form is not a network", r"""
sel: {Net: '10.0.0.0/8'}
condition: sel
""", [({"Net": "10.0.0.0/8"}, True), ({"Net": "10.1.2.3"}, False)]),
    ("number written with leading zeros", r"""
sel: {Code: '007'}
condition: sel
""", [({"Code": "007"}, True), ({"Code": 7}, False), ({"Code": "7"}, False)]),
    ("float", r"""
sel: {Score: 1.5}
condition: sel
""", [({"Score": 1.5}, True), ({"Score": "1.5"}, True), ({"Score": 1.6}, False)]),
    ("not is true for a missing field", r"""
sel: {A: x}
condition: not sel
""", [({}, True), ({"A": "y"}, True), ({"A": "X"}, False)]),
    ("value with spaces and a slash", r"""
sel: {CommandLine: 'net user /add'}
condition: sel
""", [({"CommandLine": "net user /add"}, True), ({"CommandLine": "NET USER /ADD"}, True),
      ({"CommandLine": "net  user /add"}, False), ({"CommandLine": "net user /add x"}, False)]),
    ("value with an underscore", r"""
sel: {Name: 'deploy_bot'}
condition: sel
""", [({"Name": "Deploy_Bot"}, True), ({"Name": "deploy-bot"}, False),
      ({"Name": "deploy bot"}, False)]),
    ("non-ASCII letters", """
sel: {Name: 'M\u00fcller'}
condition: sel
""", [({"Name": "M\u00dcLLER"}, True), ({"Name": "muller"}, False)]),
    ("quotes and backslashes", r"""
sel: {Path: 'C:\Program Files\App "x"'}
condition: sel
""", [({"Path": 'C:\\Program Files\\App "x"'}, True),
      ({"Path": 'c:\\program files\\app "X"'}, True), ({"Path": "C:\\Program Files"}, False)]),
    ("dotted field", r"""
sel: {userIdentity.type: Root}
condition: sel
""", [({"userIdentity": {"type": "Root"}}, True), ({"userIdentity": {"type": "IAMUser"}}, False),
      ({"userIdentity.type": "root"}, True)]),

    # ---- wildcards and escaping -------------------------------------------------------
    ("leading wildcard", r"""
sel: {Image: '*\cmd.exe'}
condition: sel
""", [({"Image": "C:\\Windows\\cmd.exe"}, True), ({"Image": "C:\\CMD.EXE"}, True),
      ({"Image": "cmd.exe"}, False), ({"Image": "C:\\cmd.exe2"}, False)]),
    ("single character wildcard", r"""
sel: {Image: 'prog?.exe'}
condition: sel
""", [({"Image": "progA.exe"}, True), ({"Image": "prog.exe"}, False),
      ({"Image": "progAB.exe"}, False)]),
    ("wildcard in the middle", r"""
sel: {Name: 'antivirus_V*.exe'}
condition: sel
""", [({"Name": "antivirus_v1.exe"}, True), ({"Name": "antivirus_V21.2.1.EXE"}, True),
      ({"Name": "antivirus.exe"}, False)]),
    ("escaped star is a star", r"""
sel: {Text: 'a\*b'}
condition: sel
""", [({"Text": "a*b"}, True), ({"Text": "A*B"}, True), ({"Text": "aXb"}, False)]),
    ("escaped question mark", r"""
sel: {Text: 'what\?'}
condition: sel
""", [({"Text": "What?"}, True), ({"Text": "whatX"}, False)]),
    ("escaped backslash then wildcard", r"""
sel: {Path: 'C:\\*'}
condition: sel
""", [({"Path": "C:\\Windows"}, True), ({"Path": "c:\\"}, True), ({"Path": "C:"}, False)]),
    ("escaped backslash and escaped star", r"""
sel: {Path: 'C:\\\*'}
condition: sel
""", [({"Path": "C:\\*"}, True), ({"Path": "C:\\x"}, False)]),
    ("a lone star means the field has a value", r"""
sel: {Field: '*'}
condition: sel
""", [({"Field": "x"}, True), ({"Field": 5}, True), ({}, False)]),
    ("several wildcards", r"""
sel: {Cmd: '*powershell*-enc*'}
condition: sel
""", [({"Cmd": "powershell.exe -enc AAA"}, True), ({"Cmd": "POWERSHELL -ENC"}, True),
      ({"Cmd": "-enc powershell"}, False)]),
    ("wildcard on digits", r"""
sel: {Port: '44*'}
condition: sel
""", [({"Port": "443"}, True), ({"Port": 4444}, True), ({"Port": "8443"}, False)]),
    ("wildcard between words", r"""
sel: {Cmd: 'net * /add'}
condition: sel
""", [({"Cmd": "net user /add"}, True), ({"Cmd": "NET  /ADD"}, True),
      ({"Cmd": "net /add"}, False)]),
    ("four backslashes are two", r"""
sel: {Share: '\\\\server\\share'}
condition: sel
""", [({"Share": "\\\\SERVER\\share"}, True), ({"Share": "\\server\\share"}, False)]),
    ("wildcard value across a newline", r"""
sel: {Text: 'start*end'}
condition: sel
""", [({"Text": "start\nmiddle\nEND"}, True), ({"Text": "start"}, False)]),

    # ---- contains, startswith, endswith, all -------------------------------------------
    ("contains", r"""
sel: {CommandLine|contains: 'mimikatz'}
condition: sel
""", [({"CommandLine": "x mimikatz y"}, True), ({"CommandLine": "XMIMIKATZY"}, True),
      ({"CommandLine": "mimi katz"}, False), ({}, False)]),
    ("contains with spaces", r"""
sel: {CommandLine|contains: ' -enc '}
condition: sel
""", [({"CommandLine": "ps -enc AAA"}, True), ({"CommandLine": "ps -ENC x"}, True),
      ({"CommandLine": "ps -encode"}, False)]),
    ("contains list", r"""
sel:
  CommandLine|contains: ['whoami', 'net user']
condition: sel
""", [({"CommandLine": "cmd /c WhoAmI"}, True), ({"CommandLine": "net user bob"}, True),
      ({"CommandLine": "internet users"}, True), ({"CommandLine": "net  user"}, False)]),
    ("contains all", r"""
sel:
  CommandLine|contains|all: ['-nop', '-w hidden']
condition: sel
""", [({"CommandLine": "ps -NoP -w hidden"}, True), ({"CommandLine": "ps -w hidden -nop"}, True),
      ({"CommandLine": "ps -nop"}, False)]),
    ("contains a number", r"""
sel: {Port|contains: 44}
condition: sel
""", [({"Port": 443}, True), ({"Port": "8443"}, True), ({"Port": 80}, False)]),
    ("startswith", r"""
sel: {Image|startswith: 'C:\Temp\'}
condition: sel
""", [({"Image": "c:\\temp\\a.exe"}, True), ({"Image": "D:\\C:\\Temp\\a.exe"}, False)]),
    ("endswith", r"""
sel: {Image|endswith: '\powershell.exe'}
condition: sel
""", [({"Image": "C:\\Windows\\PowerShell.exe"}, True), ({"Image": "powershell.exe"}, False),
      ({"Image": "C:\\powershell.exe.bak"}, False)]),
    ("endswith list", r"""
sel:
  Image|endswith: ['\cmd.exe', '\powershell.exe']
condition: sel
""", [({"Image": "C:\\cmd.exe"}, True), ({"Image": "C:\\x\\POWERSHELL.EXE"}, True),
      ({"Image": "C:\\wscript.exe"}, False)]),
    ("startswith with a wildcard inside", r"""
sel: {Path|startswith: 'C:\Users\\*\AppData'}
condition: sel
""", [({"Path": "c:\\users\\bob\\appdata\\x"}, True), ({"Path": "C:\\Users\\AppData"}, False)]),
    ("contains on digits only", r"""
sel: {Line|contains: '4625'}
condition: sel
""", [({"Line": "id=4625;"}, True), ({"Line": "46 25"}, False)]),
]

CASES += [
    # ---- regular expressions ---------------------------------------------------------
    ("re is case-sensitive", r"""
sel: {Cmd|re: 'a[0-9]+b'}
condition: sel
""", [({"Cmd": "xa12b"}, True), ({"Cmd": "A12B"}, False), ({"Cmd": "ab"}, False)]),
    ("re with i", r"""
sel: {Cmd|re|i: 'a[0-9]+b'}
condition: sel
""", [({"Cmd": "xA12By"}, True), ({"Cmd": "ab"}, False)]),
    ("re with m", r"""
sel: {Text|re|m: '^second'}
condition: sel
""", [({"Text": "first\nsecond"}, True), ({"Text": "first second"}, False)]),
    ("re without m does not match at a line start", r"""
sel: {Text|re: '^second'}
condition: sel
""", [({"Text": "first\nsecond"}, False), ({"Text": "second line"}, True)]),
    ("re with s", r"""
sel: {Text|re|s: 'a.b'}
condition: sel
""", [({"Text": "a\nb"}, True), ({"Text": "a b"}, True), ({"Text": "ab"}, False)]),
    ("re without s stops at a newline", r"""
sel: {Text|re: 'a.b'}
condition: sel
""", [({"Text": "a\nb"}, False), ({"Text": "a-b"}, True)]),
    ("re list", r"""
sel:
  Cmd|re: ['^cmd', 'exe$']
condition: sel
""", [({"Cmd": "cmd /c dir"}, True), ({"Cmd": "run.exe"}, True), ({"Cmd": "a cmd b"}, False)]),
    ("re with a slash and alternation", r"""
sel: {Url|re: '/(admin|login)/[a-z]{3,}'}
condition: sel
""", [({"Url": "http://example.com/admin/users"}, True),
      ({"Url": "http://example.com/admin/42"}, False)]),

    # ---- cidr ------------------------------------------------------------------------
    ("cidr", r"""
sel: {SrcIp|cidr: '10.0.0.0/8'}
condition: sel
""", [({"SrcIp": "10.1.2.3"}, True), ({"SrcIp": "11.0.0.1"}, False),
      ({"SrcIp": "not-an-address"}, False), ({}, False)]),
    ("cidr list", r"""
sel:
  SrcIp|cidr: ['10.0.0.0/8', '192.168.0.0/16']
condition: sel
""", [({"SrcIp": "192.168.4.4"}, True), ({"SrcIp": "10.9.9.9"}, True),
      ({"SrcIp": "172.16.0.1"}, False)]),
    ("cidr IPv6", r"""
sel: {SrcIp|cidr: '2001:db8::/32'}
condition: sel
""", [({"SrcIp": "2001:db8::1"}, True), ({"SrcIp": "2001:db9::1"}, False)]),
    ("not cidr", r"""
sel: {Action: login}
internal: {SrcIp|cidr: '198.51.100.0/24'}
condition: sel and not internal
""", [({"Action": "login", "SrcIp": "203.0.113.9"}, True),
      ({"Action": "Login", "SrcIp": "198.51.100.7"}, False), ({"Action": "login"}, True)]),

    # ---- encodings -------------------------------------------------------------------
    ("base64", r"""
sel: {Data|base64: 'hello'}
condition: sel
""", [({"Data": "aGVsbG8="}, True), ({"Data": "AGVSBG8="}, True), ({"Data": "aGVsbG8"}, False)]),
    ("base64 then contains", r"""
sel: {Cmd|base64|contains: 'whoami'}
condition: sel
""", [({"Cmd": "powershell -enc %s" % b64("whoami")}, True), ({"Cmd": "whoami"}, False)]),
    ("base64offset then contains", r"""
sel: {Cmd|base64offset|contains: 'http://'}
condition: sel
""", [({"Cmd": "ps -e " + b64("http://example.com/a")}, True),
      ({"Cmd": "ps -e " + b64("xhttp://example.com/a")}, True),
      ({"Cmd": "ps -e " + b64("xxhttp://example.com/a")}, True),
      ({"Cmd": "ps -e " + b64("ftp://example.com/a")}, False),
      ({"Cmd": LONG_B64}, True)]),
    ("base64offset list", r"""
sel:
  Cmd|base64offset|contains: ['IEX', 'Invoke-']
condition: sel
""", [({"Cmd": b64("  IEX(x)")}, True), ({"Cmd": b64("a Invoke-Thing")}, True),
      ({"Cmd": b64("nothing here")}, False)]),
    ("wide then base64offset then contains", r"""
sel: {Cmd|wide|base64offset|contains: 'IEX (New-Object'}
condition: sel
""", [({"Cmd": "powershell -enc " + b64(WIDE)}, True),
      ({"Cmd": "powershell -enc " + b64("ab".encode("utf-16-le") + WIDE)}, True),
      ({"Cmd": "powershell -enc " + b64("IEX (New-Object")}, False)]),
    ("utf16le then base64", r"""
sel: {Data|utf16le|base64: 'cmd'}
condition: sel
""", [({"Data": b64("cmd".encode("utf-16-le"))}, True), ({"Data": b64("cmd")}, False)]),
    ("utf16be then base64 then contains", r"""
sel: {Data|utf16be|base64|contains: 'cmd'}
condition: sel
""", [({"Data": "x" + b64("cmd".encode("utf-16-be")) + "y"}, True),
      ({"Data": b64("cmd".encode("utf-16-le"))}, False)]),
    ("utf16 with a byte order mark then base64", r"""
sel: {Data|utf16|base64: 'cmd'}
condition: sel
""", [({"Data": b64(b"\xff\xfe" + "cmd".encode("utf-16-le"))}, True),
      ({"Data": b64("cmd".encode("utf-16-le"))}, False)]),

    # ---- windash ---------------------------------------------------------------------
    ("windash then contains", r"""
sel: {Cmd|windash|contains: ' -enc'}
condition: sel
""", [({"Cmd": "ps -enc x"}, True), ({"Cmd": "ps /ENC x"}, True),
      ({"Cmd": "ps \u2013enc x"}, True), ({"Cmd": "ps \u2014enc x"}, True),
      ({"Cmd": "ps \u2015enc x"}, True), ({"Cmd": "ps +enc x"}, False),
      ({"Cmd": "ps-enc x"}, False)]),
    ("windash on two values with all", r"""
sel:
  Cmd|windash|contains|all: [' -a', ' -b']
condition: sel
""", [({"Cmd": "x /a \u2014b"}, True), ({"Cmd": "x -b -a"}, True), ({"Cmd": "x -a"}, False)]),
    ("windash on the whole value", r"""
sel: {Arg|windash: '-k'}
condition: sel
""", [({"Arg": "-k"}, True), ({"Arg": "/K"}, True), ({"Arg": "--k"}, False),
      ({"Arg": "k"}, False)]),
    ("windash leaves a dash inside a word alone", r"""
sel: {Cmd|windash|contains: 'my-tool -x'}
condition: sel
""", [({"Cmd": "run my-tool /x"}, True), ({"Cmd": "run my/tool -x"}, False)]),

    # ---- exists and numbers -----------------------------------------------------------
    ("exists true", r"""
sel: {Field|exists: true}
condition: sel
""", [({"Field": "x"}, True), ({"Field": ""}, True), ({"Field": 0}, True), ({}, False)]),
    ("exists false", r"""
sel: {Field|exists: false}
condition: sel
""", [({"Field": "x"}, False), ({}, True), ({"Other": 1}, True)]),
    ("gt", r"""
sel: {Bytes|gt: 100}
condition: sel
""", [({"Bytes": 101}, True), ({"Bytes": 100}, False), ({"Bytes": "150"}, True),
      ({"Bytes": "abc"}, False), ({}, False)]),
    ("gte", r"""
sel: {Bytes|gte: 100}
condition: sel
""", [({"Bytes": 100}, True), ({"Bytes": 99.5}, False), ({"Bytes": "100"}, True)]),
    ("lt", r"""
sel: {Bytes|lt: 100}
condition: sel
""", [({"Bytes": 99}, True), ({"Bytes": 100}, False), ({"Bytes": "9"}, True),
      ({"Bytes": "1000"}, False)]),
    ("lte with a float", r"""
sel: {Ratio|lte: 0.5}
condition: sel
""", [({"Ratio": 0.5}, True), ({"Ratio": 0.51}, False), ({"Ratio": "0.25"}, True)]),
    ("a range from two comparisons", r"""
sel:
  Port|gte: 1024
  Port|lt: 2048
condition: sel
""", [({"Port": 1024}, True), ({"Port": 2047}, True), ({"Port": 2048}, False),
      ({"Port": 80}, False)]),

    # ---- cased -----------------------------------------------------------------------
    ("cased", r"""
sel: {User|cased: 'Admin'}
condition: sel
""", [({"User": "Admin"}, True), ({"User": "admin"}, False)]),
    ("cased contains", r"""
sel: {Cmd|contains|cased: 'IEX'}
condition: sel
""", [({"Cmd": "x IEX y"}, True), ({"Cmd": "x iex y"}, False)]),
    ("cased startswith and endswith", r"""
sel:
  Path|startswith|cased: 'C:\Win'
  Path|endswith|cased: '.EXE'
condition: sel
""", [({"Path": "C:\\Windows\\a.EXE"}, True), ({"Path": "c:\\windows\\a.EXE"}, False),
      ({"Path": "C:\\Windows\\a.exe"}, False)]),
    ("cased wildcard", r"""
sel: {Name|cased: 'Ab*Yz'}
condition: sel
""", [({"Name": "Ab--Yz"}, True), ({"Name": "ab--yz"}, False), ({"Name": "AbYz!"}, False)]),
    ("cased contains with a space", r"""
sel: {Cmd|contains|cased: 'Net User'}
condition: sel
""", [({"Cmd": "run Net User now"}, True), ({"Cmd": "run net user now"}, False)]),
    ("cased list", r"""
sel:
  Verb|cased: ['GET', 'Post']
condition: sel
""", [({"Verb": "GET"}, True), ({"Verb": "Post"}, True), ({"Verb": "get"}, False),
      ({"Verb": "POST"}, False)]),

    # ---- fieldref and neq --------------------------------------------------------------
    ("fieldref", r"""
sel: {User|fieldref: TargetUser}
condition: sel
""", [({"User": "bob", "TargetUser": "bob"}, True), ({"User": "Bob", "TargetUser": "bob"}, True),
      ({"User": "bob", "TargetUser": "eve"}, False), ({"User": "bob"}, False)]),
    ("not fieldref", r"""
sel: {EventID: 1}
same: {User|fieldref: TargetUser}
condition: sel and not same
""", [({"EventID": 1, "User": "a", "TargetUser": "b"}, True),
      ({"EventID": 1, "User": "a", "TargetUser": "A"}, False),
      ({"EventID": 2, "User": "a", "TargetUser": "b"}, False)]),
    ("fieldref with startswith", r"""
sel: {Path|fieldref|startswith: Base}
condition: sel
""", [({"Path": "C:\\Apps\\x.exe", "Base": "c:\\apps"}, True),
      ({"Path": "D:\\x.exe", "Base": "c:\\apps"}, False)]),
    ("neq", r"""
sel: {Status|neq: 'ok'}
condition: sel
""", [({"Status": "fail"}, True), ({"Status": "OK"}, False), ({}, True)]),
    ("neq list of numbers", r"""
sel:
  Code|neq: [0, 1]
condition: sel
""", [({"Code": 2}, True), ({"Code": 0}, False), ({"Code": 1}, False)]),
]

CASES += [
    # ---- lists of maps and keywords ----------------------------------------------------
    ("list of maps is or", r"""
sel:
  - Image|endswith: '\a.exe'
  - Description|contains: 'Test'
condition: sel
""", [({"Image": "C:\\a.exe"}, True), ({"Description": "a test binary"}, True),
      ({"Image": "C:\\b.exe", "Description": "prod"}, False)]),
    ("keywords", r"""
keywords:
  - 'EVILSERVICE'
  - 'svchost.exe -n evil'
condition: keywords
""", [({"msg": "started evilservice now"}, True), ({"msg": "run svchost.exe -n evil"}, True),
      ({"msg": "all fine"}, False), ({"other": {"deep": "EvilService"}}, True)]),
    ("keywords with all", r"""
kw:
  '|all':
    - 'OabVirtualDirectory'
    - ' -ExternalUrl '
condition: kw
""", [({"msg": "Set-OabVirtualDirectory -ExternalUrl http://example.com"}, True),
      ({"msg": "OabVirtualDirectory only"}, False)]),
    ("keyword inside a longer word", r"""
kw: ['mimi']
condition: kw
""", [({"a": "xmimikatz.exe"}, True), ({"a": "nothing"}, False)]),
    ("numeric keyword", r"""
kw: [4625]
condition: kw
""", [({"EventID": 4625}, True), ({"x": "id 46251"}, True), ({"x": 1}, False)]),
    ("keywords and a map", r"""
kw: ['denied']
sel: {Service: sshd}
condition: kw and sel
""", [({"Service": "sshd", "msg": "Access DENIED for root"}, True),
      ({"Service": "sshd", "msg": "ok"}, False), ({"Service": "cron", "msg": "denied"}, False)]),
    ("a list mixing a map and a keyword", r"""
sel:
  - Image|endswith: '\evil.exe'
  - 'dropper'
condition: sel
""", [({"Image": "C:\\evil.exe"}, True), ({"note": "the dropper ran"}, True),
      ({"Image": "C:\\good.exe"}, False)]),
    ("keyword in a list value", r"""
kw: ['evilservice']
condition: kw
""", [({"a": {"b": ["x", "EvilService"]}}, True), ({"a": {"b": ["x", "y"]}}, False)]),
    ("keywords do not search the file name", r"""
kw: ['evilservice']
condition: kw
""", [({"_file": "evilservice.log", "msg": "nothing"}, False), ({"msg": "evilservice"}, True)]),
    ("not keywords", r"""
sel: {EventID: 7045}
kw: ['backup']
condition: sel and not kw
""", [({"EventID": 7045, "ServiceName": "evil"}, True),
      ({"EventID": 7045, "ServiceName": "Backup Agent"}, False)]),

    # ---- conditions --------------------------------------------------------------------
    ("and", r"""
a: {A: 1}
b: {B: 2}
condition: a and b
""", [({"A": 1, "B": 2}, True), ({"A": 1}, False), ({"B": 2}, False)]),
    ("or", r"""
a: {A: x}
b: {B: y}
condition: a or b
""", [({"A": "X"}, True), ({"B": "Y"}, True), ({"A": "q", "B": "q"}, False)]),
    ("and not", r"""
a: {A: x}
b: {B: y}
condition: a and not b
""", [({"A": "x"}, True), ({"A": "x", "B": "Y"}, False), ({"B": "y"}, False)]),
    ("brackets", r"""
a: {A: x}
b: {B: y}
c: {C: z}
condition: (a or b) and c
""", [({"A": "x", "C": "z"}, True), ({"B": "y", "C": "Z"}, True), ({"A": "x", "B": "y"}, False)]),
    ("and binds tighter than or", r"""
a: {A: x}
b: {B: y}
c: {C: z}
condition: a or b and c
""", [({"A": "x"}, True), ({"B": "y", "C": "z"}, True), ({"B": "y"}, False),
      ({"C": "z"}, False)]),
    ("not over brackets", r"""
a: {A: x}
b: {B: y}
condition: not (a or b)
""", [({}, True), ({"A": "X"}, False), ({"B": "y"}, False), ({"A": "q"}, True)]),
    ("1 of them", r"""
one: {A: x}
two: {B|contains: y}
condition: 1 of them
""", [({"A": "x"}, True), ({"B": "xyz"}, True), ({"C": "x"}, False)]),
    ("all of them", r"""
one: {A: x}
two: {B|contains: y}
condition: all of them
""", [({"A": "x", "B": "xYz"}, True), ({"A": "x"}, False), ({"B": "y"}, False)]),
    ("1 of a pattern", r"""
selection_a: {A: x}
selection_b: {B: y}
other: {C: z}
condition: 1 of selection_*
""", [({"A": "x"}, True), ({"B": "y"}, True), ({"C": "z"}, False)]),
    ("all of a pattern", r"""
selection_a: {A: x}
selection_b: {B: y}
other: {C: z}
condition: all of selection_*
""", [({"A": "x", "B": "y"}, True), ({"A": "x", "C": "z"}, False)]),
    ("1 of selections and not 1 of filters", r"""
selection_img: {Image|endswith: '\cmd.exe'}
selection_cli: {CommandLine|contains: 'whoami'}
filter_user: {User: system}
filter_parent: {ParentImage|endswith: '\updater.exe'}
condition: 1 of selection_* and not 1 of filter_*
""", [({"Image": "C:\\cmd.exe", "User": "bob"}, True),
      ({"CommandLine": "whoami /all", "User": "SYSTEM"}, False),
      ({"Image": "C:\\cmd.exe", "ParentImage": "C:\\updater.exe"}, False),
      ({"Image": "C:\\calc.exe"}, False)]),
    ("all of selections and not all of filters", r"""
selection_a: {A: x}
selection_b: {B: y}
filter_c: {C: z}
filter_d: {D|startswith: w}
condition: all of selection_* and not all of filter_*
""", [({"A": "x", "B": "y"}, True), ({"A": "x", "B": "y", "C": "z"}, True),
      ({"A": "x", "B": "y", "C": "z", "D": "Www"}, False), ({"A": "x"}, False)]),
    ("a star in the middle of a pattern", r"""
sel_one_x: {A: x}
sel_two_x: {B: y}
sel_one_y: {C: z}
condition: 1 of sel_*_x
""", [({"A": "x"}, True), ({"B": "y"}, True), ({"C": "z"}, False)]),
    ("them leaves out names that start with an underscore", r"""
sel: {A: x}
_helper: {B: y}
condition: 1 of them
""", [({"A": "x"}, True), ({"B": "y"}, False)]),
    ("a list of conditions is or", r"""
a: {A: x}
b: {B: y}
condition:
  - a
  - b
""", [({"A": "x"}, True), ({"B": "y"}, True), ({"C": "z"}, False)]),
    ("double not", r"""
a: {A: x}
condition: not not a
""", [({"A": "X"}, True), ({"A": "y"}, False)]),
    ("nested brackets", r"""
a: {A: x}
b: {B: y}
c: {C|contains: z}
condition: ((a and (b or c)) or (not a and c))
""", [({"A": "x", "B": "y"}, True), ({"A": "x", "C": "zz"}, True), ({"C": "Z"}, True),
      ({"A": "x"}, False), ({"B": "y"}, False)]),
    ("1 of them with keywords and maps", r"""
kw: ['malware']
sel: {Image|endswith: '\bad.exe'}
condition: 1 of them
""", [({"msg": "MALWARE found"}, True), ({"Image": "D:\\bad.exe"}, True),
      ({"msg": "clean"}, False)]),
    ("a selection and 1 of a pattern", r"""
sel: {EventID: 11}
opt_ext: {TargetFilename|endswith: '.ps1'}
opt_dir: {TargetFilename|contains: '\Temp\'}
condition: sel and 1 of opt_*
""", [({"EventID": 11, "TargetFilename": "C:\\x\\a.PS1"}, True),
      ({"EventID": 11, "TargetFilename": "C:\\Temp\\a.txt"}, True),
      ({"EventID": 11, "TargetFilename": "C:\\x\\a.txt"}, False),
      ({"EventID": 12, "TargetFilename": "C:\\Temp\\a.ps1"}, False)]),
    ("all of them with exact and inexact parts", r"""
num: {EventID: 4624}
text: {LogonProcess: 'NtLmSsp'}
net: {IpAddress|cidr: '203.0.113.0/24'}
condition: all of them
""", [({"EventID": 4624, "LogonProcess": "ntlmssp", "IpAddress": "203.0.113.5"}, True),
      ({"EventID": 4624, "LogonProcess": "Kerberos", "IpAddress": "203.0.113.5"}, False),
      ({"EventID": 4624, "LogonProcess": "NtLmSsp", "IpAddress": "198.51.100.5"}, False)]),
    ("not 1 of them", r"""
a: {A: x}
b: {B|contains: y}
condition: not 1 of them
""", [({}, True), ({"A": "x"}, False), ({"B": "eye"}, False), ({"A": "z", "B": "z"}, True)]),
    ("not all of them", r"""
a: {A: x}
b: {B|contains: y}
condition: not all of them
""", [({"A": "x", "B": "y"}, False), ({"A": "x"}, True), ({}, True)]),
    ("or of an exact and an inexact part", r"""
num: {EventID: 4720}
text: {TargetUserName|endswith: '$'}
condition: num or text
""", [({"EventID": 4720}, True), ({"EventID": 1, "TargetUserName": "HOST$"}, True),
      ({"EventID": 1, "TargetUserName": "host"}, False)]),
    ("not over an and of exact and inexact parts", r"""
sel: {EventID: 4688}
filter:
  ParentImage|endswith: '\explorer.exe'
  IntegrityLevel: 4096
condition: sel and not filter
""", [({"EventID": 4688, "ParentImage": "C:\\Explorer.exe", "IntegrityLevel": 4096}, False),
      ({"EventID": 4688, "ParentImage": "C:\\explorer.exe", "IntegrityLevel": 8192}, True),
      ({"EventID": 4688}, True), ({"EventID": 1}, False)]),
    ("or inside not with a missing field", r"""
sel: {Product: firewall}
ok:
  - Action: allow
  - Action: permit
condition: sel and not ok
""", [({"Product": "Firewall", "Action": "deny"}, True), ({"Product": "firewall"}, True),
      ({"Product": "firewall", "Action": "PERMIT"}, False)]),
    ("upper-case keywords in the condition", r"""
a: {A: x}
b: {B: y}
condition: a AND NOT b
""", [({"A": "x"}, True), ({"A": "x", "B": "y"}, False)]),
]


def case_id(case):
    return case[0]


@pytest.mark.parametrize("case", CASES, ids=case_id)
def test_converted_rule_means_what_the_sigma_rule_means(case):
    _name, detection_yaml, rows = case
    doc = sigma_doc(detection_yaml.replace(" AND NOT ", " and not "))
    result = convert_sigma(sigma_doc(detection_yaml), source_type=SOURCE_TYPE)
    assert not result.refusals, result.refusals[0].reasons
    assert len(result.rules) == 1
    events = make_events([row for row, _expected in rows])
    expected = [wanted for _row, wanted in rows]
    assert [sigma_matches(doc, event) for event in events] == expected, "the reference disagrees"
    query_text = result.rules[0].rule["query"]
    assert query_text.startswith("_type=test:generic")
    assert run_query(query_text, events) == expected, query_text


@pytest.mark.parametrize("case", CASES, ids=case_id)
def test_other_source_types_never_match(case):
    """The `_type` term is part of every converted query."""
    _name, detection_yaml, rows = case
    result = convert_sigma(sigma_doc(detection_yaml), source_type=SOURCE_TYPE)
    events = make_events([dict(row, _type="other:type") for row, _expected in rows])
    assert run_query(result.rules[0].rule["query"], events) == [False] * len(events)


def test_there_are_at_least_eighty_semantic_cases():
    assert len(CASES) >= 80
    assert len(set(case[0] for case in CASES)) == len(CASES)
