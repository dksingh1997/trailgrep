"""A small built-in list of passwords that attackers try first.

The list holds the stems that password-spraying tools and leaked-password rankings have
in common: keyboard walks, counting runs, the word "password" and its spellings, default
credentials, and a few names, teams and phrases. It is deliberately short. It is not a
breach corpus and does not replace one; it stops the choices that are guessed in the
first few hundred tries.

A password is refused when, lower-cased, it is one of these, or when it is one of these
with digits and punctuation added in front or behind (`Password2026!` is `password`).
Entries shorter than the minimum password length still matter for that second rule.
"""

from typing import FrozenSet

_WORDS = """
password passw0rd p@ssw0rd p@ssword pa$$word pa$$w0rd passwort password1 passcode
passphrase mypassword yourpassword newpassword oldpassword thepassword
qwerty qwertyuiop qwerty123 qwertyui qwertz azerty asdfgh asdfghjk asdfghjkl zxcvbn
zxcvbnm qazwsx qazwsxedc 1qaz2wsx 1qaz2wsx3edc zaq12wsx zaq1zaq1 1q2w3e 1q2w3e4r
1q2w3e4r5t q1w2e3r4 q1w2e3r4t5 qweasdzxc qweasd asdasd asdasdasd qweqwe qweqweqwe
abc123 abcd1234 abcdef abcdefg abcdefgh abcdefghi a1b2c3 a1b2c3d4 aaaaaa abcabc
letmein letmein1 welcome welcome1 welcome123 changeme changeit changethis default
admin admin123 adm1n administrator root toor sysadmin superuser superadmin manager
guest guest123 user user123 username login test test123 testing tester testtest demo
demo123 temp temp123 temporary secret secret123 topsecret security secure private
master master123 access access123 system system32 server server123 oracle cisco
iloveyou iloveu loveyou lovely sunshine princess dragon monkey shadow freedom
whatever trustno1 superman batman spiderman starwars pokemon minecraft naruto
football baseball basketball soccer hockey liverpool arsenal chelsea barcelona
michael jennifer jessica ashley daniel jordan charlie thomas robert matthew andrew
michelle nicole hannah anthony joshua william
computer internet samsung google facebook linkedin twitter microsoft windows apple
summer winter spring autumn monday friday january december
hello hello123 hunter hunter2 killer ninja mustang harley ranger cheese cookie
chocolate banana flower purple orange silver golden diamond
trailgrep trailgrep123 siem splunk elastic
""".split()

_NUMBERS = """
111111 1111111 11111111 111111111 1111111111 000000 00000000 0000000000 121212
12121212 123123 123123123 123321 12341234 123456 1234567 12345678 123456789
1234567890 12345678910 123456789012 0123456789 0987654321 987654321 9876543210
654321 666666 7777777 888888 88888888 999999 99999999 112233 11223344 1122334455
102030 10203040 147258369 159753 159357 135790 246810 13579 1357924680
""".split()

COMMON = frozenset(word.casefold() for word in _WORDS + _NUMBERS)  # type: FrozenSet[str]

__all__ = ["COMMON"]
