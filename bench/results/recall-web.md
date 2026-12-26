# Web rules on Zeek HTTP records

12 of 12 attack cases detected; 2 of 2 quiet cases without an alert (0 alerts on quiet traffic). 11 rules of `rules/network` are written for `zeek:http`.

| Case | Events | Result | Alerts by rule | Missed |
| --- | --- | --- | --- | --- |
| DirBuster wordlist run, 3,000 requests | 3000 | detected | `admin-path-probing` 1, `directory-brute-force` 1, `scanner-user-agent` 1 |  |
| Wordlist run with a browser user agent | 600 | detected | `admin-path-probing` 1, `directory-brute-force` 1 |  |
| Nikto scan with traversal tests | 60 | detected | `path-traversal-request` 1, `scanner-user-agent` 1, `sensitive-file-served` 1 |  |
| Nmap scripting engine HTTP probes | 8 | detected | `scanner-user-agent` 1 |  |
| Traversal and /etc/passwd requests from a browser agent | 3 | detected | `path-traversal-request` 1 |  |
| Requests for .env, .git, wp-config, web.config refused | 7 | detected | `sensitive-file-probe` 1 |  |
| /.env answered with 200 | 1 | detected | `sensitive-file-served` 1 |  |
| Ten administrative paths probed | 10 | detected | `admin-path-probing` 1 |  |
| sqlmap provoking sixty 500 answers | 60 | detected | `scanner-user-agent` 1, `server-error-burst-from-client` 1 |  |
| 180 answers of 5xx to twelve clients | 180 | detected | `server-error-burst-on-host` 1 |  |
| JNDI lookup string in URL and user agent | 1 | detected | `jndi-or-shellshock-injection` 1 |  |
| POST to a PHP file under /uploads answered with 200 | 1 | detected | `script-in-upload-directory-executed` 1 |  |
| Forty visitors, 800 requests | 800 | clean | none |  |
| Health checks and a link checker | 360 | clean | none |  |
