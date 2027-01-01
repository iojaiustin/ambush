# Ambush

**Context-aware taint analysis for PHP.** A runtime taint extension that doesn't just
ask *"did user input reach a sink?"* - it asks *"and was it neutralised adequately for
the context it landed in?"* Ambush catches the bugs where a sanitizer **is** present but
is **wrong for the context** - the class that binary taint tools and "grep for
`htmlspecialchars`" reviews both miss.

> Status: experimental / research PoC. A bug-finding instrument for auditors and
> offensive-security work - it **reports**, it never blocks or alters data. Not a WAF.

Built as a fork of [laruence/taint](https://github.com/laruence/taint).

---

## The idea

Stock taint tracking is binary: a value is tainted or not, any escaper *clears* the mark,
and a tainted value reaching a sink is a warning. That misses the interesting bug and
over-warns on the boring one. The flaw isn't "is there a sanitizer" - it's "does the
sanitizer fit the context."

Ambush changes two things:

1. **Escapers keep the taint mark** instead of dropping it, and record *which effect*
they applied (SQL-escape, shell-quote, `LDAP_ESCAPE_FILTER`, `htmlspecialchars`
with `ENT_COMPAT`, ...) into a per-request registry.
2. **At the sink**, it recovers where the escaped value sits, reads the surrounding
**context**, and decides adequacy: `fits(effect, context, sink)`. Adequate → silent.
Inadequate → warn, with the request as a reproducer.

The canonical example - silent in every binary tool, flagged by Ambush:

```php
// ENT_COMPAT escapes " but leaves ' - fine in a double-quoted attribute,
// an XSS hole in a single-quoted one. Same sanitizer, opposite verdict.
echo "<input value=\"" . htmlspecialchars($_GET['x'], ENT_COMPAT) . "\">"; // adequate  -> silent
echo "<input value='"  . htmlspecialchars($_GET['x'], ENT_COMPAT) . "'>";  // inadequate -> WARN
```

---

## What it covers

| Family | Sinks | Context model | Escapers understood |
|---|---|---|---|
| **SQL** | `mysqli_query`, `PDO::query/exec`, `SQLite3::*`, `pg_query`, `oci_parse` | quoted vs unquoted slot | `addslashes`, `mysqli_real_escape_string` |
| **Shell** | `system`, `exec`, `passthru`, `shell_exec`, `popen`, `proc_open` | bare token vs nested in quotes | `escapeshellarg`, `escapeshellcmd` |
| **LDAP** | `ldap_search/list/read` (filter), `ldap_add/modify/delete/rename/bind` (DN) | filter vs DN (sink-determined) + escape flag | `ldap_escape` (flag-aware) |
| **XSS** | `echo`, `print` | HTML body / `"..."` attr / `'...'` attr / unquoted attr / `<script>` | `htmlspecialchars`, `htmlentities` (flag-aware) |

An unescaped source reaching any sink is still flagged - adequacy only silences a
*correctly* escaped value. Sinks inherited from upstream that aren't yet context-gated
(`header`, file writes, `preg_*`, `mail`, `exit`, ...) still fire as plain binary taint.

---

## How it works

```
source ($_GET/$_POST/...)                      -> mark the string (one bit on the zend_string)
└─ through concat / interpolation / str ops -> mark propagates
└─ through an escaper (addslashes, escapeshellarg,
					   ldap_escape, htmlspecialchars, ...)       -> KEEP the mark + record (output bytes -> effect)
					   └─ at a sink                             -> taint_adequate(subject, sink):
					   locate the recorded span in the argument,
read its context, apply taint_fits(effect, context, sink)
adequate -> silent,  inadequate / unescaped -> warn
```

The whole decision is `effect × context × sink`. New sanitizers only need an effect
label and a line in `taint_fits`; new sinks only need to name their context. No model,
no retraining - the verdict is computed from the value the runtime actually produced.

---

## Build

Requires PHP 8.0–8.5 headers (`php-dev`) and a compiler.

```sh
phpize && ./configure && make && sudo make install
```

## Use

Load and enable it (directives are `taint.*`, inherited from upstream), with Xdebug
**off** (both hook the executor and conflict):

```sh
php -d extension=taint.so -d taint.enable=1 your_entrypoint.php
```

Drive the target - browse, replay, or fuzz - and read the warnings.

### Findings log

Point `taint.log_file` at an absolute path to get a deduplicated JSONL findings log:

```sh
php -d extension=taint.so -d taint.enable=1 -d taint.log_file=/tmp/ambush.log \
-S 127.0.0.1:8099 -t /path/to/app
```

One JSON object per **unique** finding (keyed on sink + file:line + URI path, so repeated
page views collapse to one line, keeping the first request as the reproducer):

```json
{"ts":1735742000,"sink":"mysqli_query","msg":"...SQL statement contains data that might be tainted",
	"file":".../sqli/source/medium.php","line":12,"method":"POST","uri":"/vulnerabilities/sqli/","query":""}
	```
	
	`jq`-able and greppable. Empty `taint.log_file` = logging off (default).
	
	---
	
	## Validated on
	
	- **Synthetic** - SQL (quoted/unquoted), shell (bare/nested), LDAP (filter/DN flag),
	XSS (body / attr-dq / attr-sq): adequate cases silent, inadequate cases flagged.
	- **DVWA** - reflected XSS (low warns, impossible silent); **SQLi-medium money cell**:
	`mysqli_real_escape_string` in an unquoted slot flagged at `medium.php:12` (stock taint
	is silent there), with the MariaDB syntax error independently confirming the break-out.
	
	---
	
	## Limitations & roadmap
	
	Honest scope - known simplifications, roughly in priority order:
	
	**Precision / usefulness**
	- **Provenance.** Findings report the *sink* location, not the *source* or path. For
	apps with a central output function (e.g. DVWA's one `echo`), many distinct flows
	collapse onto one line and benign reflections can't be told from real ones. Carrying
	the source is the biggest lever.
	- **OOP escaper forms.** Only *procedural* `mysqli_real_escape_string` is recognised;
	`$mysqli->real_escape_string()` and `$pdo->quote()` (method calls) are not - a real
	blind spot on modern, mostly-OOP codebases.
	- **POST bodies not logged.** The findings log captures method + URI + GET query; POST
	params aren't recorded, so POST reproducers are incomplete.
	- **`exit`/`header` sinks are still binary** (ungated), so redirect/header output is noisy.
	
	**Coverage**
	- **Dynamic only.** Ambush sees paths that actually execute. No warning = "not reached
	on this run," not "safe." Pair with a crawler/fuzzer.
	- **Families not yet covered:** path traversal / file inclusion (CWE-22/98, `include`/
	`fopen` with `basename`/`realpath`/whitelist), and XSS JS/URL output contexts
	(`json_encode` for `<script>`, `urlencode` for `href`).
	
	**Mechanism (span recovery, option B - not region taint)**
	- An adequate escaped span in the same string can **mask** a raw span; a value
	transformed but not escaped can be missed.
	- No-op escapers (nothing to escape → input returned unchanged) aren't recorded.
	- The registry is content-keyed, so a raw value byte-identical to an escaped one could
	collide.
	- Quote/HTML scans ignore backslash-escaping and are v1 mini-parsers.
	- SQL adequacy assumes MySQL rules (`\'`); SQLite/others escape differently.
	- XSS context must be local to the echoed fragment; context split across separate
	`echo`s isn't recovered.
	
	Region taint (carrying byte ranges through operations) would dissolve most of the
	mechanism limitations at once, at the cost of a heavier propagation layer.
	
	---
	
	## Credits & license
	
	Ambush is a fork of **[laruence/taint](https://github.com/laruence/taint)** by Xinchen Hui,
	and inherits its taint-propagation core and module structure. Distributed under the
	**PHP License**, as the upstream is.
