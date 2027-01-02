# Ambush

**Context-aware taint analysis for PHP.** A runtime taint extension that does not just
ask "did user input reach a sink?" but also "was it neutralised adequately for the
context it landed in?" Ambush catches the bugs where a sanitizer is present but wrong
for the context: the class that binary taint tools and "grep for htmlspecialchars"
reviews both miss.

> Status: experimental research PoC. A bug-finding instrument for auditors and
> offensive-security work. It reports, it never blocks or alters data. Not a WAF.

Built as a fork of [laruence/taint](https://github.com/laruence/taint).

## Research in construction

Ambush is becoming multi-language. The PHP engine documented below is the mature one. A
Node/JS engine already exists too, using boundary interception plus span recovery, loaded
with `node --require`. The long-term goal is bigger than any single language.

**North star: inter-language taint.** Real applications mix runtimes. A request can
enter a PHP service, cross into a Node service, and be stored or rendered by a Java one.
Ambush aims to track taint across those boundaries and judge adequacy end to end, no
matter which language introduced the data or which one sanitized it.

Three pieces make that possible:

- **Shadow taint as the substrate.** The PHP engine carries one bit on the zend_string
  plus a per-request effect registry. That is enough for PHP but does not port. The
  general substrate is a "shadow": per-range taint and effect labels attached to a
  string, so a value can be partly tainted, escaped in stages, and still carry its full
  history. This replaces the byte-matching the JS engine uses today, which catches
  missing sanitization but not wrong-for-context sanitization.

- **A shared C adequacy core.** The verdict logic (the effect, context and sink
  vocabulary and the fits decision) lives in one language-agnostic C core. Per-language
  engines are thin clients: they carry and propagate shadow taint natively and call the
  core at sinks. Change how a verdict is made in one place, and every language follows.

- **A marshalling API.** When tainted bytes cross a runtime boundary, the shadow is
  serialized alongside them and rehydrated on the other side, so the effect history
  survives the hop. Taint is introduced fresh at the public edge, and a marshalled
  shadow is trusted only between your own services, never from an untrusted client.

For JS this points at a V8 fork: the only place to anchor the shadow so it survives
concatenation, slicing and string interning, and to intercept propagation through the
engine's own string operations. It is being prototyped against a standalone build first,
one operation at a time, before it touches Node.

None of this is shipped. The PHP engine is the reference. The rest is active research.

## The idea

Stock taint tracking is binary: a value is tainted or not, any escaper clears the mark,
and a tainted value reaching a sink is a warning. That misses the interesting bug and
over-warns on the boring one. The real question is not "is there a sanitizer" but "does
the sanitizer fit the context."

Ambush changes two things:

1. Escapers keep the taint mark instead of dropping it, and record which effect they
   applied (SQL-escape, shell-quote, LDAP filter vs DN, htmlspecialchars with ENT_COMPAT,
   basename, urlencode, and so on) into a per-request registry.
2. At the sink, it recovers where the escaped value sits, reads the surrounding context,
   and decides adequacy with `fits(effect, context, sink)`. Adequate stays silent.
   Inadequate warns, with the request kept as a reproducer.

The canonical example, silent in every binary tool and flagged by Ambush:

```php
// ENT_COMPAT escapes " but leaves ' : fine in a double-quoted attribute,
// an XSS hole in a single-quoted one. Same sanitizer, opposite verdict.
echo "<input value=\"" . htmlspecialchars($_GET['x'], ENT_COMPAT) . "\">"; // adequate, silent
echo "<input value='"  . htmlspecialchars($_GET['x'], ENT_COMPAT) . "'>";  // inadequate, warns
```

## What it covers

| Family | Sinks | Context model | Escapers understood |
|---|---|---|---|
| **SQL** | `mysqli_query/prepare/real_query/multi_query`, `mysql_query`, `sqlite_query`, `pg_query/send_query`, `oci_parse`; methods `mysqli::query/prepare/real_query/multi_query/execute_query`, `PDO::query/prepare/exec`, `SQLite3::query/prepare/exec`, `SQLiteDatabase::query/singleQuery` | quoted vs unquoted slot | `addslashes`, `mysqli_real_escape_string` |
| **Shell** | `system`, `exec`, `passthru`, `shell_exec`, `popen`, `proc_open`, backtick operator | bare token vs nested in quotes | `escapeshellarg`, `escapeshellcmd` |
| **LDAP** | `ldap_search/list/read` (filter), `ldap_add/delete/modify/mod_add/mod_del/mod_replace/rename/bind` (DN) | filter vs DN (fixed by the sink) plus escape flag | `ldap_escape` (flag-aware) |
| **XSS** | `echo`, `print`, `printf`, `vprintf` | HTML body, double/single/unquoted attr, script | `htmlspecialchars`, `htmlentities` (flag-aware) |
| **Path traversal** | `include`/`require` (and `_once`), `fopen`, `readfile`, `file`, `file_get_contents`, `highlight_file`, `show_source`, `opendir`, `unlink` | rejects any `..` segment in the final path | `basename` |
| **CRLF / header** | `header`, `setcookie`, `setrawcookie` | value-level (no string context) | `urlencode`, `rawurlencode` |
| **XPath** | `SimpleXMLElement::xpath`, `DOMXPath::query/evaluate` | binary (PHP has no standard XPath escaper) | none |

An unescaped source reaching any sink is still flagged; adequacy only silences a
correctly escaped value. Sinks inherited from upstream that are not yet context-gated
(`file_put_contents`/`fwrite`, `preg_*`, `mail`, `unserialize`, `eval`, `exit`) still
fire as plain binary taint.

## How it works

A source such as `$_GET` is marked with one bit on the zend_string. The mark propagates
through concatenation, interpolation, and string ops. When the value passes through an
escaper (addslashes, escapeshellarg, ldap_escape, htmlspecialchars, basename, urlencode,
and so on) the mark is kept and the escaper's effect is recorded against its output
bytes. At a sink, Ambush locates the recorded span inside the argument, reads its
context, and applies fits(effect, context, sink): adequate is silent, inadequate or
unescaped warns.

The whole decision is effect by context by sink. A new sanitizer needs an effect label
and a line in taint_fits; a new sink needs to name its context. No model, no retraining.
The verdict is computed from the value the runtime actually produced.

## Use cases

- **Offensive security**: Load it and start poking the application around, target specific endpoints or even fuzz it. The log file contains every request that triggered the warnings to help you understand the surface. *Happy hunting!*
- **Defensive security / Auditing**: Its design makes Ambush perfect for CI/CD pipelines and workflows through precision and speed. Aim at the exposed endpoints and make sure your application is safe.

## Build

Requires PHP 8.0 to 8.5 headers (`php-dev`) and a compiler.

```sh
phpize && ./configure && make && sudo make install
```

## Use

Load and enable it, with Xdebug off (both hook the executor and conflict):

```sh
php -d extension=taint.so \
-d taint.enable=1 \
-d taint.notify=1 \
-d taint.log_file=/tmp/ambush.log \
-d taint.exclude=dvwaPage.inc.php \
-d extension=mysqli \
-d extension=pdo_mysql \
-d extension=ldap \
-S 127.0.0.1:8099 \
-t <path to source code root>
```

Drive the target (browse, replay, or fuzz) and read the warnings. Directives:

| Directive | Values | Effect |
|---|---|---|
| `taint.enable` | 0/1 | master switch |
| `taint.log_file` | `<path>` | JSONL findings log ("" is off) |
| `taint.notify` | 0/1 | desktop notification via notify-send (0 off, 1 on) |
| `taint.verbose` | 1/2 | 1 = each finding once (dedup, default); 2 = every occurrence. Governs both the log and notifications |
| `taint.scope` | `<fragments>` | allowlist of source-path fragments (":"-separated); only matching files are reported ("" = all) |
| `taint.exclude` | `<fragments>` | denylist of source-path fragments (":"-separated); matching files are dropped, exclude wins |

`scope` and `exclude` are substring matches on the executing source path and govern all
output (warning, log, and notification). Example: `-d taint.exclude=dvwa/includes`
drops a framework output chokepoint; `-d taint.scope=vulnerabilities/` focuses on the
app modules.

### Findings log

With `taint.log_file` set, each unique finding (keyed on sink, file:line, and URI path)
is written once, keeping the first request as its reproducer. The file is JSONL, one
object per line; shown pretty-printed here:

```json
{
  "ts": 1735742000,
  "sink": "mysqli_query",
  "msg": "...SQL statement contains data that might be tainted",
  "file": ".../sqli/source/medium.php",
  "line": 12,
  "method": "POST",
  "uri": "/vulnerabilities/sqli/",
  "query": ""
}
```

## Validated on

- Synthetic cases across SQL (quoted/unquoted), shell (bare/nested), LDAP (filter/DN
  flag), XSS (body, double- and single-quoted attr), path traversal (raw `../` vs
  `basename`'d), CRLF (raw vs `urlencode`'d), and XPath (tainted expression): adequate
  cases silent, inadequate cases flagged.

- DVWA: reflected XSS (low-high warns, impossible silent) and the SQLi-medium money cell,
  where `mysqli_real_escape_string` sits in an unquoted slot and Ambush warns at
  `medium.php:12` (stock taint is silent there), with the MariaDB syntax error
  confirming the break-out independently.

## Credits and license

Ambush is a fork of [laruence/taint](https://github.com/laruence/taint) by Xinchen Hui,
and inherits its taint-propagation core and module structure. Distributed under the
PHP License, as the upstream is.
