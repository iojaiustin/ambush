<?php
$id = $_GET['id'] ?? '';
$ds = ldap_connect("ldap://127.0.0.1:389");

$f1 = "(uid=" . ldap_escape($id, "", LDAP_ESCAPE_FILTER) . ")";  // filter flag -> FILTER sink -> adequate -> silent
ldap_search($ds, "dc=example,dc=com", $f1);

$f2 = "(uid=" . ldap_escape($id, "", LDAP_ESCAPE_DN) . ")";      // DN flag   -> FILTER sink -> MONEY CELL -> warn
ldap_search($ds, "dc=example,dc=com", $f2);

$f3 = "(uid=" . $id . ")";                                        // raw       -> warn
ldap_search($ds, "dc=example,dc=com", $f3);
echo "done\n";
