<?php
// t4.php
$id = $_GET['id'] ?? '';
$db = new SQLite3(':memory:');
$db->exec("CREATE TABLE t (id INTEGER, name TEXT)");

$q1 = "SELECT * FROM t WHERE name = '" . addslashes($id) . "'";  // quoted + addslashes -> ADEQUATE -> silent
$db->query($q1);

$q2 = "SELECT * FROM t WHERE id = "   . addslashes($id);         // unquoted + addslashes -> INADEQUATE -> warn
$db->query($q2);

$q3 = "SELECT * FROM t WHERE name = '" . $id . "'";              // raw source, no escaper -> INADEQUATE -> warn
$db->query($q3);
echo "done\n";
?>
