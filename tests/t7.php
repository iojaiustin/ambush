<?php
$id = $_GET['id'] ?? '';
echo "<b>" . htmlspecialchars($id, ENT_QUOTES) . "</b>\n";            // body, full   -> silent
echo "<input value=\"" . htmlspecialchars($id, ENT_COMPAT) . "\">\n"; // "..." attr   -> silent
echo "<input value='" . htmlspecialchars($id, ENT_COMPAT) . "'>\n";   // '...' attr   -> WARN (money cell)
echo "<b>" . $id . "</b>\n";                                          // raw          -> WARN
